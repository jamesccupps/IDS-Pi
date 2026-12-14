"""`ids-pi setup` and `ids-pi doctor`: finding your networks from mirrored frames, the machine checks, the disk budget,
writing site.env, and the update check. Synthetic frames only: nothing listens on a real port."""
import importlib.machinery, importlib.util, ipaddress, os, socket, struct, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT  # noqa: E402
import ids_setup  # noqa: E402
import ids_site  # noqa: E402

ROUTER = "02:00:00:00:00:01"


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def eth(dst, src, payload, ethertype, vlan=None):
    tag = struct.pack(">HH", 0x8100, vlan) if vlan is not None else b""
    return mac(dst) + mac(src) + tag + struct.pack(">H", ethertype) + payload


def ipv4(src, dst, sport=50000, dport=443, proto=6, body=b""):
    l4 = struct.pack(">HH", sport, dport) + (b"\0" * 16 if proto == 6 else struct.pack(">HH", 8 + len(body), 0)) + body
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0, socket.inet_aton(src),
                       socket.inet_aton(dst)) + l4


def arp(op, smac, sip, tip):
    return struct.pack(">HHBBH", 1, 0x0800, 6, 4, op) + mac(smac) + socket.inet_aton(sip) + b"\0" * 6 + socket.inet_aton(tip)


def dhcp_ack(yiaddr, router, mask):
    b = bytearray(240)
    b[0] = 2
    b[16:20] = socket.inet_aton(yiaddr)
    b[236:240] = b"\x63\x82\x53\x63"
    b += bytes([53, 1, 5, 1, 4]) + socket.inet_aton(mask) + bytes([3, 4]) + socket.inet_aton(router) + b"\xff"
    return bytes(b)


def home_with_vlans():
    """A router uplink carrying two VLANs: LAN (untagged here as VLAN 1) and IoT (VLAN 60), plus internet traffic."""
    o = ids_setup.Observer()
    add = lambda frame: o.add(ids_setup.parse_frame(frame))
    for i in range(20, 26):  # LAN devices talking to the internet, and the answers
        dev = f"02:00:00:00:01:{i:02x}"
        add(eth(ROUTER, dev, ipv4(f"192.168.1.{i}", "198.51.100.10"), 0x0800, vlan=1))
        add(eth(dev, ROUTER, ipv4("198.51.100.10", f"192.168.1.{i}", 443, 50000), 0x0800, vlan=1))
    for i in range(10, 14):  # IoT devices
        dev = f"02:00:00:00:28:{i:02x}"
        add(eth(ROUTER, dev, ipv4(f"192.168.60.{i}", "203.0.113.5"), 0x0800, vlan=60))
        add(eth(dev, ROUTER, ipv4("203.0.113.5", f"192.168.60.{i}", 443, 50000), 0x0800, vlan=60))
    # the router answering ARP and DNS on each network (its own address, its own MAC)
    add(eth("02:00:00:00:01:14", ROUTER, arp(2, ROUTER, "192.168.1.1", "192.168.1.20"), 0x0806, vlan=1))
    add(eth("02:00:00:00:28:0a", ROUTER, ipv4("192.168.60.1", "192.168.60.10", 53, 40000, proto=17), 0x0800, vlan=60))
    # a routed copy: a LAN device's packet forwarded onto the IoT VLAN by the router (router MAC, LAN address)
    add(eth("02:00:00:00:28:0a", ROUTER, ipv4("192.168.1.20", "192.168.60.10", 50000, 8009), 0x0800, vlan=60))
    # broadcast noise
    add(eth("ff:ff:ff:ff:ff:ff", "02:00:00:00:01:15", arp(1, "02:00:00:00:01:15", "192.168.1.21", "192.168.1.1"), 0x0806, vlan=1))
    return o


class Discovery(unittest.TestCase):
    def test_networks_gateways_and_vlans(self):
        o = home_with_vlans()
        nets = {n["cidr"]: n for n in o.networks()}
        self.assertEqual(set(nets), {"192.168.1.0/24", "192.168.60.0/24"})
        self.assertEqual((nets["192.168.1.0/24"]["gateway"], nets["192.168.1.0/24"]["vlan"]), ("192.168.1.1", 1))
        self.assertEqual(nets["192.168.1.0/24"]["hosts"], 6)
        self.assertEqual((nets["192.168.60.0/24"]["gateway"], nets["192.168.60.0/24"]["vlan"]), ("192.168.60.1", 60))
        self.assertEqual(nets["192.168.60.0/24"]["hosts"], 4)  # the routed copy of 192.168.1.20 isn't an IoT device
        self.assertEqual(o.router_macs(), {ROUTER})
        self.assertEqual(o.verdict()[0][0], "ok")

    def test_dhcp_answer_sets_gateway_and_size(self):
        o = ids_setup.Observer()
        for i in range(5):
            o.add(ids_setup.parse_frame(eth(ROUTER, f"02:00:00:00:0a:{i:02x}", ipv4(f"10.1.{i}.5", "198.51.100.1"), 0x0800)))
            o.add(ids_setup.parse_frame(eth(f"02:00:00:00:0a:{i:02x}", ROUTER, ipv4("198.51.100.1", f"10.1.{i}.5", 443, 50000), 0x0800)))
        ack = ipv4("10.1.0.1", "10.1.3.5", 67, 68, proto=17, body=dhcp_ack("10.1.3.5", "10.1.0.1", "255.255.252.0"))
        o.add(ids_setup.parse_frame(eth("02:00:00:00:0a:03", ROUTER, ack, 0x0800)))
        nets = o.networks()
        self.assertIn("10.1.0.0/22", [n["cidr"] for n in nets])
        n = next(n for n in nets if n["cidr"] == "10.1.0.0/22")
        self.assertEqual((n["gateway"], n["gateway_how"]), ("10.1.0.1", "DHCP"))
        self.assertNotIn("10.1.1.0/24", [n["cidr"] for n in nets])  # folded into the /22

    def test_ordinary_port_and_one_direction(self):
        o = ids_setup.Observer()
        for i in range(50):  # only broadcasts: mirroring isn't on
            o.add(ids_setup.parse_frame(eth("ff:ff:ff:ff:ff:ff", "02:00:00:00:01:20",
                                            arp(1, "02:00:00:00:01:20", "192.168.1.20", "192.168.1.1"), 0x0806)))
        self.assertEqual(o.verdict()[0][0], "fail")
        self.assertIn("ordinary switch port", o.verdict()[0][1])
        o = ids_setup.Observer()
        for i in range(30):  # uploads seen, no answers: the mirror copies one direction
            o.add(ids_setup.parse_frame(eth(ROUTER, "02:00:00:00:01:20", ipv4("192.168.1.20", "198.51.100.9"), 0x0800)))
        self.assertIn("one direction", " ".join(t for _, t in o.verdict()))
        self.assertEqual(ids_setup.Observer().verdict()[0][0], "fail")  # nothing at all

    def test_frame_parsing(self):
        f = ids_setup.parse_frame(eth(ROUTER, "02:00:00:00:01:20", ipv4("192.168.1.20", "198.51.100.9", 51000, 443), 0x0800, vlan=7))
        self.assertEqual((f["kind"], f["vlan"], f["src_ip"], f["dst_ip"], f["sport"], f["dport"]),
                         ("ip", 7, "192.168.1.20", "198.51.100.9", 51000, 443))
        a = ids_setup.parse_frame(eth("ff:ff:ff:ff:ff:ff", ROUTER, arp(2, ROUTER, "192.168.1.1", "192.168.1.9"), 0x0806))
        self.assertEqual((a["kind"], a["op"], a["sender_ip"], a["sender_mac"]), ("arp", 2, "192.168.1.1", ROUTER))
        self.assertIsNone(ids_setup.parse_frame(b"short"))
        for ip, local in (("192.168.1.5", True), ("10.0.0.255", False), ("169.254.1.1", False), ("224.0.0.251", False),
                          ("198.51.100.1", False), ("8.8.8.8", False)):
            self.assertEqual(ids_setup.is_local(ip), local, ip)


class MachineChecks(unittest.TestCase):
    def facts(self, **kw):
        f = {"model": "Raspberry Pi 5 Model B Rev 1.0", "memory": 8 * 2**30, "arch": "aarch64",
             "os": "Debian GNU/Linux 13 (trixie)", "codename": "trixie", "disk_total": 256e9, "disk_free": 220e9,
             "root_device": "/dev/nvme0n1p2", "mgmt": "wlan0", "gateway": "192.168.1.1",
             "addresses": {"wlan0": ["192.168.1.250/24"]}, "internet": True,
             "ports": [{"name": "eth0", "wired": True, "carrier": True, "speed": 1000, "mac": ""},
                       {"name": "wlan0", "wired": False, "carrier": True, "speed": 0, "mac": ""}]}
        f.update(kw)
        return f

    def levels(self, f):
        return {t: lvl for lvl, t, _ in ids_setup.check_machine(f)}

    def test_a_good_pi(self):
        self.assertEqual(set(self.levels(self.facts()).values()), {"ok"})
        self.assertEqual(ids_setup.pick_capture(self.facts()), "eth0")

    def test_problems_are_named(self):
        lv = self.levels(self.facts(memory=2 * 2**30, arch="armv7l", codename="bullseye", internet=False))
        self.assertEqual((lv["Memory"], lv["64-bit system"], lv["Operating system"], lv["Internet"]),
                         ("fail", "fail", "fail", "fail"))
        f = self.facts(mgmt="eth0")  # connected through the only Ethernet port
        self.assertIsNone(ids_setup.pick_capture(f))
        self.assertEqual(self.levels(f)["Capture port"], "fail")
        self.assertEqual(self.levels(self.facts(memory=4 * 2**30))["Memory"], "warn")
        self.assertEqual(self.levels(self.facts(disk_free=18e9))["Disk"], "warn")
        self.assertEqual(self.levels(self.facts(disk_free=10e9))["Disk"], "fail")

    def test_budget_fits_the_disk(self):
        ring, floor, ev, starts = ids_setup.recommend_budget(256e9, 220e9)  # a 256 GB NVMe
        self.assertTrue(80 <= ring <= 120, ring)
        self.assertLess(ring + ev + starts + floor, 220)
        ring, floor, ev, starts = ids_setup.recommend_budget(512e9, 470e9)
        self.assertEqual(starts, 80)
        ring, floor, ev, starts = ids_setup.recommend_budget(32e9, 22e9)  # an SD card
        self.assertGreaterEqual(ring, 5)
        self.assertLess(ring + ev + starts, 22)
        ring, floor, ev, starts = ids_setup.recommend_budget(29e9, 18e9)  # a used 32 GB card
        self.assertLessEqual(ring + floor + ev + starts + 4, 18)


class SiteEnv(unittest.TestCase):
    def test_answers_make_a_valid_settings_file(self):
        template = open(os.path.join(ROOT, "site.env.example")).read()
        text = ids_setup.render_env(template, {
            "SENSOR_IP": "10.9.0.250", "NETWORKS": "Main_LAN=10.9.0.0/24 Smart_Home=10.9.40.0/24",
            "GATEWAYS": "10.9.0.1 10.9.40.1", "IOT_NETS": "Smart_Home", "GUEST_NETS": "", "NOTIFY": True,
            "NETWORK_NOTES": "The ISP uses CGNAT; nothing can connect in.", "PCAP_MAX_GB": 90, "NEW_THING": "x y"})
        self.assertIn("# ---- your networks", text)  # comments kept
        d = ids_site.from_env(ids_site.parse_env(text))
        self.assertEqual(ids_site.problems(d), [])
        self.assertEqual(d["networks"], {"Main LAN": "10.9.0.0/24", "Smart Home": "10.9.40.0/24"})
        self.assertEqual((d["iot_networks"], d["notify"]["enabled"], d["pcap"]["max_gb"]), (["Smart Home"], True, 90))
        self.assertEqual(d["network_notes"], "The ISP uses CGNAT; nothing can connect in.")
        self.assertIn("NEW_THING='x y'", text)
        self.assertEqual(ids_setup.env_name("Living room / IoT"), "Living_room_IoT")


class Command(unittest.TestCase):
    """bin/ids-pi as a module: the update check's version comparison and its help text."""

    @classmethod
    def setUpClass(cls):
        path = os.path.join(ROOT, "bin", "ids-pi")
        loader = importlib.machinery.SourceFileLoader("ids_pi_cmd", path)
        spec = importlib.util.spec_from_loader("ids_pi_cmd", loader)
        cls.cli = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.cli)

    def test_store_lengths_in_words(self):
        self.assertEqual(self.cli.span(3, 40), "about 2 hours")
        self.assertEqual(self.cli.span(108, 40), "about 3 days")
        self.assertEqual(self.cli.span(54, 4.5), "about 12 days")

    def test_newer(self):
        n = self.cli.newer
        self.assertTrue(n("v1.0.0", "0.9.0"))
        self.assertTrue(n("0.10.0", "0.9.9"))
        self.assertFalse(n("v0.9.0", "0.9.0"))
        self.assertFalse(n("0.8.5", "0.9.0"))

    def test_kernel_bypass_row(self):
        import tempfile
        from unittest import mock
        row = self.cli.kernel_bypass_row
        site = ids_site.Site(ids_site.for_root(tempfile.mkdtemp(prefix="ids-test-"), {}))
        off = ids_site.Site(ids_site.for_root(tempfile.mkdtemp(prefix="ids-test-"), {"kernel_bypass": False}))
        self.assertEqual(row(off)[:3], ("info", "Kernel bypass", "off (KERNEL_BYPASS=no)"))
        with mock.patch.object(self.cli.os.path, "exists", return_value=False):
            level, _, detail, fix = row(site)
        self.assertEqual(level, "info")
        self.assertIn("isn't built", detail)
        self.assertIn("install-sensor.sh --env", fix)
        old = ("[1 - Suricata-Main] 2030-01-01 08:00:00 Notice: suricata: This is Suricata version 7.0.10 RELEASE\n"
               "[2 - W#01-eth0] 2030-01-01 08:00:01 Info: af-packet: Activated eBPF filter on socket\n")
        logs = {
            "on": old + old.splitlines()[0] + "\n" + "".join(
                f"[{i} - W#0{i}-eth0] 2030-01-01 09:00:01 Info: af-packet: Activated eBPF filter on socket\n"
                for i in (1, 2, 3)),
            "refused": old + "[1 - Suricata-Main] 2030-01-01 09:00:00 Notice: suricata: This is Suricata version 7.0.10\n"
                       "[1 - Suricata-Main] 2030-01-01 09:00:01 Warning: ebpf: Unable to load eBPF objects in "
                       "'/usr/local/lib/suricata/ebpf/bypass_filter.bpf': Operation not supported\n",
            "pending": "[1 - Suricata-Main] 2030-01-01 09:00:00 Notice: suricata: This is Suricata version 7.0.10\n",
        }
        got = {}
        for name, text in logs.items():
            path = os.path.join(tempfile.mkdtemp(prefix="ids-test-"), "suricata.log")
            with open(path, "w") as f:
                f.write(text)
            with mock.patch.object(self.cli.os.path, "exists", return_value=True):
                got[name] = row(site, log_path=path)
        self.assertEqual(got["on"][:3], ("ok", "Kernel bypass",
                                         "on: the kernel drops flows Suricata is done with (3 capture thread(s))"))
        self.assertEqual(got["refused"][0], "warn")  # only the last start counts: the earlier "Activated" doesn't
        self.assertIn("Unable to load eBPF objects", got["refused"][2])
        self.assertEqual(got["pending"][:3], ("info", "Kernel bypass", "filter installed; on after Suricata's next restart"))

    def test_help_and_version(self):
        import subprocess
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "ids-pi"), "--help"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        for word in ("setup", "doctor", "status", "update", "uninstall"):
            self.assertIn(word, r.stdout)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "ids-pi"), "version"], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), ids_site.VERSION)


if __name__ == "__main__":
    unittest.main()
