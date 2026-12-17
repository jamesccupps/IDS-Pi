"""The provider's shared range (CGNAT, 100.64.0.0/10): Tailscale traffic leaking out the home network, traffic to the
provider's other customers, and ids-unifi-sync's view of the router's own internet address and your block rule.
All addresses are made up; the router's and the neighbours' are in the shared range itself."""
import json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CAM, CAM_MAC, PC, PC_MAC, doc_public, load, make_site, write_log  # noqa: E402

ROOT, SITE = make_site({"tailscale": {"enabled": True}})
ida = load("bin/ids-analyze.py", "ida_shared_test")
ida.is_public = doc_public
uws = load("bin/ids-unifi-sync.py", "uws_shared_test")
NOW = time.time()
ida.now = lambda: NOW
DAY = 86400
ida._NETMAP = {"SelfNode": {"ComputedName": "sensor", "Addresses": ["100.101.0.1/32", "fd7a:115c:a1e0::1/128"]},
               "Peers": [{"ComputedName": "test-desktop", "Addresses": ["100.101.0.20/32"], "Endpoints": []},
                         {"ComputedName": "test-phone", "Addresses": ["100.101.0.8/32"], "Endpoints": []}]}
ida._RELAYS = {}
WAN_IP = "100.65.0.10"     # the router's own internet address
NEIGHBOR = "100.65.1.2"     # another customer of the provider
LAN = "192.168.1.0/24"
_n = [0]


class Names:
    by_mac = {}

    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"

    def by_own_mac(self, mac, ip):
        return f"Test device [{mac}]"


def conn(resp, port, state="S0", out=40, inb=0, o=PC, mac=PC_MAC, proto="udp", hist=None):
    _n[0] += 1
    return {"ts": NOW - 1800, "uid": f"S{_n[0]}", "id.orig_h": o, "id.orig_p": 50000 + _n[0], "id.resp_h": resp,
            "id.resp_p": port, "proto": proto, "duration": 1.0, "orig_bytes": out, "resp_bytes": inb,
            "conn_state": state, "history": hist or ("D" if state == "S0" else "Dd"), "orig_l2_addr": mac}


def dnsq(q, o=PC, rcode=None):
    r = {"ts": NOW - 1800, "uid": "D" + q, "id.orig_h": o, "id.resp_h": ida.TAILSCALE_DNS, "query": q, "qtype_name": "A"}
    if rcode:
        r["rcode_name"] = rcode
    return r


def wan(addresses=(WAN_IP,), blocked=(), age=0):
    with open(ida.WAN_FILE, "w") as f:
        json.dump({"ts": NOW - age, "addresses": list(addresses), "cgnat": True, "blocked_subnets": list(blocked)}, f)


def no_wan():
    if os.path.exists(ida.WAN_FILE):
        os.remove(ida.WAN_FILE)


def hour(c, conns=(), dns=(), long=()):
    _n[0] += 1
    d = os.path.join(ROOT, f"shared-h{_n[0]}")
    os.makedirs(d)
    files = {"_end": NOW}
    for kind, rows in (("conn", conns), ("dns", dns), ("conn_long", long)):
        files[kind] = write_log(os.path.join(d, kind + ".log"), rows)
    before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    ida.analyze_hour(c, Names(), f"hour-{_n[0]}", files, None)
    return c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]


def of(f, kind):
    return [x for x in f if x[2] == kind]


class SharedRange(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = ida.db()
        cls.c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 30 * DAY),))
        cls.c.commit()

    def setUp(self):
        no_wan()

    def test_basics(self):
        self.assertTrue(ida.is_shared(NEIGHBOR) and ida.is_shared(ida.TAILSCALE_DNS))
        self.assertFalse(ida.is_shared(WAN_IP, {WAN_IP}))
        self.assertFalse(ida.is_shared("198.51.100.7") or ida.is_shared("192.168.1.1") or ida.is_shared("fd7a:115c:a1e0::1"))
        self.assertEqual(ida.router_wan(), {"addresses": set(), "blocked": [], "known": False})
        wan(age=3 * DAY)
        self.assertFalse(ida.router_wan()["known"])
        self.assertEqual(ida.tailnet_addresses()["100.101.0.8"], "test-phone")

    def test_tailscale_lookups_leaking(self):
        f = hour(self.c, [conn(ida.TAILSCALE_DNS, 53) for _ in range(6)],
                 [dnsq("wpad.tail-example.ts.net") for _ in range(6)])
        lk = of(f, "tailscale_leak")
        self.assertEqual([x[1] for x in lk], ["medium"], f)
        self.assertIn("6 lookups to 100.100.100.100", lk[0][3])
        self.assertIn("wpad.tail-example.ts.net", lk[0][3])
        self.assertIn("router rule blocking 100.64.0.0/10", lk[0][3])
        self.assertEqual([x[2] for x in f if x[2] != "new_device"], ["tailscale_leak"], f)

    def test_router_drops_the_range(self):
        wan(blocked=(LAN,))
        f = hour(self.c, [conn(ida.TAILSCALE_DNS, 53, o=CAM, mac=CAM_MAC)], [dnsq("wpad.tail-example.ts.net", o=CAM)])
        self.assertEqual([x[1] for x in of(f, "tailscale_leak")], ["medium"], "the camera's network isn't covered")
        f = hour(self.c, [conn("100.101.0.20", 8443, proto="tcp", hist="S", o="192.168.1.31", mac="02:00:00:00:01:31")])
        lk = of(f, "tailscale_leak")
        self.assertEqual([x[1] for x in lk], ["low"], f)
        self.assertIn("test-desktop", lk[0][3])
        self.assertIn("nothing left the house", lk[0][3])
        self.assertFalse(of(f, "isp_neighbor"))

    def test_answer_from_tailscale_dns_outside_the_tunnel(self):
        wan(blocked=(LAN,))
        f = hour(self.c, [conn(ida.TAILSCALE_DNS, 53, state="SF", inb=120, o="192.168.1.32", mac="02:00:00:00:01:32")])
        lk = of(f, "tailscale_leak")
        self.assertEqual([x[1] for x in lk], ["high"], f)
        self.assertIn("got an answer", lk[0][3])

    def test_router_own_address(self):
        wan()
        f = hour(self.c, [conn(WAN_IP, 56699, state="SF", out=5_000_000, inb=5_000_000, o="192.168.1.33",
                               mac="02:00:00:00:01:33"),
                          conn("192.168.1.33", 22, state="SF", proto="tcp", hist="ShADadFf", o=WAN_IP,
                               mac="02:00:00:00:01:01")])
        self.assertEqual([x for x in f if x[2] != "new_device"], [], f)

    def test_router_address_unknown(self):
        f = hour(self.c, [conn(WAN_IP, 56699, state="SF", out=50_000, inb=50_000, o="192.168.1.34",
                               mac="02:00:00:00:01:34")])
        nb = of(f, "isp_neighbor")
        self.assertEqual([x[1] for x in nb], ["medium"], f)
        self.assertIn("can't tell", nb[0][3])

    def test_another_customer(self):
        wan()
        f = hour(self.c, [conn(NEIGHBOR, 8443, state="SF", proto="tcp", out=5_000_000, inb=20_000, o="192.168.1.35",
                               mac="02:00:00:00:01:35")])
        nb = of(f, "isp_neighbor")
        self.assertEqual([x[1] for x in nb], ["high"], f)
        self.assertTrue(NEIGHBOR in nb[0][3] and "8443" in nb[0][3] and "5.0 MB" in nb[0][3], nb)
        f = hour(self.c, [conn("100.65.1.3", 445, proto="tcp", hist="S", o="192.168.1.36", mac="02:00:00:00:01:36")])
        self.assertEqual([x[1] for x in of(f, "isp_neighbor")], ["medium"], f)
        wan(blocked=(LAN,))
        f = hour(self.c, [conn("100.65.1.4", 445, proto="tcp", hist="S", o="192.168.1.37", mac="02:00:00:00:01:37")])
        self.assertEqual([x[1] for x in of(f, "isp_neighbor")], ["low"], f)

    def test_still_open_connection(self):
        wan()
        row = conn(NEIGHBOR, 9000, state="S1", proto="tcp", hist="ShAD", out=3_000_000, inb=3_000_000,
                   o="192.168.1.38", mac="02:00:00:00:01:38")
        f = hour(self.c, long=[row])
        self.assertTrue(any(x[2] == "isp_neighbor" and x[1] == "high" for x in f), f)

    def test_netmap_only_when_needed(self):
        calls, real = [], ida.netmap
        ida.netmap = lambda: calls.append(1) or real()
        try:
            hour(self.c, [conn("198.51.100.53", 53, state="SF", inb=80)])
        finally:
            ida.netmap = real
        self.assertEqual(calls, [])

    def test_tailnet_cache_has_addresses(self):
        ida.write_tailnet_cache()
        with open(ida.TAILNET_CACHE) as f:
            self.assertEqual(json.load(f)["addresses"]["100.101.0.20"], "test-desktop")


class RouterSide(unittest.TestCase):
    GW = [{"type": "udm", "wan1": {"ip": WAN_IP, "up": True}, "wan2": {"ip": None, "up": False}},
          {"type": "usw", "uplink": {"ip": "192.168.1.5"}}]
    ZONES = {"zl": {"_id": "zl", "name": "LAN", "network_ids": ["n1"]},
             "zi": {"_id": "zi", "name": "IoT", "network_ids": ["n2"]},
             "ze": {"_id": "ze", "name": "External", "zone_key": "external", "network_ids": []}}
    NETS = {"n1": LAN, "n2": "192.168.60.0/24"}

    @staticmethod
    def pol(src, ips, **kw):
        p = {"enabled": True, "predefined": False, "action": "BLOCK", "protocol": "all", "schedule": {"mode": "ALWAYS"},
             "source": {"zone_id": src, "matching_target": "ANY"},
             "destination": {"zone_id": "ze", "matching_target": "IP", "ips": ips, "port_matching_type": "ANY"}}
        p.update(kw)
        return p

    def test_wan_addresses(self):
        self.assertEqual(uws.wan_addresses(self.GW), [WAN_IP])
        self.assertEqual(uws.wan_addresses([{"wan1": {"ip": WAN_IP, "up": False}}]), [])

    def test_shared_blocks(self):
        sb = lambda p: uws.shared_blocks([p], self.ZONES, self.NETS)
        self.assertEqual(sb(self.pol("zl", ["100.64.0.0/10"])), [LAN])
        self.assertEqual(sb(self.pol("zi", ["100.0.0.0/8"])), ["192.168.60.0/24"])
        self.assertEqual(sb(self.pol("zl", ["100.100.100.100"])), [])
        self.assertEqual(sb(self.pol("zl", ["100.64.0.0/10"], enabled=False)), [])
        self.assertEqual(sb(self.pol("zl", ["100.64.0.0/10"], action="ALLOW")), [])
        self.assertEqual(sb(self.pol("zl", ["100.64.0.0/10"], source={"zone_id": "zl", "matching_target": "CLIENT"})), [])

    def test_wan_change(self):
        snap = {"forwards": {}, "upnp": False}
        self.assertIsNone(uws.wan_change([WAN_IP], ["100.65.0.20"], snap)[0])
        sev, text = uws.wan_change([WAN_IP], ["8.8.8.8"], snap)
        self.assertEqual(sev, "medium")
        self.assertIn("No port forwards", text)
        fw = {"f1": {"name": "game server", "dst_port": "25565", "enabled": True}}
        self.assertEqual(uws.wan_change([WAN_IP], ["8.8.8.8"], {"forwards": fw, "upnp": False})[0], "high")
        self.assertEqual(uws.wan_change([WAN_IP], ["8.8.8.8"], {"forwards": {}, "upnp": True})[0], "high")
        self.assertEqual(uws.wan_change([WAN_IP], ["8.8.8.8"], None)[0], "medium")
        self.assertIsNone(uws.wan_change(["8.8.8.8"], [WAN_IP], snap)[0])

    def test_sync_wan(self):
        uws.WAN_OUT = os.path.join(ROOT, "unifi-wan.json")
        answers = {"/proxy/network/api/s/default/rest/networkconf": {"data": [{"_id": "n1", "ip_subnet": "192.168.1.1/24"}]},
                   "/proxy/network/api/s/default/rest/portforward": {"data": []},
                   "/proxy/network/api/s/default/get/setting": {"data": [{"key": "usg", "upnp_enabled": False}]}}
        uws.call = lambda base, key, path, body=None: answers[path]
        policies = [self.pol("zl", ["100.64.0.0/10"])]
        self.assertEqual(uws.sync_wan("", "", self.GW, policies, self.ZONES), [])
        with open(uws.WAN_OUT) as f:
            w = json.load(f)
        self.assertEqual((w["addresses"], w["cgnat"], w["blocked_subnets"]), ([WAN_IP], True, [LAN]))
        gw2 = json.loads(json.dumps(self.GW))
        gw2[0]["wan1"]["ip"] = "8.8.8.8"
        found = uws.sync_wan("", "", gw2, None, None)
        self.assertEqual([(x[0], x[1]) for x in found], [("medium", "unifi_wan")], found)
        with open(uws.WAN_OUT) as f:
            self.assertEqual(json.load(f)["blocked_subnets"], [LAN], "rules unread: the last list is kept")
        self.assertEqual(uws.sync_wan("", "", [], None, None), [])


if __name__ == "__main__":
    unittest.main()
