"""ids-analyze's hourly checks on synthetic Zeek logs: the inbound SYN rule, blocked devices (UniFi rules checked
against the capture), Tailscale labelling, NXDOMAIN lookup zones, IoT into the LAN, and the learning model."""
import json, os, random, sys, time, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import (CAM, CAM_MAC, OUTSIDE, PC, PC_MAC, PLUG, PLUG_MAC, TV, TV_MAC, conn, doc_public, load,  # noqa: E402
                    make_site, write_log)

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_test")
ida.is_public = doc_public  # the tests' internet addresses are documentation ranges


class Hour:
    """One synthetic hour of Zeek logs, analysed by the real analyze_hour()."""

    def __init__(self, tc):
        self.dir = os.path.join(ROOT, "zeeklogs", f"h{random.randrange(10**9)}")
        os.makedirs(self.dir)
        self.logs = {"conn": [], "dns": [], "notice": [], "ssl": [], "dhcp": [], "intel": [], "http": []}
        self.tc = tc

    def run(self):
        files = {k: write_log(os.path.join(self.dir, f"{k}.log.gz"), v) for k, v in self.logs.items()}
        files["_end"] = time.time()
        c = ida.db()
        c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(time.time() - 30 * 86400),))  # past learning
        ida.analyze_hour(c, ida.Names(), os.path.basename(self.dir), files, None)
        self.tc.addCleanup(c.close)
        return c


def reset(*files):
    """A clean analysis state (tables emptied: Windows can't delete a database file that's still open)."""
    c = ida.db()
    for t in ("findings", "devices", "dests", "countries", "processed", "hourly", "feat", "scores", "baselines", "ja4seen"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    c.close()
    for p in (ida.FINDINGS,) + files:
        if os.path.exists(p):
            os.remove(p)


def findings(c, kind=None):
    rows = c.execute("SELECT key, severity, kind, device, detail FROM findings").fetchall()
    return [dict(zip(("key", "severity", "kind", "device", "detail"), r)) for r in rows if not kind or r[2] == kind]


class InboundRule(unittest.TestCase):
    """A connection from the internet is only "inbound" when Zeek saw it start with the outside's SYN."""

    def setUp(self):
        reset()

    def test_syn_started_is_a_finding_once_per_remote_and_device(self):
        h = Hour(self)
        h.logs["conn"] += [conn(OUTSIDE, PC, 22, history="ShADadFf"), conn(OUTSIDE, PC, 3389, history="ShADadF"),
                           conn(OUTSIDE, PC, 22, history="ShAD")]
        c = h.run()
        f = findings(c, "inbound")
        self.assertEqual(len(f), 1, f)
        self.assertEqual(f[0]["severity"], "high")
        self.assertEqual(f[0]["key"], f"inbound|{PC}|{OUTSIDE}")
        self.assertIn("ports 22, 3389", f[0]["detail"])
        self.assertIn("(3x)", f[0]["detail"])

    def test_midstream_flipped_and_relay_are_not(self):
        h = Hour(self)
        h.logs["conn"] += [
            conn(OUTSIDE, PC, 51000, history="AadtD"),                # joined mid-stream (after a Zeek restart)
            conn(OUTSIDE, PC, 51001, history="DdA"),                  # mid-stream, data first
            conn(OUTSIDE, PC, 51002, history="S^hADad"),              # Zeek flipped the direction
            conn(OUTSIDE, PC, 51003, history="ShADad", orig_p=3478),  # TURN relay answering a call
            conn(OUTSIDE, PC, 22, history="S", state="S0"),           # an unanswered probe
            conn(OUTSIDE, PC, 22, history="ShADad", proto="udp"),     # not TCP
        ]
        c = h.run()
        self.assertEqual(findings(c, "inbound"), [])


class BlockedDevices(unittest.TestCase):
    """A device your UniFi rule cuts off keeps retrying: confirmed in the capture it becomes a note, and its
    address-scan notices are retrying, not scanning. One that gets answers means the rule leaks."""

    def setUp(self):
        reset(ida.BLOCKED_STATE, ida.BLOCKS)

    def write_rules(self, macs, age=60):
        with open(ida.BLOCKS, "w") as f:
            json.dump({"ts": time.time() - age, "rules": [
                {"name": "TV: no internet", "action": "BLOCK", "macs": macs, "ips": [], "dst_zone": "External",
                 "dst_key": "external", "dst_any": True, "always": True}]}, f)

    def test_confirmed_block_is_a_note_and_scan_notice_is_info(self):
        self.write_rules([TV_MAC])
        h = Hour(self)
        h.logs["conn"] += [conn(TV, f"203.0.113.{i}", 443, state="S0", history="S", mac=TV_MAC, up=0, down=0)
                           for i in range(1, 41)]
        h.logs["notice"].append({"ts": time.time() - 900, "note": "Scan::Address_Scan", "src": TV,
                                 "msg": f"{TV} scanned at least 25 unique hosts on port 443/tcp"})
        c = h.run()
        note = findings(c, "blocked_retrying")
        self.assertEqual(len(note), 1)
        self.assertEqual(note[0]["severity"], "info")
        self.assertIn("40 attempts", note[0]["detail"])
        scan = findings(c, "notice")
        self.assertEqual(scan[0]["severity"], "info", scan)
        self.assertIn("retrying against your UniFi rule", scan[0]["detail"])
        st = json.load(open(ida.BLOCKED_STATE))
        self.assertEqual(st[TV_MAC]["ip"], TV)
        self.assertEqual(findings(c, "unifi_block_leak"), [])

    def test_answered_connections_mean_a_leak(self):
        self.write_rules([TV_MAC])
        with open(ida.BLOCKED_STATE, "w") as f:  # confirmed an hour ago ...
            json.dump({TV_MAC: {"ip": TV, "rule": "TV: no internet", "ts": time.time() - 3600}}, f)
        h = Hour(self)
        h.logs["conn"] += [conn(TV, f"203.0.113.{i}", 443, mac=TV_MAC) for i in range(1, 6)]  # ... now answered
        h.logs["conn"] += [conn(TV, f"203.0.113.{i}", 443, state="S0", history="S", mac=TV_MAC) for i in range(10, 30)]
        c = h.run()
        leak = findings(c, "unifi_block_leak")
        self.assertEqual(len(leak), 1)
        self.assertEqual(leak[0]["severity"], "medium")
        self.assertNotIn(TV_MAC, json.load(open(ida.BLOCKED_STATE)))  # out at once

    def test_stale_rules_block_nothing(self):
        self.write_rules([TV_MAC], age=3 * 3600)  # ids-unifi-sync stopped: the file is old
        h = Hour(self)
        h.logs["conn"] += [conn(TV, f"203.0.113.{i}", 443, state="S0", history="S", mac=TV_MAC) for i in range(1, 41)]
        h.logs["notice"].append({"ts": time.time() - 900, "note": "Scan::Address_Scan", "src": TV, "msg": "scan"})
        c = h.run()
        self.assertEqual(findings(c, "blocked_retrying"), [])
        self.assertEqual(findings(c, "notice")[0]["severity"], "high")


class TailscaleLabels(unittest.TestCase):
    def test_udp_41641_is_named_tailscale_not_a_bare_ip(self):
        r = {"id.resp_h": "198.51.100.9", "proto": "udp", "id.orig_p": 41641, "id.resp_p": 50123}
        self.assertEqual(ida.beacon_dest(r, None, {}, {}, {}),
                         "Tailscale: a direct link to one of your devices (198.51.100.9)")

    def test_relays_and_tailnet_endpoints(self):
        r = {"id.resp_h": "198.51.100.9", "proto": "udp", "id.orig_p": 50000, "id.resp_p": 3478}
        self.assertEqual(ida.beacon_dest(r, None, {}, {}, {"198.51.100.9": "Example City"}),
                         "Tailscale relay (Example City)")
        self.assertEqual(ida.beacon_dest(r, None, {}, {"198.51.100.9": {"laptop", "phone"}}, {}),
                         "Tailscale: laptop, phone (198.51.100.9)")

    def test_ntp_names_and_bare(self):
        ntp = {"id.resp_h": "192.0.2.123", "proto": "udp", "id.orig_p": 123, "id.resp_p": 123}
        self.assertEqual(ida.beacon_dest(ntp, None, {}, {}, {}), "NTP time server 192.0.2.123")
        bare = {"id.resp_h": "192.0.2.5", "proto": "tcp", "id.orig_p": 50000, "id.resp_p": 443}
        self.assertEqual(ida.beacon_dest(bare, None, {}, {}, {}), "192.0.2.5")
        import collections
        bare["id.orig_h"] = "192.168.1.20"
        seen = {("192.168.1.21", "192.0.2.5"): collections.Counter({"example.com": 3})}
        self.assertEqual(ida.beacon_dest(bare, None, seen, {}, {}), "192.0.2.5",
                         "another device's lookup never names it")
        seen[("192.168.1.20", "192.0.2.5")] = collections.Counter({"example.com": 2, "example.org": 1})
        self.assertEqual(ida.beacon_dest(bare, None, seen, {}, {}), "looked up as example.com or example.org")
        self.assertEqual(ida.beacon_dest(bare, "cdn.example.org", {}, {}, {}), "example.org")

    def test_netmap_only_with_tailscale_on(self):
        with mock.patch.object(ida.subprocess, "run") as run:
            self.assertEqual(ida.tailnet_endpoints(), ({}, {}))
            run.assert_not_called()
        netmap = {"Peers": [{"ComputedName": "laptop", "Endpoints": ["198.51.100.20:41641"]}],
                  "DERPMap": {"Regions": {"1": {"RegionName": "Example City", "Nodes": [{"IPv4": "192.0.2.200"}]}}}}
        with mock.patch.dict(ida.SITE.data["tailscale"], {"enabled": True}), \
                mock.patch.object(ida.subprocess, "run") as run:
            run.return_value = mock.Mock(stdout=json.dumps(netmap))
            eps, relays = ida.tailnet_endpoints()
        self.assertEqual(eps, {"198.51.100.20": {"laptop"}})
        self.assertEqual(relays, {"192.0.2.200": "Example City"})

    def test_tailscale_probes_are_not_a_lan_scan(self):
        reset()
        h = Hour(self)
        # 30 unanswered UDP 41641 probes to home addresses (a peer's advertised LAN IPs): not a scan
        h.logs["conn"] += [conn(PC, f"192.168.1.{i}", 41641, proto="udp", state="S0", history="D", mac=PC_MAC,
                                orig_p=41641) for i in range(100, 130)]
        c = h.run()
        self.assertEqual(findings(c, "scan_hosts"), [])
        h = Hour(self)  # the same over TCP is
        h.logs["conn"] += [conn(PC, f"192.168.1.{i}", 445, state="S0", history="S", mac=PC_MAC) for i in range(100, 130)]
        c = h.run()
        self.assertEqual(len(findings(c, "scan_hosts")), 1)


class TailscaleRelays(unittest.TestCase):
    """Every Tailscale device checks all of Tailscale's relays now and then (UDP 3478): that isn't "new places"."""
    RELAYS = {f"203.0.113.{i}": f"Region {i}" for i in range(1, 41)}

    def setUp(self):
        reset()
        ida._RELAYS = None
        self.addCleanup(setattr, ida, "_RELAYS", None)

    def hour(self):
        h = Hour(self)
        h.logs["conn"] += [conn(PLUG, ip, 3478, proto="udp", mac=PLUG_MAC, up=100, down=200) for ip in self.RELAYS]
        h.logs["conn"] += [conn(PLUG, "198.51.100.77", 443, mac=PLUG_MAC)]
        c = h.run()
        vec = json.loads(c.execute("SELECT f FROM feat WHERE device=?", (PLUG_MAC,)).fetchone()[0])
        dests = {r[0] for r in c.execute("SELECT dest FROM dests WHERE device=?", (PLUG_MAC,))}
        return c, vec, dests

    def test_relays_from_the_public_map_are_left_out(self):
        os.makedirs(os.path.dirname(ida.RELAYS_FILE), exist_ok=True)
        with open(ida.RELAYS_FILE, "w") as f:
            json.dump({"relays": self.RELAYS}, f)
        self.addCleanup(os.remove, ida.RELAYS_FILE)
        c, vec, dests = self.hour()
        self.assertEqual(dests, {"198.51.100.77"})
        new = findings(c, "iot_new_domains")
        self.assertEqual(len(new), 1)
        self.assertIn("got answers from 1 new place(s): 198.51.100.77", new[0]["detail"])
        self.assertEqual(vec["dests"], vec["newd"])
        self.assertEqual(vec["ports"], vec["dests"])  # 443 only: the relays' 3478 isn't counted either
        reset()
        ida._RELAYS = {}  # the same hour with no relay map: every relay is a new place, the bytes are the same
        c, vec2, dests2 = self.hour()
        self.assertEqual(len(dests2), 41)
        # (each run scales its hour by how much of it the logs cover, which moves a little with the clock: compare
        # the two runs relatively)
        self.assertAlmostEqual(vec2["dests"] / vec["dests"], 41, delta=1)
        self.assertAlmostEqual(vec2["inb"], vec["inb"], delta=vec["inb"] * 0.01)  # relay traffic still counts

    def test_own_netmap_adds_to_the_public_map(self):
        with mock.patch.object(ida, "tailnet_endpoints", return_value=({}, {"192.0.2.201": "Own"})):
            self.assertEqual(ida.tailscale_relays(), {"192.0.2.201": "Own"})
        ida._RELAYS = None
        with mock.patch.object(ida, "tailnet_endpoints", return_value=({}, {})):
            self.assertEqual(ida.tailscale_relays(), {})  # no map, Tailscale off here: nothing


class LookupZones(unittest.TestCase):
    def setUp(self):
        reset()

    def dns(self, q, rcode="NXDOMAIN", who=PC):
        return {"ts": time.time() - 900, "uid": "Cdns", "id.orig_h": who, "id.resp_h": "192.168.1.1",
                "query": q, "rcode_name": rcode, "answers": []}

    def test_reputation_lookups_are_not_dga(self):
        h = Hour(self)
        h.logs["dns"] += [self.dns(f"{i:040x}.malware.hash.cymru.com") for i in range(300)]
        h.logs["dns"] += [self.dns(f"origin.{i}.asn.cymru.com") for i in range(50)]
        c = h.run()
        self.assertEqual(findings(c, "dns_nxdomain"), [])
        self.assertTrue(ida.lookup_zone("abc.malware.hash.cymru.com."))
        self.assertFalse(ida.lookup_zone("hash.cymru.com.example.net"))

    def test_many_made_up_names_are(self):
        h = Hour(self)
        h.logs["dns"] += [self.dns(f"q{i}x{i * 7}.example-dga.net") for i in range(200)]
        c = h.run()
        f = findings(c, "dns_nxdomain")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "medium")
        self.assertIn("200 names", f[0]["detail"])


class SiteRoles(unittest.TestCase):
    def setUp(self):
        reset()

    def test_iot_into_lan_and_allowed_pairs(self):
        h = Hour(self)
        h.logs["conn"] += [conn(CAM, PC, 445, mac=CAM_MAC),                    # IoT -> LAN: finding
                           conn("192.168.60.42", PC, 8080, mac="02:00:00:00:28:42"),  # allowed in site.json
                           conn(PLUG, "192.168.60.1", 53, mac=PLUG_MAC),       # to the gateway: fine
                           conn("192.168.50.20", TV, 8009, mac="02:00:00:00:32:20")]  # guest -> IoT: finding
        c = h.run()
        f = sorted(x["key"] for x in findings(c, "into_lan"))
        self.assertEqual(f, [f"into_lan|02:00:00:00:28:12|{PC}|445", f"into_lan|02:00:00:00:32:20|{TV}|8009"])

    def test_sensor_and_names_from_site(self):
        self.assertEqual(ida.SENSOR_IPS, {"192.168.1.250"})
        self.assertEqual(ida.net_of("192.168.60.7"), "IoT")
        self.assertIsNone(ida.net_of(OUTSIDE))
        self.assertTrue(ida.DB_PATH.startswith(ROOT))


class LearningModel(unittest.TestCase):
    """The synthetic model check (scratch database only): a normal hour stays quiet; an exfiltration-shaped and a
    scan-shaped hour are flagged. Works with or without scikit-learn (the baseline alone decides without it)."""

    def test_normal_vs_exfil_vs_scan(self):
        reset()
        c = ida.db()
        self.addCleanup(c.close)
        names = ida.Names()
        rng = random.Random(1)
        dev, ip = "02:00:00:00:28:99", "192.168.60.99"
        t0 = time.time() - 104 * 3600

        def plug_hour(i):
            hod = time.localtime(t0 + i * 3600).tm_hour
            busy = 1.5 if 17 <= hod <= 22 else 1.0
            return {"out": rng.uniform(20e3, 60e3) * busy, "inb": rng.uniform(30e3, 90e3) * busy,
                    "conns": rng.randint(20, 40), "dests": rng.randint(2, 4), "ports": rng.randint(1, 2), "ccs": 1,
                    "lpeers": 0, "failed": rng.randint(0, 2), "dns": rng.randint(20, 40), "nx": 0, "newd": 0}

        def add(i, vec, tag):
            endt = t0 + (i + 1) * 3600
            lt = time.localtime(endt - 1800)
            c.execute("INSERT INTO feat VALUES(?,?,?,?,?,?,?,?)", (f"h{i:04d}-{tag}", dev, ip, endt, lt.tm_hour,
                                                                 lt.tm_wday, 3600, json.dumps(vec)))
        for i in range(100):
            add(i, plug_hour(i), "normal")
        c.commit()
        ida.learn(c, names)
        add(100, plug_hour(100), "normal-test")
        exfil = plug_hour(101)
        exfil.update(out=800e6, dests=45, newd=40, ccs=4)
        add(101, exfil, "exfil-test")
        scan = plug_hour(102)
        scan.update(failed=300, lpeers=60, conns=420)
        add(102, scan, "scan-test")
        c.commit()
        ida.learn(c, names)
        flagged = [r[0] for r in c.execute("SELECT flagged FROM scores WHERE hour LIKE '%-test' ORDER BY hour")]
        self.assertEqual(flagged, [0, 1, 1])
        kinds = [f["severity"] for f in findings(c, "anomaly")]
        self.assertEqual(kinds, ["medium", "medium"])  # both shapes are "risky" ones


if __name__ == "__main__":
    unittest.main()
