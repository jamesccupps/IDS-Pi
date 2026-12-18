"""What ids-analyze calls things, and the daily accuracy checks. A connection is named by its own TLS or HTTP name,
else by its own device's lookup when that lookup named one site; never by another device's lookup or on an address
that serves many sites. Names carry over from an earlier hour; a device UniFi doesn't know never wears another
device's name; check-ins are named by the device's own lookups; lookups and discovery aren't scans; an IoT device
only "reaches" what answered; uploads over Tailscale say so; brief contacts with remote-control services are worded
as contacts, and a burst of them from one program as a test."""
import collections, datetime as dt, gzip, json, os, sqlite3, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PC, PC_MAC, doc_public, load, make_site  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_accuracy_test")
ida.is_public = doc_public  # the tests' internet addresses are documentation ranges
NOW = time.time()
ida.now = lambda: NOW
ida._RELAYS, ida._ENDPOINTS, ida._NETMAP = {}, {"192.0.2.9": ["work-laptop"]}, {}

OTHER = "192.168.1.21"
HUB, HUB_MAC = "192.168.60.97", "02:00:00:00:28:97"
CAM, CAM_MAC = "192.168.60.41", "02:00:00:00:28:41"
FRONT = "203.0.113."  # made up: a CDN front end in these tests


class Owners:  # the address-owner database, made up
    @staticmethod
    def owner(ip):
        return {"asn": 15169, "short": "Google"} if ip.startswith(FRONT) else None


ida._owners = Owners()


class Label:
    by_mac = {}

    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"

    def by_own_mac(self, mac, ip):
        return f"Test device [{mac}]"


def conn(uid, resp, port=443, o=PC, mac=PC_MAC, out=1000, inb=5000, state="SF", proto="tcp", ts=None, oport=50000):
    return {"ts": ts or NOW - 1800, "uid": uid, "id.orig_h": o, "id.orig_p": oport, "id.resp_h": resp,
            "id.resp_p": port, "proto": proto, "duration": 5.0, "orig_bytes": out, "resp_bytes": inb,
            "conn_state": state, "history": "ShADadFf" if state == "SF" else "S", "orig_l2_addr": mac}


def ssl(uid, name, resp, o=PC, ts=None):
    return {"ts": ts or NOW - 1800, "uid": uid, "id.orig_h": o, "id.resp_h": resp, "id.resp_p": 443, "server_name": name}


def dns(o, q, answers, ts=None):
    return {"ts": ts or NOW - 1900, "uid": "D" + q, "id.orig_h": o, "id.resp_h": "192.168.1.1", "query": q,
            "answers": answers, "rcode_name": "NOERROR"}


class Base(unittest.TestCase):
    n = 0

    def setUp(self):
        self.c = ida.db()
        for t in ("findings", "devices", "dests", "countries", "processed", "svcseen", "uidnames", "reached"):
            self.c.execute(f"DELETE FROM {t}")
        self.c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 30 * 86400),))  # past learning
        self.c.commit()

    def tearDown(self):
        self.c.close()

    def hour(self, end, **kinds):
        """One archived hour (conn=..., ssl=..., dns=..., http=...), analysed; returns the findings it made."""
        Base.n += 1
        d = os.path.join(ROOT, f"h{Base.n}")
        os.makedirs(d)
        files = {"_end": end}
        for kind, rows in kinds.items():
            files[kind] = os.path.join(d, kind + ".log")
            with open(files[kind], "w", newline="\n") as fh:
                fh.writelines(json.dumps(r) + "\n" for r in rows)
        before = self.c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        ida.analyze_hour(self.c, Label(), f"hour-{Base.n}", files, None)
        return self.c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]


class Lookups(unittest.TestCase):
    def setUp(self):
        self.L = L = ida.Lookups()
        L.add(PC, "boot.net.anydesk.com", ["192.0.2.1"])
        L.add(PC, "chat.example.com", ["192.0.2.10"])
        L.add(PC, "api.example.net", ["192.0.2.10"])
        L.add(PC, "remotedesktop-pa.googleapis.com", [FRONT + "7"])

    def test_own_device_one_site(self):
        self.assertEqual(self.L.get((PC, "192.0.2.1")), "boot.net.anydesk.com")
        self.assertIsNone(self.L.get((OTHER, "192.0.2.1")), "another device's lookup")
        self.assertIsNone(self.L.get((PC, "192.0.2.10")), "two sites at one address")

    def test_shared_addresses(self):
        self.L.seen("192.0.2.2", "a.example.org")
        self.L.add(PC, "b.example.net", ["192.0.2.2"])
        self.assertTrue(self.L.shared("192.0.2.2"))
        self.assertFalse(self.L.shared("192.0.2.1"))
        self.assertTrue(self.L.shared(FRONT + "7"), "a CDN front end")
        self.assertIsNone(ida.by_lookup(self.L, PC, "192.0.2.2"))
        self.assertIsNone(ida.by_lookup(self.L, PC, FRONT + "7"))
        self.assertEqual(ida.by_lookup(self.L, PC, "192.0.2.1"), "boot.net.anydesk.com")
        self.assertEqual(ida.by_lookup({(PC, "192.0.2.3"): "x.example"}, PC, "192.0.2.3"), "x.example")

    def test_no_remote_desktop_from_a_front_end(self):
        conns = [conn("g1", FRONT + "7", 443, proto="udp"), conn("a1", "192.0.2.1", 6568)]
        hits, _, _ = ida.collect_services(conns, set(), {}, {}, self.L, None, [], {}, [], lambda ip: None)
        self.assertFalse([sid for (d, sid) in hits if "remotedesktop" in sid], list(hits))
        self.assertIn((PC_MAC, "anydesk.com"), hits)

    def test_host_header_ports(self):
        self.assertEqual(ida.clean_host("Example.COM:80"), "example.com")
        self.assertEqual(ida.clean_host("[2001:db8::1]:8080"), "2001:db8::1")
        self.assertEqual(ida.clean_host("2001:db8::1"), "2001:db8::1")


class Hours(Base):
    def test_a_name_from_the_hour_before(self):
        # Zeek writes a connection's record when it ends: here its TLS record is in the hour before
        self.hour(NOW - 3600, ssl=[ssl("B1", "backup.example.com", "192.0.2.40", o=HUB, ts=NOW - 3700)])
        f = self.hour(NOW, conn=[conn("B1", "192.0.2.40", o=HUB, mac=HUB_MAC, out=3.1e9, ts=NOW - 3700)])
        up = [x for x in f if x[2] == "upload"]
        self.assertTrue(up and "example.com" in up[0][3] and "192.0.2.40" not in up[0][3], f)

    def test_uploads_say_how_they_were_named(self):
        f = self.hour(NOW, conn=[conn("U1", "192.0.2.50", out=600e6)],
                      dns=[dns(PC, "files.example.com", ["192.0.2.50"])])
        self.assertTrue(any(x[2] == "upload" and "an address it looked up as example.com" in x[3] for x in f), f)

    def test_uploads_over_tailscale(self):
        f = self.hour(NOW, conn=[conn("T1", "192.0.2.9", 55630, proto="udp", oport=41641, out=800e6),
                                 conn("T2", "192.0.2.77", 55631, proto="udp", oport=41641, out=700e6)])
        t1 = [x for x in f if x[2] == "upload" and "192.0.2.9" in x[3]]
        t2 = [x for x in f if x[2] == "upload" and "192.0.2.77" in x[3]]
        self.assertTrue(t1 and t1[0][1] == "info" and "over Tailscale to work-laptop" in t1[0][3], f)
        self.assertTrue(t2 and t2[0][1] == "medium" and "not an address any of your Tailscale devices uses" in t2[0][3], f)

    def test_lookups_and_discovery_are_no_scan(self):
        f = self.hour(NOW, conn=[conn(f"N{i}", f"192.168.1.{100 + i}", 137, proto="udp", state="S0") for i in range(30)]
                      + [conn(f"M{i}", f"192.168.1.{100 + i}", 5353, proto="udp", state="S0") for i in range(30)])
        self.assertFalse([x for x in f if x[2] == "scan_hosts"], f)
        f = self.hour(NOW + 3600, conn=[conn(f"S{i}", f"192.168.1.{100 + i}", 445, state="S0", ts=NOW + 1800)
                                        for i in range(30)])
        self.assertTrue([x for x in f if x[2] == "scan_hosts"], f)

    def test_iot_reaches_only_what_answered(self):
        f = self.hour(NOW, conn=[conn(f"I{i}", f"192.0.2.{60 + i}", o=CAM, mac=CAM_MAC, state="S0") for i in range(5)])
        self.assertFalse([x for x in f if x[2].startswith("iot_new")], f)
        f = self.hour(NOW + 3600, conn=[conn("I9", "192.0.2.80", o=CAM, mac=CAM_MAC, ts=NOW + 1800),
                                        conn("I8", "192.0.2.81", o=CAM, mac=CAM_MAC, ts=NOW + 1800)],
                      ssl=[ssl("I9", "telemetry.example-iot.com", "192.0.2.80", o=CAM, ts=NOW + 1800)],
                      dns=[dns(CAM, "cfg.example-cloud.net", ["192.0.2.81"], ts=NOW + 1700)])
        nd = [x for x in f if x[2] == "iot_new_domains"]
        self.assertTrue(nd and "got answers from 2 new place(s)" in nd[0][3], f)
        self.assertIn("example-iot.com", nd[0][3])
        self.assertIn("example-cloud.net (looked up)", nd[0][3])


class DeviceNames(unittest.TestCase):
    def test_unknown_macs_and_old_clients(self):
        with open(ida.NAMES, "w") as f:
            json.dump({"02:00:00:00:aa:01": {"name": "Old phone", "hostname": "", "ip": "192.168.1.50"},
                       "02:00:00:00:aa:02": {"name": "Desk", "hostname": "", "ip": "192.168.1.50", "network": "LAN"},
                       "02:00:00:00:aa:03": {"name": "", "hostname": "", "ip": "192.168.1.60"}}, f)
        N = ida.Names()
        self.assertTrue(N.label("192.168.1.50", "192.168.1.50").startswith("Desk"))
        self.assertNotIn("Desk", N.label("02:00:00:00:aa:09", "192.168.1.50"))
        self.assertNotIn("Old phone", N.label("02:00:00:00:aa:09", "192.168.1.50"))
        self.assertEqual(N.label("02:00:00:00:aa:03", "192.168.1.60"), "192.168.1.60 [02:00:00:00:aa:03]")


class CheckIns(unittest.TestCase):
    def test_named_by_this_device_only(self):
        r = {"id.orig_h": PC, "id.resp_h": "192.0.2.5", "id.resp_p": 443, "proto": "tcp"}
        names = collections.defaultdict(collections.Counter)
        names[(OTHER, "192.0.2.5")]["evil.example"] += 9
        self.assertEqual(ida.beacon_dest(r, None, names, {}, {}), "192.0.2.5")
        names[(PC, "192.0.2.5")].update({"example.com": 2, "example.net": 1})
        self.assertEqual(ida.beacon_dest(r, None, names, {}, {}), "looked up as example.com or example.net")
        self.assertEqual(ida.beacon_dest(r, "x.example.org", names, {}, {}), "example.org")
        self.assertTrue(ida.common_dest("looked up as google.com or gstatic.com"))
        self.assertFalse(ida.common_dest("looked up as google.com or evil.example"))


class RemoteTools(Base):
    def run_(self, hits, ips, t):
        before = self.c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        ida.service_findings(self.c, Label(), hits, ips, t)
        return self.c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]

    def test_a_burst_of_contacts_is_a_test(self):
        hits = {}
        for i, h in enumerate(("boot.net.anydesk.com", "router1.teamviewer.com", "rs-ny.rustdesk.com")):
            ida.svc_note(hits, "m9", ida.watched(h), h, 600, 1500, NOW - 100 + i * 3, "t13d181100_85036bcba153")
        self.assertEqual(ida.svc_bursts(hits), {("m9", "anydesk.com"): 3, ("m9", "teamviewer.com"): 3,
                                                ("m9", "rustdesk.com"): 3})
        f = self.run_(hits, {"m9": "192.168.1.70"}, NOW)
        self.assertEqual(len(f), 3, f)
        for x in f:
            self.assertIn("contacted the servers of", x[3])
            self.assertIn("a test or a scanner", x[3])

    def test_a_session_after_a_contact(self):
        hits = {}
        ida.svc_note(hits, "m8", ida.watched("boot.net.anydesk.com"), "boot.net.anydesk.com", 600, 1500, NOW - 100,
                     "t13d1516h2_8daaf6152771")
        f = self.run_(hits, {"m8": "192.168.1.71"}, NOW)
        self.assertIn("contacted the servers of AnyDesk", f[0][3])
        self.assertNotIn("a test or a scanner", f[0][3])
        hits = {}
        for _ in range(5):
            ida.svc_note(hits, "m8", ida.watched("relay-3.net.anydesk.com"), "relay-3.net.anydesk.com", 400000,
                         3000000, NOW + 600, "t13d1516h2_8daaf6152771")
        f = self.run_(hits, {"m8": "192.168.1.71"}, NOW + 900)
        self.assertEqual([(x[0], x[1]) for x in f], [("remote_tool|m8|anydesk.com|session", "medium")], f)
        self.assertTrue(f[0][3].startswith("A session followed"))
        self.assertEqual(self.run_(hits, {"m8": "192.168.1.71"}, NOW + 1800), [], "only once")


class AccuracyReport(Base):
    def test_the_daily_checks(self):
        start = dt.datetime.fromtimestamp(NOW - 7200).replace(minute=0, second=0, microsecond=0)
        end = start + dt.timedelta(hours=1)
        folder = os.path.join(ROOT, "acc-hour")
        os.makedirs(folder, exist_ok=True)
        T = start.timestamp() + 600
        hour = {"_end": end.timestamp()}

        def write(kind, rows):
            hour[kind] = os.path.join(folder, f"{kind}.log.gz")
            with gzip.open(hour[kind], "wt", newline="\n") as fh:
                fh.writelines(json.dumps(r) + "\n" for r in rows)
        write("conn", [conn("X1", "192.0.2.21", ts=T), conn("X2", "192.0.2.22", 8443, state="S0", ts=T + 5),
                       conn("X3", "192.0.2.23", ts=T), conn("X4", "192.0.2.24", 80, ts=T)])
        write("ssl", [ssl("X1", "a.example.com", "192.0.2.21", ts=T), ssl("X3", "c.example.net", "192.0.2.23", ts=T)])
        write("http", [{"ts": T, "uid": "X4", "id.orig_h": PC, "id.resp_h": "192.0.2.24", "id.resp_p": 80,
                        "host": "D.Example.org:80"}])
        write("dns", [dns(PC, "b.example.org", ["192.0.2.21"], ts=T - 5), dns(PC, "c.example.net", ["192.0.2.23"], ts=T - 5),
                      dns(PC, "d.example.org", ["192.0.2.24"], ts=T - 5)])
        with open(ida.UNIFI_EVENTS, "w", newline="\n") as fh:
            fh.write(json.dumps({"id": "e1", "ts": T + 10, "event": "BLOCKED_BY_FIREWALL", "src": PC,
                                 "src_name": "Wrong Name", "src_mac": PC_MAC, "dst": "192.0.2.22"}) + "\n")
        with open(ida.NAMES, "w") as f:
            json.dump({PC_MAC: {"name": "Desk", "hostname": "", "ip": "192.168.1.99"}}, f)
        orig = ida.archived_hours
        ida.archived_hours = lambda: {f"{end:%Y-%m-%d %H:%M:%S}": hour}
        try:
            rep = ida.accuracy_report(self.c, ida.Names(), NOW - 86400)
        finally:
            ida.archived_hours = orig
        k = {x["id"]: x for x in rep["checks"]}
        self.assertEqual((k["conn_names"]["checked"], k["conn_names"]["differ"]), (3, 1), k["conn_names"])
        self.assertIn("lookup example.org, connection example.com", k["conn_names"]["examples"][0])
        self.assertEqual((k["device_addresses"]["checked"], k["device_addresses"]["differ"]), (1, 1))
        self.assertEqual((k["block_names"]["checked"], k["block_names"]["differ"]), (1, 1))
        self.assertEqual((k["blocks_held"]["checked"], k["blocks_held"]["differ"]), (1, 0))
        self.assertTrue(os.path.exists(ida.ACCURACY))
        if os.name != "nt":
            self.assertEqual(oct(os.stat(ida.ACCURACY).st_mode & 0o777), "0o644")
        self.assertTrue(any("1 of 3 disagree" in x for x in ida.accuracy_lines(rep)))


class LearningModel(Base):
    """A device's own range, event-driven devices (motion cameras), and "It's normal" that sticks."""
    CAM, TVM = "02:00:00:00:28:21", "02:00:00:00:28:22"

    def setUp(self):
        super().setUp()
        for t in ("feat", "scores"):
            self.c.execute(f"DELETE FROM {t}")
        self.c.commit()
        self.names = ida.Names()
        self.names.by_mac = {self.CAM: {"name": "Shed Camera", "hostname": "Blink DHCP", "oui": "", "ip": CAM},
                             self.TVM: {"name": "Living Room TV", "hostname": "", "oui": "", "ip": "192.168.1.54"}}

    def feat(self, dev, n, end, **f):
        v = {k: 0 for k in ida.FEATURES}
        v.update(f)
        hod = time.localtime(end - 1800).tm_hour
        self.c.execute("INSERT OR REPLACE INTO feat VALUES(?,?,?,?,?,?,?,?)",
                       (f"h{dev}{n}", dev, "192.168.60.21", end, hod, 0, 3600, json.dumps(v)))

    def anomalies(self, dev):
        return self.c.execute("SELECT key, detail FROM findings WHERE kind='anomaly' AND device=?", (dev,)).fetchall()

    def test_kinds(self):
        self.assertEqual(ida.device_kind(self.names, self.CAM)[0], "motion camera")
        self.assertEqual(ida.device_kind(self.names, self.TVM), (None, None))
        hubs = type("N", (), {"by_mac": {"s1": {"name": "Sync 2 Module", "hostname": "blink-sync-module"},
                                         "s3": {"name": "Garage Hub", "hostname": "homebase3"}}})()
        self.assertEqual(ida.device_kind(hubs, "s1")[0], "camera hub")
        self.assertEqual(ida.device_kind(hubs, "s3")[0], "camera hub")
        lights = type("N", (), {"by_mac": {"x": {"name": "Porch Camera Lights"}}})()
        self.assertEqual(ida.device_kind(lights, "x"), (None, None))

    def test_own_range_context_and_its_normal(self):
        import random
        rnd = random.Random(7)
        t0 = NOW - 20 * 86400
        for n in range(60):  # a camera: heartbeats, a motion clip one hour in six at any hour; a TV: one 6 GB evening
            self.feat(self.CAM, n, t0 + n * 5 * 3600,
                      out=rnd.choice([1e6, 2e6, 3e6, 2e6, 1e6, 25e6 + n * 2e5]), conns=20)
            self.feat(self.TVM, n, t0 + n * 5 * 3600, inb=6e9 if n == 30 else 3e5, conns=30)
        self.c.commit()
        ida.learn(self.c, self.names)
        self.c.execute("DELETE FROM findings WHERE kind='anomaly'")
        self.feat(self.CAM, 61, NOW - 600, out=36e6, conns=20)
        self.feat(self.TVM, 61, NOW - 600, inb=2e9, conns=30)
        self.c.commit()
        ida.learn(self.c, self.names)
        self.assertEqual(self.anomalies(self.CAM), [], "a big clip within its own range")
        self.assertEqual(self.anomalies(self.TVM), [], "less than it downloaded before")
        self.feat(self.CAM, 62, NOW + 3000, out=400e6, conns=20)
        self.c.commit()
        ida.learn(self.c, self.names)
        f = self.anomalies(self.CAM)
        self.assertEqual(len(f), 1, f)
        self.assertIn("It's a motion camera", f[0][1])
        self.assertIn("its most in an hour before", f[0][1])
        self.assertNotIn("around this time", f[0][1])
        kdb = os.path.join(ROOT, "console-normal.db")
        k = sqlite3.connect(kdb)
        k.execute("CREATE TABLE normal_rules(id INTEGER PRIMARY KEY, pattern TEXT UNIQUE, created REAL, user TEXT, "
                  "label TEXT, hits INTEGER, last_hit REAL)")
        k.execute("INSERT INTO normal_rules(pattern, created) VALUES(?, ?)", (f[0][0], NOW))
        k.commit()
        k.close()
        old, ida.CONSOLE_DB = ida.CONSOLE_DB, kdb
        try:
            self.assertEqual(ida.normal_allowances(self.c).get((self.CAM, "out")), 400e6)
            self.feat(self.CAM, 63, NOW + 6600, out=700e6, conns=20)
            self.c.commit()
            ida.learn(self.c, self.names)
            self.assertEqual(len(self.anomalies(self.CAM)), 1, "up to twice what was marked normal: quiet")
            self.feat(self.CAM, 64, NOW + 10200, out=2e9, conns=20)
            self.c.commit()
            ida.learn(self.c, self.names)
            self.assertEqual(len(self.anomalies(self.CAM)), 2, "more than that alerts again")
        finally:
            ida.CONSOLE_DB = old


if __name__ == "__main__":
    unittest.main()
