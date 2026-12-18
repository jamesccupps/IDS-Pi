"""What the console calls things: a connection is named by its own TLS/HTTP name, else by its own device's lookup of
one site within the hour, never by another device's; a device by whoever holds an address now, and never by address
for a MAC UniFi doesn't know; the lookup search by an address matches that address only."""
import contextlib, io, json, os, sqlite3, sys, threading, time, unittest
import urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PC, load, make_site  # noqa: E402

ROOT, SITE = make_site()
app = load("console/app.py", "app_console_names_test")
NOW = time.time()
OTHER = "192.168.1.21"


class ConnectionNames(unittest.TestCase):
    def setUp(self):
        self.ing = ing = object.__new__(app.Ingest)
        ing.c = sqlite3.connect(":memory:")
        ing.c.row_factory = sqlite3.Row
        ing.c.executescript(app.SCHEMA)
        ing.dns_cache = {}

    def tearDown(self):
        self.ing.c.close()

    def dns(self, o, q, answers, ts):
        self.ing.h_dns({"ts": ts, "uid": "D" + q + o, "id.orig_h": o, "id.resp_h": "192.168.1.1", "query": q,
                        "answers": answers, "qtype_name": "A", "rcode_name": "NOERROR"})

    def name(self, uid, o, resp, ts):
        return self.ing.host_for({"uid": uid, "id.orig_h": o, "id.resp_h": resp, "ts": ts})

    def test_names(self):
        self.dns(OTHER, "remotedesktop-pa.googleapis.com", ["192.0.2.6"], NOW - 60)
        self.assertIsNone(self.name("c1", PC, "192.0.2.6", NOW), "another device's lookup")
        self.dns(PC, "files.example.com", ["192.0.2.7"], NOW - 60)
        self.assertEqual(self.name("c2", PC, "192.0.2.7", NOW), "files.example.com")
        self.dns(PC, "chat.example.com", ["192.0.2.8"], NOW - 50)
        self.dns(PC, "api.example.net", ["192.0.2.8"], NOW - 40)
        self.assertIsNone(self.name("c3", PC, "192.0.2.8", NOW), "two sites at one address")
        self.assertIsNone(self.name("c4", PC, "192.0.2.7", NOW + 4000), "a lookup over an hour old")
        self.ing.c.execute("INSERT INTO uid_host(uid, ts, host) VALUES('c5', ?, 'update.googleapis.com')", (NOW,))
        self.assertEqual(self.name("c5", PC, "192.0.2.6", NOW), "update.googleapis.com")

    def test_helpers(self):
        self.assertEqual(app.reg_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertIsNone(app.reg_domain("192.0.2.1"))
        self.assertEqual(app.clean_host("Example.ORG:80"), "example.org")


class DeviceNames(unittest.TestCase):
    def test_unknown_macs_and_old_clients(self):
        with open(app.NAMES, "w") as f:
            json.dump({"02:00:00:00:aa:01": {"name": "Old phone", "hostname": "", "ip": "192.168.1.50"},
                       "02:00:00:00:aa:02": {"name": "Desk", "hostname": "", "ip": "192.168.1.50", "network": "LAN"}}, f)
        n = app.Names()
        self.assertEqual(n.name(ip="192.168.1.50"), "Desk")
        self.assertEqual(n.name("02:00:00:00:aa:09", "192.168.1.50"), "")
        self.assertEqual(n.name("02:00:00:00:aa:01", "192.168.1.50"), "Old phone")


class LookupSearch(unittest.TestCase):
    def test_an_address_matches_only_itself(self):
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        db.execute("CREATE TABLE dns(ts REAL, uid TEXT, orig_h TEXT, resp_h TEXT, query TEXT, qtype TEXT, rcode TEXT, "
                   "answers TEXT)")
        db.executemany("INSERT INTO dns VALUES(?,?,?,?,?,?,?,?)", [
            (NOW - 10, "u1", PC, "192.168.1.1", "a.example.com", "A", "NOERROR", "192.0.2.4"),
            (NOW - 10, "u2", PC, "192.168.1.1", "b.example.com", "A", "NOERROR", "192.0.2.45"),
            (NOW - 10, "u3", PC, "192.168.1.1", "c.example.com", "A", "NOERROR", "c.cdn.example 192.0.2.4")])
        got = sorted(r["query"] for r in app.q_dns(db, {"q": "192.0.2.4"})["dns"])
        self.assertEqual(got, ["a.example.com", "c.example.com"])


class DeviceNotes(unittest.TestCase):
    """Your notes on a device: saved through the console, beside its alerts, for Explain, and listed on the Pi."""
    NOTE = "Motion camera: only uploads when it sees motion"

    @classmethod
    def setUpClass(cls):
        c = app.db_connect()
        c.executescript(app.SCHEMA)
        c.commit()
        c.close()
        with open(app.NAMES, "w") as f:
            json.dump({"02:00:00:00:aa:02": {"name": "Desk", "hostname": "", "ip": "192.168.1.50", "network": "LAN"}}, f)
        cls.srv = app.Server(("127.0.0.1", 0), local_only=False, dev=True)  # the loopback test mode: no login
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def post(self, path, body):
        req = urllib.request.Request(f"http://127.0.0.1:{self.srv.server_address[1]}{path}",
                                     data=json.dumps(body).encode(), headers={"Content-Type": "application/json"},
                                     method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            e.read()
            return e.code

    def notes(self):
        c = app.db_connect()
        try:
            return app.device_notes(c)
        finally:
            c.close()

    def test_notes(self):
        self.assertEqual(self.post("/api/device-note", {"mac": "02:00:00:00:AA:02", "note": self.NOTE}), 200)
        self.assertEqual(self.post("/api/device-note", {"mac": "not-a-mac", "note": "x"}), 400)
        self.assertEqual(self.notes()["02:00:00:00:aa:02"]["text"], self.NOTE)
        c = app.db_connect()
        self.assertEqual(app.investigate._owner_note(c, "02:00:00:00:aa:02"), self.NOTE)
        c.close()
        f = app.explain_facts({"key": "anomaly|02:00:00:00:aa:02|h1", "facts": {"detail": "Desk uploaded 21 MB"}})
        self.assertEqual(f.get("owner_notes_on_these_devices"), "Desk: " + self.NOTE)
        f = app.explain_facts({"key": "beacon|x|192.0.2.4", "facts": {"detail": "192.168.1.50 checks in"}})
        self.assertIn(self.NOTE, f.get("owner_notes_on_these_devices", ""))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            app.notes_cli([])
        self.assertIn("Desk [02:00:00:00:aa:02]", out.getvalue())
        self.assertEqual(self.post("/api/device-note", {"mac": "02:00:00:00:aa:02", "note": " "}), 200)
        self.assertEqual(self.notes(), {})


class AlertOutcomes(unittest.TestCase):
    """How each kind of alert turned out: false alarms, real, acknowledged, untouched; noisy types."""

    def test_outcomes(self):
        os.makedirs(os.path.dirname(app.ANALYZE_DB), exist_ok=True)
        a = sqlite3.connect(app.ANALYZE_DB)
        a.execute("CREATE TABLE IF NOT EXISTS findings(key TEXT PRIMARY KEY, first REAL, last REAL, n INTEGER, "
                  "severity TEXT, kind TEXT, device TEXT, detail TEXT)")
        a.execute("DELETE FROM findings")
        rows = [("anomaly|02:00:00:00:aa:02|h1", "medium", "anomaly", "02:00:00:00:aa:02", "Desk behaved unusually"),
                ("anomaly|02:00:00:00:aa:02|h2", "medium", "anomaly", "02:00:00:00:aa:02", "again"),
                ("anomaly|02:00:00:00:aa:02|h3", "medium", "anomaly", "02:00:00:00:aa:02", "a third time"),
                ("anomaly|02:00:00:00:aa:02|h4", "medium", "anomaly", "02:00:00:00:aa:02", "a fourth time"),
                ("beacon|02:00:00:00:aa:05|192.0.2.3", "medium", "beacon_ip", "02:00:00:00:aa:05", "bare IP"),
                ("upload|02:00:00:00:aa:06|x", "medium", "upload", "02:00:00:00:aa:06", "uploaded 900 MB"),
                ("new_device|02:00:00:00:aa:07", "medium", "new_device", "02:00:00:00:aa:07", "New device: a phone"),
                ("new_device|02:00:00:00:aa:08", "medium", "new_device", "02:00:00:00:aa:08", "New device: a tablet"),
                ("new_device|02:00:00:00:aa:09", "medium", "new_device", "02:00:00:00:aa:09", "New device: a laptop"),
                ("sensor_ok|x", "low", "sensor_ok", "", "Sensor OK"), ("odd|x", "info", "odd_port", "", "a note")]
        a.executemany("INSERT INTO findings VALUES(?,?,?,1,?,?,?,?)",
                      [(k, NOW - 3600, NOW - 3000, sv, kd, dv, dt) for k, sv, kd, dv, dt in rows])
        a.commit()
        a.close()
        os.makedirs(os.path.dirname(app.RESPOND_STATE), exist_ok=True)
        with open(app.RESPOND_STATE, "w") as f:
            json.dump({"blocks": [{"action": "block_device", "target": "02:00:00:00:aa:06", "ts": NOW - 2000}]}, f)
        c = app.db_connect()
        c.executescript(app.SCHEMA)
        for t in ("normal_rules", "explanations", "acks", "alerts"):
            c.execute(f"DELETE FROM {t}")
        c.execute("INSERT INTO normal_rules(pattern, created) VALUES('anomaly|02:00:00:00:aa:02|h1', ?)", (NOW,))
        for key, verdict in (("anomaly|02:00:00:00:aa:02|h2", "Harmless"), ("anomaly|02:00:00:00:aa:02|h3", "Probably harmless"),
                             ("beacon|02:00:00:00:aa:05|192.0.2.3", "Worth a look"),
                             ("new_device|02:00:00:00:aa:07", "Probably harmless"), ("new_device|02:00:00:00:aa:08", "Harmless"),
                             ("new_device|02:00:00:00:aa:09", "Harmless")):
            c.execute("INSERT INTO explanations(key, ts, status, text) VALUES(?, ?, 'done', ?)",
                      (key, NOW, f"**Verdict:** {verdict}\n\n**In short:** ..."))
        c.execute("INSERT INTO acks(key, ts) VALUES('anomaly|02:00:00:00:aa:02|h4', ?)", (NOW,))
        c.execute("INSERT INTO alerts(ts, flow_id, sig_id, signature, rank) VALUES(?, 1, 2001, 'ET TEST something', 2)",
                  (NOW - 500,))
        c.commit()
        o = app.alert_outcomes(c)
        c.close()
        T = {t["type"]: t for t in o["types"]}
        an = T["anomaly"]
        self.assertEqual((an["n"], an["false"], an["real"], an["acked"], an["open"]), (4, 3, 0, 1, 0))
        self.assertTrue(an["noisy"])
        self.assertEqual((T["beacon_ip"]["real"], T["beacon_ip"]["rate"]), (1, 0.0))
        self.assertEqual(T["upload"]["by"], {"blocked": 1})
        self.assertTrue(T["new_device"]["awareness"])
        self.assertFalse(T["new_device"]["noisy"])
        self.assertEqual(T["suricata"]["open"], 1)
        self.assertNotIn("odd_port", T)
        self.assertNotIn("sensor_ok", T)
        self.assertEqual((o["total"]["n"], o["total"]["rate"]), (10, 0.6))
        c = app.db_connect()
        c.execute("INSERT INTO intel VALUES(?, 'u1', '192.168.1.50', '192.0.2.9', '192.0.2.9', 'Intel::ADDR', 'Conn', "
                  "'Tor exit list')", (NOW - 400,))
        c.execute("INSERT INTO notices VALUES(?, 'DomainIntel::Malicious_Domain', 'lookup of bad.example', "
                  "'192.168.1.50', '192.168.1.1', 53, 'u2')", (NOW - 300,))
        c.execute("INSERT INTO explanations(key, ts, status, text) VALUES("
                  "'notice|DomainIntel::Malicious_Domain|192.168.1.50', ?, 'done', 'Verdict: Concerning')", (NOW,))
        c.commit()
        o = app.alert_outcomes(c)
        c.close()
        T = {t["type"]: t for t in o["types"]}
        self.assertEqual(T["intel_match"]["open"], 1)
        notices = [t for t in o["types"] if t["type"].startswith("notice|")]
        self.assertEqual((sum(t["n"] for t in notices), sum(t["real"] for t in notices)), (1, 1))


if __name__ == "__main__":
    unittest.main()
