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


if __name__ == "__main__":
    unittest.main()
