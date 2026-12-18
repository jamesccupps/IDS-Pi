"""What the console calls things: a connection is named by its own TLS/HTTP name, else by its own device's lookup of
one site within the hour, never by another device's; a device by whoever holds an address now, and never by address
for a MAC UniFi doesn't know; the lookup search by an address matches that address only."""
import json, os, sqlite3, sys, time, unittest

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


if __name__ == "__main__":
    unittest.main()
