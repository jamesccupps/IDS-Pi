"""ids-notify: ntfy's JSON publishing, buttons off by default, clearing by sequence id, quiet hours, and what is
never sent (the sensor's own traffic, muted signatures, "It's normal" rules, a blocked device retrying)."""
import io, json, os, sqlite3, sys, time, unittest, urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import OUTSIDE, PC, PC_MAC, TV, load, make_site  # noqa: E402

ROOT, SITE = make_site({"notify": {"enabled": True, "url": "https://ntfy.example.test"},
                        "console_url": "https://192.168.1.250:8443"})
nt = load("bin/ids-notify.py", "nt_test")
ida = load("bin/ids-analyze.py", "ida_nt_test")
app = load("console/app.py", "app_nt_test")
TOPIC = "ids-test-topic"


class Wire:
    """Captures what ids-notify sends; the console's loopback API (Claude triage) is 'not running'."""

    def __init__(self):
        self.sent = []

    def __call__(self, req, timeout=None):
        url = req.full_url
        if url.startswith("http://127.0.0.1"):
            raise urllib.error.URLError("console not running")
        self.sent.append({"url": url, "method": req.get_method(), "headers": dict(req.header_items()),
                          "body": json.loads(req.data) if req.data else None})
        return mock.MagicMock(status=200, __enter__=lambda s: s, __exit__=lambda *a: None, read=lambda: b"{}")


def setup_dbs():
    c = sqlite3.connect(nt.CONSOLE_DB)
    c.executescript(app.SCHEMA)
    for t in ("alerts", "intel", "notices", "muted", "normal_rules", "acks"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    a = ida.db()
    a.execute("DELETE FROM findings")
    a.commit()
    return c, a


class Publishing(unittest.TestCase):
    def setUp(self):
        with open(nt.TOPIC_FILE, "w") as f:
            f.write(TOPIC + "\n")
        for p in (nt.STATE, nt.TOKEN_FILE):
            if os.path.exists(p):
                os.remove(p)
        self.c, self.a = setup_dbs()
        self.addCleanup(self.c.close)
        self.addCleanup(self.a.close)

    def run_main(self, *args):
        wire = Wire()
        with mock.patch.object(nt.urllib.request, "urlopen", wire), mock.patch.object(sys, "argv", ["ids-notify", *args]), \
                mock.patch("sys.stdout", new_callable=io.StringIO):
            nt.main()
        return wire.sent

    def test_test_alert_is_ntfy_json_without_buttons(self):
        sent = self.run_main("--test")
        self.assertEqual(len(sent), 1)
        m = sent[0]
        self.assertEqual((m["url"], m["method"]), ("https://ntfy.example.test", "POST"))
        self.assertEqual(m["body"]["topic"], TOPIC)
        self.assertEqual(m["body"]["click"], "https://192.168.1.250:8443/")
        self.assertNotIn("actions", m["body"])
        self.assertNotIn("Authorization", m["headers"])

    def test_token_and_buttons_when_set(self):
        with open(nt.TOKEN_FILE, "w") as f:
            f.write("tk_example_not_real\n")
        with mock.patch.dict(nt.NCONF, {"actions": True}):
            sent = self.run_main("--test")
        self.assertEqual(sent[0]["headers"]["Authorization"], "Bearer tk_example_not_real")
        acts = sent[0]["body"]["actions"]
        self.assertEqual([a["label"] for a in acts], ["Acknowledge", "Snooze 1h", "It's normal"])
        self.assertTrue(all(a["action"] == "http" and a["url"].startswith("https://192.168.1.250:8443/api/") for a in acts))

    def test_off_without_topic_or_when_disabled(self):
        os.remove(nt.TOPIC_FILE)
        self.assertEqual(self.run_main("--test"), [])
        with open(nt.TOPIC_FILE, "w") as f:
            f.write(TOPIC)
        with mock.patch.dict(nt.SITE.data["notify"], {"enabled": False}):
            self.assertEqual(self.run_main("--test"), [])

    def test_findings_priority_and_quiet_hours(self):
        now = time.time()
        self.a.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", ("new_device|x", now - 5, now - 5, 1, "medium",
                                                                          "new_device", PC_MAC, "New device on LAN: pc"))
        self.a.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", ("decoy|y", now - 5, now - 5, 1, "high", "decoy",
                                                                          PC, "pc connected to the decoy"))
        self.a.commit()
        json.dump({"cursor": now - 60}, open(nt.STATE, "w"))
        with mock.patch.dict(nt.NCONF, {"quiet_hours": [24, 0]}):  # never quiet
            sent = self.run_main()
        prio = {m["body"]["title"]: m["body"]["priority"] for m in sent}
        self.assertEqual(prio, {"Something touched the decoy": 4, "New device": 3})
        self.a.execute("UPDATE findings SET last = ?", (time.time(),))
        self.a.commit()
        json.dump({"cursor": time.time() - 1}, open(nt.STATE, "w"))
        with mock.patch.dict(nt.NCONF, {"quiet_hours": [0, 24]}):  # always quiet
            sent = self.run_main()
        prio = {m["body"]["title"]: m["body"]["priority"] for m in sent}
        self.assertEqual(prio, {"Something touched the decoy": 4, "New device": 2})

    def test_a_zeek_notice_goes_out_under_a_plain_title(self):
        now = time.time()
        self.a.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", (
            "notice|SSL::Old_Version|x", now - 5, now - 5, 1, "medium", "notice", PC,
            "Zeek notice SSL::Old_Version from pc (192.168.1.20): TLS 1.0 to 198.51.100.7"))
        self.a.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", (
            "notice|Foo::Bar_Baz|x", now - 5, now - 5, 1, "medium", "notice", TV,
            "Zeek notice Foo::Bar_Baz from tv (192.168.60.10): something new"))
        self.a.commit()
        json.dump({"cursor": now - 60}, open(nt.STATE, "w"))
        with mock.patch.dict(nt.NCONF, {"quiet_hours": [24, 0]}):
            sent = {m["body"]["title"]: m["body"]["message"] for m in self.run_main()}
        self.assertEqual(set(sent), {"Old TLS version", "Zeek notice: Foo: Bar Baz"})
        self.assertTrue(sent["Old TLS version"].startswith("pc (192.168.1.20): TLS 1.0"), sent)
        self.assertNotIn("Zeek notice", sent["Old TLS version"])

    def test_sensor_ok_clears_the_problem_alert(self):
        now = time.time()
        self.a.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", ("sensor|link|ok|1", now - 5, now - 5, 1, "low",
                                                                          "sensor_ok", "ids-test", "Back to normal"))
        self.a.commit()
        json.dump({"cursor": now - 60}, open(nt.STATE, "w"))
        sent = self.run_main()
        self.assertEqual(sent[0]["method"], "PUT")
        self.assertEqual(sent[0]["url"], f"https://ntfy.example.test/{TOPIC}/ids-sensor-link/clear")
        self.assertEqual(sent[1]["body"]["priority"], 2)


class WhatIsNeverSent(unittest.TestCase):
    def setUp(self):
        self.c, self.a = setup_dbs()
        self.addCleanup(self.c.close)
        self.addCleanup(self.a.close)
        self.t = time.time() - 60
        nt.skipped_blocked.clear()

    def items(self):
        self.c.commit()
        self.a.commit()
        return nt.collect(self.t - 30, self.t + 30, {})

    def alert(self, sid, src, rank=1):
        self.c.execute("INSERT INTO alerts(ts, flow_id, sig_id, signature, severity, src_ip, dest_ip, rank) "
                       "VALUES(?,?,?,?,?,?,?,?)", (self.t, sid, sid, f"ET TEST {sid}", 1, src, OUTSIDE, rank))

    def test_sensor_muted_and_normal(self):
        self.alert(1, "192.168.1.250")   # the sensor's own traffic
        self.alert(2, PC)
        self.alert(3, PC)
        self.alert(4, PC, rank=3)        # low: dashboard only
        self.alert(5, PC)
        self.c.execute("INSERT INTO muted VALUES(2, 0, 'x')")
        self.c.execute("INSERT INTO normal_rules(pattern, created) VALUES('alert|3', 0)")
        self.assertEqual([i[7] for i in self.items()], ["alert|5"])

    def test_blocked_device_retrying_is_not_sent(self):
        with open(nt.BLOCK_RULES, "w") as f:
            json.dump({"ts": time.time(), "rules": [{"name": "TV: no internet"}]}, f)
        with open(nt.BLOCKED_STATE, "w") as f:
            json.dump({"tv": {"ip": TV, "rule": "TV: no internet", "ts": time.time() - 3600}}, f)
        self.addCleanup(os.remove, nt.BLOCK_RULES)
        self.addCleanup(os.remove, nt.BLOCKED_STATE)
        for note in ("Scan::Address_Scan", "Scan::Port_Scan"):
            self.c.execute("INSERT INTO notices VALUES(?,?,?,?,?,?,?)", (self.t, note, "scan", TV, None, 443, None))
        keys = [i[7] for i in self.items()]
        self.assertEqual(keys, [f"notice|Scan::Port_Scan|{TV}"])
        self.assertEqual(nt.skipped_blocked, [(f"notice|Scan::Address_Scan|{TV}", "TV: no internet")])

    def test_rule_that_no_longer_exists_doesnt_block(self):
        with open(nt.BLOCK_RULES, "w") as f:
            json.dump({"ts": time.time(), "rules": [{"name": "another rule"}]}, f)
        with open(nt.BLOCKED_STATE, "w") as f:
            json.dump({"tv": {"ip": TV, "rule": "TV: no internet", "ts": time.time() - 3600}}, f)
        self.addCleanup(os.remove, nt.BLOCK_RULES)
        self.addCleanup(os.remove, nt.BLOCKED_STATE)
        self.c.execute("INSERT INTO notices VALUES(?,?,?,?,?,?,?)", (self.t, "Scan::Address_Scan", "s", TV, None, 443, None))
        self.assertEqual(len(self.items()), 1)


class Clearing(unittest.TestCase):
    def test_put_then_post_fallback(self):
        calls = []

        def urlopen(req, timeout=None):
            calls.append(req.get_method())
            if req.get_method() == "PUT":
                raise urllib.error.HTTPError(req.full_url, 405, "no", {}, None)
            return mock.MagicMock(status=200, __enter__=lambda s: s, __exit__=lambda *a: None)
        with mock.patch.object(nt.urllib.request, "urlopen", urlopen):
            self.assertEqual(nt.clear("https://ntfy.example.test/", "a topic", "ids-sensor-link"), 200)
        self.assertEqual(calls, ["PUT", "POST"])


if __name__ == "__main__":
    unittest.main()
