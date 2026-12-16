"""The console: who the loopback port lets in, what the page is told is switched on, plain titles for Zeek's notices,
slow answers that are kept, the Help page's test name, read-only monitor keys, and a demo-mode smoke test.
"""
import contextlib, hashlib, io, json, os, shutil, sqlite3, subprocess, sys, tempfile, threading, time, unittest
import urllib.error, urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT as REPO, load, make_site  # noqa: E402

ROOT, SITE = make_site()
app = load("console/app.py", "app_console_test")
TOKEN = "local-test-token-0123456789"


class LoopbackPort(unittest.TestCase):
    """127.0.0.1:<local_port> is for the sensor's own tools (a token only they can read) and, with Tailscale on,
    for requests Tailscale Serve signed. Everything else gets 403."""

    @classmethod
    def setUpClass(cls):
        with open(app.LOCAL_TOKEN_FILE, "w") as f:
            f.write(TOKEN + "\n")
        cls.srv = app.Server(("127.0.0.1", 0), local_only=True)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, headers):
        req = urllib.request.Request(self.base + "/api/me", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, None

    def test_no_credentials(self):
        self.assertEqual(self.get({})[0], 403)

    def test_tool_token(self):
        code, me = self.get({"X-IDS-Token": TOKEN, "X-IDS-Client": "ids-notify"})
        self.assertEqual((code, me["user"]), (200, "ids-notify"))
        self.assertEqual(self.get({"X-IDS-Token": "wrong"})[0], 403)

    def test_tailscale_header_only_counts_with_tailscale_on(self):
        hdr = {"Tailscale-User-Login": "someone@example.test", "Tailscale-User-Name": "Someone"}
        self.assertEqual(self.get(hdr)[0], 403)
        with mock.patch.dict(app.SITE.data["tailscale"], {"enabled": True}):
            code, me = self.get(hdr)
        self.assertEqual((code, me["user"], me["tailscale"]), (200, "Someone", True))

    def test_no_token_file_means_no_tool_access(self):
        os.rename(app.LOCAL_TOKEN_FILE, app.LOCAL_TOKEN_FILE + ".off")
        self.addCleanup(os.rename, app.LOCAL_TOKEN_FILE + ".off", app.LOCAL_TOKEN_FILE)
        self.assertEqual(self.get({"X-IDS-Token": ""})[0], 403)
        self.assertEqual(self.get({"X-IDS-Token": TOKEN})[0], 403)


class Features(unittest.TestCase):
    def test_defaults_are_off(self):
        f = app.features()
        for k in ("tailscale", "unifi", "notify", "claude", "ollama", "explain", "home_assistant", "demo"):
            self.assertFalse(f[k], k)
        self.assertEqual(f["sensor"], "ids-test")

    def test_explain_refuses_when_off(self):
        import investigate
        self.assertFalse(investigate.public_settings()["enabled"])
        with self.assertRaises(ValueError):
            investigate.save_settings({"api_key": "not-a-real-key"}, "test")

    def test_paths_and_networks_follow_the_site(self):
        self.assertTrue(app.DB_PATH.startswith(ROOT))
        self.assertEqual(app.SENSOR_IPS, {"192.168.1.250"})
        self.assertEqual(app.net_of("192.168.60.9"), "IoT")


class Demo(unittest.TestCase):
    """The demo builds its made-up data and every page's API answers (in a separate process: demo mode swaps a few
    helpers for made-up ones)."""

    def test_demo_pages(self):
        code = (
            "import atexit, shutil, sys, tempfile; sys.path.insert(0, sys.argv[1]); import app, demo\n"
            "app.DEMO = True\n"
            "root = tempfile.mkdtemp(prefix='ids-demo-test-'); atexit.register(shutil.rmtree, root, ignore_errors=True)\n"
            "app.configure(demo.build(root))\n"
            "demo.patch(app)\n"
            "c = app.db_connect()\n"
            "pages = [app.q_overview, app.q_devices, app.q_alerts, app.q_findings, app.q_insights, app.q_evidence,\n"
            "         app.q_status, app.q_capture, app.q_reports, app.q_conns, app.q_dns, app.q_rates, app.q_help]\n"
            "out = {f.__name__: len(f(c, {})) for f in pages}\n"
            "out['device'] = len(app.q_device(c, {'mac': '02:00:00:00:01:40'})['dests'])\n"
            "out['attention'] = len(app.q_overview(c, {})['attention'])\n"
            "print(out)\n")
        r = subprocess.run([sys.executable, "-c", code, os.path.join(REPO, "console")], capture_output=True, text=True,
                           timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        out = eval(r.stdout.strip().splitlines()[-1])
        self.assertGreater(out["attention"], 5)
        self.assertGreater(out["device"], 0)


class PlainTitles(unittest.TestCase):
    """Zeek's notices are shown under what they mean, not under Zeek's own names."""

    def test_a_known_notice(self):
        title, detail = app.finding_title(
            "notice", "Zeek notice DomainIntel::Malicious_Domain from pc (192.168.1.20): DNS lookup of x.test")
        self.assertEqual(title, "Lookup of a known-bad domain")
        self.assertEqual(detail, "pc (192.168.1.20): DNS lookup of x.test")

    def test_an_unknown_notice_keeps_zeeks_name_readable(self):
        self.assertEqual(app.finding_title("notice", "Zeek notice Foo::Bar_Baz from tv (192.168.60.10): something"),
                         ("Zeek notice: Foo: Bar Baz", "tv (192.168.60.10): something"))

    def test_a_notice_about_the_sensor_itself(self):
        self.assertEqual(app.finding_title("notice", "Zeek notice PacketFilter::Dropped_Packets from : 12 dropped"),
                         ("Packets dropped before Zeek saw them", "12 dropped"))
        self.assertEqual(app.finding_title("notice", "Zeek notice CaptureLoss::Too_Much_Loss from  (1x), e.g. ")[1],
                         "Seen 1 time this hour, by the sensor itself.")

    def test_other_kinds_and_text_in_another_shape(self):
        self.assertEqual(app.finding_title("new_device", "New device on LAN: pc"), ("New device", "New device on LAN: pc"))
        self.assertEqual(app.finding_title("some_new_kind", "x"), ("Some new kind", "x"))
        self.assertEqual(app.finding_title("notice", "not in the usual shape"), ("Zeek notice", "not in the usual shape"))


class SlowAnswersAreKept(unittest.TestCase):
    """cached_bg: a slow query's last answer is returned at once while the next one is worked out."""

    def setUp(self):
        app._cache.pop("t", None)
        self.calls = 0

    def build(self):
        self.calls += 1
        return self.calls

    def wait_for_refresh(self):
        for _ in range(200):
            if "t" not in app._refreshing:
                return
            time.sleep(0.02)
        self.fail("the refresh never finished")

    def test_waits_once_then_reuses_then_refreshes_behind(self):
        self.assertEqual(app.cached_bg("t", 300, self.build), 1)   # nothing kept: built now
        self.assertEqual(app.cached_bg("t", 300, self.build), 1)   # fresh: not built again
        self.assertEqual(self.calls, 1)
        app._cache["t"] = (time.time() - 400, 1)                    # now older than the 300 s
        self.assertEqual(app.cached_bg("t", 300, self.build), 1)   # the old answer, at once
        self.wait_for_refresh()
        self.assertEqual(app.cached_bg("t", 300, self.build), 2)   # and the new one arrived behind it
        self.assertEqual(self.calls, 2)

    def test_a_failed_refresh_keeps_the_old_answer(self):
        app._cache["t"] = (time.time() - 400, "old")

        def boom():
            raise sqlite3.OperationalError("database is locked")
        with mock.patch("sys.stderr"):
            self.assertEqual(app.cached_bg("t", 300, boom), "old")
            self.wait_for_refresh()
        self.assertEqual(app._cache["t"][1], "old")

    def test_an_answer_past_keeping_is_built_again(self):
        app._cache["t"] = (time.time() - 7 * 3600, "ancient")
        self.assertEqual(app.cached_bg("t", 300, self.build), 1)


class Insights(unittest.TestCase):
    def test_lookups_and_missing_names_from_one_pass(self):
        c = app.db_connect()
        self.addCleanup(c.close)
        c.executescript(app.SCHEMA)
        now = time.time()
        rows = [("192.168.1.20", "a.example.test", "NOERROR")] * 3 + [("192.168.60.10", "a.example.test", "NOERROR"),
                ("192.168.1.20", "gone.example.test", "NXDOMAIN"), ("192.168.60.10", "gone.example.test", "NXDOMAIN"),
                ("192.168.60.10", "gone.example.test", "NOERROR"), ("192.168.1.20", "printer.local", "NXDOMAIN")]
        for i, (dev, name, rcode) in enumerate(rows):
            c.execute("INSERT INTO dns VALUES(?,?,?,?,?,?,?,?)", (now - 60 - i, f"Cdns{i}", dev, "192.168.1.1", name, "A", rcode, ""))
        c.execute("INSERT INTO dns VALUES(?,?,?,?,?,?,?,?)", (now - 3 * 86400, "Cold", "192.168.1.20", "192.168.1.1",
                                                              "old.example.test", "A", "NXDOMAIN", ""))
        c.commit()
        out = app.insights(c, now - 86400)
        self.assertEqual(out["top_queries"], [{"query": "a.example.test", "n": 4, "devs": 2},
                                              {"query": "gone.example.test", "n": 3, "devs": 2}])
        self.assertEqual(out["top_nx"], [{"query": "gone.example.test", "n": 2, "devs": 2}])  # .local is left out


class HelpPage(unittest.TestCase):
    def test_the_test_name_comes_from_the_list_as_it_is_now(self):
        path = app.SITE.path("zeek_intel", "bad-domains.txt")
        with open(path, "w") as f:
            f.write("#fields\tdomain\n0-0.example\nodd_name.xyz\nlisted-name.xyz\nanother-one.top\n")
        self.addCleanup(app._cache.pop, "help", None)
        app._cache.pop("help", None)
        self.assertEqual(app.q_help(None, {}), {"test_domain": "listed-name.xyz", "sensor_ip": "192.168.1.250"})
        os.remove(path)
        app._cache.pop("help", None)
        self.assertIsNone(app.q_help(None, {})["test_domain"])


class MonitorKey(unittest.TestCase):
    """A read-only key for another program (`ids-pi monitor-key`, docs/api.md): on the HTTPS port it reads the
    listed pages and nothing else, never changes anything, and stops working the moment it's revoked."""

    @classmethod
    def setUpClass(cls):
        c = app.db_connect()
        c.executescript(app.SCHEMA)
        c.close()
        cls.srv = app.Server(("127.0.0.1", 0), local_only=False)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.addCleanup(app.save_conf, app.load_conf())
        app._monitor_seen.clear()
        self.key = self.make("hub")

    def make(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(app.monitor_key_cli(list(argv)), 0)
        keys = [w for w in out.getvalue().split() if app.MONITOR_KEY_RE.fullmatch(w) and len(w) >= 40]
        return keys[0] if keys else out.getvalue()

    def call(self, path, key=None, method="GET", body=None, headers=None):
        h = dict(headers or {})
        if key:
            h["Authorization"] = "Bearer " + key
        if body is not None:
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, headers=h, method=method,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"null"), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"null"), e.headers

    def test_only_a_hash_is_kept(self):
        conf = open(app.CONF).read()
        self.assertNotIn(self.key, conf)
        self.assertIn(hashlib.sha256(self.key.encode()).hexdigest(), conf)

    def test_reads_the_listed_pages(self):
        with mock.patch.object(app, "health", return_value={"services": {"suricata": "active"}}), \
                mock.patch.object(app, "timers_info", return_value={}):
            code, body, _ = self.call("/api/status", self.key)
        self.assertEqual((code, body["services"]), (200, {"suricata": "active"}))
        self.assertEqual((body["sensor"], body["version"]), ("ids-test", app.ids_site.VERSION))
        for path in ("/api/findings", "/api/alerts"):
            code, body, _ = self.call(path, self.key)
            self.assertEqual(code, 200, path)
            self.assertAlmostEqual(body["now"], time.time(), delta=60)

    def test_refuses_everything_else(self):
        for path in ("/", "/app.js", "/api/settings", "/api/devices", "/api/explanations?k=x", "/api/me",
                     "/api/pcap?ts=1", "/api/evidencefile?id=x", "/api/pcapfile?name=x", "/api/owners?ip=192.0.2.1"):
            self.assertEqual(self.call(path, self.key)[0], 403, path)
        c = app.db_connect()
        self.addCleanup(c.close)
        for path, body in (("/api/ack", {"key": "alert|1"}), ("/api/mute", {"sig_id": 1}), ("/api/settings", {}),
                           ("/api/explain", {"key": "alert|1"}), ("/api/normal", {"key": "alert|1"}), ("/login", {})):
            self.assertEqual(self.call(path, self.key, "POST", body)[0], 403, path)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM acks").fetchone()[0], 0)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM muted").fetchone()[0], 0)

    def test_a_cookie_doesnt_widen_it(self):
        token = "session-test-value-0123456789"
        c = app.db_connect()
        self.addCleanup(c.close)
        c.execute("INSERT INTO sessions VALUES(?,?)", (hashlib.sha256(token.encode()).hexdigest(), time.time() + 60))
        c.commit()
        self.addCleanup(lambda: (c.execute("DELETE FROM sessions"), c.commit()))
        cookie = {"Cookie": "ids_session=" + token}
        self.assertEqual(self.call("/api/settings", None, headers=cookie)[0], 200)  # the session alone may
        self.assertEqual(self.call("/api/settings", self.key, headers=cookie)[0], 403)
        self.assertEqual(self.call("/api/settings", "x" * 43, headers=cookie)[0], 401)

    def test_wrong_replaced_and_revoked_keys(self):
        code, body, headers = self.call("/api/findings", "x" * 43)
        self.assertEqual((code, headers.get("WWW-Authenticate")), (401, "Bearer"))
        self.assertEqual(self.call("/api/findings", "short")[0], 401)
        self.assertEqual(self.call("/api/findings")[0], 401)  # no key, no session: the login answer as before
        new = self.make("hub")  # the same name again replaces the key
        self.assertEqual(self.call("/api/findings", self.key)[0], 401)
        self.assertEqual(self.call("/api/findings", new)[0], 200)
        other = self.make("laptop")
        self.make("hub", "--revoke")
        self.assertEqual(self.call("/api/findings", new)[0], 401)
        self.assertEqual(self.call("/api/findings", other)[0], 200)
        out = io.StringIO()
        with contextlib.redirect_stderr(out):
            self.assertEqual(app.monitor_key_cli(["hub", "--revoke"]), 1)
            self.assertEqual(app.monitor_key_cli(["no spaces"]), 2)

    def test_last_use_is_listed(self):
        self.assertIn("not used yet", self.make("--list"))
        self.call("/api/alerts", self.key)
        listing = self.make("--list")
        self.assertIn("hub: made ", listing)
        self.assertIn("from 127.0.0.1", listing)

    def test_the_loopback_port_ignores_it(self):
        local = app.Server(("127.0.0.1", 0), local_only=True)
        threading.Thread(target=local.serve_forever, daemon=True).start()
        self.addCleanup(local.server_close)
        self.addCleanup(local.shutdown)
        req = urllib.request.Request(f"http://127.0.0.1:{local.server_address[1]}/api/findings",
                                     headers={"Authorization": "Bearer " + self.key})
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(req, timeout=10)
        self.assertEqual(e.exception.code, 403)

    def test_since_reads_only_what_changed(self):
        now = time.time()
        a = sqlite3.connect(app.ANALYZE_DB)
        self.addCleanup(os.remove, app.ANALYZE_DB)
        a.executescript("""CREATE TABLE findings(key TEXT PRIMARY KEY, first REAL, last REAL, n INTEGER,
            severity TEXT, kind TEXT, device TEXT, detail TEXT);
            CREATE TABLE devices(key TEXT PRIMARY KEY, ip TEXT, net TEXT, dhcp_name TEXT, first REAL, last REAL);""")
        cam_mac = "02:00:00:00:28:12"
        a.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (cam_mac, "192.168.60.12", "IoT", "", now, now))
        a.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", [
            (f"new_dest|{cam_mac}|old", now - 7200, now - 7200, 1, "medium", "new_dest", cam_mac, "old"),
            (f"new_dest|{cam_mac}|new", now - 60, now - 60, 1, "high", "new_dest", cam_mac, "new"),
            ("scan|192.168.1.20", now - 30, now - 30, 2, "medium", "scan", "192.168.1.20", "a scan")])
        a.commit()
        a.close()
        app._cache.pop("device_ips", None)
        self.addCleanup(app._cache.pop, "device_ips", None)
        c = app.db_connect()
        self.addCleanup(c.close)
        c.executemany("INSERT INTO alerts(ts, flow_id, sig_id, signature, category, severity, src_ip, dest_ip, rank) "
                      "VALUES(?,?,?,?,?,?,?,?,?)", [(now - 7200, 1, 9001, "Old one", "x", 2, "192.168.1.20", OUT, 2),
                                                    (now - 50, 2, 9002, "New one", "x", 1, "192.168.1.20", OUT, 1)])
        c.commit()
        self.addCleanup(lambda: (c.execute("DELETE FROM alerts"), c.commit()))
        code, body, _ = self.call("/api/findings", self.key)
        self.assertEqual(len(body["findings"]), 3)
        code, body, _ = self.call(f"/api/findings?since={now - 600}", self.key)
        got = {f["key"]: f for f in body["findings"]}
        self.assertEqual(set(got), {"new_dest|02:00:00:00:28:12|new", "scan|192.168.1.20"})
        cam = got["new_dest|02:00:00:00:28:12|new"]
        self.assertEqual((cam["device_mac"], cam["device_ip"]), ("02:00:00:00:28:12", "192.168.60.12"))
        self.assertEqual((got["scan|192.168.1.20"]["device_mac"], got["scan|192.168.1.20"]["device_ip"]),
                         (None, "192.168.1.20"))
        code, body, _ = self.call(f"/api/alerts?since={now - 600}", self.key)
        self.assertEqual([g["sig_id"] for g in body["groups"]], [9002])
        self.assertEqual([e["sig_id"] for e in body["events"]], [9002])
        self.assertEqual(self.call("/api/alerts?since=soon", self.key)[0], 400)


def fields(v):
    """Every field name in an answer, nested, without the values (lists by their first item)."""
    if isinstance(v, dict):
        return {k: fields(x) for k, x in v.items()}
    if isinstance(v, list):
        return [fields(v[0])] if v and isinstance(v[0], (dict, list)) else []
    return None


class ApiExamples(unittest.TestCase):
    """docs/examples/ (what a monitor key's pages answer; programs test against them) still has every field the
    pages send, and no field they stopped sending. tools/api-examples.py writes them again."""

    def test_examples_match_the_pages(self):
        out = tempfile.mkdtemp(prefix="ids-examples-test-")
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        r = subprocess.run([sys.executable, os.path.join(REPO, "tools", "api-examples.py"), out], capture_output=True,
                           text=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stderr[-3000:])
        for name in ("status", "findings", "alerts", "overview"):
            with open(os.path.join(out, name + ".json"), encoding="utf-8") as f:
                now = json.load(f)
            with open(os.path.join(REPO, "docs", "examples", name + ".json"), encoding="utf-8") as f:
                kept = json.load(f)
            self.assertEqual(fields(kept), fields(now), f"docs/examples/{name}.json: run tools/api-examples.py")


OUT = "198.51.100.7"

if __name__ == "__main__":
    unittest.main()
