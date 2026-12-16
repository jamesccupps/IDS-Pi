"""The console: who the loopback port lets in, what the page is told is switched on, plain titles for Zeek's notices,
slow answers that are kept, the Help page's test name, and a demo-mode smoke test."""
import json, os, sqlite3, subprocess, sys, threading, time, unittest, urllib.error, urllib.request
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


if __name__ == "__main__":
    unittest.main()
