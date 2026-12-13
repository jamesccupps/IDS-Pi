"""The console: who the loopback port lets in, what the page is told is switched on, and a demo-mode smoke test."""
import json, os, subprocess, sys, threading, unittest, urllib.error, urllib.request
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
            "         app.q_status, app.q_capture, app.q_reports, app.q_conns, app.q_dns, app.q_rates]\n"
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


if __name__ == "__main__":
    unittest.main()
