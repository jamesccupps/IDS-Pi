"""lib/ids_site.py: site.env -> site.json, the checks, defaults (every optional part off), and moved paths."""
import json, os, subprocess, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT  # noqa: E402
import ids_site  # noqa: E402

EXAMPLE = os.path.join(ROOT, "site.env.example")


class FromEnv(unittest.TestCase):
    def setUp(self):
        self.d = ids_site.from_env(ids_site.parse_env(open(EXAMPLE).read()))

    def test_example_is_valid(self):
        self.assertEqual(ids_site.problems(self.d), [])
        self.assertEqual(self.d["networks"], {"LAN": "192.168.1.0/24", "IoT": "192.168.60.0/24", "Guest": "192.168.50.0/24"})
        self.assertEqual(self.d["iot_networks"], ["IoT"])
        self.assertEqual(self.d["console_url"], "https://192.168.1.250:8443")  # from SENSOR_IP when empty
        self.assertEqual(self.d["pcap"], {"max_gb": 120, "min_free_gb": 30, "starts_gb": 80})
        self.assertEqual(self.d["notify"]["quiet_hours"], [22, 7])

    def test_optional_parts_are_off(self):
        site = ids_site.Site(self.d)
        for feature in ("notify", "tailscale", "unifi", "home_assistant", "claude", "ollama"):
            self.assertFalse(site.on(feature), feature)
        self.assertTrue(site.on("decoy"))
        self.assertFalse(site.get("notify.actions"))

    def test_turning_things_on(self):
        env = ids_site.parse_env('NETWORKS="Main_LAN=10.1.0.0/24"\nSENSOR_IP=10.1.0.5\nNOTIFY=yes\n'
                                 'HOME_ASSISTANT_URL=http://ha.local:8123/\nOLLAMA_URL=http://10.1.0.9:11434\n'
                                 'ALLOWED_INTO_LAN="10.1.0.7>10.1.0.8"\nPCAP_MAX_GB=10.5\n# a comment\nUNIFI=on')
        d = ids_site.from_env(env)
        s = ids_site.Site(d)
        self.assertEqual(list(s.networks), ["Main LAN"])  # _ -> space
        self.assertTrue(s.on("notify") and s.on("home_assistant") and s.on("ollama") and s.on("unifi"))
        self.assertEqual(d["home_assistant"]["url"], "http://ha.local:8123")
        self.assertEqual(s.allowed_into_lan, {("10.1.0.7", "10.1.0.8")})
        self.assertEqual(d["pcap"]["max_gb"], 10.5)
        self.assertEqual(ids_site.problems(d), [])

    def test_mistakes_are_named(self):
        d = ids_site.from_env(ids_site.parse_env('NETWORKS="LAN=192.168.1.0/24 Bad=300.1.1.0/24"\n'
                                                 'GATEWAYS="192.168.9.1"\nSENSOR_IP=nope\nIOT_NETS=Things\n'
                                                 'SENSOR_NAME=My_Sensor'))
        msgs = "\n".join(ids_site.problems(d))
        for part in ("300.1.1.0/24", "192.168.9.1 isn't in any", "'nope' isn't an IP", "'Things'", "sensor_name"):
            self.assertIn(part, msgs)
        self.assertIn("no networks", "\n".join(ids_site.problems({})))

    def test_nothing_in_the_env_file_is_run(self):
        env = ids_site.parse_env('SENSOR_NAME=$(touch /tmp/ids-should-not-exist)\nX=`id`')
        self.assertEqual(env["SENSOR_NAME"], "$(touch /tmp/ids-should-not-exist)")
        self.assertIn("sensor_name", "\n".join(ids_site.problems(ids_site.from_env(env))))


class Helpers(unittest.TestCase):
    def test_networks_and_roles(self):
        s = ids_site.Site({"networks": {"LAN": "192.168.1.0/24", "IoT": "192.168.60.0/24", "Guest": "192.168.50.0/24"},
                           "iot_networks": ["IoT"], "guest_networks": ["Guest"]})
        self.assertEqual(s.net_of("192.168.60.3"), "IoT")
        self.assertIsNone(s.net_of("198.51.100.1"))
        self.assertIsNone(s.net_of("not an ip"))
        self.assertTrue(s.is_iot("192.168.60.3") and s.is_guest("192.168.50.3"))
        self.assertEqual(s.trusted_networks(), ["LAN"])

    def test_for_root_moves_every_path(self):
        root = tempfile.mkdtemp()
        d = ids_site.for_root(root, {})
        for k, v in d["paths"].items():
            self.assertTrue(v.startswith(root), k)
        for v in (d["notify"]["topic_file"], d["unifi"]["env_file"], d["home_assistant"]["webhook_file"], d["backup"]["dir"]):
            self.assertTrue(v.startswith(root))

    def test_missing_file_gives_defaults(self):
        s = ids_site.load(os.path.join(tempfile.mkdtemp(), "none.json"))
        self.assertEqual(s.networks, {})
        self.assertEqual(s.path("analyze"), "/var/lib/ids-analyze")

    def test_command_line(self):
        root = tempfile.mkdtemp()
        env = os.path.join(root, "site.env")
        with open(env, "w") as f:
            f.write(open(EXAMPLE).read())
        tool = os.path.join(ROOT, "lib", "ids_site.py")
        out = subprocess.run([sys.executable, tool, "from-env", env], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        site_json = os.path.join(root, "site.json")
        with open(site_json, "w") as f:
            f.write(out.stdout)
        run = lambda *a: subprocess.run([sys.executable, tool, *a], capture_output=True, text=True,
                                        env=dict(os.environ, IDS_SITE=site_json))
        self.assertEqual(run("check").returncode, 0)
        self.assertEqual(run("get", "pcap.max_gb").stdout.strip(), "120")
        self.assertEqual(run("get", "notify.enabled").stdout.strip(), "false")
        self.assertEqual(run("get", "gateways").stdout.strip(), "192.168.1.1 192.168.60.1 192.168.50.1")
        with open(env, "a") as f:
            f.write('\nNETWORKS="broken"\n')
        self.assertEqual(subprocess.run([sys.executable, tool, "from-env", env], capture_output=True).returncode, 1)


if __name__ == "__main__":
    unittest.main()
