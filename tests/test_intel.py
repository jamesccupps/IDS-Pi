"""ids-intel-update: the Tailscale relay map, and abuse.ch's URLhaus and ThreatFox exports, parsed from made-up
data (no network)."""
import json, os, sys, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load, make_site  # noqa: E402

ROOT, SITE = make_site()
iu = load("bin/ids-intel-update.py", "iu_test")

MAP = {"Regions": {
    "1": {"RegionCode": "aaa", "RegionName": "Example City",
          "Nodes": [{"IPv4": "192.0.2.10", "IPv6": "2001:0db8:0000:0000:0000:0000:0000:0010"}]},
    "2": {"RegionCode": "bbb", "RegionName": "Other\tTown",
          "Nodes": [{"IPv4": f"198.51.100.{i}"} for i in range(1, 12)] + [{"IPv4": "10.0.0.1"}, {}]},
}}


class TailscaleRelayMap(unittest.TestCase):
    def setUp(self):
        self.addCleanup(lambda: os.path.exists(iu.TAILSCALE_RELAYS) and os.remove(iu.TAILSCALE_RELAYS))
        self.public = mock.patch.object(iu, "public_ip", side_effect=self.doc_public)
        self.public.start()
        self.addCleanup(self.public.stop)

    @staticmethod
    def doc_public(s):  # the map's addresses are documentation ranges, which aren't "global"
        import ipaddress
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            return None
        return None if ip.is_private and not str(ip).startswith(("192.0.2.", "198.51.100.", "2001:db8:")) else str(ip)

    def test_saved_with_regions_and_normal_addresses(self):
        with mock.patch.object(iu, "fetch", return_value=json.dumps(MAP)) as fetch:
            msg = iu.refresh_tailscale_relays()
        fetch.assert_called_once_with("https://login.tailscale.com/derpmap/default")
        self.assertEqual(msg, "Tailscale relays: 13 addresses")
        relays = json.load(open(iu.TAILSCALE_RELAYS))["relays"]
        self.assertEqual(relays["192.0.2.10"], "Example City")
        self.assertEqual(relays["2001:db8::10"], "Example City")  # written the way Zeek writes addresses
        self.assertEqual(relays["198.51.100.5"], "Other Town")
        self.assertNotIn("10.0.0.1", relays)

    def test_a_bad_download_keeps_the_last_copy(self):
        with mock.patch.object(iu, "fetch", return_value=json.dumps(MAP)):
            iu.refresh_tailscale_relays()
        for bad in ('{"Regions": {}}', "<html>sign in</html>"):
            with mock.patch.object(iu, "fetch", return_value=bad), self.assertRaises(ValueError):
                iu.refresh_tailscale_relays()
        self.assertEqual(len(json.load(open(iu.TAILSCALE_RELAYS))["relays"]), 13)

    def test_the_analyzer_reads_the_same_file(self):
        with mock.patch.dict(os.environ, {"IDS_SITE": os.path.join(SITE.path("etc"), "site.json")}):
            ida = load("bin/ids-analyze.py", "ida_intel_test")  # with this module's site, whatever ran before
        self.assertEqual(os.path.normcase(ida.RELAYS_FILE), os.path.normcase(iu.TAILSCALE_RELAYS))



URLHAUS_CSV = """# URLhaus recent export (made up)
"id","dateadded","url","url_status","last_online","threat","tags","urlhaus_link","reporter"
"1","2025-01-01 00:00:00","http://198.51.100.9:4444/i","online","2025-01-01","malware_download","elf","x","r"
"2","2025-01-01 00:00:00","https://bad-host.example/payload.exe","online","2025-01-01","malware_download","exe","x","r"
"3","2025-01-01 00:00:00","https://cdn.jsdelivr.net/gh/someone/thing/evil.js","online","2025-01-01","malware_download","js","x","r"
"4","2025-01-01 00:00:00","http://github.com/someone/evil/raw/main/a.exe","online","2025-01-01","malware_download","exe","x","r"
"5","2025-01-01 00:00:00","http://gone.example/old.exe","offline","2025-01-01","malware_download","exe","x","r"
"""
THREATFOX_JSON = json.dumps({
    "1": [{"ioc_value": "198.51.100.20:443", "ioc_type": "ip:port", "threat_type": "botnet_cc",
           "malware_printable": "ExampleRAT", "confidence_level": 100}],
    "2": [{"ioc_value": "c2.example", "ioc_type": "domain", "threat_type": "botnet_cc",
           "malware_printable": "ExampleStealer", "confidence_level": 75}],
    "3": [{"ioc_value": "maybe.example", "ioc_type": "domain", "threat_type": "botnet_cc",
           "malware_printable": "Unsure", "confidence_level": 25}],
    "4": [{"ioc_value": "a" * 64, "ioc_type": "sha256_hash", "threat_type": "payload",
           "malware_printable": "ExampleRAT", "confidence_level": 100}]})


class AbuseChExports(unittest.TestCase):
    """abuse.ch's v2 exports carry the Auth-Key in the address: the old download pages answer 410 Gone."""

    def setUp(self):
        self.public = mock.patch.object(iu, "public_ip", side_effect=TailscaleRelayMap.doc_public)
        self.public.start()
        self.addCleanup(self.public.stop)
        state = mock.patch.object(iu, "STATE", os.path.join(ROOT, "intel-state"))
        state.start()
        self.addCleanup(state.stop)
        os.makedirs(iu.STATE, exist_ok=True)

    def test_urlhaus_online_urls_and_hosts_but_never_a_shared_platform_whole(self):
        with mock.patch.object(iu, "abusech_export", return_value=URLHAUS_CSV):
            got = {(i, t) for i, t, *_ in iu.urlhaus()}
        self.assertIn(("198.51.100.9", "Intel::ADDR"), got)
        self.assertIn(("198.51.100.9:4444/i", "Intel::URL"), got)
        self.assertIn(("bad-host.example", "Intel::DOMAIN"), got)
        self.assertNotIn(("cdn.jsdelivr.net", "Intel::DOMAIN"), got)
        self.assertNotIn(("github.com", "Intel::DOMAIN"), got)
        self.assertIn(("github.com/someone/evil/raw/main/a.exe", "Intel::URL"), got, "the URL itself is still listed")
        self.assertFalse(any("gone.example" in i for i, _ in got), "offline URLs are left out")

    def test_threatfox_json_with_a_confidence_floor(self):
        with mock.patch.object(iu, "abusech_export", return_value=THREATFOX_JSON):
            got = {(i, t) for i, t, *_ in iu.threatfox()}
        self.assertIn(("198.51.100.20", "Intel::ADDR"), got)
        self.assertIn(("c2.example", "Intel::DOMAIN"), got)
        self.assertIn(("a" * 64, "Intel::FILE_HASH"), got)
        self.assertNotIn(("maybe.example", "Intel::DOMAIN"), got)

    def test_the_key_never_appears_in_an_error(self):
        import urllib.error
        key = "k" * 48
        with mock.patch.object(iu, "abusech_key", return_value=key), \
                mock.patch.object(iu.urllib.request, "urlopen",
                                  side_effect=urllib.error.HTTPError(f"https://x.example/{key}/recent.csv", 410, "Gone", {}, None)):
            with self.assertRaises(RuntimeError) as cm:
                iu.abusech_export("urlhaus-api", "recent.csv")
        self.assertNotIn(key, str(cm.exception))
        self.assertIsNone(cm.exception.__cause__)
        self.assertIn("410", str(cm.exception))

    def test_no_key_is_skipped_not_failed(self):
        with mock.patch.object(iu, "abusech_key", return_value=None):
            with self.assertRaises(iu.Skipped):
                iu.abusech_export("threatfox-api", "recent.json")


if __name__ == "__main__":
    unittest.main()
