"""ids-intel-update's Tailscale relay map: parsed from a made-up map (no network), saved for ids-analyze."""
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


if __name__ == "__main__":
    unittest.main()
