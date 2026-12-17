"""Known exploited vulnerabilities: version order, NVD's ranges, the intel update's parsing of NVD, and the finding for
a device whose server banner or UPnP announcement falls in a range. A made-up catalog; no network."""
import json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load, make_site  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_vulns_test")
iu = load("bin/ids-intel-update.py", "iu_vulns_test")
NOW = time.time()
ida.now = lambda: NOW
NVD = [{"cve": {"id": "CVE-2021-41773", "configurations": [{"nodes": [{"cpeMatch": [
          {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
          {"vulnerable": False, "criteria": "cpe:2.3:o:somebody:thing:*:*:*:*:*:*:*:*"}]}]}]}},
       {"cve": {"id": "CVE-2099-0001", "configurations": [{"nodes": [{"cpeMatch": [
          {"vulnerable": True, "criteria": "cpe:2.3:a:miniupnp_project:miniupnpd:*:*:*:*:*:*:*:*",
           "versionEndExcluding": "2.2"}]}]}]}}]


class Names:
    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"


class Vulns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(ida.VULN_DIR, exist_ok=True)
        with open(os.path.join(ida.VULN_DIR, "kev.json"), "w") as f:
            json.dump({"catalogVersion": "test", "vulnerabilities": [
                {"cveID": "CVE-2021-41773", "vulnerabilityName": "Apache HTTP Server Path Traversal",
                 "dateAdded": "2021-11-03", "knownRansomwareCampaignUse": "Known", "requiredAction": "Apply updates"},
                {"cveID": "CVE-2099-0001", "vulnerabilityName": "MiniUPnPd test flaw", "dateAdded": "2024-01-01",
                 "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Apply updates"}]}, f)
        with open(os.path.join(ida.VULN_DIR, "nvd_kev_rules.json"), "w") as f:
            json.dump({"fetched": NOW, "cves": 2, "rules": iu.cpe_rules(NVD)}, f)
        ida._VULN = None

    def test_version_order_and_ranges(self):
        vk = ida.version_key
        self.assertTrue(vk("1.0.2") < vk("1.0.2k") < vk("1.0.10") and vk("2.4.9") < vk("2.4.49"))
        self.assertTrue(ida.affects(("C", "2.4.49", "", "", "", ""), "2.4.49"))
        self.assertFalse(ida.affects(("C", "2.4.49", "", "", "", ""), "2.4.50"))
        self.assertTrue(ida.affects(("C", "*", "2.0", "", "", "2.1.5"), "2.1.4"))
        self.assertFalse(ida.affects(("C", "*", "2.0", "", "", "2.1.5"), "2.1.5"))

    def test_nvd_parsing(self):
        self.assertEqual(iu.cpe_rules(NVD), {"apache:http_server": [("CVE-2021-41773", "2.4.49", "", "", "", "")],
                                             "miniupnp_project:miniupnpd": [("CVE-2099-0001", "*", "", "", "", "2.2")]})

    def test_matches(self):
        self.assertEqual([m["cve"] for m in ida.vuln_matches("Apache/2.4.49 (Unix)")], ["CVE-2021-41773"])
        self.assertEqual(ida.vuln_matches("Apache/2.4.50 (Unix)"), [])
        self.assertTrue(ida.vuln_matches("Apache/2.4.49 (Debian)")[0]["distro"])

    def test_findings_for_home_devices_only(self):
        c = ida.db()
        c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", ("02:00:00:00:28:50", "192.168.60.50", "IoT", "cam", NOW - 9e5, NOW))
        sw = [{"host": "192.168.60.50", "host_p": 80, "software_type": "HTTP::SERVER", "unparsed_version": "Apache/2.4.49 (Unix)"},
              {"host": "198.51.100.34", "host_p": 80, "software_type": "HTTP::SERVER", "unparsed_version": "Apache/2.4.49 (Unix)"},
              {"host": "192.168.1.20", "host_p": 0, "software_type": "HTTP::BROWSER", "unparsed_version": "Apache/2.4.49"}]
        lan = [{"kind": "ssdp", "mac": "02:00:00:00:28:51", "ip": "192.168.60.51", "detail": "Linux/4.9 UPnP/1.1 MiniUPnPd/2.1"},
               {"kind": "ssdp", "mac": "02:00:00:00:28:52", "ip": "192.168.60.52", "detail": "SomeBridge/1.0 UPnP/1.0"}]
        before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        ida.vuln_devices(c, Names(), sw, lan)
        f = {k: (s, d) for k, s, d in c.execute("SELECT key, severity, detail FROM findings ORDER BY rowid").fetchall()[before:]}
        self.assertEqual(f["vuln|02:00:00:00:28:50|Apache HTTP Server|2.4.49"][0], "high")
        self.assertIn("http server on port 80", f["vuln|02:00:00:00:28:50|Apache HTTP Server|2.4.49"][1])
        self.assertEqual(f["vuln|02:00:00:00:28:51|MiniUPnPd|2.1"][0], "medium")
        self.assertEqual(len(f), 2, "internet servers, clients and unknown software: nothing")
        ida.vuln_devices(c, Names(), sw, lan)
        self.assertEqual(c.execute("SELECT COUNT(*) FROM findings").fetchone()[0] - before, 2, "not again the next hour")

    def test_a_stale_catalog_is_not_used(self):
        old = NOW - 20 * 86400
        path = os.path.join(ida.VULN_DIR, "kev.json")
        os.utime(path, (old, old))
        ida._VULN = None
        try:
            self.assertEqual(ida.vuln_matches("Apache/2.4.49"), [])
        finally:
            os.utime(path, (NOW, NOW))
            ida._VULN = None


if __name__ == "__main__":
    unittest.main()
