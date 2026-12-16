"""ids-watchdog and the SSD: what in an NVMe drive's own health log becomes a sensor problem, and that a sensor
without such a drive (an SD card, a USB drive) or a run on another system is simply skipped."""
import os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load, make_site  # noqa: E402

ROOT, SITE = make_site()
wd = load("bin/ids-watchdog.py", "wd_test")

HEALTHY = {"warning": 0, "temp": 40, "spare": 100, "spare_min": 10, "used": 3, "written_gb": 900, "media_errors": 0}


class SsdHealth(unittest.TestCase):
    def setUp(self):
        self.now = time.time()

    def check(self, prev=None, **changed):
        return wd.ssd_checks(dict(HEALTHY, **changed), prev or {}, self.now)

    def test_no_drive_is_no_problem(self):
        self.assertEqual(wd.nvme_health(os.path.join(ROOT, "no-such-nvme")), {})
        self.assertEqual(wd.nvme_health(os.devnull), {})  # a device that isn't an NVMe controller

    def test_healthy_is_quiet_and_remembered(self):
        res, mem = self.check()
        self.assertEqual(res, {"ssd": None, "ssd-errors": None})
        self.assertEqual((mem["ssd"]["used"], mem["ssd"]["ts"], mem["ssd_err_at"]), (3, self.now, 0))

    def test_wear(self):
        self.assertIsNone(self.check(used=89)[0]["ssd"])
        sev, msg = self.check(used=92)[0]["ssd"]
        self.assertEqual(sev, "medium")
        self.assertIn("92%", msg)
        self.assertEqual(self.check(used=104)[0]["ssd"][0], "high")

    def test_the_drives_own_warnings(self):
        sev, msg = self.check(spare=9)[0]["ssd"]
        self.assertEqual(sev, "high")
        self.assertIn("9%", msg)
        for bit, word in ((0x01, "spare"), (0x04, "reliable"), (0x08, "read-only"), (0x10, "power-loss")):
            sev, msg = self.check(warning=bit)[0]["ssd"]
            self.assertEqual(sev, "high", bit)
            self.assertIn(word, msg)
        sev, msg = self.check(warning=0x02)[0]["ssd"]  # too hot is a warning, not a failing drive
        self.assertEqual(sev, "medium")
        self.assertIn("40", msg)

    def test_data_errors_are_said_once_and_clear_after_a_day(self):
        res, mem = self.check(media_errors=5)  # the first reading has nothing to compare with
        self.assertIsNone(res["ssd-errors"])
        res, mem = self.check({"ssd": {"media_errors": 0}}, media_errors=2)
        self.assertEqual(res["ssd-errors"][0], "medium")
        self.assertEqual(mem["ssd_err_at"], self.now)
        res, mem = self.check({"ssd": {"media_errors": 2}, "ssd_err_at": self.now - 3600}, media_errors=2)
        self.assertIsNotNone(res["ssd-errors"])            # an hour later, no new ones: still shown
        self.assertEqual(mem["ssd_err_at"], self.now - 3600)
        res, mem = self.check({"ssd": {"media_errors": 2}, "ssd_err_at": self.now - 90000}, media_errors=2)
        self.assertIsNone(res["ssd-errors"])               # a day later: cleared

    def test_back_to_normal_texts(self):
        self.assertIn("SSD", wd.ok_text("ssd"))
        self.assertIn("SSD", wd.ok_text("ssd-errors"))


if __name__ == "__main__":
    unittest.main()
