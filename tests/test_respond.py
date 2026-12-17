"""One-click blocking through UniFi: ids-respond's request checks, the rules it makes and removes (against a fake
UniFi API in memory), and the console filing a request. Nothing is sent anywhere."""
import json, os, sys, time, unittest
import unittest.mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load, make_site  # noqa: E402

PROTECTED_MAC = "02:00:00:00:00:42"
ROOT, SITE = make_site({"unifi": {"enabled": True}, "respond": {"enabled": True, "protect": [PROTECTED_MAC, "8.8.8.8"]}})
R = load("bin/ids-respond.py", "ids_respond_test")
app = load("console/app.py", "app_respond_test")
os.environ["IDS_RESPOND_LOCK"] = os.path.join(ROOT, "respond.lock")

GW_MAC, PC_MAC, AP_MAC = "02:00:00:00:01:01", "02:00:00:00:01:20", "02:00:00:00:01:a1"
with open(R.NAMES, "w") as f:
    json.dump({PC_MAC: {"name": "Test PC", "ip": "192.168.1.20"},
               AP_MAC: {"name": "Test AP", "ip": "192.168.1.5", "unifi_device": True},
               GW_MAC: {"name": "gateway", "ip": "192.168.1.1"}}, f)


class FakeUniFi:
    def __init__(self):
        self.policies, self.n, self.refuse_after, self.drop_on_read = {}, 0, None, False
        self.zones = [{"_id": "zl", "name": "LAN", "zone_key": None, "network_ids": ["nl"]},
                      {"_id": "zi", "name": "IoT", "zone_key": None, "network_ids": ["ni"]},
                      {"_id": "ze", "name": "External", "zone_key": "external", "network_ids": ["w1"]},
                      {"_id": "zg", "name": "Gateway", "zone_key": "gateway", "network_ids": []}]
        self.nets = {"data": [{"_id": "nl", "ip_subnet": "192.168.1.1/24"}, {"_id": "ni", "ip_subnet": "192.168.60.1/24"}]}

    def __call__(self, method, path, body=None):
        if method == "GET" and path.endswith("/firewall/zone"):
            return 200, self.zones
        if method == "GET" and path.endswith("/rest/networkconf"):
            return 200, self.nets
        if method == "GET" and path.endswith("/firewall-policies"):
            return 200, [] if self.drop_on_read else list(self.policies.values())
        if method == "POST" and path.endswith("/firewall-policies"):
            if self.refuse_after is not None and len(self.policies) >= self.refuse_after:
                return 400, {"message": "test refusal"}
            self.n += 1
            pid = f"p{self.n}"
            self.policies[pid] = dict(body, _id=pid)
            return 201, self.policies[pid]
        if method == "DELETE" and "/firewall-policies/" in path:
            return (200, None) if self.policies.pop(path.rsplit("/", 1)[1], None) else (404, None)
        return 404, None


def file_request(**req):
    os.makedirs(R.REQ_DIR, exist_ok=True)
    rid = req.setdefault("id", f"r{time.time_ns()}")
    with open(os.path.join(R.REQ_DIR, rid + ".json"), "w") as f:
        json.dump(req, f)
    return rid


class Requests(unittest.TestCase):
    def refused(self, req, why):
        with self.assertRaises(R.Refused) as cm:
            R.check_request(req, {"blocks": []})
        self.assertIn(why, str(cm.exception))

    def test_what_is_refused(self):
        self.refused({"action": "format_disk", "target": PC_MAC, "hours": 1}, "unknown action")
        self.refused({"action": "block_device", "target": "nope", "hours": 1}, "MAC")
        self.refused({"action": "block_device", "target": ":".join(["01", "00", "5e", "00", "00", "fb"]), "hours": 1}, "MAC")
        self.refused({"action": "block_device", "target": AP_MAC, "hours": 1}, "protected")
        self.refused({"action": "block_device", "target": GW_MAC, "hours": 1}, "protected")
        self.refused({"action": "block_device", "target": PROTECTED_MAC, "hours": 1}, "protected")
        self.refused({"action": "block_device", "target": PC_MAC, "hours": 5}, "pick")
        self.refused({"action": "block_address", "target": "192.168.1.20", "hours": 1}, "internet")
        self.refused({"action": "block_address", "target": "100.100.100.100", "hours": 1}, "internet")
        self.refused({"action": "block_address", "target": "203.0.113.9", "hours": 1}, "internet")
        self.refused({"action": "block_address", "target": "8.8.8.8", "hours": 1}, "protected")
        self.refused({"id": "../x", "action": "block_device", "target": PC_MAC, "hours": 1}, "id")

    def test_a_good_request_is_trimmed(self):
        b = R.check_request({"action": "block_address", "target": "45.1.2.3", "hours": 24, "reason": "x" * 999}, {"blocks": []})
        self.assertEqual((b["target"], b["hours"], len(b["reason"])), ("45.1.2.3", 24, 240))

    def test_off_refuses_new_blocks_but_not_unblock(self):
        st = {"blocks": [{"id": "b1", "state": "active"}]}
        with unittest.mock.patch.object(R, "ENABLED", False):
            with self.assertRaises(R.Refused) as cm:
                R.check_request({"action": "block_address", "target": "45.1.2.3", "hours": 1}, st)
            self.assertIn("UNIFI_BLOCKING", str(cm.exception))
            self.assertEqual(R.check_request({"action": "unblock", "target": "b1"}, st)["target"], "b1")


class Rules(unittest.TestCase):
    def setUp(self):
        self.api = FakeUniFi()
        self.patch = unittest.mock.patch.object(R, "unifi", self.api)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        if os.path.exists(R.STATE):
            os.remove(R.STATE)

    def test_device_block_expiry_and_address_unblock(self):
        now = time.time()
        file_request(action="block_device", target=PC_MAC, hours=1, by="tester", reason="Remote-control program in use")
        R.run(now)
        b = R.load_state()["blocks"][-1]
        pol = [self.api.policies[p] for p in b["policy_ids"]]
        self.assertEqual(len(pol), 1, "its own network's zone only")
        self.assertEqual((pol[0]["source"]["zone_id"], pol[0]["source"]["client_macs"], pol[0]["destination"]["zone_id"]),
                         ("zl", [PC_MAC], "ze"))
        self.assertTrue(pol[0]["name"].startswith("IDS block: Test PC"))
        self.assertEqual((b["state"], b["by"], b["expires"]), ("active", "tester", now + 3600))
        self.assertEqual(os.listdir(R.REQ_DIR), [])
        file_request(action="block_address", target="45.1.2.3", hours=0)
        R.run(now)
        a = R.load_state()["blocks"][-1]
        self.assertEqual(len(a["policy_ids"]), 2, "one rule per home zone")
        self.assertIsNone(a["expires"])
        R.run(now + 3601)
        st = R.load_state()
        dev = next(x for x in st["blocks"] if x.get("target") == PC_MAC)
        self.assertEqual((dev["state"], dev["how"]), ("removed", "expired"))
        file_request(action="unblock", target=a["id"])
        R.run(now + 3700)
        self.assertEqual(next(x for x in R.load_state()["blocks"] if x["id"] == a["id"])["how"], "unblocked")
        self.assertEqual(self.api.policies, {})

    def test_refusal_halfway_and_failed_read_back_leave_nothing(self):
        self.api.refuse_after = 1
        file_request(action="block_address", target="45.1.2.4", hours=1)
        R.run()
        b = R.load_state()["blocks"][-1]
        self.assertEqual((b["state"], self.api.policies), ("failed", {}))
        self.assertIn("test refusal", b["error"])
        self.api.refuse_after, self.api.drop_on_read = None, True
        file_request(action="block_address", target="45.1.2.5", hours=1)
        R.run()
        self.assertEqual((R.load_state()["blocks"][-1]["state"], self.api.policies), ("failed", {}))

    def test_junk_request_is_removed(self):
        os.makedirs(R.REQ_DIR, exist_ok=True)
        with open(os.path.join(R.REQ_DIR, "bad.json"), "w") as f:
            f.write("{not json")
        R.run()
        self.assertEqual(os.listdir(R.REQ_DIR), [])
        self.assertEqual(R.load_state()["blocks"][-1]["state"], "failed")


class Console(unittest.TestCase):
    def test_the_console_files_what_the_helper_accepts(self):
        self.assertTrue(app.features()["blocking"])
        out = app.file_block_request({"action": "block_device", "target": PC_MAC.upper(), "hours": 24, "reason": "t"}, "me")
        path = os.path.join(app.RESPOND_REQ, out["id"] + ".json")
        with open(path) as f:
            req = json.load(f)
        self.assertEqual((req["target"], req["by"], req["hours"]), (PC_MAC, "me", 24))
        self.assertEqual(os.path.dirname(path), R.REQ_DIR, "the same folder the helper reads")
        os.remove(path)
        for bad in ({"action": "block_device", "target": "x", "hours": 1}, {"action": "block_address", "target": "no", "hours": 1},
                    {"action": "block_device", "target": PC_MAC, "hours": 3}, {"action": "rm", "target": PC_MAC, "hours": 1}):
            with self.assertRaises(ValueError):
                app.file_block_request(bad, "me")

    def test_off_means_no_menu_and_no_requests(self):
        with unittest.mock.patch.object(app, "blocking_on", return_value=False):
            self.assertFalse(app.features()["blocking"])
            with self.assertRaises(ValueError):
                app.file_block_request({"action": "block_address", "target": "45.1.2.3", "hours": 1}, "me")
            self.assertFalse(app.q_blocks(None, {})["available"])


if __name__ == "__main__":
    unittest.main()
