"""ids-evidence: which detections get saved and with which time window, which recording a window comes from,
how a file is cut (the flagged connection whole, the rest trimmed), and retention (90 days, size cap, pins)."""
import io, ipaddress, json, os, sqlite3, struct, sys, time, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import OUTSIDE, PC, PC_MAC, TV, load, make_site  # noqa: E402

ROOT, SITE = make_site()
ev = load("bin/ids-evidence.py", "ev_test")
ida = load("bin/ids-analyze.py", "ida_ev_test")
app = load("console/app.py", "app_ev_test")


def console_db():
    c = sqlite3.connect(ev.CONSOLE_DB)
    c.executescript(app.SCHEMA)
    return c


def fresh_dbs():
    c = console_db()
    for t in ("alerts", "intel", "notices", "conn", "muted", "normal_rules", "evidence_pins"):
        c.execute(f"DELETE FROM {t}")
    c.commit()
    a = ida.db()
    a.execute("DELETE FROM findings")
    a.execute("DELETE FROM devices")
    a.commit()
    return c, a


def alert(c, ts, src, dst, sp=51000, dp=443, sid=9000001, rank=1):
    c.execute("INSERT INTO alerts(ts, flow_id, sig_id, signature, category, severity, src_ip, src_port, dest_ip, "
              "dest_port, proto, rank) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
              (ts, int(ts * 1000) % 10**9, sid, "ET TEST Example signature", "test", 1, src, sp, dst, dp, "TCP", rank))


def finding(a, key, kind, device, detail, last, sev="medium"):
    a.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)", (key, last, last, 1, sev, kind, device, detail))


class Detections(unittest.TestCase):
    def setUp(self):
        self.c, self.a = fresh_dbs()
        self.addCleanup(self.c.close)
        self.addCleanup(self.a.close)
        self.t = time.time() - 3600

    def items(self):
        self.c.commit()
        self.a.commit()
        return ev.detections(self.t - 7200, self.t + 7200)

    def test_live_alert_window_is_five_minutes_either_side(self):
        alert(self.c, self.t, PC, OUTSIDE)
        alert(self.c, self.t + 5, OUTSIDE, PC, sp=443, dp=51000, sid=9000002, rank=2)  # inbound: still the home device
        alert(self.c, self.t, PC, OUTSIDE, sid=9000003, rank=3)                       # low: not saved
        alert(self.c, self.t, "192.168.1.250", OUTSIDE, sid=9000004)                   # the sensor itself: not saved
        its = self.items()
        self.assertEqual([i["key"] for i in its], ["alert|9000001", "alert|9000002"])
        a = its[0]
        self.assertEqual((a["dev"], a["peer"], a["t0"], a["t1"]), (PC, OUTSIDE, self.t - 300, self.t + 300))
        self.assertEqual(a["ports"], [51000, 443])
        self.assertEqual((its[1]["dev"], its[1]["peer"]), (PC, OUTSIDE))

    def test_muted_and_normal_rules_are_skipped(self):
        alert(self.c, self.t, PC, OUTSIDE, sid=9000001)
        alert(self.c, self.t, PC, OUTSIDE, sid=9000002)
        self.c.execute("INSERT INTO muted VALUES(9000001, 0, 'x')")
        self.c.execute("INSERT INTO normal_rules(pattern, created) VALUES('alert|9000002', 0)")
        self.assertEqual(self.items(), [])

    def test_hourly_finding_is_centred_on_the_last_contact(self):
        last_contact = self.t - 5 * 3600
        self.c.execute("INSERT INTO conn(uid, ts, orig_h, orig_p, resp_h, resp_p, proto, duration) VALUES(?,?,?,?,?,?,?,?)",
                       ("C1", last_contact - 60, PC, 50000, "203.0.113.9", 443, "tcp", 60))
        finding(self.a, f"beacon|{PC_MAC}|203.0.113.9", "beacon_ip", PC_MAC, "checks in with bare IP 203.0.113.9", self.t)
        self.a.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (PC_MAC, PC, "LAN", "", 0, 0))
        it = self.items()[0]
        self.assertEqual((it["dev"], it["peer"]), (PC, "203.0.113.9"))
        self.assertAlmostEqual(it["t0"], last_contact - 300, places=3)
        self.assertAlmostEqual(it["t1"], last_contact + 300, places=3)

    def test_finding_without_a_contact_takes_the_hour_before(self):
        self.a.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (PC_MAC, PC, "LAN", "", 0, 0))
        finding(self.a, f"anomaly|{PC_MAC}|h1", "anomaly", PC_MAC, "uploaded 800 MB", self.t)
        it = self.items()[0]
        self.assertEqual((it["t0"], it["t1"]), (self.t - ev.FINDING_BEFORE, self.t))
        self.assertIsNone(it["peer"])

    def test_inbound_key_gives_both_addresses(self):
        finding(self.a, f"inbound|{PC}|{OUTSIDE}", "inbound", PC,
                f"Connection from the internet answered: {OUTSIDE} -> pc ({PC}), port 22 (1x)", self.t, "high")
        it = self.items()[0]
        self.assertEqual((it["dev"], it["peer"]), (PC, OUTSIDE))

    def test_decoy_window_and_peer(self):
        finding(self.a, "decoy|192.168.1.21", "decoy", "192.168.1.21", "connected to the decoy", self.t, "high")
        it = self.items()[0]
        self.assertEqual((it["dev"], it["peer"]), ("192.168.1.21", "192.168.1.250"))
        self.assertEqual((it["t0"], it["t1"]), (self.t - 900, self.t + 120))

    def test_past_contact_uses_its_own_time(self):
        lt = time.localtime(self.t - 3 * 86400)
        first = f"{time.strftime('%b', lt)} {lt.tm_mday} {int(time.strftime('%I', lt))}:{time.strftime('%M %p', lt)}"
        finding(self.a, f"retro|{PC_MAC}|203.0.113.50", "retro_intel", PC_MAC,
                f"pc contacted 203.0.113.50 3x (first {first}) and it is now listed: Example list", self.t, "high")
        self.a.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (PC_MAC, PC, "LAN", "", 0, 0))
        it = self.items()[0]
        want = time.mktime(time.strptime(time.strftime("%Y %b %d %I:%M %p", lt), "%Y %b %d %I:%M %p"))
        self.assertEqual(it["t0"], want - 300)
        self.assertEqual(it["peer"], "203.0.113.50")

    def test_blocked_device_retrying_is_skipped_but_port_scans_are_not(self):
        with open(ev.BLOCK_RULES, "w") as f:
            json.dump({"ts": time.time(), "rules": [{"name": "TV: no internet"}]}, f)
        with open(ev.BLOCKED_STATE, "w") as f:
            json.dump({"x": {"ip": TV, "rule": "TV: no internet", "ts": time.time() - 3600}}, f)
        self.addCleanup(os.remove, ev.BLOCK_RULES)
        self.addCleanup(os.remove, ev.BLOCKED_STATE)
        for note in ("Scan::Address_Scan", "Scan::Port_Scan"):
            self.c.execute("INSERT INTO notices VALUES(?,?,?,?,?,?,?)", (self.t, note, "scan", TV, None, 443, None))
        self.assertEqual([i["key"] for i in self.items()], [f"notice|Scan::Port_Scan|{TV}"])


class Recordings(unittest.TestCase):
    def setUp(self):
        for d in (ev.PCAP_RING, ev.PCAP_STARTS):
            for f in os.listdir(d):
                os.remove(os.path.join(d, f))
        self.t0 = int(time.time() // 600 * 600) - 6 * 3600
        for i in range(3):  # three 10-minute ring files
            name = time.strftime("mirror-%Y%m%d-%H%M%S.pcap", time.localtime(self.t0 + i * 600))
            open(os.path.join(ev.PCAP_RING, name), "wb").close()

    def test_window_inside_the_ring(self):
        kind, files, note = ev.sources_for(self.t0 + 100, self.t0 + 700)
        self.assertEqual(kind, "ring")
        self.assertEqual([os.path.basename(f) for f in files],
                         [time.strftime("mirror-%Y%m%d-%H%M%S.pcap", time.localtime(self.t0 + i * 600)) for i in (0, 1)])
        self.assertEqual(note, "")

    def test_waits_while_the_last_file_is_open(self):
        kind, files, _ = ev.sources_for(self.t0 + 1300, self.t0 + 1500)
        self.assertEqual((kind, files), ("wait", []))

    def test_partly_rolled_out_is_noted(self):
        kind, files, note = ev.sources_for(self.t0 - 300, self.t0 + 300)
        self.assertEqual(kind, "ring")
        self.assertIn("rolled out", note)

    def test_connection_starts_then_gone(self):
        old = self.t0 - 86400
        p = os.path.join(ev.PCAP_STARTS, f"log.pcap.{int(old - 3600)}")
        open(p, "wb").close()
        os.utime(p, (old + 3600, old + 3600))
        kind, files, note = ev.sources_for(old - 300, old + 300)
        self.assertEqual((kind, [os.path.basename(f) for f in files]), ("starts", [os.path.basename(p)]))
        self.assertIn("connection-start store", note)
        self.assertEqual(ev.sources_for(old - 10 * 86400, old - 9 * 86400)[0], "gone")


def pcap(packets):
    """A classic pcap (Ethernet, microseconds) from (ts, src, dst, sport, dport, payload length)."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    for ts, src, dst, sp, dp, n in packets:
        tcp = struct.pack(">HHIIBBHHH", sp, dp, 1, 1, 5 << 4, 0x18, 64240, 0, 0) + b"x" * n
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0,
                         ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed) + tcp
        eth = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00" + ip
        out.append(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(eth), len(eth)) + eth)
    return b"".join(out)


class FakeTcpdump:
    """Stands in for `tcpdump -r file -w - <filter>`: hands back the file as it is (the tests write only the
    device's packets, which is what the filter would leave)."""

    def __init__(self, args, **kw):
        self.stdout = io.BytesIO(open(args[2], "rb").read())

    def wait(self, timeout=None):
        return 0

    def kill(self):
        pass


class Cutting(unittest.TestCase):
    def test_flagged_whole_context_trimmed_window_kept(self):
        t = time.time() - 7200
        pk = [(t - 1000, PC, OUTSIDE, 50000, 443, 1000)]                               # before the window: left out
        pk += [(t + i, PC, OUTSIDE, 50000, 443, 1000) for i in range(5)]               # the flagged connection
        pk += [(t + 10 + i * 0.1, PC, "192.0.2.9", 50001, 80, 1000) for i in range(150)]  # another connection
        pk += [(t + 1000, PC, OUTSIDE, 50000, 443, 1000)]                              # after it: left out
        src = os.path.join(ROOT, "ring-test.pcap")
        with open(src, "wb") as f:
            f.write(pcap(pk))
        out = os.path.join(ROOT, "cut.pcap")
        it = {"dev": PC, "peer": OUTSIDE, "ports": [443], "t0": t - 300, "t1": t + 300}
        with mock.patch.object(ev.subprocess, "Popen", FakeTcpdump):
            st = ev.build(it, [src], out)
        self.assertEqual((st["flagged"], st["context"], st["flows"]), (5, ev.CTX_PKTS, 1))
        self.assertEqual(st["flagged_bytes"], 5 * (14 + 20 + 20 + 1000))
        self.assertEqual(st["context_bytes"], ev.CTX_PKTS * ev.CTX_SNAP)
        data = open(out, "rb").read()
        self.assertEqual(struct.unpack("<I", data[16:20])[0], 262144)  # snap length in the header
        self.assertEqual(len(data), 24 + 5 * (16 + 1054) + ev.CTX_PKTS * (16 + ev.CTX_SNAP))


class Retention(unittest.TestCase):
    def setUp(self):
        for f in os.listdir(ev.EVIDENCE_DIR):
            os.remove(os.path.join(ev.EVIDENCE_DIR, f))
        self.c = console_db()
        self.c.execute("DELETE FROM evidence_pins")
        self.c.commit()
        self.addCleanup(self.c.close)

    def make(self, n, days_ago, size=1000):
        t = time.time() - days_ago * 86400
        iid = time.strftime("%Y%m%d-%H%M%S", time.localtime(t)) + f"-test-{n:06x}"
        with open(os.path.join(ev.EVIDENCE_DIR, iid + ".pcap"), "wb") as f:
            f.write(b"\0" * size)
        with open(os.path.join(ev.EVIDENCE_DIR, iid + ".json"), "w") as f:
            json.dump({"id": iid, "created": t}, f)
        return iid

    def left(self):
        return sorted(f[:-5] for f in os.listdir(ev.EVIDENCE_DIR) if f.endswith(".json"))

    def test_old_ones_go_unless_pinned(self):
        old, pinned, new = self.make(1, 100), self.make(2, 120), self.make(3, 1)
        self.c.execute("INSERT INTO evidence_pins VALUES(?, 0, 'test')", (pinned,))
        self.c.commit()
        r = ev.prune()
        self.assertEqual(r["deleted"], 1)
        self.assertEqual(self.left(), sorted([pinned, new]))

    def test_size_cap_removes_oldest_unpinned_first(self):
        ids = [self.make(i, 10 - i) for i in range(5)]  # 5 x 1000 bytes, oldest first
        self.c.execute("INSERT INTO evidence_pins VALUES(?, 0, 'test')", (ids[0],))
        self.c.commit()
        with mock.patch.object(ev, "MAX_BYTES", 3000):
            r = ev.prune()
        self.assertEqual(self.left(), sorted([ids[0], ids[3], ids[4]]))
        self.assertEqual(r["total"], 3000)

    def test_unreadable_console_database_deletes_nothing(self):
        self.make(1, 200)
        with mock.patch.object(ev, "CONSOLE_DB", os.path.join(ROOT, "no-such.db")):
            r = ev.prune()
        self.assertEqual(r["deleted"], 0)
        self.assertIn("nothing deleted", r["note"])
        self.assertEqual(len(self.left()), 1)

    def test_limits_come_from_site_json(self):
        self.assertEqual((ev.KEEP_DAYS, ev.MAX_BYTES), (90, 20e9))
        self.assertTrue(ev.EVIDENCE_DIR.startswith(ROOT))


if __name__ == "__main__":
    unittest.main()
