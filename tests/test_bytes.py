"""ids-analyze's byte counting for long connections (byte_shares) and the new-software check's fingerprint comparison
(tls_software). A connection's bytes count in the hours they were sent, not all at once when it ends; the same TLS
software asking for another protocol isn't new software."""
import json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import CAM, CAM_MAC, PC, PC_MAC, doc_public, load, make_site, write_log  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_bytes_test")
ida.is_public = doc_public  # the tests' internet addresses are documentation ranges
NOW = time.time()
ida.now = lambda: NOW
DAY = 86400
PEER, DROP, CLOUD = "198.51.100.10", "198.51.100.20", "198.51.100.40"


class Names:
    by_mac = {}

    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"

    def by_own_mac(self, mac, ip):
        return f"Test device [{mac}]"


def row(uid, start, dur, out, inb=1000, o=PC, mac=PC_MAC, resp=PEER, port=41641, proto="udp"):
    return {"ts": start, "uid": uid, "id.orig_h": o, "id.orig_p": 41641 if proto == "udp" else 50000, "id.resp_h": resp,
            "id.resp_p": port, "proto": proto, "duration": dur, "orig_bytes": out, "resp_bytes": inb,
            "conn_state": "SF", "history": "Dd" if proto == "udp" else "ShADadFf", "orig_l2_addr": mac}


_n = [0]


def hour(c, end, conns=(), long=(), ssl=()):
    """One archived hour, analysed; returns the findings it made."""
    _n[0] += 1
    d = os.path.join(ROOT, f"bytes-h{_n[0]}")
    os.makedirs(d)
    files = {"_end": end}
    for kind, rows in (("conn", conns), ("conn_long", long), ("ssl", ssl)):
        files[kind] = write_log(os.path.join(d, kind + ".log"), rows)
    before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    ida.analyze_hour(c, Names(), f"hour-{_n[0]}", files, None)
    c.commit()
    return c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]


def kinds(f):
    return [x[2] for x in f]


def fresh():
    c = ida.db()
    for t in ("findings", "devices", "dests", "hourly", "feat", "ja4seen", "longconn", "processed"):
        c.execute(f"DELETE FROM {t}")
    c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 30 * DAY),))  # past every learning period
    c.commit()
    ida._RELAYS = {}
    return c


class LongConnections(unittest.TestCase):
    def setUp(self):
        self.c = fresh()

    def tearDown(self):
        self.c.close()

    def test_a_restart_closing_a_connection_open_for_days(self):
        start = NOW - 4 * DAY
        f = hour(self.c, NOW - 3600, long=[row("L1", start, (NOW - 5400) - start, 800e6)])
        self.assertNotIn("upload", kinds(f))  # first seen 4 days in: only this hour's share, at its average rate
        self.assertEqual(self.c.execute("SELECT ob FROM longconn WHERE uid='L1'").fetchone()[0], 800e6)
        f = hour(self.c, NOW, conns=[row("L1", start, (NOW - 600) - start, 810e6)])
        self.assertNotIn("upload", kinds(f))  # 10 MB of its 810 belong to this hour
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM longconn").fetchone(), (0,))
        out = self.c.execute("SELECT bytes_out FROM hourly WHERE hour=? AND device=?", (f"hour-{_n[0]}", PC_MAC)).fetchone()
        self.assertAlmostEqual(out[0], 10e6, delta=1e6)

    def test_an_upload_over_a_connection_that_stays_open(self):
        start = NOW - 2 * 3600
        hour(self.c, NOW - 3600, long=[row("L2", start, 1500, 50e6, resp=DROP, port=443, proto="tcp")],
             ssl=[{"ts": start, "uid": "L2", "server_name": "files.dropzone-example.com", "id.orig_h": PC,
                   "id.resp_h": DROP, "id.resp_p": 443}])
        f = hour(self.c, NOW, long=[row("L2", start, 5100, 650e6, resp=DROP, port=443, proto="tcp")])
        up = [x for x in f if x[2] == "upload"]
        self.assertEqual(len(up), 1, f)  # reported in the hour it was sent, not when the connection ends
        self.assertIn("600 MB", up[0][3])
        self.assertIn("dropzone-example.com", up[0][3])  # the name from its handshake an hour earlier
        f = hour(self.c, NOW + 3600, conns=[row("L2", start, 5400, 660e6, resp=DROP, port=443, proto="tcp")])
        self.assertNotIn("upload", kinds(f))  # when it ends, only the last 10 MB

    def test_short_connections_count_whole(self):
        f = hour(self.c, NOW, conns=[row("S1", NOW - 1000, 300, 600e6, resp=DROP, port=443, proto="tcp")])
        self.assertIn("upload", kinds(f))
        f = hour(self.c, NOW + 3600, conns=[row("S2", NOW + 1000, 1800, 700e6, resp="198.51.100.21", port=443,
                                                proto="tcp")])
        self.assertTrue(any(x[2] == "upload" and "700 MB" in x[3] for x in f), f)  # nothing to prorate


class SameSoftware(unittest.TestCase):
    MINE = "t12d3907h1_412101f997bc_b8cb6a4c3c45"

    def test_the_key(self):
        same = {ida.tls_software(j) for j in (self.MINE, "t12d3907xa_412101f997bc_b8cb6a4c3c45",
                                              "t12i3806h1_412101f997bc_b8cb6a4c3c45")}
        self.assertEqual(same, {"t12_412101f997bc_b8cb6a4c3c45"})
        self.assertNotEqual(ida.tls_software("t13d3907h1_412101f997bc_b8cb6a4c3c45"), ida.tls_software(self.MINE))
        self.assertNotEqual(ida.tls_software("t12d3907h1_aaaaaaaaaaaa_b8cb6a4c3c45"), ida.tls_software(self.MINE))
        self.assertEqual(ida.tls_software("odd"), "odd")
        self.assertIsNone(ida.tls_software(None))

    def test_another_protocol_is_not_new_software_but_other_tls_is(self):
        c = fresh()
        c.execute("INSERT INTO ja4seen VALUES(?,?,?,?,?,?)", (CAM_MAC, self.MINE, NOW - 5 * DAY, NOW - 3600, 100,
                                                               "device.example-cloud.com"))
        c.commit()

        def tls_hour(uid, ja4, end):
            return hour(c, end, conns=[row(uid, end - 300, 5, 3000, o=CAM, mac=CAM_MAC, resp=CLOUD, port=8883,
                                           proto="tcp")],
                        ssl=[{"ts": end - 300, "uid": uid, "server_name": "iot.example-cloud.com", "id.orig_h": CAM,
                              "id.resp_h": CLOUD, "id.resp_p": 8883, "ja4": ja4}])

        self.assertNotIn("new_software", kinds(tls_hour("J1", "t12d3907xa_412101f997bc_b8cb6a4c3c45", NOW)))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM ja4seen WHERE device=?", (CAM_MAC,)).fetchone(), (2,))
        f = tls_hour("J2", "t13d1516h2_8daaf6152771_02713d6af862", NOW + 3600)
        self.assertEqual([(x[1], x[2]) for x in f if x[2] == "new_software"], [("medium", "new_software")])
        c.close()


if __name__ == "__main__":
    unittest.main()
