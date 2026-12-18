"""The Wi-Fi record and the connection-health report: ids-unifi-sync's samples and Wi-Fi events (a fake UniFi API in
memory), and the console's report on a night when a TV's video kept stopping: short downloads cut off while the
servers resend, on a link where the access point resends 40% of what it sends. Also a game console that closes its
own downloads (not a problem), a phone with clean and lossy downloads, an idle device and a weak one.
"""
import contextlib, io, json, os, sqlite3, sys, time, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import ROOT as REPO, load, make_site  # noqa: E402

ROOT, SITE = make_site()
S = load("bin/ids-unifi-sync.py", "uws_health_test")
A = load("console/app.py", "app_health_test")

TV, PHONE, CONSOLE = "02:00:00:00:60:54", "02:00:00:00:01:80", "02:00:00:00:01:17"
IDLE, WEAK = "02:00:00:00:01:99", "02:00:00:00:01:98"
TV_IP, CONSOLE_IP = "192.168.60.54", "192.168.1.17"
AP_FAR, AP_NEAR = "02:00:00:00:00:a7", "02:00:00:00:00:a6"
T0 = 1797000000.0 // 300 * 300  # a 5-minute boundary


class FakeUniFi:
    """Answers the two reads a Wi-Fi sample makes."""

    def __init__(self):
        self.sta = []

    def __call__(self, base, key, path, body=None):
        if path.endswith("/stat/device"):
            return {"data": [
                {"mac": AP_FAR, "name": "Far AP", "type": "uap", "radio_table_stats": [
                    {"radio": "na", "channel": 149, "cu_total": 14, "cu_self_rx": 1, "cu_self_tx": 12, "num_sta": 4,
                     "tx_retries_pct": 25.7}]},
                {"mac": AP_NEAR, "name": "Near AP", "type": "uap", "radio_table_stats": [
                    {"radio": "na", "channel": 36, "cu_total": 4, "cu_self_rx": 1, "cu_self_tx": 1, "num_sta": 3}]},
                {"mac": "02:00:00:00:00:01", "name": "Router", "type": "udm"}]}
        if path.endswith("/stat/sta"):
            return {"data": self.sta}
        raise AssertionError(path)


FAKE = FakeUniFi()
S.call = FAKE


def sta(mac, ap, retries, attempts, txb, signal=-68, assoc=T0 - 86400, wired=False):
    return {"mac": mac, "ip": TV_IP, "ap_mac": ap, "radio": "na", "channel": 149, "signal": signal,
            "noise": -93, "tx_rate": 6000, "rx_rate": 13000, "tx_retries": retries, "wifi_tx_attempts": attempts,
            "wifi_tx_retries_percentage": 19.1, "satisfaction": 95, "tx_bytes": txb, "rx_bytes": txb // 50,
            "latest_assoc_time": assoc, "is_wired": wired}


def sample(t, *stas):
    FAKE.sta = list(stas)
    return S.wifi_sample("https://gw.example", "k", t=t)


def log_row(i, key, t, mac, params):
    p = {"CLIENT": {"id": mac, "name": "Living room TV", "hostname": "living-room-tv"}, "CONSOLE_NAME": {"name": "R"}}
    p.update({k: {"name": v} for k, v in params.items()})
    return {"id": f"ev{i}", "category": "CLIENT_DEVICES", "key": key, "timestamp": int(t * 1000), "parameters": p}


LOG = [log_row(1, "CLIENT_ROAMED_2", T0 - 3600, TV, {"DEVICE_FROM": "Near AP", "DEVICE_TO": "Far AP",
                                                     "SIGNAL_STRENGTH": "-74", "PREVIOUS_SIGNAL_STRENGTH": "-72",
                                                     "RADIO_BAND": "na", "CHANNEL": "149"}),
       log_row(2, "CLIENT_DISCONNECTED_WIRELESS_2", T0 + 1200, TV, {"DEVICE": "Far AP", "SIGNAL_STRENGTH": "-71",
                                                                    "DURATION": "1d 4h", "DATA_DOWN": "1.65 GB"}),
       log_row(3, "CLIENT_CONNECTED_WIRELESS_2", T0 + 1210, TV, {"DEVICE": "Far AP", "SIGNAL_STRENGTH": "-70",
                                                                 "WIFI_STATS": "Ch. 149 (5 GHz, 80 MHz), -70 dBm"}),
       {"id": "x", "category": "SECURITY", "key": "TRAFFIC_BLOCKED_KNOWN_SOURCE_CLIENT", "timestamp": 1},
       log_row(4, "CLIENT_CONNECTED_WIRED_2", T0, TV, {})]

_uid = [0]


def conn(c, t, down, state, history, dur, host="rr2---sn-example.googlevideo.com", mac=TV, proto="tcp",
         resp="203.0.113.25", ip=TV_IP):
    _uid[0] += 1
    c.execute("""INSERT INTO conn(uid, ts, orig_h, orig_p, resp_h, resp_p, proto, duration, orig_bytes, resp_bytes, state,
                 history, orig_mac, local_orig, local_resp, host) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
              (f"C{_uid[0]}", t, ip, 40000 + _uid[0], resp, 443, proto, dur, 20000, down, state, history, mac,
               1, 0, host))


def setUpModule():
    """Two Wi-Fi samples of the TV 5 minutes apart (4,000 of 10,000 sends resent, 75 MB towards it), its Wi-Fi events,
    and the night's connections."""
    global DB, BACKFILL
    sample(T0 + 600, sta(TV, AP_FAR, 100_000, 1_000_000, 5_000_000_000), sta(PHONE, AP_NEAR, 10, 1000, 1, wired=True))
    sample(T0 + 900, sta(TV, AP_FAR, 104_000, 1_010_000, 5_075_000_000))
    BACKFILL = []
    with mock.patch.object(S, "fetch_log", lambda base, key, since, until, pages=20:
                           BACKFILL.append((since, until)) or [LOG[0]]):
        S.wifi_events("https://gw.example", "k", LOG[1:])
        S.wifi_events("https://gw.example", "k", LOG[1:])
    # the IDLE device: half of 200 sends resent, but only 20 KB sent; then listed a moment after it left
    sample(T0 + 1500, sta(IDLE, AP_FAR, 100, 1000, 5_000_000))
    sample(T0 + 1800, sta(IDLE, AP_FAR, 200, 1200, 5_020_000))
    gone = sta(IDLE, None, None, None, 458)
    gone.update(signal=None, channel=None, radio=None, noise=None, tx_rate=None, rx_rate=None)
    sample(T0 + 2100, gone)
    # the WEAK device: -80 dBm, samples 21 s past the mark (as ids-wifi.timer's come)
    sample(T0 + 2421, sta(WEAK, AP_FAR, 100, 1000, 5_000_000, signal=-80))
    sample(T0 + 2721, sta(WEAK, AP_FAR, 110, 1100, 5_010_000, signal=-80))

    with open(A.NAMES, "w") as f:
        json.dump({TV: {"name": "Living room TV", "ip": TV_IP}, CONSOLE: {"name": "Game console", "ip": CONSOLE_IP},
                   PHONE: {"name": "Phone", "hostname": "phone-a"}}, f)
    A.NAMES_DB.mtime = 0
    c = sqlite3.connect(A.DB_PATH)
    c.executescript(A.SCHEMA)
    # a good stretch: two long downloads of a gigabyte each (T0)
    conn(c, T0 + 10, 1_300_000_000, "SF", "ShADadtFf", 700)
    conn(c, T0 + 20, 900_000_000, "RSTR", "ShADadFr", 600)
    # the bad stretch (T0 + 600): 12 short downloads, cut off, servers resending
    for i in range(12):
        conn(c, T0 + 600 + i * 20, 15_000_000, ("RSTO", "RSTR")[i % 2], ("ShADadttTR", "ShADadttTr")[i % 2], 30)
    # the game console (T0 + 600): slow video downloads it closed itself, the servers resetting after its close; and
    # its online service's small idle connections, dropped by the server after two minutes
    for i in range(10):
        conn(c, T0 + 600 + i * 20, 15_000_000, "RSTR", "ShADadFr", 30, mac=CONSOLE, ip=CONSOLE_IP)
    for i in range(3):  # the server closed, then the console reset
        conn(c, T0 + 610 + i * 20, 15_000_000, "RSTO", "ShADadfR", 30, mac=CONSOLE, ip=CONSOLE_IP)
    for i in range(5):
        conn(c, T0 + 605 + i * 20, 12_000, "RSTR", "ShADdar", 125, mac=CONSOLE, ip=CONSOLE_IP, host="presence.example")
    # its usual (the day before): 4 Mbit/s; and a web page held open an hour with 1.1 MB: no download
    conn(c, T0 - 86400, 500_000_000, "SF", "ShADadFf", 1000, mac=CONSOLE, ip=CONSOLE_IP)
    conn(c, T0 + 300, 1_100_000, "SF", "ShADadFf", 3800, mac=CONSOLE, ip=CONSOLE_IP, host="www.example.com")
    # the phone (T0 + 600): one clean gigabyte with a few resends; then (T0 + 900) one lossy download, nothing cut off
    conn(c, T0 + 600, 1_000_000_000, "SF", "ShADadttFf", 120, mac=PHONE)
    conn(c, T0 + 900, 200_000_000, "SF", "ShADadtttFf", 120, mac=PHONE)
    for i in range(3):
        conn(c, T0 + 1200 + i * 10, 3_700_000, "SF", "ShADadttFf" if i else "ShADadtttFf", 60, mac=PHONE)
    conn(c, T0 + 650, 0, "S0", "S", 0, resp="224.0.0.251", proto="udp")  # mDNS: not the internet
    conn(c, T0 - 86400, 1_000_000_000, "SF", "ShADadtFf", 600)  # with the two at T0: its usual, ~13.5 Mbit/s, clean
    conn(c, T0 + 660, 0, "S0", "S", 0, mac=PHONE)
    c.execute("INSERT INTO dns VALUES(?,?,?,?,?,?,?,?)", (T0 + 610, "D1", TV_IP, "192.168.60.1", "ads.example",
                                                          "A", "NOERROR", "0.0.0.0"))
    c.commit()
    with open(A.UNIFI_EVENTS, "w") as f:
        f.write(json.dumps({"ts": T0 + 620, "event": "BLOCKED_BY_FIREWALL", "src_mac": TV, "dst": "198.51.100.7",
                            "policy": "test"}) + "\n")
    c.row_factory = sqlite3.Row
    DB = c


def tearDownModule():
    DB.close()


def wifi_db():
    return sqlite3.connect(S.WIFI_DB)


class Record(unittest.TestCase):
    """ids-unifi-sync --wifi and the 15-minute run's Wi-Fi events."""

    def test_the_record_is_where_the_console_reads_it(self):
        self.assertEqual(os.path.abspath(S.WIFI_DB), os.path.abspath(A.WIFI_DB))
        self.assertTrue(S.WIFI_DB.startswith(ROOT))

    def test_wireless_clients_only_and_every_radio(self):
        self.assertEqual(sample(T0 - 7200, sta(TV, AP_FAR, 1, 100, 1), sta(PHONE, AP_NEAR, 1, 100, 1, wired=True)),
                         (1, 2))

    def test_samples_carry_names_and_radio_figures(self):
        w = wifi_db()
        self.addCleanup(w.close)
        self.assertIn(("Far AP",), w.execute("SELECT DISTINCT ap FROM samples").fetchall())
        self.assertEqual(w.execute("SELECT busy, busy_self, clients FROM radios WHERE ap='Far AP' AND t=?",
                                   (T0 + 600,)).fetchone(), (14, 13, 4))

    def test_old_samples_go(self):
        w = wifi_db()
        self.addCleanup(w.close)
        w.execute("INSERT INTO samples(t, mac, ap) VALUES(?,?,?)", (T0 - 20 * 86400, TV, "old"))
        w.commit()
        sample(T0 + 900, sta(TV, AP_FAR, 104_000, 1_010_000, 5_075_000_000))
        self.assertIsNone(w.execute("SELECT 1 FROM samples WHERE ap='old'").fetchone())

    @unittest.skipIf(os.name == "nt", "no Unix permissions")
    def test_other_users_can_read_it(self):
        self.assertEqual(os.stat(S.WIFI_DB).st_mode & 0o777, 0o644)

    def test_moves_connects_and_disconnects_only(self):
        self.assertEqual([S.wifi_event(r)[3] if S.wifi_event(r) else None for r in LOG],
                         ["moved", "disconnected", "connected", None, None])

    def test_a_move_keeps_both_access_points_and_signals(self):
        self.assertEqual(S.wifi_event(LOG[0])[4:10], ("Far AP", "Near AP", "na", "149", -74, -72))

    def test_the_first_run_copies_14_days_and_later_runs_add_once(self):
        self.assertEqual(len(BACKFILL), 1)
        w = wifi_db()
        self.addCleanup(w.close)
        self.assertEqual(w.execute("SELECT COUNT(*) FROM events").fetchone()[0], 3)

    def test_wifi_run_is_off_without_unifi(self):
        out = io.StringIO()
        with mock.patch.object(S.SITE, "on", lambda k: False), mock.patch.dict(os.environ), \
                mock.patch.object(sys, "argv", ["ids-unifi-sync.py", "--wifi"]), contextlib.redirect_stdout(out):
            os.environ.pop("UNIFI_ENV", None)
            S.main()
        self.assertIn("off: UNIFI=no", out.getvalue())

    def test_the_installer_runs_it_with_unifi(self):
        with open(os.path.join(REPO, "install-sensor.sh"), encoding="utf-8") as f:
            sh = f.read()
        self.assertIn("ids-wifi.service ids-wifi.timer", sh)
        self.assertIn('TIMERS="$TIMERS ids-unifi-sync.timer ids-wifi.timer"', sh)
        for u in ("ids-wifi.service", "ids-wifi.timer"):
            self.assertTrue(os.path.exists(os.path.join(REPO, "systemd", u)), u)


class BadNight(unittest.TestCase):
    """The TV's video that kept stopping, side by side with its Wi-Fi."""

    @classmethod
    def setUpClass(cls):
        cls.h = A.conn_health(DB, TV, T0, T0 + 1200)
        rows = {x["t"]: x for x in cls.h["rows"]}
        cls.good, cls.bad = rows.get(T0), rows.get(T0 + 600)
        cls.notes = " | ".join(cls.h["notes"])

    def test_the_good_stretch_is_not_flagged(self):
        self.assertEqual(self.good["flags"], [])

    def test_the_bad_stretch(self):
        b = self.bad
        self.assertIn("restarting", b["flags"])
        self.assertEqual((b["resent_srv"], b["resent_dev"]), (120, 12))   # tt = at least 10, T = 1
        self.assertEqual((b["reset_dev"], b["reset_srv"]), (6, 6))
        self.assertEqual((b["conns"], b["no_answer"]), (12, 0))           # multicast and other devices left out
        self.assertAlmostEqual(b["rate"], 4e6)

    def test_its_wifi(self):
        w = self.bad["wifi"]
        self.assertEqual(w["resent_pct"], 40.0)    # the sample at T0+900 describes T0+600
        self.assertIn("wifi", self.bad["flags"])
        self.assertAlmostEqual(w["down_bps"], 8 * 75e6 / 300)
        self.assertTrue(w["resent_bad"])
        self.assertEqual(w["down_bytes"], 75_000_000)

    def test_the_notes(self):
        n = self.notes
        for want in ("downloads struggled", "40% resent", "Far AP", "googlevideo.com",
                     f"the worst {A._hm(T0 + 600)}-{A._hm(T0 + 900)}: Far AP", "disconnected from Far AP",
                     "after 1d 4h", "UniFi gateway blocked 1"):
            self.assertIn(want, n)

    def test_where_it_was_before(self):
        self.assertEqual(self.h["joined"]["kind"], "moved")
        self.assertIn("Near AP", self.h["joined_words"])

    def test_dns_blocks_and_name(self):
        self.assertEqual(self.h["dns_failed"], [("ads.example", 1)])
        self.assertEqual(len(self.h["blocks"]), 1)
        self.assertEqual(self.h["name"], "Living room TV")

    def test_the_sensor_health_is_still_its_own(self):
        self.assertEqual((A.health.__code__.co_argcount, A.conn_health.__code__.co_argcount), (1, 4))

    def test_q_health(self):
        self.assertEqual(A.q_health(DB, {"mac": "x'--"}), {"error": "mac"})
        self.assertEqual(A.q_health(DB, {"mac": TV, "hours": "lots"}), {"error": "hours"})
        q = A.q_health(DB, {"mac": TV, "hours": "99999", "until": str(T0 + 1200)})
        self.assertEqual(q["until"] - q["since"], A.RETAIN_DAYS * 86400)

    def test_by_server_and_against_its_usual(self):
        h = A.conn_health(DB, TV, T0 + 600, T0 + 1200)
        s = h["servers"][0]
        self.assertEqual((s["downloads"], s["resent_per_gb"], s["cut"]), (12, 667, 12))
        self.assertAlmostEqual(s["bps"], 4e6)
        self.assertAlmostEqual(h["usual"]["bps"], 8 * 3.2e9 / 1900)
        self.assertTrue(h["notes"][0].startswith("Its downloads ran at 4.0 Mbit/s"))
        self.assertIn("usual for it: 13.5 Mbit/s", h["notes"][0])

    def test_no_comparison_when_as_fast_as_usual(self):
        h = A.conn_health(DB, TV, T0, T0 + 300)
        self.assertFalse(any(n.startswith("Its downloads") for n in h["notes"]))


class Measures(unittest.TestCase):
    def test_download_speed(self):
        self.assertEqual(A.download_speed([(15e6, 30), (15e6, 30), (1.1e6, 3800), (5e6, 0.5)]), 4e6)
        self.assertAlmostEqual(A.download_speed([(9e9, 600), (15e6, 30)]), 8 * 9.015e9 / 630)
        for none in ([], [(1e6, 1)], [(1e6, 200)]):
            self.assertIsNone(A.download_speed(none))

    def test_cut_off_only_when_reset_before_a_close(self):
        for st, hist, want in (("RSTR", "ShADadFr", None), ("RSTR", "ShADadr", "server"), ("RSTR", "ShADadfr", None),
                               ("RSTO", "ShADadtR", "device"), ("RSTO", "ShADadfR", None), ("RSTO", "ShADadFR", None),
                               ("RSTO", "ShADadRF", "device"), ("RSTRH", "Hr", None), ("RSTOS0", "SR", None),
                               ("SF", "ShADadFf", None), ("RSTR", "", "server"), ("RSTO", None, "device")):
            self.assertEqual(A.cut_off_by(st, hist), want, (st, hist))

    def test_resends_count_zeeks_steps(self):
        self.assertEqual([A.resends(h, "t") for h in ("", "Sht", "ShADtt", "ShADttt")], [0, 1, 10, 100])


class OtherDevices(unittest.TestCase):
    def test_a_console_closing_its_own_downloads(self):
        h = A.conn_health(DB, CONSOLE, T0, T0 + 1200)
        x = {r["t"]: r for r in h["rows"]}[T0 + 600]
        self.assertEqual((x["reset_dev"], x["reset_srv"], x["big"], x["flags"]), (0, 0, 13, []))
        self.assertFalse(any("struggled" in n for n in h["notes"]))
        self.assertEqual(h["servers"][0]["cut"], 0)
        # an hour-long connection with 1 MB doesn't make it "much slower than usual"
        self.assertAlmostEqual(h["usual"]["bps"], 4e6)
        self.assertFalse(any(n.startswith("Its downloads") for n in h["notes"]))

    def test_resends_need_enough_of_them_per_gb_and_enough_data(self):
        rows = {x["t"]: x for x in A.conn_health(DB, PHONE, T0, T0 + 1500)["rows"]}
        self.assertEqual(rows[T0 + 600]["flags"], [])                 # 10 resends in a clean gigabyte
        self.assertIn("restarting", rows[T0 + 900]["flags"])         # 100 in 200 MB (500 per GB), none cut off
        self.assertEqual(rows[T0 + 900]["reset_srv"], 0)
        self.assertEqual(rows[T0 + 1200]["flags"], [])                # 100 in 11 MB of app syncs: too little

    def test_an_idle_device(self):
        h = A.conn_health(DB, IDLE, T0 + 1200, T0 + 2100)
        rows = {x["t"]: x for x in h["rows"]}
        w = rows[T0 + 1500]["wifi"]
        self.assertEqual((w["resent_pct"], w["down_bytes"]), (50.0, 20_000))
        self.assertEqual(rows[T0 + 1500]["flags"], [])
        self.assertFalse(w["resent_bad"])
        self.assertTrue(A.wifi_words(w).endswith("50% resent of just " + A.fmt_bytes(20_000)))
        self.assertFalse(any("Wi-Fi trouble" in n for n in h["notes"]))
        # listed a moment after it left: no access point
        self.assertEqual(h["wifi_last_words"], "not on Wi-Fi")
        self.assertEqual(rows[T0 + 1800]["wifi"]["ap"], "")

    def test_a_weak_device(self):
        rows = {x["t"]: x for x in A.conn_health(DB, WEAK, T0 + 2100, T0 + 3000)["rows"]}
        self.assertEqual(rows[T0 + 2400]["wifi"]["resent_pct"], 10.0)  # 21 s past the mark: the row it describes
        self.assertNotIn(T0 + 2700, rows)
        self.assertIn("wifi", rows[T0 + 2400]["flags"])                # -80 dBm flags it, idle or not

    def test_no_record_without_the_file(self):
        with mock.patch.object(A, "WIFI_DB", os.path.join(ROOT, "nothing-here.db")):
            h = A.conn_health(DB, TV, T0, T0 + 1200)
        self.assertEqual((h["wifi_first"], h["wifi_last"]), (None, None))
        self.assertIn("No Wi-Fi record for then", " ".join(h["notes"]))
        self.assertFalse(os.path.exists(os.path.join(ROOT, "nothing-here.db")))


class Command(unittest.TestCase):
    """`sudo ids-pi health <device>`: by part of the name, an IP address, a MAC; and when it can't tell."""

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = A.health_cli(list(args))
        return rc, out.getvalue()

    def test_finds_the_device(self):
        at = time.strftime("%Y-%m-%d %H:%M", time.localtime(T0 + 600))
        for who in ("living room", TV_IP, TV):
            rc, out = self.run_cli(who, "--at", at, "--span", "30")
            self.assertEqual(rc, 0, out)
            self.assertIn("downloads struggled", out)
            self.assertIn("restarting", out)

    def test_no_such_device(self):
        self.assertEqual(self.run_cli("nothing-like-this")[0], 2)

    def test_a_bad_time(self):
        rc, out = self.run_cli(TV, "--at", "25:99")
        self.assertEqual(rc, 2)
        self.assertIn("HH:MM", out)


if __name__ == "__main__":
    unittest.main()
