"""ids-analyze's watched services: a device's first use of a remote-control tool, a tunnel, or a bot, paste or
file-drop service. The table of names, one hour of logs, Suricata's remote-access rules, how loud a finding is, the
quiet modes, and the three ways in (the hourly run, the 5-minute check, the one-time read of old logs)."""
import contextlib, datetime as dt, io, json, os, random, sqlite3, sys, time, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PC, PC_MAC, TV, TV_MAC, doc_public, load, make_site, write_log  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_svc_test")
ida.is_public = doc_public  # the tests' internet addresses are documentation ranges
NOW = time.time()
ida.now = lambda: NOW

GUEST = "192.168.50.20"
SENSOR = "192.168.1.250"
ANYDESK = "relay-1.net.anydesk.com"
JA4 = "t13d1516h2_8daaf6152771_02713d6af862"
SIMPLEHELP = "ET REMOTE_ACCESS SimpleHelp RMM machine ping Request to Server"


def svc(host):
    s = ida.watched(host)
    return (s["cls"], s["name"]) if s else None


def conn(uid, resp, port=443, sent=500, recv=4000, state="SF", o=PC, mac=PC_MAC, ts=None):
    return {"uid": uid, "id.orig_h": o, "id.resp_h": resp, "id.resp_p": port, "orig_l2_addr": mac,
            "orig_bytes": sent, "resp_bytes": recv, "conn_state": state, "ts": ts or NOW - 600, "proto": "tcp"}


def tls(uid, name, resp, o=PC, ja4=JA4, ts=None):
    return {"uid": uid, "server_name": name, "id.orig_h": o, "id.resp_h": resp, "id.resp_p": 443, "ja4": ja4,
            "ts": ts or NOW - 600}


def reset():
    """A clean analysis state (tables emptied: Windows can't delete a database file that's still open)."""
    c = ida.db()
    for t in ("findings", "devices", "dests", "countries", "processed", "hourly", "feat", "scores", "baselines",
              "ja4seen", "svcseen"):
        c.execute(f"DELETE FROM {t}")
    c.execute("DELETE FROM meta WHERE k='svc_seeded'")
    c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 30 * 86400),))  # past learning
    c.commit()
    c.close()
    ida._REMOTE = None
    for p in (ida.FINDINGS, ida.EVE):
        if os.path.exists(p):
            os.remove(p)


class Label:
    def label(self, key, ip=None, dhcp=None):
        return f"Test PC ({ip or key})"


class Table(unittest.TestCase):
    """Which server names count. A maker's website isn't its tool."""

    def test_remote_control_tools(self):
        self.assertEqual(svc("relay-1a2b.net.anydesk.com"), ("remote", "AnyDesk"))
        self.assertEqual(svc("router7.teamviewer.com"), ("remote", "TeamViewer"))
        self.assertEqual(svc("remotedesktop-pa.googleapis.com"), ("remote", "Chrome Remote Desktop"))
        self.assertEqual(svc("Relay-1.NET.AnyDesk.com."), ("remote", "AnyDesk"))  # upper case, a trailing dot

    def test_a_makers_website_is_not_its_tool(self):
        for host in ("anydesk.com", "www.anydesk.com", "support.teamviewer.com", "trycloudflare.com",
                     "www.trycloudflare.com", "googleapis.com", "storage.googleapis.com"):
            self.assertIsNone(svc(host), host)

    def test_tunnels_and_the_addresses_they_serve(self):
        self.assertEqual(svc("api.trycloudflare.com"), ("tunnel", "Cloudflare Tunnel"))
        self.assertEqual(svc("four-random-words-here.trycloudflare.com")[0], "hosted")
        self.assertEqual(svc("h2.cftunnel.com")[0], "tunnel")
        self.assertEqual(svc("region1.v2.argotunnel.com")[0], "tunnel")
        self.assertEqual(svc("connect.us.ngrok-agent.com")[0], "tunnel")
        self.assertEqual(svc("abc123.ngrok-free.app")[0], "hosted")
        self.assertEqual((svc("serveo.net")[0], svc("x.serveo.net")[0]), ("tunnel", "hosted"))
        self.assertEqual((svc("abc.share.zrok.io")[0], svc("api-v1.zrok.io")[0]), ("hosted", "tunnel"))  # longest wins

    def test_drop_services(self):
        self.assertEqual(svc("api.telegram.org")[0], "bot")
        self.assertIsNone(svc("telegram.org"))       # the site and the web app aren't the bot address
        self.assertIsNone(svc("web.telegram.org"))
        self.assertEqual(svc("discord.com"), ("shared", "Discord"))
        self.assertEqual(svc("discordapp.com")[0], "shared")
        self.assertIsNone(svc("cdn.discordapp.com"))  # pictures and the chat connection: every Discord user
        self.assertIsNone(svc("gateway.discord.gg"))
        self.assertEqual(svc("c8a1xyz.oast.fun"), ("callback", "Interactsh"))

    def test_ip_lookups_addresses_and_nothing(self):
        self.assertEqual(svc("api64.ipify.org")[0], "iplookup")
        self.assertIsNone(svc("download.db-ip.com"))
        for host in ("8.8.8.8", "2606:4700::1", "", None):
            self.assertIsNone(svc(host), host)

    def test_the_table_is_consistent(self):
        ids = [s["id"] for s in ida.SVC_BY_ID.values()]
        self.assertEqual(len(ids), len(ida.WATCHED.strip().splitlines()))  # no two services share an id
        self.assertTrue(all("." in i for i in ids))  # "It's normal: any device" needs a dot in the key
        self.assertTrue(all(s["cls"] in ida.SVC_KIND or s["cls"] == "iplookup" for s in ida.SVC_BY_ID.values()))
        self.assertTrue(all(v in ida.SVC_BY_ID for v in ida.SIG_WORDS.values()))

    def test_tls_software_id(self):
        self.assertEqual(ida.tls_stack(JA4), "8daaf6152771")
        self.assertEqual(ida.tls_stack("t13d1517h2_8daaf6152771_b0da82dd1658"), "8daaf6152771")  # a resumed session
        for junk in ("", None, "x"):
            self.assertIsNone(ida.tls_stack(junk))


class OneHour(unittest.TestCase):
    """collect_services on one made-up hour."""

    @classmethod
    def setUpClass(cls):
        other, away = "192.168.1.51", "192.168.1.60"
        conns = [conn("a1", "198.51.100.1"), conn("a2", "198.51.100.2", 6568), conn("a3", "203.0.113.1"),
                 conn("a4", "192.168.1.9"), conn("a5", "198.51.100.1", mac="02:00:00:00:00:01"),
                 conn("a6", "198.51.100.1", state="S0"), conn("a7", "203.0.113.9", sent=90000, recv=3000),
                 conn("a8", "192.0.2.220", sent=700, recv=3000)]
        uid_host = {"a1": "relay-9.net.anydesk.com", "a5": "relay-9.net.anydesk.com", "a6": "relay-9.net.anydesk.com",
                    "a7": "discord.com", "a8": "api.telegram.org", "o1": "boot.net.anydesk.com", "o2": "discord.com"}
        ip_name = {(PC, "198.51.100.2"): "relay-7.net.anydesk.com", (PC, "203.0.113.1"): "abc.trycloudflare.com",
                   (PC, "192.0.2.37"): "router3.teamviewer.com"}
        uid_ends = {"a1": (PC, "198.51.100.1", 443, NOW - 600), "o1": (other, "198.51.100.3", 443, NOW - 300),
                    "o2": (other, "203.0.113.9", 443, NOW - 300)}
        long_rows = [{"uid": "L1", "id.orig_h": PC, "id.resp_h": "192.0.2.37", "id.resp_p": 5938, "ts": NOW - 900}]
        svc_dns = {(away, "xyz.oast.fun"): 3, (away, "relay-1.net.anydesk.com"): 2}
        alerts = [(NOW - 100, "192.168.1.70", "203.0.113.50", SIMPLEHELP, 2035892),
                  (NOW - 100, "192.168.1.70", "192.168.1.71", "ET REMOTE_ACCESS MS Remote Desktop Administrator Login Request", 1),
                  (NOW - 100, "192.168.1.70", "203.0.113.51",
                   "ET REMOTE_ACCESS SSL/TLS Certificate Observed (AnyDesk Remote Desktop Software)", 2)]
        cls.hits, cls.dev_ip, cls.doms = ida.collect_services(
            conns, {"02:00:00:00:00:01"}, uid_host, {"a7": JA4}, ip_name, svc_dns, alerts, uid_ends, long_rows,
            lambda ip: None)
        cls.other, cls.away = other, away

    def test_a_tool_by_its_tls_name_and_by_the_name_looked_up(self):
        h = self.hits[(PC_MAC, "anydesk.com")]
        self.assertEqual((h["n"], len(h["hosts"])), (2, 2))  # 443 with a TLS name, and an odd port with a looked-up one
        self.assertEqual(h["sent"], 1000)  # the router's copy, the failed try and the home address are left out

    def test_a_looked_up_name_on_a_shared_web_address_proves_nothing(self):
        self.assertNotIn((PC_MAC, "trycloudflare.com"), self.hits)

    def test_data_sent_and_the_tls_software(self):
        d = self.hits[(PC_MAC, "discord.com")]
        self.assertTrue(d["shaped"])
        self.assertEqual(d["stacks"], {"8daaf6152771": True})
        self.assertFalse(self.hits[(PC_MAC, "api.telegram.org")]["shaped"])  # a small exchange isn't "sent data"
        self.assertIn("discord.com", self.doms[PC_MAC])  # for "is the real app running"

    def test_a_session_still_open_counts(self):
        self.assertEqual(self.hits[(self.other, "anydesk.com")]["open"], 1)  # its TLS record, no conn record yet
        self.assertEqual(self.hits[(PC_MAC, "teamviewer.com")]["open"], 1)   # Zeek's "open 10+ minutes" record
        self.assertNotIn((self.other, "discord.com"), self.hits)             # not for chat and paste services

    def test_a_lookup_alone(self):
        self.assertEqual(self.hits[(self.away, "oast.fun")]["dns"], 3)   # a callback service: the lookup is the signal
        self.assertNotIn((self.away, "anydesk.com"), self.hits)          # a remote tool: no

    def test_suricata_rules(self):
        self.assertEqual(self.hits[("192.168.1.70", "suricata.2035892")]["other"], "203.0.113.50")  # a tool with no name
        self.assertIn(("192.168.1.70", "anydesk.com"), self.hits)  # a rule about a tool in the table: the same service
        self.assertEqual(ida.sig_service("ET REMOTE_ACCESS NetSupport Remote Admin Checkin", 5)["name"], "NetSupport")
        self.assertNotIn(("192.168.1.70", "suricata.1"), self.hits)  # remote desktop between two home devices


class SuricataLog(unittest.TestCase):
    def setUp(self):
        reset()

    def tearDown(self):
        reset()

    @staticmethod
    def line(sig, ago, kind="alert"):
        ts = dt.datetime.fromtimestamp(NOW - ago, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
        return json.dumps({"timestamp": ts, "event_type": kind, "src_ip": "192.168.1.70", "dest_ip": "203.0.113.50",
                           "alert": {"signature": sig, "signature_id": 7}}, separators=(",", ":")) + "\n"

    def test_the_tools_own_traffic_is_kept_names_old_lines_and_junk_are_not(self):
        with open(ida.EVE, "w", newline="\n") as f:
            f.write(self.line("ET REMOTE_ACCESS TeamViewer Keep-alive outbound", 100))
            f.write(self.line("ET REMOTE_ACCESS Anydesk Domain (boot .net .anydesk .com) in DNS Lookup", 100))
            f.write(self.line("ET REMOTE_ACCESS Observed TeamViewer RMM Related Domain (teamviewer .com) in TLS SNI", 100))
            f.write(self.line("ET REMOTE_ACCESS ScreenConnect/ConnectWise Initial Checkin Packet M1", 5000))
            f.write(self.line("ET INFO Something about REMOTE_ACCESS in passing", 100))
            f.write(self.line("ET REMOTE_ACCESS NetSupport Remote Admin Checkin", 100, kind="flow"))
            f.write('not json REMOTE_ACCESS "event_type":"alert"\n')
        got = ida.suricata_remote(NOW - 3600)
        self.assertEqual([g[3] for g in got], ["ET REMOTE_ACCESS TeamViewer Keep-alive outbound"])
        self.assertAlmostEqual(got[0][0], NOW - 100, delta=1)
        self.assertEqual(len(ida.remote_alerts(NOW - 3600)), 1)
        self.assertEqual(len(ida.remote_alerts(NOW - 6000)), 2)  # an older start reads further back

    def test_no_log_is_no_alerts(self):
        self.assertEqual(ida.suricata_remote(NOW - 3600), [])


class Findings(unittest.TestCase):
    """service_findings: what is new, and how loud."""

    def setUp(self):
        reset()
        self.c = ida.db()
        self.addCleanup(self.c.close)

    def run_(self, dev, ip, host, sent=500, recv=4000, n=1, stack=None, mode="alert", apps=None, extra=(), t=None,
             count=True):
        t = t or NOW
        hits = {}
        for hst, s, r, st in [(host, sent, recv, stack)] + list(extra):
            for _ in range(n):
                ida.svc_note(hits, dev, ida.watched(hst), hst, s, r, t - 60, st)
        before = self.c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        ida.service_findings(self.c, Label(), hits, {dev: ip}, t, mode=mode, apps=apps, count=count)
        rows = self.c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()
        return rows[before:]

    def seen(self, dev, col="n"):
        return self.c.execute(f"SELECT {col} FROM svcseen WHERE device=?", (dev,)).fetchone()

    def test_first_remote_control_use_then_quiet(self):
        f = self.run_("m1", PC, ANYDESK)
        self.assertEqual(len(f), 1, f)
        key, sev, kind, text = f[0]
        self.assertEqual((sev, kind, key), ("medium", "remote_tool", "remote_tool|m1|anydesk.com"))
        self.assertIn("contacted the servers of AnyDesk", text)  # one short connection: a contact, not a session
        self.assertIn("not yet a session", text)
        self.assertIn(f"1 connection to {ANYDESK}", text)
        self.assertNotIn("None", text)
        self.assertEqual(self.run_("m1", PC, "relay-2.net.anydesk.com"), [])  # the second hour says nothing
        self.assertEqual(self.seen("m1", "n, sent"), (2, 1000))

    def test_a_suricata_rule_never_replaces_the_remembered_server_name(self):
        self.run_("m1", PC, ANYDESK)
        hits = {}
        ida.svc_note(hits, "m1", ida.watched(ANYDESK), None, n=0,
                     sig="ET REMOTE_ACCESS AnyDesk Remote Desktop Software User-Agent")
        ida.service_findings(self.c, Label(), hits, {"m1": PC}, NOW)
        self.assertEqual(self.seen("m1", "host")[0], ANYDESK)

    def test_the_network_decides_how_loud(self):
        self.assertEqual(self.run_("m2", TV, ANYDESK)[0][1], "high")     # a smart-home device
        self.assertEqual(self.run_("m3", GUEST, ANYDESK)[0][1], "low")   # a guest's device: a note
        self.assertEqual(self.run_("m4", SENSOR, ANYDESK), [])           # the sensor itself: nothing ...
        self.assertIsNone(self.seen("m4"))                               # ... and not remembered

    def test_tunnels(self):
        f = self.run_("m1", PC, "api.playit.gg")
        self.assertEqual((f[0][1], f[0][2]), ("medium", "tunnel"))
        self.assertIn("contacted the servers of playit.gg", f[0][3])
        f = self.run_("m1b", PC, "api.playit.gg", sent=40000, recv=900000, n=6)  # a real session
        self.assertIn("opened a tunnel through playit.gg", f[0][3])
        f = self.run_("m1c", PC, ANYDESK, sent=300000, recv=2000000, n=4)
        self.assertIn("started using AnyDesk", f[0][3])
        self.assertIn("can see or control", f[0][3])
        f = self.run_("m1", PC, "abc.ngrok-free.app")
        self.assertEqual(f[0][2], "tunnel_site")
        self.assertIn("served through ngrok", f[0][3])

    def test_bot_service(self):
        f = self.run_("m1", PC, "api.telegram.org")
        self.assertEqual((f[0][1], f[0][2]), ("medium", "drop_site"))
        self.assertIn("for the first time", f[0][3])
        f = self.run_("m7", PC, "api.telegram.org", sent=400000, recv=2000)  # it was sent a file
        self.assertEqual(f[0][1], "high")
        self.assertIn("sent more than it received", f[0][3])

    def test_a_first_ever_ip_check_makes_a_leak_high(self):
        f = self.run_("m5", PC, "api.telegram.org", extra=[("api.ipify.org", 300, 600, None)])
        self.assertEqual(len(f), 1, f)
        self.assertEqual(f[0][1], "high")
        self.assertIn("ipify", f[0][3])
        self.assertEqual(self.run_("m6", PC, "api.ipify.org"), [])  # an IP check alone: nothing
        f = self.run_("m6", PC, "api.telegram.org", t=NOW + 1200)   # ... but it still counts 20 minutes later
        self.assertEqual(f[0][1], "high")

    def test_services_people_also_use_by_hand(self):
        f = self.run_("m1", PC, "discord.com", sent=90000, recv=3000, apps={"m1": {"discord.gg", "discord.com"}})
        self.assertEqual(f[0][1], "low")  # the Discord app is running
        f = self.run_("m8", PC, "discord.com", sent=90000, recv=3000, apps={"m8": {"discord.com"}})
        self.assertEqual(f[0][1], "medium")  # only Discord's API, and data went out
        self.assertIn("sent data to Discord", f[0][3])
        f = self.run_("m9", PC, "pastebin.com")
        self.assertEqual(f[0][1], "low")
        self.assertIn("normal visit", f[0][3])
        f = self.run_("m9", PC, "transfer.sh", sent=2000000, recv=900)
        self.assertEqual(f[0][1], "medium")
        self.assertIn("2.0 MB sent", f[0][3])

    def known(self, dev, first_ago, last_ago=3600, service="discord.com", cls="shared", name="Discord", n=40,
              stacks="aaaaaaaaaaaa"):
        self.c.execute("INSERT INTO svcseen VALUES(?,?,?,?,?,?,?,0,0,?,?)",
                       (dev, service, cls, name, NOW - first_ago, NOW - last_ago, n, stacks, service))

    def test_a_different_program_on_a_device_that_already_uses_the_service(self):
        self.known("m10", 5 * 86400)
        self.assertEqual(self.run_("m10", PC, "discord.com", stack="aaaaaaaaaaaa"), [])  # the usual program
        f = self.run_("m10", PC, "discord.com", sent=60000, recv=2500, stack="bbbbbbbbbbbb")
        self.assertEqual(len(f), 1, f)
        self.assertEqual(f[0][1], "medium")  # it sent data
        self.assertTrue(f[0][0].endswith("|bbbbbbbbbbbb"))
        self.assertIn("A different program on", f[0][3])
        self.assertEqual(self.run_("m10", PC, "discord.com", sent=60000, recv=2500, stack="bbbbbbbbbbbb"), [])  # once
        f = self.run_("m10", PC, "discord.com", stack="cccccccccccc")
        self.assertEqual((len(f), f[0][1]), (1, "low"))  # it only read
        self.known("m11", 5 * 3600)  # not while the service is new on the device
        self.assertEqual(self.run_("m11", PC, "discord.com", sent=60000, recv=2500, stack="bbbbbbbbbbbb"), [])

    def test_used_again_after_a_long_gap(self):
        self.known("m12", 90 * 86400, 45 * 86400, "anydesk.com", "remote", "AnyDesk", 3, "")
        f = self.run_("m12", PC, ANYDESK)
        self.assertEqual(len(f), 1, f)
        self.assertRegex(f[0][3], r"not used for 4[45] days")

    def test_the_quiet_modes(self):
        f = self.run_("m13", PC, ANYDESK, mode="note")  # a new install's first days
        self.assertEqual(f[0][1], "low")
        self.assertIn("had contacted AnyDesk's servers", f[0][3])
        f = self.run_("m13b", PC, ANYDESK, sent=300000, recv=2000000, n=4, mode="note")
        self.assertIn("was already using AnyDesk", f[0][3])
        self.assertEqual(self.run_("m14", PC, ANYDESK, mode="silent"), [])  # reading old logs: remembered, no finding
        self.assertEqual(self.seen("m14"), (1,))
        self.assertEqual(self.run_("m14", PC, ANYDESK), [])  # ... so it isn't news afterwards

    def test_the_five_minute_check_finds_and_the_hourly_one_counts(self):
        f = self.run_("m15", PC, ANYDESK, count=False)
        self.run_("m15", PC, ANYDESK, count=False)  # the same hour, read again 5 minutes later
        self.assertEqual(len(f), 1)
        self.assertEqual(self.seen("m15"), (0,))
        self.run_("m15", PC, ANYDESK)
        self.assertEqual(self.seen("m15"), (1,))
        self.assertEqual(self.c.execute("SELECT COUNT(*) FROM findings WHERE device='m15'").fetchone(), (1,))

    def test_no_finding_text_runs_long(self):
        for i, s in enumerate(ida.SVC_BY_ID.values()):  # every service at its loudest: data sent, after a first IP check
            host = next((h for h in ("x." + s["id"], s["id"]) if ida.watched(h)), None)  # some names are exact-only
            if s["cls"] != "iplookup" and host:
                self.run_(f"d{i}", PC, host, sent=400000, recv=2000, extra=[("api.ipify.org", 300, 600, None)])
        rows = self.c.execute("SELECT detail FROM findings").fetchall()
        self.assertGreater(len(rows), 100)
        self.assertLessEqual(max(len(r[0]) for r in rows), 520)


class Words(unittest.TestCase):
    def test_callback_lookup(self):
        hits = {}
        ida.svc_note(hits, "d", ida.watched("xyz.oast.fun"), "xyz.oast.fun", n=0, dns=2)
        t = ida.svc_text("Test PC", hits[("d", "oast.fun")], "first")
        self.assertIn("2 lookups of xyz.oast.fun, no connection seen", t)
        self.assertIn("attack-test callback", t)

    def test_suricata_rule(self):
        h = ida.svc_note({}, "d", ida.sig_service(SIMPLEHELP, 9), None, n=0, sig=SIMPLEHELP)
        h["other"] = "203.0.113.50"
        t = ida.svc_text("Test PC", h, "first")
        self.assertIn("Suricata recognises as remote control (SimpleHelp", t)
        self.assertIn("203.0.113.50", t)

    def test_open_session(self):
        hits = {}
        ida.svc_note(hits, "d", ida.watched("boot.net.anydesk.com"), "boot.net.anydesk.com", n=0, still_open=1)
        self.assertIn("a connection to boot.net.anydesk.com that is still open",
                      ida.svc_text("Test PC", hits[("d", "anydesk.com")], "first"))


def findings(c, kind):
    rows = c.execute("SELECT key, severity, kind, device, detail FROM findings WHERE kind=?", (kind,)).fetchall()
    return [dict(zip(("key", "severity", "kind", "device", "detail"), r)) for r in rows]


class Wiring(unittest.TestCase):
    """The three ways in: the hourly run, the 5-minute check on the hour in progress, the one-time read of old logs."""

    def setUp(self):
        reset()
        self.cur = os.path.join(ida.LOGDIR, "current")
        os.makedirs(self.cur, exist_ok=True)
        self.addCleanup(self.clear_current)

    def clear_current(self):
        for name in os.listdir(self.cur):
            os.remove(os.path.join(self.cur, name))

    def hour(self, logs, end=None):
        d = os.path.join(ROOT, "zeeklogs", f"s{random.randrange(10**9)}")
        os.makedirs(d)
        files = {k: write_log(os.path.join(d, f"{k}.log.gz"), v) for k, v in logs.items()}
        files["_end"] = end or NOW
        return files

    def anydesk_hour(self, end=None, o=PC, mac=PC_MAC):
        ts = (end or NOW) - 600
        return self.hour({"conn": [conn("u1", "198.51.100.1", o=o, mac=mac, ts=ts)],
                          "ssl": [tls("u1", ANYDESK, "198.51.100.1", o=o, ts=ts)]}, end)

    def db(self):
        c = ida.db()
        self.addCleanup(c.close)
        return c

    def test_the_hourly_run_reports_a_first_use(self):
        c = self.db()
        ida.analyze_hour(c, ida.Names(), "h1", self.anydesk_hour(), None)
        f = findings(c, "remote_tool")
        self.assertEqual(len(f), 1, f)
        self.assertEqual((f[0]["severity"], f[0]["key"]), ("medium", f"remote_tool|{PC_MAC}|anydesk.com"))
        ida.analyze_hour(c, ida.Names(), "h2", self.anydesk_hour(), None)
        self.assertEqual(len(findings(c, "remote_tool")), 1)  # the next hour: known, quiet
        self.assertEqual(c.execute("SELECT n FROM svcseen").fetchone(), (2,))

    def test_the_hourly_run_on_the_smart_home_network_is_high(self):
        c = self.db()
        ida.analyze_hour(c, ida.Names(), "h1", self.anydesk_hour(o=TV, mac=TV_MAC), None)
        self.assertEqual([x["severity"] for x in findings(c, "remote_tool")], ["high"])

    def test_a_new_install_notes_what_is_already_in_use(self):
        c = self.db()
        c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 3600),))
        ida.analyze_hour(c, ida.Names(), "h1", self.anydesk_hour(), None)
        f = findings(c, "remote_tool")
        self.assertEqual([x["severity"] for x in f], ["low"])
        self.assertIn("had contacted AnyDesk's servers", f[0]["detail"])

    def test_the_five_minute_check_reads_the_hour_in_progress(self):
        write_log(os.path.join(self.cur, "ssl.log"), [tls("o1", ANYDESK, "198.51.100.1", ts=NOW - 120)])  # still open
        c = self.db()
        c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (PC_MAC, PC, "LAN", "", NOW - 86400, NOW))
        c.commit()
        self.assertEqual(ida.services_now(c, ida.Names()), (1, 1, 0))  # (in use, new, local network)
        f = findings(c, "remote_tool")
        self.assertEqual(f[0]["key"], f"remote_tool|{PC_MAC}|anydesk.com")  # the device the address belongs to
        self.assertIn("still open", f[0]["detail"])
        self.assertEqual(ida.services_now(c, ida.Names()), (1, 0, 0))  # 5 minutes later: the same session, nothing new
        self.assertEqual(c.execute("SELECT n FROM svcseen").fetchone(), (0,))  # counting is the hourly run's

    def test_the_five_minute_check_with_no_logs_yet(self):
        self.assertEqual(ida.services_now(self.db(), ida.Names()), (0, 0, 0))

    def test_old_logs_are_learned_once_without_alerting(self):
        old = self.anydesk_hour(end=NOW - 5 * 86400)
        ancient = self.anydesk_hour(end=NOW - 45 * 86400, o=TV, mac=TV_MAC)  # past the 30 days that are read
        todo = self.anydesk_hour(end=NOW - 1800, o=GUEST, mac="02:00:00:00:32:20")  # not analysed yet
        c = self.db()
        for h in ("old", "ancient"):
            c.execute("INSERT INTO processed VALUES(?, ?)", (h, NOW))
        c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (PC_MAC, PC, "LAN", "", NOW - 9 * 86400, NOW))
        c.commit()
        with mock.patch.object(ida, "archived_hours", return_value={"old": old, "ancient": ancient, "todo": todo}):
            self.assertEqual(ida.seed_services(c, ida.Names()), (1, 1))
            self.assertIsNone(ida.seed_services(c, ida.Names()))  # once
        f = findings(c, "remote_tool")
        self.assertEqual([(x["severity"], x["device"]) for x in f], [("low", PC_MAC)])
        self.assertIn("had contacted AnyDesk's servers", f[0]["detail"])
        self.assertEqual(c.execute("SELECT device, n FROM svcseen").fetchall(), [(PC_MAC, 1)])
        ida.analyze_hour(c, ida.Names(), "h1", self.anydesk_hour(), None)
        self.assertEqual(len(findings(c, "remote_tool")), 1)  # the next real use is no news

    def test_two_runs_learning_at_once_write_one_list(self):
        old = self.anydesk_hour(end=NOW - 5 * 86400)
        c = self.db()
        c.execute("INSERT INTO processed VALUES('old', ?)", (NOW,))
        c.commit()

        def other_run_finishes_first():
            c2 = sqlite3.connect(ida.DB_PATH, timeout=5)
            c2.execute("INSERT INTO meta VALUES('svc_seeded', '1')")
            c2.commit()
            c2.close()
            return []
        with mock.patch.object(ida, "archived_hours", return_value={"old": old}), \
                mock.patch.object(ida, "suricata_remote", side_effect=lambda since: other_run_finishes_first()):
            self.assertIsNone(ida.seed_services(c, ida.Names()))
        self.assertEqual(c.execute("SELECT COUNT(*) FROM svcseen").fetchone(), (0,))
        self.assertEqual(findings(c, "remote_tool"), [])

    def run_main(self, *argv):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["ids-analyze.py", *argv]), contextlib.redirect_stdout(out):
            ida.main()
        return out.getvalue()

    def test_services_flag_only_checks_the_hour_in_progress(self):
        write_log(os.path.join(self.cur, "conn.log"), [conn("u1", "198.51.100.1", ts=NOW - 120)])
        write_log(os.path.join(self.cur, "ssl.log"), [tls("u1", ANYDESK, "198.51.100.1", ts=NOW - 120)])
        out = self.run_main("--services")
        self.assertEqual(out.strip(), "watched services, hour in progress: 1 in use, 1 new finding(s); "
                         "local network: 0 new finding(s)")
        c = self.db()
        self.assertEqual(c.execute("SELECT COUNT(*) FROM processed").fetchone(), (0,))
        self.assertEqual(len(findings(c, "remote_tool")), 1)

    def test_a_busy_database_skips_one_five_minute_check(self):
        with mock.patch.object(ida, "services_now", side_effect=sqlite3.OperationalError("database is locked")):
            out = self.run_main("--services")
        self.assertIn("skipped (database is locked)", out)


if __name__ == "__main__":
    unittest.main()
