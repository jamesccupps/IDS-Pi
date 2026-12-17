"""Traffic that is neither one of your networks nor the public internet: IPv6 tied to the device that sent it, tunnels
Zeek unwraps (Teredo), private networks that aren't yours, and devices without one of your addresses."""
import gzip, json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import PC, PC_MAC, doc_public, load, make_site, write_log  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_edges_test")
ida.is_public = lambda ip: doc_public(ip) or str(ip or "").startswith("2001:db8:")  # documentation IPv6 = internet here
NOW = time.time()
ida.now = lambda: NOW
ida._RELAYS, ida._NETMAP = {}, {}
DAY = 86400
GW, GW_MAC = "192.168.1.1", "02:00:00:00:01:01"
CONSOLE, CONSOLE_MAC = "192.168.1.17", "02:00:00:00:01:17"
PC6 = "2001:db8:1::20"            # the PC's own IPv6 address
TEREDO = "2001:0:cb00:7100::1:2"  # the console's Teredo address
NET6 = "2001:db8:ffff::10"        # somewhere on the internet over IPv6
TEREDO_SERVER = "203.0.113.78"
_n = [0]


class Names:
    by_mac = {}

    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"

    def by_own_mac(self, mac, ip):
        return f"Test device [{mac}]"


def conn(o, resp, port, state="SF", out=500, inb=1500, mac=None, proto="tcp", **extra):
    _n[0] += 1
    r = {"ts": NOW - 1800, "uid": extra.pop("uid", None) or f"E{_n[0]}", "id.orig_h": o, "id.orig_p": 40000 + _n[0],
         "id.resp_h": resp, "id.resp_p": port, "proto": proto, "duration": 5.0, "orig_bytes": out, "resp_bytes": inb,
         "conn_state": state, "history": "ShADadFf" if proto == "tcp" and state == "SF" else "S" if state == "S0" else "Dd"}
    if mac:
        r["orig_l2_addr"] = mac
    r.update(extra)
    return r


def discover(uid, ip):
    return {"ts": NOW - 1900, "uid": uid, "id.orig_h": ip, "id.orig_p": 3074, "id.resp_h": TEREDO_SERVER,
            "id.resp_p": 3544, "tunnel_type": "Tunnel::TEREDO", "action": "Tunnel::DISCOVER"}


def hour(c, conns=(), tunnel=(), lan=()):
    _n[0] += 1
    d = os.path.join(ROOT, f"edges-h{_n[0]}")
    os.makedirs(d)
    files = {"_end": NOW}
    beat = conn(GW, "255.255.255.255", 10001, state="S0", out=100, inb=0, mac=GW_MAC, proto="udp")
    for kind, rows in (("conn", list(conns) + [beat]), ("tunnel", tunnel), ("lan", lan)):
        files[kind] = write_log(os.path.join(d, kind + ".log"), rows)
    before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    ida.analyze_hour(c, Names(), f"hour-{_n[0]}", files, None)
    return c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]


def of(f, kind):
    return [x for x in f if x[2] == kind]


class CoverageGaps(unittest.TestCase):
    def test_coverage_gaps(self):
        c = ida.db()
        c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(NOW - 30 * DAY),))
        for key, ip, name in ((PC_MAC, PC, "pc"), (CONSOLE_MAC, CONSOLE, "console")):
            c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (key, ip, "LAN", name, NOW - 20 * DAY, NOW - 3600))
        c.commit()
        # last week's archive: the console already uses Teredo, so the first run learns it without a finding
        old = os.path.join(ida.LOGDIR, "2025-01-01")
        os.makedirs(old, exist_ok=True)
        with gzip.open(os.path.join(old, "tunnel.2000-2100.log.gz"), "wt") as fh:
            fh.write(json.dumps(discover("Eold", CONSOLE)) + "\n")

        # tunnels: the inner records carry no MAC, only their outer connection's id
        outer = conn(CONSOLE, TEREDO_SERVER, 3544, mac=CONSOLE_MAC, proto="udp", service="teredo", uid="Touter")
        inner = [conn(TEREDO, NET6, 443, out=650_000_000, inb=2_000_000, tunnel_parents=["Touter"]),
                 conn("2001:db8:9::99", TEREDO, 3074, proto="udp", out=200, inb=200, tunnel_parents=["Touter"])]
        f = hour(c, [conn(CONSOLE, "198.51.100.3", 443, mac=CONSOLE_MAC), outer] + inner, [discover("Touter", CONSOLE)])
        self.assertTrue(any(x[2] == "upload" and CONSOLE_MAC in x[0] for x in f), f)
        self.assertEqual(ida.V6_HOME.get(TEREDO), "LAN")
        self.assertFalse(of(f, "ip_tunnel"), "learned from the archive")
        f = hour(c, [conn(TEREDO, "2001:db8:ffff::20", 443, out=700_000_000, tunnel_parents=["Touter"])])
        self.assertTrue(any(x[2] == "upload" and CONSOLE_MAC in x[0] for x in f), "inner records alone, an hour later")
        f = hour(c, [conn(CONSOLE, "198.51.100.4", 443, mac=CONSOLE_MAC, proto="udp", service="quic,ssl,ayiya")])
        self.assertFalse(of(f, "ip_tunnel"), "Zeek calling QUIC 'ayiya' isn't a tunnel")

        # a new device starts Teredo: a note in the check's first day, medium after it
        f = hour(c, [conn(PC, TEREDO_SERVER, 3544, mac=PC_MAC, proto="udp", uid="Tpc")], [discover("Tpc", PC)])
        self.assertEqual([x[1] for x in of(f, "ip_tunnel")], ["info"], f)
        c.execute("UPDATE meta SET v=? WHERE k='tunnel_since'", (str(NOW - 3 * DAY),))
        c.execute("DELETE FROM tunnel_seen WHERE device=?", (PC_MAC,))
        c.execute("DELETE FROM findings WHERE kind='ip_tunnel'")
        f = hour(c, [conn(PC, TEREDO_SERVER, 3544, mac=PC_MAC, proto="udp", uid="Tpc2")], [discover("Tpc2", PC)])
        t = of(f, "ip_tunnel")
        self.assertTrue(len(t) == 1 and t[0][1] == "medium" and "Teredo" in t[0][3], f)

        # native IPv6 from a known device's MAC
        f = hour(c, [conn(PC, "198.51.100.5", 443, mac=PC_MAC), conn(PC6, NET6, 443, out=600_000_000, mac=PC_MAC)])
        self.assertTrue(any(x[2] == "upload" and PC_MAC in x[0] for x in f), f)
        self.assertEqual(ida.V6_HOME.get(PC6), "LAN")
        self.assertEqual(c.execute("SELECT ip FROM devices WHERE key=?", (PC_MAC,)).fetchone(), (PC,))
        f = hour(c, [conn(NET6, PC6, 22, mac=GW_MAC)])
        self.assertTrue(of(f, "inbound"), "a connection from the internet to the PC's IPv6 address")
        f = hour(c, [conn("2001:db8:9:9::99", NET6, 443, out=600_000_000, mac="02:00:00:00:09:99")])
        self.assertFalse(of(f, "upload"), "IPv6 from a MAC that isn't a known device")
        many = [conn(f"2001:db8:1::{i}", NET6, 443, mac=PC_MAC) for i in range(1, 8)] + [conn(PC, "198.51.100.6", 443, mac=PC_MAC)]
        self.assertNotIn(PC_MAC, ida.router_macs(many))
        self.assertFalse(ida._v6_mine("::4739:0:0:2c:7efd") or ida._v6_mine("fe80::1"))
        ida.V6_HOME.clear()
        ida.load_v6(c, NOW)
        self.assertEqual(ida.V6_HOME.get(PC6), "LAN")

        # private networks that aren't yours: only answered ones
        f = hour(c, [conn(PC, "10.9.8.7", 41641, state="S0", proto="udp", out=40, inb=0, mac=PC_MAC),
                     conn(PC, "192.168.77.24", 7680, state="S0", out=0, inb=0, mac=PC_MAC)])
        self.assertFalse(of(f, "foreign_private"))
        f = hour(c, [conn(PC, "192.168.100.1", 80, out=900, inb=40_000, mac=PC_MAC)])
        self.assertEqual([x[1] for x in of(f, "foreign_private")], ["medium"], f)
        f = hour(c, [conn(CONSOLE, "172.20.5.5", 445, out=8_000_000, inb=10_000, mac=CONSOLE_MAC)])
        self.assertEqual([x[1] for x in of(f, "foreign_private")], ["high"], f)
        self.assertFalse(ida.is_foreign_private("192.168.60.5") or ida.is_foreign_private("169.254.1.1"))
        self.assertTrue(ida.is_foreign_private("10.1.2.3"))

        # devices without one of your addresses
        f = hour(c, [conn("169.254.10.20", "224.0.0.252", 5355, state="S0", proto="udp", mac=CONSOLE_MAC),
                     conn("10.99.0.5", PC, 445, state="S0", mac="02:00:00:00:09:05"),
                     conn("0.0.0.0", "255.255.255.255", 67, state="S0", proto="udp", mac="02:00:00:00:09:06")],
                 lan=[{"ts": NOW - 1000, "kind": "arp_req", "mac": "02:00:00:00:09:07", "ip": "172.16.5.5",
                       "target": "172.16.5.1"}])
        sa = {x[0]: x for x in of(f, "stray_address")}
        self.assertEqual(sa[f"stray_address|{CONSOLE_MAC}|169.254"][1], "low")
        self.assertEqual(sa["stray_address|02:00:00:00:09:05|10.99.0.5"][1], "medium")
        self.assertIn("stray_address|02:00:00:00:09:07|172.16.5.5", sa)
        self.assertEqual(len(sa), 3, sorted(sa))
        f = hour(c, [conn("169.254.200.9", "224.0.0.251", 5353, state="S0", proto="udp", mac=CONSOLE_MAC)])
        self.assertFalse(of(f, "stray_address"), "a new self-assigned address the next hour isn't new")


if __name__ == "__main__":
    unittest.main()
