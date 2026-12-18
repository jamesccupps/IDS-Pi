"""ids-analyze's local-network checks (lan.log from zeek/lan-watch.zeek: ARP, DHCP, IPv6 router and neighbor adverts)
and the made-up domain name (DGA) check. Each rule fires on its attack and stays quiet on its known false alarms."""
import json, os, sys, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import load, make_site, write_log  # noqa: E402

ROOT, SITE = make_site()
ida = load("bin/ids-analyze.py", "ida_lan_test")
NOW = time.time()
ida.now = lambda: NOW
T = NOW - 1800


def doc_mac(n):
    """A MAC from the range RFC 7042 sets aside for documentation (00-00-5E-00-53-xx): never a real device's."""
    return f"00:00:5e:00:53:{n:02x}"


ROUTER, VICTIM, EVIL, SCANNER = doc_mac(0x01), doc_mac(0x50), doc_mac(0x66), doc_mac(0x77)
PHONE_A, PHONE_B = "02:00:00:00:53:a1", "02:00:00:00:53:b2"  # private (locally administered) MACs, as phones pick
GW = "192.168.1.1"


class Names:
    def by_own_mac(self, mac, ip):
        return f"Test device [{mac}]"

    def label(self, key, ip=None, dhcp=None):
        return f"Test device ({ip or key})"


NAMES = Names()


def fresh(since=NOW - 3 * 86400):
    """An empty analysis state whose LAN check started at `since` (past the first day unless told otherwise)."""
    c = ida.db()
    for t in ("findings", "devices"):
        c.execute(f"DELETE FROM {t}")
    c.execute("DELETE FROM meta WHERE k LIKE 'lan_%'")
    c.execute("INSERT INTO meta VALUES('lan_since', ?)", (str(since),))
    c.commit()
    return c


def arp(ts, mac, ip, target, kind="arp_req"):
    return {"ts": ts, "kind": kind, "mac": mac, "eth": mac, "ip": ip, "target": target}


def router_conn(ts):
    """The router's own traffic from its address: what proves its MAC."""
    return {"ts": ts, "id.orig_h": GW, "id.resp_h": "192.168.1.20", "orig_l2_addr": ROUTER, "proto": "udp",
            "id.orig_p": 53, "id.resp_p": 50000, "resp_pkts": 1}


def run(c, recs, conns=(), t=None):
    before = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    ida.lan_check(c, NAMES, recs, list(conns), t or NOW)
    c.commit()
    return c.execute("SELECT key, severity, kind, detail FROM findings ORDER BY rowid").fetchall()[before:]


def kinds(f):
    return [x[2] for x in f]


class RouterAddress(unittest.TestCase):
    def setUp(self):
        self.c = fresh()
        run(self.c, [arp(T, ROUTER, GW, "192.168.1.20")], [router_conn(T)])

    def tearDown(self):
        self.c.close()

    def test_pinned_from_its_own_traffic(self):
        self.assertEqual(ida.lan_state(self.c)["pins"][GW]["mac"], ROUTER)

    def test_a_claim_twice_within_two_minutes(self):
        self.assertEqual(run(self.c, [arp(T + 10, EVIL, GW, "192.168.1.20", "arp_rep")]), [])
        f = run(self.c, [arp(T + 12, EVIL, GW, "192.168.1.20", "arp_rep")])
        self.assertEqual([(x[1], x[2]) for x in f], [("high", "gateway_claim")])
        self.assertIn(ROUTER, f[0][3])

    def test_a_record_read_twice_counts_once(self):  # the hourly run reads what the 5-minute one already read
        run(self.c, [arp(T + 10, EVIL, GW, "x", "arp_rep")])
        self.assertEqual(run(self.c, [arp(T + 10, EVIL, GW, "x", "arp_rep")]), [])

    def test_claims_minutes_apart_and_failover_macs(self):
        self.assertEqual(run(self.c, [arp(T + 10, EVIL, GW, "x", "arp_rep"), arp(T + 400, EVIL, GW, "x", "arp_rep")]), [])
        vrrp = ida.FAILOVER_MACS[0] + "07"  # a VRRP virtual router MAC
        self.assertEqual(run(self.c, [arp(T + 500, vrrp, GW, "x", "arp_rep"), arp(T + 501, vrrp, GW, "x", "arp_rep")]), [])

    def test_a_router_unheard_for_a_day_was_replaced(self):
        c = fresh()
        run(c, [arp(T - 2 * 86400, ROUTER, GW, "x")], [router_conn(T - 2 * 86400)], t=T - 2 * 86400)
        f = run(c, [arp(T, EVIL, GW, "x", "arp_rep")], t=T)
        self.assertEqual([(x[1], x[2]) for x in f], [("medium", "gateway_changed")])
        c.close()

    def test_the_routers_own_traffic_takes_a_wrong_pin_back(self):
        c = fresh()
        f = run(c, [arp(T, EVIL, GW, "x", "arp_rep"), arp(T + 1, ROUTER, GW, "x"),
                    arp(T + 2, EVIL, GW, "x", "arp_rep"), arp(T + 3, EVIL, GW, "x", "arp_rep")], [router_conn(T + 1)])
        self.assertEqual(ida.lan_state(c)["pins"][GW]["mac"], ROUTER)
        self.assertEqual(kinds(f), ["gateway_claim"])
        c.close()


class OtherAddresses(unittest.TestCase):
    def test_taken_while_its_owner_is_talking(self):
        c = fresh()
        run(c, [arp(T, VICTIM, "192.168.1.50", GW)])
        f = run(c, [arp(T + 60, EVIL, "192.168.1.50", GW, "arp_rep"), arp(T + 62, EVIL, "192.168.1.50", GW, "arp_rep")])
        self.assertEqual([(x[1], x[2]) for x in f], [("high", "arp_spoof")])
        self.assertIn(VICTIM, f[0][3])
        f = run(c, [arp(T + 70, VICTIM, "192.168.1.50", GW), arp(T + 71, VICTIM, "192.168.1.50", GW),
                    arp(T + 80, EVIL, "192.168.1.50", GW), arp(T + 81, EVIL, "192.168.1.50", GW)])
        self.assertEqual([x[0] for x in f], [f"arp_spoof|192.168.1.50|{VICTIM}"])  # taking it back; then the same one
        c.close()

    def test_handed_on_after_its_owner_left(self):
        c = fresh()
        run(c, [arp(T - 7200, VICTIM, "192.168.1.51", GW)], t=T - 7200)
        self.assertEqual(run(c, [arp(T, EVIL, "192.168.1.51", "x"), arp(T + 3, EVIL, "192.168.1.51", "x")]), [])
        c.close()

    def test_two_private_macs_are_medium(self):
        c = fresh()
        run(c, [arp(T, PHONE_A, "192.168.1.52", GW)])
        f = run(c, [arp(T + 30, PHONE_B, "192.168.1.52", "x"), arp(T + 31, PHONE_B, "192.168.1.52", "x")])
        self.assertEqual([x[1] for x in f], ["medium"])
        c.close()

    def test_the_sensors_own_address_is_left_out(self):
        c = fresh()
        s = "192.168.1.250"
        self.assertEqual(run(c, [arp(T, VICTIM, s, "x"), arp(T + 1, EVIL, s, "x"), arp(T + 2, EVIL, s, "x")]), [])
        c.close()


class ManyAddresses(unittest.TestCase):
    def test_one_mac_claiming_eight(self):
        c = fresh()
        f = run(c, [arp(T + i * 30, EVIL, f"192.168.1.{100 + i}", GW, "arp_rep") for i in range(8)])
        self.assertIn(("high", "arp_many_ips"), [(x[1], x[2]) for x in f])
        c.close()

    def test_five_in_any_ten_minutes_is_not(self):
        c = fresh()
        f = run(c, [arp(T + i * 150, EVIL, f"192.168.1.{100 + i}", GW, "arp_rep") for i in range(8)])
        self.assertNotIn("arp_many_ips", kinds(f))
        c.close()

    def test_the_router_answering_for_all_its_addresses(self):
        c = fresh()
        recs = [arp(T + i, ROUTER, ip, "192.168.1.20", "arp_rep") for i, ip in enumerate(sorted(ida.GATEWAYS))]
        self.assertEqual(run(c, recs + [arp(T + 9, ROUTER, GW, "x")], [router_conn(T)]), [])
        c.close()

    def test_a_wifi_extender_in_the_first_day_is_learned(self):
        c = fresh(since=T - 3600)
        f = run(c, [arp(T + i * 30, EVIL, f"192.168.1.{100 + i}", GW, "arp_rep") for i in range(8)])
        self.assertEqual([(x[1], x[2]) for x in f], [("info", "lan_learned")])
        self.assertIn("extender", f[0][3])
        c.execute("UPDATE meta SET v=? WHERE k='lan_since'", (str(NOW - 3 * 86400),))
        f = run(c, [arp(T + 900 + i * 30, EVIL, f"192.168.1.{120 + i}", GW, "arp_rep") for i in range(8)])
        self.assertNotIn("arp_many_ips", kinds(f))
        c.close()


class Sweeps(unittest.TestCase):
    SIP = "192.168.1.77"

    def sweep(self, c, ip=SIP, net="192.168.1", every=0.5, mac=SCANNER, conns=()):
        return run(c, [arp(T + i * every, mac, ip, f"{net}.{150 + i}") for i in range(30)], conns)

    def test_thirty_unused_addresses_in_fifteen_seconds(self):
        c = fresh()
        f = self.sweep(c)
        self.assertEqual([(x[1], x[2]) for x in f], [("medium", "arp_sweep")])
        self.assertIn("asked who has 30 addresses", f[0][3])
        self.assertIn("30 of them silent for the past 7 days", f[0][3])
        self.assertEqual(run(c, [arp(T + 100 + i * 0.5, SCANNER, self.SIP, f"192.168.1.{150 + i}") for i in range(30)]), [])
        c.close()

    def test_from_an_iot_or_guest_device_is_high(self):
        for ip, net in (("192.168.60.77", "192.168.60"), ("192.168.50.77", "192.168.50")):
            c = fresh()
            self.assertEqual([x[1] for x in self.sweep(c, ip, net)], ["high"], ip)
            c.close()

    def test_not_twenty_four_in_any_minute(self):
        c = fresh()
        self.assertEqual(self.sweep(c, every=3), [])
        c.close()

    def test_devices_that_are_there(self):  # a hub polling its plugs
        c = fresh()
        for i in range(30):
            c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (f"m{i}", f"192.168.1.{150 + i}", "LAN", "",
                                                                  NOW - 86400, T - 3600))
        c.commit()
        self.assertEqual(self.sweep(c), [])
        c.close()

    def test_addresses_heard_in_connections(self):
        c = fresh()
        conns = [{"ts": T - 600, "id.orig_h": f"192.168.1.{150 + i}", "id.resp_h": "198.51.100.7", "resp_pkts": 3}
                 for i in range(20)]
        self.assertEqual(self.sweep(c, conns=conns), [])  # 10 unused: under 12
        c.close()

    def test_the_router_asking_for_its_pool(self):
        c = fresh()
        self.assertEqual(self.sweep(c, ip=GW, mac=ROUTER, conns=[router_conn(T)]), [])
        c.close()

    def test_announcing_ones_own_address_is_not_asking(self):
        c = fresh()
        f = run(c, [arp(T + i * 0.5, SCANNER, f"192.168.1.{150 + i}", f"192.168.1.{150 + i}") for i in range(30)])
        self.assertNotIn("arp_sweep", kinds(f))
        c.close()

    def test_not_judged_in_the_first_hour(self):  # on a new sensor every device is still unheard
        c = fresh(since=T - 1800)
        self.assertEqual(self.sweep(c), [])
        c.close()


def dhcp(ts, mac, ip, server, typ="OFFER"):
    return {"ts": ts, "kind": "dhcp", "mac": mac, "eth": mac, "ip": ip, "target": server, "detail": typ}


class ServersAndRouters(unittest.TestCase):
    def test_dhcp_learned_in_the_first_day_then_new_ones_reported(self):
        c = fresh(since=NOW - 3600)
        f = run(c, [dhcp(T, doc_mac(0x05), "192.168.1.5", "192.168.1.5")])
        self.assertEqual([(x[1], x[2]) for x in f], [("info", "lan_learned")])
        self.assertIn("DHCP server", f[0][3])
        c.execute("UPDATE meta SET v=? WHERE k='lan_since'", (str(NOW - 3 * 86400),))
        self.assertEqual(run(c, [dhcp(T + 60, doc_mac(0x05), "192.168.1.5", "192.168.1.5", "ACK")]), [])
        f = run(c, [dhcp(T + 120, EVIL, "192.168.1.66", "192.168.1.66")])
        self.assertEqual([(x[1], x[2]) for x in f], [("high", "rogue_dhcp")])
        self.assertIn("OFFER", f[0][3])
        self.assertEqual(run(c, [dhcp(T + 180, EVIL, "192.168.1.66", "192.168.1.66")]), [])  # once a day
        self.assertEqual(run(c, [dhcp(T + 200, ROUTER, GW, GW, "ACK")], [router_conn(T)]), [])  # the router's own
        c.close()

    def test_ipv6_router_and_dhcpv6_server_after_the_first_day(self):
        c = fresh()
        f = run(c, [{"ts": T, "kind": "ra", "mac": EVIL, "eth": EVIL, "ip": "fe80::66", "detail": "lifetime 1800s"}])
        self.assertEqual(kinds(f), ["rogue_ra"])
        self.assertIn("mitm6", f[0][3])
        f = run(c, [], [{"ts": T + 400, "proto": "udp", "id.orig_h": "fe80::66", "id.orig_p": 547,
                         "id.resp_h": "fe80::50", "id.resp_p": 546, "orig_l2_addr": EVIL, "resp_pkts": 0}])
        self.assertEqual(kinds(f), ["rogue_dhcp6"])
        f = run(c, [], [{"ts": T + 400, "proto": "udp", "id.orig_h": "fe80::50", "id.orig_p": 546,
                         "id.resp_h": "ff02::1:2", "id.resp_p": 547, "resp_pkts": 0}])
        self.assertEqual(f, [])  # a device asking is not a server
        c.close()

    def test_a_learned_ipv6_router_is_pinned_against_neighbor_advert_claims(self):
        c = fresh(since=NOW - 3600)
        rtr = doc_mac(0x06)
        f = run(c, [{"ts": T, "kind": "ra", "mac": rtr, "eth": rtr, "ip": "fe80::6", "detail": "lifetime 1800s"}])
        self.assertEqual(kinds(f), ["lan_learned"])
        self.assertEqual(ida.lan_state(c)["pins"]["fe80::6"]["mac"], rtr)
        na = [{"ts": T + s, "kind": "na", "mac": EVIL, "eth": EVIL, "ip": "fe80::66", "target": "fe80::6", "detail": ""}
              for s in (10, 11)]
        f = run(c, na)
        self.assertEqual(kinds(f), ["gateway_claim"])
        self.assertIn("IPv6", f[0][3])
        c.close()


class Robustness(unittest.TestCase):
    def test_junk_records(self):
        c = fresh()
        junk = [{"ts": "x"}, {"kind": "arp_req"}, arp(T, "", "192.168.1.9", "x"), arp(T, "zz", None, None),
                {"ts": T, "kind": "dhcp"}, {"ts": T, "kind": "na", "target": None}]
        self.assertEqual(run(c, junk), [])
        c.close()

    def test_an_unreadable_saved_state_starts_again(self):
        c = fresh()
        c.execute("INSERT OR REPLACE INTO meta VALUES('lan_state', 'not json')")
        self.assertEqual(run(c, []), [])
        st = ida.lan_state(c)
        self.assertEqual(st["cursor"], 0)
        self.assertIn("seeded", st)  # the first run reads the device table for addresses in use
        c.close()

    def test_the_state_stays_small(self):
        c = fresh()
        run(c, [arp(NOW - 40 * 86400, VICTIM, "192.168.1.40", "x")], t=NOW - 40 * 86400)
        run(c, [arp(NOW - 10, VICTIM, "192.168.1.41", "x")])
        st = json.loads(c.execute("SELECT v FROM meta WHERE k='lan_state'").fetchone()[0])
        self.assertNotIn("192.168.1.40", st["heard"])
        self.assertNotIn("192.168.1.40", st["binds"])
        self.assertIn("192.168.1.41", st["heard"])
        c.close()

    def test_a_fault_never_stops_the_checks_around_it(self):
        c = fresh()
        orig = ida.lan_check
        ida.lan_check = lambda *a, **k: 1 / 0
        try:
            self.assertEqual(ida.lan_safely(c, NAMES, [], []), 0)
        finally:
            ida.lan_check = orig
        c.close()


class MadeUpNames(unittest.TestCase):
    def test_made_up(self):
        for lab in ("xkqzvbnmqt", "rlbxz0bb9g4vyxm", "jp8tq6fzdpx9l", "pqoiv218xhf"):
            self.assertTrue(ida.looks_generated(lab), (lab, ida.dga_score(lab)))

    def test_real_names(self):
        for lab in ("google", "microsoft", "cloudflare", "buzzfeed", "crazyegg", "crwdcntrl", "steampowered",
                    "homeassistant", "tplinkcloud", "nflxvideo", "xn--bcher-kva", "amazonaws", "playstation",
                    "duckduckgo", "wikipedia", "xkqzvbn"):
            self.assertFalse(ida.looks_generated(lab), (lab, ida.dga_score(lab)))

    def test_only_the_registered_label_is_judged(self):
        self.assertIsNone(ida.generated_domain("a1b2c3d4e5f6g7.cloudfront.net"))
        self.assertEqual(ida.generated_domain("www.xkqzvbnmqtw.com"), "xkqzvbnmqtw.com")
        self.assertEqual(ida.generated_domain("x.y.xkqzvbnmqtw.co.uk"), "xkqzvbnmqtw.co.uk")

    def test_local_names_lookups_and_ad_domains(self):
        for q in ("xkqzvbnmqtw.local", "xkqzvbnmqtw.home.arpa", "kqzyfj.com", "mfadsrvr.com", "", None, "192.168.1.1"):
            self.assertIsNone(ida.generated_domain(q), q)

    def test_an_hour_with_six_made_up_names(self):
        c = fresh()
        d = os.path.join(ROOT, "lan-hour")
        os.makedirs(d, exist_ok=True)
        dns = [{"ts": NOW - 600 + i, "uid": f"C{i}", "id.orig_h": "192.168.1.33", "id.resp_h": GW,
                "query": f"{lab}.com", "rcode_name": "NXDOMAIN"}
               for i, lab in enumerate(("xkqzvbnmqtw", "rlbxzbbvyxmq", "jptqfzdpxlkw", "pqoivxhfzzqk", "ndrtpxrxhzxq",
                                        "wgvwxrkwugqz"))]
        dns.append({"ts": NOW - 500, "uid": "D1", "id.orig_h": "192.168.1.34", "id.resp_h": GW,
                    "query": "xkqzvbnmqtw.com", "rcode_name": "NXDOMAIN"})
        files = {"dns": write_log(os.path.join(d, "dns.log"), dns),
                 "conn": write_log(os.path.join(d, "conn.log"), [{"ts": NOW - 600, "uid": "C0", "id.orig_h": "192.168.1.33",
                                                                 "id.resp_h": GW, "id.orig_p": 5000, "id.resp_p": 53,
                                                                 "proto": "udp", "conn_state": "SF"}]),
                 "lan": write_log(os.path.join(d, "lan.log"), []), "_end": NOW}
        ida._RELAYS = {}
        ida.analyze_hour(c, NAMES, "test-hour", files, None)
        rows = c.execute("SELECT severity, device, detail FROM findings WHERE kind='dns_dga'").fetchall()
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0][:2], ("high", "192.168.1.33"))
        self.assertIn("6 domains", rows[0][2])
        self.assertIsNotNone(c.execute("SELECT 1 FROM meta WHERE k='lan_state'").fetchone())  # the LAN check ran
        c.close()


if __name__ == "__main__":
    unittest.main()
