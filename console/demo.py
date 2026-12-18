"""Demo mode for the console: made-up data for screenshots and for trying the pages on any computer.

    python3 console/app.py demo [port] [folder]      # default port 8100; the data goes in a new temp folder

Everything here is invented: the networks are example private ranges, the devices have locally-administered MAC
addresses (02:00:...), and every internet address is from the documentation ranges (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24), which never appear on the real internet. No real network is read, nothing is
captured, and no request leaves the computer: Explain answers with a canned text.
"""
import importlib.util, json, os, random, sqlite3, struct, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib")]
import ids_site  # noqa: E402

NETWORKS = {"LAN": "192.168.1.0/24", "IoT": "192.168.60.0/24", "Guest": "192.168.50.0/24"}
SENSOR = "192.168.1.250"
DEVICES = [  # mac, ip, name, vendor, kind
    ("02:00:00:00:01:20", "192.168.1.20", "Office PC", "Example PC Co", "pc"),
    ("02:00:00:00:01:21", "192.168.1.21", "Laptop", "Example PC Co", "pc"),
    ("02:00:00:00:01:30", "192.168.1.30", "Phone", "Example Phones", "phone"),
    ("02:00:00:00:01:31", "192.168.1.31", "Tablet", "Example Phones", "phone"),
    ("02:00:00:00:01:40", "192.168.1.40", "NAS", "Example Storage", "nas"),
    ("02:00:00:00:01:50", "192.168.1.50", "Printer", "Example Printers", "iot"),
    ("02:00:00:00:28:10", "192.168.60.10", "Living room TV", "Example TVs", "tv"),
    ("02:00:00:00:28:11", "192.168.60.11", "Thermostat", "Example Climate", "iot"),
    ("02:00:00:00:28:12", "192.168.60.12", "Porch camera", "Example Cameras", "camera"),
    ("02:00:00:00:28:13", "192.168.60.13", "Smart plug", "Example Plugs", "iot"),
    ("02:00:00:00:28:14", "192.168.60.14", "Robot vacuum", "Example Robots", "iot"),
    ("02:00:00:00:32:20", "192.168.50.20", "Guest phone", "Example Phones", "phone"),
]
ROUTER_MAC = "02:00:00:00:00:01"
# Destinations: (host, ip, country, port, proto, typical bytes up, down, which device kinds use it)
DESTS = [
    ("www.youtube.com", "203.0.113.10", "US", 443, "tcp", 4e4, 3e6, {"pc", "phone", "tv"}),
    ("rr3---sn-example.googlevideo.com", "203.0.113.11", "US", 443, "udp", 6e4, 1.2e7, {"tv", "phone"}),
    ("api.netflix.com", "203.0.113.20", "US", 443, "tcp", 3e4, 2.5e7, {"tv"}),
    ("outlook.office.com", "198.51.100.30", "US", 443, "tcp", 4e5, 3e6, {"pc"}),
    ("github.com", "198.51.100.40", "US", 443, "tcp", 2e5, 5e6, {"pc"}),
    ("s3.amazonaws.com", "198.51.100.50", "US", 443, "tcp", 1.5e6, 3e5, {"nas"}),
    ("time.example.net", "192.0.2.123", "DE", 123, "udp", 90, 90, {"iot", "camera", "tv", "nas"}),
    ("cloud.example-thermostat.com", "192.0.2.40", "US", 8883, "tcp", 2e3, 4e3, {"iot"}),
    ("events.example-cameras.com", "192.0.2.50", "NL", 443, "tcp", 4e5, 2e4, {"camera"}),
    ("updates.example-tv.com", "192.0.2.60", "KR", 443, "tcp", 1e4, 8e5, {"tv"}),
    ("api.example-robots.cn", "192.0.2.70", "CN", 443, "tcp", 3e3, 6e3, {"iot"}),
    ("push.example-phones.com", "198.51.100.80", "US", 5223, "tcp", 2e3, 3e3, {"phone"}),
    ("dns.google", "198.51.100.88", "US", 853, "tcp", 3e3, 4e3, {"phone"}),
    ("static.example-cdn.net", "198.51.100.90", "GB", 443, "tcp", 1e4, 6e5, {"pc", "phone", "tv"}),
]
OWNERS = {"203.0.113.": "Example Video", "198.51.100.": "Example Cloud", "192.0.2.": "Example Hosting"}


def is_public(ip):
    """Demo's own idea of 'the internet': the documentation ranges count as public here."""
    if any(str(ip or "").startswith(p) for p in OWNERS):
        return True
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


def owner(ip):
    for prefix, name in OWNERS.items():
        if str(ip or "").startswith(prefix):
            return {"asn": 64500 + len(prefix), "org": name + " Inc.", "short": name}
    return None


# ------------------------------------------------------------------ the folder and settings

def build(root=None):
    """A temp folder with demo site settings and the files the console reads; returns the Site."""
    root = root or tempfile.mkdtemp(prefix="ids-pi-demo-")
    data = {"sensor_name": "ids-pi", "sensor_ips": [SENSOR], "networks": NETWORKS,
            "gateways": ["192.168.1.1", "192.168.60.1", "192.168.50.1"], "iot_networks": ["IoT"],
            "guest_networks": ["Guest"], "console_url": "http://127.0.0.1:8100", "home_country": "US",
            "notify": {"enabled": True}, "unifi": {"enabled": True}, "claude": {"enabled": True},
            "tailscale": {"enabled": False}, "decoy": {"enabled": True}}
    d = ids_site.for_root(root, data)
    site = ids_site.Site(d)
    for key in d["paths"]:
        if key not in ("eve", "suricata_rules"):
            os.makedirs(d["paths"][key], exist_ok=True)
    for key in ("eve", "suricata_rules"):
        os.makedirs(os.path.dirname(d["paths"][key]), exist_ok=True)
    os.makedirs(site.path("analyze", "reports"), exist_ok=True)
    with open(site.path("etc", "site.json"), "w") as f:
        json.dump(d, f, indent=1)
    os.environ["IDS_SITE"] = site.path("etc", "site.json")
    names = {mac: {"name": name, "hostname": name.lower().replace(" ", "-"), "ip": ip, "oui": vendor,
                   "network": site.net_of(ip)} for mac, ip, name, vendor, _ in DEVICES}
    names[ROUTER_MAC] = {"name": "Router", "hostname": "", "ip": "192.168.1.1", "oui": "Example Networks",
                         "network": "infrastructure", "unifi_device": True}
    with open(site.path("etc", "names.json"), "w") as f:
        json.dump(names, f, indent=1)
    with open(site.path("suricata_rules"), "w") as f:
        for sid, sig, *_ in ALERTS:
            f.write(f'alert ip any any -> any any (msg:"{sig}"; classtype:demo; sid:{sid}; rev:1; '
                    'metadata:created_at 2025_01_01;)\n')
    return site


# ------------------------------------------------------------------ the data

ALERTS = [  # sid, signature, sig_sev, rank, src mac index, dst ip, port, category
    (9000001, "ET MALWARE Possible Botnet Check-in to Example C2 (demo)", "Critical", 1, 9, "192.0.2.66", 443,
     "A Network Trojan was detected"),
    (9000002, "ET POLICY Outdated TLS 1.0 Client Hello", "Major", 2, 6, "192.0.2.60", 443, "Potential Corporate Privacy Violation"),
    (9000003, "ET SCAN Possible Telnet Login Attempt from IoT device", "Major", 2, 10, "192.168.1.40", 23, "Attempted Information Leak"),
    (9000004, "ET INFO Observed DNS Query to .cn TLD", "Minor", 3, 10, "192.168.1.1", 53, "Potentially Bad Traffic"),
    (9000005, "ET POLICY curl User-Agent Outbound", "Informational", 4, 0, "198.51.100.40", 80, "Attempted Information Leak"),
    (9000006, "SURICATA STREAM excessive retransmissions", None, 4, 4, "198.51.100.50", 443, "Generic Protocol Command Decode"),
]


def _uid(rng):
    return "C" + "".join(rng.choice("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(17))


def populate(app):
    rng = random.Random(42)
    now = time.time()
    start = now - 48 * 3600
    site = app.SITE
    c = app.db_connect()
    c.executescript(app.SCHEMA)
    c.execute("PRAGMA user_version = %d" % app.ROLLUP_VERSION)
    for col in ("payload TEXT", "http_url TEXT"):  # the console adds these on its first start; demo skips that path
        try:
            c.execute(f"ALTER TABLE alerts ADD COLUMN {col}")
        except sqlite3.OperationalError:
            pass
    conns, dns, hosts = [], [], []
    for mac, ip, name, vendor, kind in DEVICES:
        if kind == "phone" and name == "Guest phone":
            t_first = now - 5 * 3600
        else:
            t_first = start
        t = t_first
        busy = {"pc": 90, "phone": 60, "tv": 40, "nas": 30, "camera": 50, "iot": 25}[kind]
        while t < now:
            t += rng.expovariate(busy / 3600)
            if t >= now:
                break
            usable = [d for d in DESTS if kind in d[7]] or DESTS[:1]
            host, rip, cc, port, proto, up, down, _ = rng.choice(usable)
            hod = time.localtime(t).tm_hour
            scale = (1.8 if 18 <= hod <= 23 else 0.3 if 1 <= hod <= 6 else 1.0) * rng.uniform(0.3, 1.7)
            dur = rng.uniform(0.05, 120) if proto == "tcp" else rng.uniform(0.01, 30)
            uid = _uid(rng)
            ob, rb = int(up * scale), int(down * scale)
            conns.append((uid, t, ip, rng.randint(40000, 65000), rip, port, proto, "ssl" if port == 443 else None, dur,
                          ob, rb, "SF", "ShADadFf", max(1, ob // 1200), max(1, rb // 1200), None, mac, ROUTER_MAC,
                          None, 1, 0, host, cc))
            hosts.append((uid, t, host, "t13d1516h2_8daaf6152771_02713d6af862" if kind in ("pc", "phone") else
                          "t12d0909h1_ec4e1e15a1d6_7b1e0d0f9d52", "TLSv13", "ok", None, None))
            if rng.random() < 0.35:
                dns.append((t - 0.05, _uid(rng), ip, "192.168.1.1", host, "A", "NOERROR", rip))
        # local traffic: everyone reaches the NAS and the printer a bit
        for _ in range(rng.randint(20, 60)):
            t = rng.uniform(t_first, now)
            peer, port = rng.choice([("192.168.1.40", 445), ("192.168.1.50", 9100), ("192.168.1.1", 53)])
            if peer == ip:
                continue
            ob, rb = rng.randint(200, 2_000_000), rng.randint(200, 8_000_000)
            conns.append((_uid(rng), t, ip, rng.randint(40000, 65000), peer, port, "tcp" if port != 53 else "udp",
                          None, rng.uniform(0.01, 30), ob, rb, "SF", "ShADadFf", 4, 4, None, mac, None, None, 1, 1,
                          None, None))
    # the NAS's unusual night-time upload (the learning model's finding below)
    t = now - 9 * 3600
    conns.append((_uid(rng), t, "192.168.1.40", 51544, "198.51.100.50", 443, "tcp", "ssl", 1900, 1_830_000_000,
                  2_100_000, "SF", "ShADadFf", 1_300_000, 400_000, None, "02:00:00:00:01:40", ROUTER_MAC, None, 1, 0,
                  "s3.amazonaws.com", "US"))
    # the smart plug's steady check-ins to a bare address
    for i in range(400):
        t = now - 30 * 3600 + i * 270 + rng.uniform(-3, 3)
        conns.append((_uid(rng), t, "192.168.60.13", 50000 + i, "192.0.2.66", 443, "tcp", "ssl", 0.4, 600, 900, "SF",
                      "ShADadFf", 6, 5, None, "02:00:00:00:28:13", ROUTER_MAC, None, 1, 0, None, "RU"))
    # the TV retrying against a block rule: many servers, nothing answers
    for i in range(300):
        t = now - 6 * 3600 + i * 60
        conns.append((_uid(rng), t, "192.168.60.10", 40000 + i, f"203.0.113.{100 + i % 50}", 443, "tcp", None, 3.0,
                      0, 0, "S0", "S", 3, 0, None, "02:00:00:00:28:10", ROUTER_MAC, None, 1, 0, None, "US"))
    # the tablet's video that kept stopping (the Connection health tab): two clean downloads the day before, then
    # half an hour of short ones, each reset partway while the servers resend, on the far access point
    global _TROUBLE
    _TROUBLE = int((now - 140 * 60) // 300 * 300)
    tab_mac, tab_ip = "02:00:00:00:01:31", "192.168.1.31"
    for k, t in enumerate((now - 26 * 3600, now - 25 * 3600)):
        conns.append((_uid(rng), t, tab_ip, 52000 + k, "203.0.113.12", 443, "tcp", "ssl", 600, 90_000, 900_000_000,
                      "SF", "ShADadtFf", 30_000, 650_000, None, tab_mac, ROUTER_MAC, None, 1, 0,
                      "rr5---sn-example.googlevideo.com", "US"))
    for i in range(6):
        for j in range(3):
            t = _TROUBLE + i * 300 + 20 + j * 90
            conns.append((_uid(rng), t, tab_ip, 53000 + i * 3 + j, "203.0.113.13", 443, "tcp", "ssl", 30, 20_000,
                          15_000_000, ("RSTO", "RSTR")[j % 2], ("ShADadttTR", "ShADadttTr")[j % 2], 900, 11_000,
                          None, tab_mac, ROUTER_MAC, None, 1, 0, "rr2---sn-example.googlevideo.com", "US"))
    # lookups of names that don't exist, from the vacuum
    for i in range(60):
        dns.append((now - rng.uniform(0, 20 * 3600), _uid(rng), "192.168.60.14", "192.168.1.1",
                    f"x{rng.randint(10**6, 10**7)}.example-robots.cn", "A", "NXDOMAIN", ""))
    c.executemany("INSERT OR IGNORE INTO conn VALUES(" + ",".join("?" * 23) + ")", conns)
    c.executemany("INSERT OR IGNORE INTO uid_host(uid, ts, host, ja4, tls_version, validation, uri, user_agent) "
                  "VALUES(?,?,?,?,?,?,?,?)", hosts)
    c.executemany("INSERT OR IGNORE INTO dns VALUES(?,?,?,?,?,?,?,?)", dns)
    for mac, ip, name, *_ in DEVICES:
        c.execute("INSERT OR IGNORE INTO dhcp VALUES(?,?,?,?)", (now - rng.uniform(0, 40 * 3600), mac, ip,
                                                                  name.lower().replace(" ", "-")))
    # still-open connections (Zeek's conn_long)
    for mac, ip, rip, host, port, b in (("02:00:00:00:28:10", "192.168.60.10", "203.0.113.20", "api.netflix.com", 443, 2.4e9),
                                        ("02:00:00:00:01:20", "192.168.1.20", "198.51.100.30", "outlook.office.com", 443, 4.1e6),
                                        ("02:00:00:00:28:12", "192.168.60.12", "192.0.2.50", "events.example-cameras.com", 443, 3.8e8)):
        c.execute("INSERT OR REPLACE INTO conn_long VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (_uid(rng), now - 5400, ip, 51000, rip, port, "tcp", "ssl", 5400, int(b * 0.05), int(b), mac, 1, 0,
                   host, "US", now - 300))
    # alerts
    for sid, sig, sev, rank, di, dst, port, cat in ALERTS:
        mac, ip = DEVICES[di][0], DEVICES[di][1]
        for k in range({1: 3, 2: 5, 3: 12, 4: 80}[rank]):
            t = now - rng.uniform(0, 30 * 3600)
            payload = ("POST /gate.php HTTP/1.1..Host: 192.0.2.66..User-Agent: Mozilla/4.0..id=demo" if rank == 1 else
                       "GET /api/v1/status HTTP/1.1..Host: 198.51.100.40..User-Agent: curl/8.5.0" if sid == 9000005 else None)
            c.execute("INSERT OR IGNORE INTO alerts(ts, flow_id, sig_id, signature, category, severity, src_ip, src_port, "
                      "dest_ip, dest_port, proto, app_proto, community_id, host, vlan, sig_sev, rank, payload, http_url) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (t, rng.randint(1, 2**40), sid, sig, cat, {1: 1, 2: 2}.get(rank, 3), ip, rng.randint(40000, 65000),
                       dst, port, "TCP", "http" if port == 80 else "tls", None, None, None, sev, rank, payload,
                       "198.51.100.40/api/v1/status" if sid == 9000005 else None))
    # Zeek notices and intel
    c.execute("INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?,?,?)",
              (now - 2 * 3600, "DomainIntel::Malicious_Domain",
               "DNS lookup of cdn.bad-example.test, on the malicious-domain list (as bad-example.test)", "192.168.60.13",
               "192.168.1.1", 53, _uid(rng)))
    c.execute("INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?,?,?)",
              (now - 3 * 3600, "Scan::Address_Scan", "192.168.60.10 scanned at least 25 unique hosts on port 443/tcp in 0m5s",
               "192.168.60.10", None, 443, None))
    c.execute("INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?,?,?)",
              (now - 20 * 3600, "SSL::Invalid_Server_Cert", "SSL certificate validation failed with (self signed certificate)",
               "192.168.1.50", "192.168.1.20", 443, None))
    c.execute("INSERT OR IGNORE INTO intel VALUES(?,?,?,?,?,?,?,?)",
              (now - 4 * 3600, _uid(rng), "192.168.1.21", "198.51.100.66", "198.51.100.66", "Intel::ADDR",
               "Conn::IN_RESP", "Tor exit list"))
    c.execute("INSERT OR REPLACE INTO software VALUES(?,?,?,?,?,?)",
              ("192.168.1.40", "HTTP::SERVER", "lighttpd", "1.4.59", "lighttpd/1.4.59", now - 3600))
    c.execute("INSERT OR REPLACE INTO software VALUES(?,?,?,?,?,?)",
              ("192.168.1.20", "HTTP::BROWSER", "curl", "8.5.0", "curl/8.5.0", now - 7200))
    # the live graph: one sample a minute for two days
    rows = []
    for m in range(48 * 60):
        t = int((now - m * 60) // 60 * 60)
        hod = time.localtime(t).tm_hour
        base = 9e6 if 18 <= hod <= 23 else 1.5e6 if 1 <= hod <= 6 else 4e6
        bps = base * rng.uniform(0.5, 1.6) + (2.5e8 if rng.random() < 0.01 else 0)
        rows.append((t, bps, bps / 8 / 700))
    c.executemany("INSERT OR REPLACE INTO rates VALUES(?,?,?)", rows)
    # Explain: a stored answer for two items, so the pages show what it looks like
    for key, text in CANNED.items():
        c.execute("INSERT OR REPLACE INTO explanations(key, ts, status, engine, model, text, sources, usage, cost, error, "
                  "progress, facts, user) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (key, now - 8 * 3600, "done", "claude", "claude-haiku-5-5", text, "[]",
                   json.dumps({"tool_calls": 3, "searches": 1}), 0.004, "", "", "{}", "demo"))
    # notes on two devices, as written on their pages
    c.executemany("INSERT OR REPLACE INTO device_notes VALUES(?,?,?,?)", [
        ("02:00:00:00:01:20", "Office PC. Backs up to the cloud most nights around 2 AM; a big upload then is normal.",
         now - 3 * 86400, "demo"),
        ("02:00:00:00:28:12", "Motion camera on the porch: only uploads when something moves.", now - 5 * 86400, "demo")])
    c.commit()
    c.close()
    ing = app.Ingest()      # the console's own rollup code builds the hourly totals from the rows above
    ing.rollup(start - 3600)
    ing.c.close()


CANNED = {
    "anomaly|nas|demo": (
        "Verdict: Probably harmless\nIn short: The NAS uploaded 1.8 GB at 3 AM, which matches a scheduled cloud "
        "backup.\n\nThis is **demo text**: in a real sensor Claude checks where the data went and what the device "
        "normally does at that hour.\n\nWhat to do:\n- Check the NAS's backup schedule; if a backup ran then, "
        "press It's normal."),
    "intel|192.168.1.21|198.51.100.66": (
        "Verdict: Worth a look\nIn short: The laptop talked to an address on the Tor exit list; Tor Browser or a "
        "VPN app would explain it.\n\nThis is **demo text**: in a real sensor Claude looks up who runs the address, "
        "what your network did with it and what the web says about it, then answers here.\n\nWhat to do:\n- Check "
        "whether Tor Browser or a privacy tool runs on the laptop.\n- If not, look at its other connections at that time."),
    "notice|DomainIntel::Malicious_Domain|192.168.60.13": (
        "Verdict: Concerning\nIn short: The smart plug looked up a domain on the malicious-domain list.\n\n**Demo "
        "text.** A plug has no reason to visit such a name; together with its steady check-ins to a bare address "
        "this deserves a closer look.\n\nWhat to do:\n- Unplug it or move it to a network with no internet access.\n"
        "- Download its saved packets from the Evidence page."),
}


def write_files(app):
    """Analysis database, evidence, reports, UniFi and phone-alert state."""
    rng = random.Random(7)
    now = time.time()
    site = app.SITE
    ida = _analyzer()
    c = ida.db()
    c.execute("UPDATE meta SET v=? WHERE k='first_run'", (str(now - 9 * 86400),))
    for mac, ip, name, vendor, kind in DEVICES:
        c.execute("INSERT OR REPLACE INTO devices VALUES(?,?,?,?,?,?)", (mac, ip, site.net_of(ip), "",
                                                                         now - 8 * 86400, now - 600))
    c.execute("INSERT OR REPLACE INTO processed VALUES(?, ?)", ("demo", now - 1500))
    names = ida.Names()
    lab = lambda i: names.label(DEVICES[i][0], DEVICES[i][1])
    F = [("high", "decoy", "192.168.1.21", f"{lab(1)} connected to the decoy on port 445 (file sharing (SMB)), "
          "139 (NetBIOS). Nothing legitimate uses it: a scan or something probing your network", "decoy|192.168.1.21", 1.2),
         ("medium", "anomaly", DEVICES[4][0], f"{lab(4)} behaved unusually (Sat 3 AM): uploaded 1.8 GB (usually ~20 MB "
          "around this time)", "anomaly|nas|demo", 8.6),
         ("medium", "beacon_ip", DEVICES[9][0], f"{lab(9)} checks in with bare IP 192.0.2.66 (Example Hosting) every "
          "270 s (400x in 24 h), no other device does", f"beacon|{DEVICES[9][0]}|192.0.2.66", 6),
         ("medium", "new_device", DEVICES[11][0], f"New device on Guest: {lab(11)}", f"new_device|{DEVICES[11][0]}", 4.8),
         ("medium", "into_lan", DEVICES[10][0], f"{lab(10)} on IoT connected into LAN: NAS (192.168.1.40) port 23 (14x)",
          f"into_lan|{DEVICES[10][0]}|192.168.1.40|23", 11),
         ("medium", "dns_nxdomain", "192.168.60.14", f"{lab(10)} looked up 160 names that don't exist in an hour "
          "(malware domain generation?), e.g. x1083921.example-robots.cn", "dns_nx|192.168.60.14", 14),
         ("info", "blocked_retrying", DEVICES[6][0], f"{lab(6)} keeps trying to reach the internet, which your UniFi "
          "rule \"TV: no internet\" blocks: 300 attempts to 50 servers in an hour, 0 answered (checked in the capture). "
          "Its scan alerts are this retrying and stay off the phone.", f"blocked|{DEVICES[6][0]}", 3),
         ("info", "sensor", site.name, "Suricata dropped 2.3% of packets for a few minutes (4,120 of 179,000) during a "
          "burst, then kept up again. The biggest transfer then: NAS (192.168.1.40) ↔ s3.amazonaws.com, 1,830 MB.",
          "sensor|drops|brief|demo", 9),
         ("info", "dns_bypass", "192.168.1.30", f"{lab(2)} uses outside DNS server 198.51.100.88", "ext_dns|192.168.1.30|198.51.100.88", 20)]
    # watched services: what each device has used (Insights), and one first use as a finding
    W = [(1, "relay-4c1f.net.anydesk.com", 3, 4.2e5, 2.1e6, 2.4, 2.2), (0, "remotedesktop-pa.googleapis.com", 96, 3.3e6, 2.8e7, 190, 5),
         (0, "discord.com", 412, 9.1e6, 6.4e7, 190, 0.3), (2, "discord.com", 238, 2.2e6, 3.9e7, 190, 1.1),
         (4, "api.telegram.org", 61, 1.1e5, 7.4e4, 120, 6)]  # device, server, conns, sent, received, first / last (hours ago)
    for i, host, n, sent, recv, first_h, last_h in W:
        svc = ida.watched(host)
        c.execute("INSERT OR REPLACE INTO svcseen VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                  (DEVICES[i][0], svc["id"], svc["cls"], svc["name"], now - first_h * 3600, now - last_h * 3600, n, int(sent),
                   int(recv), "", host))
    hit = {}
    for _ in range(W[0][2]):
        ida.svc_note(hit, DEVICES[1][0], ida.watched(W[0][1]), W[0][1], W[0][3] / W[0][2], W[0][4] / W[0][2], now - 2.4 * 3600)
    F.append(("medium", "remote_tool", DEVICES[1][0], ida.svc_text(lab(1), hit[(DEVICES[1][0], "anydesk.com")], "first"),
              f"remote_tool|{DEVICES[1][0]}|anydesk.com", 2.4))
    for sev, kind, dev, detail, key, hours_ago in F:
        t = now - hours_ago * 3600
        c.execute("INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?,?,?)", (key, t, t, 1, sev, kind, dev, detail))
    # the learning model: two weeks of hourly profiles per device, scored by the real code
    for mac, ip, name, vendor, kind in DEVICES:
        for h in range(14 * 24):
            endt = now - (14 * 24 - h) * 3600
            lt = time.localtime(endt - 1800)
            act = 1.8 if 18 <= lt.tm_hour <= 23 else 0.3 if 1 <= lt.tm_hour <= 6 else 1.0
            vec = {"out": rng.uniform(1e6, 2e7) * act, "inb": rng.uniform(1e7, 2e8) * act, "conns": rng.randint(20, 200) * act,
                   "dests": rng.randint(3, 30), "ports": rng.randint(1, 4), "ccs": rng.randint(1, 3), "lpeers": rng.randint(0, 3),
                   "failed": rng.randint(0, 5), "dns": rng.randint(10, 200), "nx": rng.randint(0, 3), "newd": rng.randint(0, 2)}
            if mac == DEVICES[4][0] and h == 14 * 24 - 9:
                vec["out"] = 1.83e9
            c.execute("INSERT OR REPLACE INTO feat VALUES(?,?,?,?,?,?,?,?)",
                      (f"demo-{h:04d}", mac, ip, endt, lt.tm_hour, lt.tm_wday, 3600, json.dumps(vec)))
    # two passes, as on a real sensor: the earlier hours train the Isolation Forest that scores the last day
    held = c.execute("SELECT * FROM feat WHERE endt > ?", (now - 86400,)).fetchall()
    c.execute("DELETE FROM feat WHERE endt > ?", (now - 86400,))
    c.commit()
    ida.learn(c, names)
    c.executemany("INSERT OR REPLACE INTO feat VALUES(?,?,?,?,?,?,?,?)", held)
    c.commit()
    ida.learn(c, names)
    c.execute("DELETE FROM findings WHERE kind = 'anomaly' AND key != 'anomaly|nas|demo'")  # keep the demo tidy
    c.commit()
    c.close()
    with open(site.path("analyze", "reports", time.strftime("%Y-%m-%d") + ".md"), "w") as f:
        f.write(REPORT)
    with open(site.path("analyze", "notify.json"), "w") as f:
        json.dump({"configured": True, "sent_24h": 3, "sent": [now - 3600, now - 7200, now - 20000],
                   "last_sent": now - 3600, "last_run": now - 60, "error": None}, f)
    with open(site.path("analyze", "backup.json"), "w") as f:
        json.dump({"last": now - 5 * 3600, "file": "ids-pi-demo.tar.gz", "size": "412K"}, f)
    # The daily accuracy checks (the demo has no archived logs to run them on: a made-up day, like the rest)
    with open(site.path("analyze", "accuracy.json"), "w") as f:
        json.dump({"ts": now - 5 * 3600, "since": now - 29 * 3600, "checks": [
            {"id": "conn_names", "title": "Connection names from lookups", "checked": 18240, "differ": 21,
             "what": "where a connection carried its own name and its device had also looked up one site at that "
                     "address, whether the lookup named the same site", "expect": "a few %",
             "detail": "21,630 connections named by themselves, 6,912 only by their device's lookup (shown as "
                       "\"looked up as\"), 24,488 with no name",
             "examples": ["lookup example.com, connection example.net (12)", "lookup example.org, connection "
                          "cdn.example (9)"]},
            {"id": "service_lookups", "title": "Remote-control and tunnel sightings from lookups", "checked": 2,
             "differ": 0, "what": "sightings named by a lookup, against the names the same device's other "
                                   "connections to that address carried that hour", "expect": "none", "examples": []},
            {"id": "device_addresses", "title": "Device addresses: UniFi vs the capture", "checked": 12, "differ": 1,
             "what": "each device the capture saw, by MAC: the address UniFi lists for it against the one it used",
             "expect": "few (a device that moved within the day)",
             "examples": ["Phone: UniFi 192.168.1.30, capture 192.168.1.44"]},
            {"id": "block_names", "title": "UniFi block events: device names", "checked": 4, "differ": 0,
             "what": "the device name in each UniFi block event against that device's own UniFi record",
             "expect": "none", "examples": []},
            {"id": "blocks_held", "title": "UniFi blocks vs the capture", "checked": 4, "differ": 0,
             "what": "UniFi block events whose traffic the capture saw (LAN side): whether any of it was answered",
             "expect": "none (an answer before a block can be normal for an intrusion-prevention block)",
             "examples": []},
            {"id": "scans", "title": "Scan findings", "checked": 0, "differ": 0,
             "what": "scan findings counted from connection attempts only (name lookups and discovery on ports 53, "
                     "137, 138, 1900, 3702, 5353, 5355 are left out)", "expect": "none", "examples": []}],
            "not_checked": ["Remote-control and tunnel findings against the programs installed on each device: needs "
                            "an installed-program list from an endpoint agent or inventory tool."]}, f)
    with open(site.path("console", "claude.json"), "w") as f:
        json.dump({"api_key": "demo-not-a-real-key-0000", "set_at": now - 6 * 86400, "set_by": "demo"}, f)
    # UniFi: the gateway's own blocks, a device block rule, and the capture's confirmation of it
    evs = [{"id": "demo1", "ts": now - 5 * 3600, "event": "THREAT_BLOCKED", "severity": "HIGH",
            "title": "Threat blocked", "src": "192.168.60.13", "src_name": "Smart plug", "src_mac": DEVICES[9][0],
            "dst": "192.0.2.66", "policy": None},
           {"id": "demo2", "ts": now - 3 * 3600, "event": "BLOCKED_BY_FIREWALL", "severity": "LOW",
            "title": "Blocked by firewall", "src": "192.168.60.10", "src_name": "Living room TV",
            "src_mac": DEVICES[6][0], "dst": "203.0.113.120", "policy": "TV: no internet"}]
    with open(site.path("unifi", "events.jsonl"), "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in evs)
    with open(site.path("unifi", "state.json"), "w") as f:
        json.dump({"configured": True, "last_run": now - 400, "error": None}, f)
    with open(site.path("unifi", "blocks.json"), "w") as f:
        json.dump({"ts": now - 400, "rules": [{"name": "TV: no internet", "action": "BLOCK", "macs": [DEVICES[6][0]],
                                               "ips": [], "dst_zone": "External", "dst_key": "external",
                                               "dst_any": True, "always": True}]}, f)
    write_wifi(now)
    with open(site.path("analyze", "blocked.json"), "w") as f:
        json.dump({DEVICES[6][0]: {"ip": DEVICES[6][1], "rule": "TV: no internet", "tries": 300, "answered": 0,
                                   "servers": 50, "hour": "demo", "ts": now - 3600}}, f)
    # evidence: two saved detections with a few packets each
    for kind, dev, peer, port, sev, title, key, hours_ago in (
            ("decoy", "192.168.1.21", SENSOR, 445, "high", "decoy", "decoy|192.168.1.21", 1.2),
            ("notice", "192.168.60.13", "192.0.2.66", 443, "high", "Malicious domain",
             "notice|DomainIntel::Malicious_Domain|192.168.60.13", 2)):
        t = now - hours_ago * 3600
        iid = time.strftime("%Y%m%d-%H%M%S", time.localtime(t)) + f"-{kind}-{rng.randrange(16**6):06x}"
        pcap = site.path("evidence", iid + ".pcap")
        n = write_pcap(pcap, dev, peer, port, t)
        meta = {"id": iid, "source": "finding" if kind == "decoy" else "notice", "kind": kind, "ts": t, "t0": t - 300,
                "t1": t + 300, "dev": dev, "peer": peer, "ports": [port], "severity": sev, "title": title,
                "detail": "made-up example", "key": key, "created": t + 600, "recording": "ring", "notes": [],
                "files": 2, "packets": {"flagged": n, "flagged_bytes": n * 80, "context": 0, "context_bytes": 0,
                                        "flows": 1, "cut": 0}, "pcap": iid + ".pcap", "bytes": os.path.getsize(pcap)}
        with open(site.path("evidence", iid + ".json"), "w") as f:
            json.dump(meta, f, indent=1)
    with open(site.path("evidence_state", "state.json"), "w") as f:
        json.dump({"last_run": now - 120, "pending": [], "cap_bytes": 20e9, "keep_days": 90, "error": None}, f)


_TROUBLE = 0  # when the tablet's bad half hour starts (populate sets it)


def write_wifi(now):
    """The Wi-Fi record (ids-unifi-sync --wifi) for three wireless devices over two days: a sample 20 s past every
    5-minute mark. The tablet moves to the far access point, has the bad half hour there (the access point resends
    35-42% of what it sends it) and moves back."""
    rng = random.Random(11)
    w = _sync().wifi_db()
    near, far = ("Hall AP", "na", 36), ("Office AP", "na", 149)
    devs = {"02:00:00:00:01:21": [far, -55, 0.02], "02:00:00:00:01:30": [near, -60, 0.02],
            "02:00:00:00:01:31": [near, -62, 0.03]}
    ctr = {m: [0, 0, 0, now - 3 * 86400] for m in devs}  # attempts, retries, tx_bytes, association time
    moves = {_TROUBLE - 1800: (far, -71, -63), _TROUBLE + 2400: (near, -61, -72)}
    samples, radios, events = [], [], []
    t = (now - 48 * 3600) // 300 * 300 + 20
    while t < now:
        for mt, (ap, sig, prev) in moves.items():
            if t - 300 < mt <= t:
                d = devs["02:00:00:00:01:31"]
                events.append((f"demo-move-{mt}", mt, "02:00:00:00:01:31", "moved", ap[0], d[0][0], ap[1],
                               str(ap[2]), sig, prev, json.dumps({"name": "Tablet"})))
                d[0], d[1] = ap, sig
                ctr["02:00:00:00:01:31"][3] = mt
        for mac, (ap, sig, share) in devs.items():
            c = ctr[mac]
            bad = mac == "02:00:00:00:01:31" and _TROUBLE + 300 < t <= _TROUBLE + 6 * 300 + 300
            sends = rng.randint(30_000, 45_000) if bad else rng.randint(300, 3_000)
            got = rng.randint(30_000_000, 60_000_000) if bad else rng.randint(40_000, 900_000)
            c[0] += sends
            c[1] += int(sends * (rng.uniform(0.35, 0.42) if bad else rng.uniform(0, share)))
            c[2] += got
            s = sig + rng.randint(-2, 2)
            samples.append((t, mac, None, ap[0], ap[1], ap[2], s, -95, 144_000 if s > -65 else 29_000,
                            173_000 if s > -65 else 24_000, c[1], c[0], None, 98, c[2], c[2] // 40, c[3]))
        for ap, busy, mine, n in ((near, 9, 4, 2), (far, 21, 6, 2)):
            radios.append((t, ap[0], ap[1], ap[2], busy + rng.randint(-2, 2), mine, n, None))
        t += 300
    with w:
        w.executemany("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", samples)
        w.executemany("INSERT OR REPLACE INTO radios VALUES(?,?,?,?,?,?,?,?)", radios)
        w.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)", events)
    w.close()


def write_pcap(path, src, dst, port, t):
    """A tiny valid pcap: a TCP handshake and a little data between two addresses (Ethernet, IPv4)."""
    import ipaddress
    s, d = ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    flags = [(s, d, 0x02), (d, s, 0x12), (s, d, 0x10), (s, d, 0x18), (d, s, 0x18), (s, d, 0x11)]
    for i, (a, b, fl) in enumerate(flags):
        payload = b"demo" * 4 if fl == 0x18 else b""
        sp, dp = (51515, port) if a == s else (port, 51515)
        tcp = struct.pack(">HHIIBBHHH", sp, dp, 1000 + i, 2000 + i, 5 << 4, fl, 64240, 0, 0) + payload
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), i, 0, 64, 6, 0, a, b) + tcp
        eth = bytes.fromhex("020000000001020000000002") + b"\x08\x00" + ip
        ts = t + i * 0.01
        out.append(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(eth), len(eth)) + eth)
    with open(path, "wb") as f:
        f.write(b"".join(out))
    return len(flags)


REPORT = """# ids-pi daily report (demo)

## Findings in the last 24 h (5)

- **high** decoy: Laptop (192.168.1.21) connected to the decoy on port 445 (file sharing (SMB))
- **medium** anomaly: NAS (192.168.1.40) behaved unusually (Sat 3 AM): uploaded 1.8 GB (usually ~20 MB around this time)
- **medium** beacon_ip: Smart plug (192.168.60.13) checks in with bare IP 192.0.2.66 every 270 s
- **medium** new_device: New device on Guest: Guest phone (192.168.50.20)
- **medium** dns_nxdomain: Robot vacuum (192.168.60.14) looked up 160 names that don't exist in an hour

## Suricata alerts (3 high, 10 medium, 12 low, 160 informational)

- **high** ET MALWARE Possible Botnet Check-in to Example C2 (demo) (3x)
- **medium** ET POLICY Outdated TLS 1.0 Client Hello (5x)

## Busiest devices (last 24 h)

| device | sent | received | connections |
|---|---|---|---|
| NAS (192.168.1.40) | 1912 MB | 40 MB | 812 |
| Living room TV (192.168.60.10) | 22 MB | 3105 MB | 1290 |
"""


def _sync():
    path = os.path.join(HERE, "..", "bin", "ids-unifi-sync.py")
    spec = importlib.util.spec_from_file_location("ids_unifi_sync_demo", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # reads $IDS_SITE: its wifi.db is the demo folder's
    return mod


def _analyzer():
    for path in (os.path.join(HERE, "..", "bin", "ids-analyze.py"), "/usr/local/sbin/ids-analyze.py"):
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("ids_analyze_demo", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # reads $IDS_SITE, which build() pointed at the demo folder
            return mod
    raise FileNotFoundError("ids-analyze.py not found next to the console")


def health(c):
    """Made-up sensor health: no systemctl, /sys or disk calls (they don't exist on most desktops)."""
    now = time.time()
    return {"services": {"suricata": "active", "zeek": "active", "pcap-ring": "active", "capture-nic": "active",
                         "ids-console": "active", "ids-decoy": "active"},
            "link": {"carrier": True, "speed": 1000}, "tx_packets": 0,
            "suricata": {"ts": now - 30, "uptime": 86400 * 6, "kernel_packets": 81_400_000, "kernel_drops": 1_210,
                         "rules": 64_812},
            "zeek_loss": 0.02, "zeek_workers": 2,
            "disk": {"total": 256e9, "free": 92e9},
            "pcap": {"files": 330, "bytes": 118e9, "oldest": now - 2.4 * 86400, "newest": now - 60,
                     "starts_bytes": 31e9, "starts_oldest": now - 7 * 86400, "budget": 120e9, "starts_budget": 80e9,
                     "evidence": 2, "evidence_bytes": 2048},
            "intel": {"indicators": 141_066, "updated": now - 3 * 3600},
            "analyzer": {"last": now - 1500, "since": now - 9 * 86400},
            "load": (0.8, 0.9, 1.0), "mem": {"total": 8e9, "avail": 3.9e9}, "temp": 54.0,
            "db_oldest": now - 48 * 3600,
            "unifi": {"configured": True, "last_run": now - 400, "error": None},
            "backup": {"last": now - 5 * 3600, "size": "412K"},
            "ssd": {"warning": 0, "temp": 41, "spare": 100, "spare_min": 10, "used": 3, "written_gb": 4120,
                    "media_errors": 0, "model": "Example NVMe 256GB", "ts": now - 120}}


def patch(app):
    """Fill the demo folder and swap the few system-facing helpers for made-up ones."""
    import investigate, owners
    app.is_public = is_public
    owners.owner = owner
    app.timers_info = lambda: {t: {"last": time.time() - 1800, "next": time.time() + 1800} for t in app.TIMERS}
    populate(app)
    write_files(app)

    def canned_start(ctx, key, facts, user=""):
        text = CANNED.get(key) or (
            "Verdict: Probably harmless\nIn short: Demo mode: this is a made-up answer, not a real investigation.\n\n"
            "With a Claude API key on a real sensor, Explain looks up each address and domain in the item, checks "
            "what your network did with them, searches the web, and writes a short verdict here.\n\nWhat to do: Nothing.")
        investigate._store(ctx, key, status="done", ts=time.time(), engine="claude", model="claude-haiku-5-5",
                           text=text, sources="[]", usage=json.dumps({"tool_calls": 2}), cost=0.0, error="",
                           progress="", facts=json.dumps(facts)[:20000], user=user or "demo")
        return investigate.get(ctx, [key]).get(key)
    investigate.start = canned_start
    investigate.test_key = lambda: {"ok": True, "message": "Demo mode: no key is checked."}
