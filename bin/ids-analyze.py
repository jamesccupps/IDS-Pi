#!/usr/bin/env python3
"""ids-analyze: behaviour checks over Zeek's logs.

Hourly (default): every completed hour of Zeek logs not yet processed is checked for
  new devices, IoT/guest devices reaching into the LAN, inbound connections from the internet,
  internal scanning, big uploads, DNS tunnelling / DGA patterns, threat-intel hits and notices,
  and IoT devices reaching new domains or countries (after a learning period).
Daily (--daily): beacon detection over the last 24 h, a traffic + Suricata summary, and a
  report in /var/lib/ids-analyze/reports/YYYY-MM-DD.md.

Findings are appended to <analyze>/findings.jsonl (one JSON object per line, deduplicated per key for 24 h)
and to the state database, which the console and ids-notify read.

Site settings (networks, gateways, the sensor's own address, paths) come from /etc/ids/site.json (lib/ids_site.py).
"""
import argparse, collections, datetime as dt, glob, gzip, ipaddress, json, math, os, re, sqlite3, statistics, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
LOGDIR = SITE.path("zeek_logs")
STATE = SITE.path("analyze")
DB_PATH = os.path.join(STATE, "state.db")
FINDINGS = os.path.join(STATE, "findings.jsonl")
REPORTS = os.path.join(STATE, "reports")
NAMES = SITE.path("etc", "names.json")
EVE = SITE.path("eve")
GEO_DB = SITE.path("geoip", "dbip-country-lite.mmdb")
NRD_DB = SITE.path("intel", "nrd.db")

NETS = SITE.networks
GATEWAYS = SITE.gateways
# IoT -> LAN pairs your firewall allows on purpose (source, destination): site.json "allowed_into_lan".
ALLOWED_INTO_LAN = SITE.allowed_into_lan
LEARN_DEVICES_H = 24     # new-device findings start after this long
LEARN_DESTS_H = 72       # new-domain / new-country findings start after this long
UPLOAD_BYTES = 500e6     # one device -> one destination in one hour
# Known big uploads, by the exact server name (site.json "expected_uploads", e.g. a nightly cloud backup): an info
# finding (dashboard, not the phone), and left out of the learning model's "uploaded" figure. Only ever add one
# after checking it against the device itself.
EXPECTED_UPLOADS = [(re.compile(e["pattern"]), e.get("why") or "an expected upload") for e in
                    SITE.get("expected_uploads") or []]


def expected_upload(host):
    return next((why for rx, why in EXPECTED_UPLOADS if host and rx.match(host)), None)


SCAN_HOSTS = 25          # failed connection attempts to this many internal hosts in an hour
SCAN_PORTS = 60          # ... or to this many ports on one host
NX_NAMES = 150           # distinct NXDOMAIN names from one device in an hour
LONG_LABEL = 45          # a DNS label this long looks like encoded data
LONG_LABEL_COUNT = 40    # ... this many such queries to one domain in an hour
SENSOR_IPS = SITE.sensor_ips  # the sensor itself: its feed downloads and tests aren't threats
# Call-relay (STUN/TURN) ports: traffic from them is the answer to a home device's own NAT traversal (a video
# call's relay can hold a connection open for hours, and look "inbound" to a sensor that joined it mid-stream).
RELAY_PORTS = {3478, 3479, 5349, 5350, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309}
TAILSCALE_PORT = 41641  # WireGuard: Tailscale's direct links and its path probes to peers' advertised addresses
# DNS zones where "no such name" is the normal answer: Zeek's malware-hash check asks Team Cymru about every file's
# hash (hundreds of NXDOMAIN answers an hour, which would otherwise look like malware domain generation).
LOOKUP_ZONES = ("hash.cymru.com", "asn.cymru.com")
BLOCKS = SITE.path("unifi", "blocks.json")     # your UniFi block rules (ids-unifi-sync, every 15 minutes)
# A block the capture confirmed counts this long: a blocked device may be quiet overnight, and its first retries in
# the morning set off a scan notice before the next hourly check. The rule itself must still exist (blocks.json,
# every 15 minutes), and an hour with answered connections ends it at once (unifi_block_leak).
BLOCKED_FRESH_H = 24
RETRY_NOTES = ("Scan::Address_Scan",)  # many servers on a few ports: what retrying looks like (not Port_Scan)
# The learning model: one profile per device per hour; baselines after MIN_HIST active hours, the forest after MIN_FOREST.
FEATURES = ["out", "inb", "conns", "dests", "ports", "ccs", "lpeers", "failed", "dns", "nx", "newd"]
MIN_ABS = {"out": 20e6, "inb": 300e6, "conns": 300, "dests": 20, "ports": 6, "ccs": 3, "lpeers": 6, "failed": 40,
           "dns": 400, "nx": 40, "newd": 10}   # an hour must reach this before it can count as unusual
RISKY = {"out", "ports", "failed", "lpeers", "ccs", "nx", "newd"}  # exfiltration, scanning, malware-ish shapes
MIN_HIST, MIN_FOREST, HIST_DAYS, Z_FLAG = 36, 72, 28, 4.0
ESTABLISHED = {"SF", "S1", "S2", "S3", "RSTO", "RSTR"}
FAILED = {"S0", "REJ", "RSTOS0", "RSTRH", "SH", "SHR", "OTH"}
COMMON_PORTS = {53, 80, 123, 443, 853, 993, 995, 465, 587, 5228, 5223, 3478, 3479, 3480, 3481, 19302, 19303, 19304,
                19305, 19306, 19307, 19308, 19309, 8883, 1883, 4070, 41641, 5222, 8080, 8443}
# Big, well-known services: never reported as beacons, new domains or uploads (intel still applies).
COMMON_DOMAINS = set("""
google.com googleapis.com gstatic.com 1e100.net googleusercontent.com youtube.com ytimg.com googlevideo.com
doubleclick.net android.com gvt1.com gvt2.com gvt3.com googlesyndication.com google-analytics.com googletagmanager.com
app-measurement.com firebaseio.com crashlytics.com googleadservices.com withgoogle.com goo.gl ggpht.com
apple.com icloud.com mzstatic.com apple-dns.net cdn-apple.com aaplimg.com icloud-content.com
microsoft.com windows.com windowsupdate.com msftconnecttest.com msftncsi.com live.com office.com office.net
skype.com azure.com azureedge.net azurefd.net microsoftonline.com msn.com bing.com xboxlive.com xbox.com
trafficmanager.net msedge.net sfx.ms onestore.ms msauth.net msftauth.net microsoftazuread-sso.com
amazon.com amazonaws.com amazonalexa.com a2z.com cloudfront.net amazon-adsystem.com amazonvideo.com aiv-cdn.net
media-amazon.com ssl-images-amazon.com primevideo.com
akamai.net akamaiedge.net akamaihd.net akamaized.net edgekey.net edgesuite.net akadns.net
cloudflare.com cloudflare-dns.com fastly.net fastly-edge.com cloudflareinsights.com
facebook.com fbcdn.net facebook.net whatsapp.net whatsapp.com instagram.com cdninstagram.com
netflix.com nflxvideo.net nflxso.net nflxext.com nflximg.net spotify.com scdn.co spotifycdn.com
ui.com ubnt.com ubiquiti.com tailscale.com tailscale.io nabucasa.com home-assistant.io
github.com githubusercontent.com githubassets.com steamcontent.com steampowered.com steamstatic.com
samsung.com samsungcloud.com samsungcloudsolution.com samsungqbe.com samsungosp.com
tplinkcloud.com tplinknbu.com kasasmart.com meethue.com immedia-semi.com blinkforhome.com ring.com
govee.com yosmart.com nest.com vesync.com ecoflow.com tempestwx.com weatherflow.com
anthropic.com claude.ai datadoghq.com sentry.io digicert.com letsencrypt.org lencr.org globalsign.com
sectigo.com usertrust.com comodoca.com pki.goog ntp.org pool.ntp.org
""".split())


def now():
    return time.time()


TRUSTED = set(SITE.trusted_networks())  # your networks that aren't IoT or guest (where IoT devices shouldn't reach)


def in_net(ip, name):
    try:
        return ipaddress.ip_address(ip) in NETS[name]
    except ValueError:
        return False


def net_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for name, net in NETS.items():
        if a in net:
            return name
    return None


def is_internal(ip):
    return net_of(ip) is not None


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


TWO_PART = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"}


try:  # who runs an internet address: the console's helper over DB-IP's ASN database
    sys.path[:0] = [os.path.join(HERE, "..", "console"), SITE.path("console_app")]
    import owners as _owners
except ImportError:
    _owners = None


def with_owner(x):
    """'203.0.113.7' -> '203.0.113.7 (Example Corp)' for a public IP the owner database knows; anything else as is."""
    o = _owners.owner(x) if _owners and x else None
    return f"{x} ({o['short']})" if o and o.get("short") else x


def reg_domain(host):
    if not host:
        return None
    host = host.strip(".").lower()
    if re.fullmatch(r"[0-9.]+|[0-9a-f:]+", host):
        return None
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def common(host):
    rd = reg_domain(host)
    return rd in COMMON_DOMAINS or (host or "").endswith((".local", ".arpa", ".lan", ".internal"))


def lookup_zone(q):
    q = (q or "").rstrip(".").lower()
    return any(q == z or q.endswith("." + z) for z in LOOKUP_ZONES)


def tailscale_udp(r):
    return r.get("proto") == "udp" and TAILSCALE_PORT in (r.get("id.orig_p"), r.get("id.resp_p"))


RELAYS_FILE = SITE.path("intel", "tailscale-relays.json")  # Tailscale's public relay map, saved by ids-intel-update
_RELAYS = None


def tailscale_relays():
    """{IP: region} of Tailscale's relay servers (DERP). Every device that runs Tailscale measures all of them now
    and then (a STUN check on UDP 3478 to about 90 servers in over 20 countries), which would otherwise read as
    "reached 47 places it never used before" in one hour. They are left out of the behaviour model's destination,
    port, country and new-place counts. From the public relay map ids-intel-update saves each day (so it works when
    only other devices run Tailscale), plus this sensor's own netmap when Tailscale is on here. Cached for the run."""
    global _RELAYS
    if _RELAYS is None:
        relays = {}
        try:
            with open(RELAYS_FILE) as f:
                relays.update(json.load(f).get("relays") or {})
        except (OSError, ValueError, AttributeError):
            pass
        own = tailnet_endpoints()[1]  # {} unless Tailscale is on here
        if not own and SITE.on("tailscale"):
            try:
                with open(TAILNET_CACHE) as f:
                    own = json.load(f).get("relays") or {}
            except (OSError, ValueError, AttributeError):
                own = {}
        relays.update(own)
        _RELAYS = relays
    return _RELAYS


def internet_blocks():
    """{MAC or IP: rule name} for your UniFi rules that cut a device off from the whole internet (source = named
    clients or single IPs, destination = the External zone, any address). Only while ids-unifi-sync keeps the file
    fresh: without it nothing is treated as blocked, so the alerts stay as they were."""
    try:
        b = json.load(open(BLOCKS))
    except (OSError, ValueError):
        return {}
    if now() - (b.get("ts") or 0) > 2 * 3600:
        return {}
    out = {}
    for rule in b.get("rules") or []:
        if rule.get("dst_key") == "external" and rule.get("dst_any"):
            for k in (rule.get("macs") or []) + (rule.get("ips") or []):
                out.setdefault(k.lower(), rule.get("name") or "a block rule")
    return out


BLOCKED_STATE = os.path.join(STATE, "blocked.json")


def save_blocked(confirmed, hour_end, leaked=()):
    """Devices whose block the capture confirmed (nothing answered), for ids-notify and the console: their
    address-scan notices are the device retrying against your own rule. A leak removes the device at once;
    entries older than BLOCKED_FRESH_H stop counting (readers check) and go after two days."""
    try:
        st = json.load(open(BLOCKED_STATE))
    except (OSError, ValueError):
        st = {}
    for dev in leaked:
        st.pop(dev, None)
    for dev, e in confirmed.items():
        if hour_end >= (st.get(dev) or {}).get("ts", 0):
            st[dev] = dict(e, ts=hour_end)
    st = {d: e for d, e in st.items() if now() - e.get("ts", 0) < 48 * 3600}
    tmp = BLOCKED_STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, BLOCKED_STATE)
    return st


# ---------------------------------------------------------------- state

def db():
    os.makedirs(STATE, exist_ok=True)
    os.makedirs(REPORTS, exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS processed(hour TEXT PRIMARY KEY, ts REAL);
    CREATE TABLE IF NOT EXISTS devices(key TEXT PRIMARY KEY, ip TEXT, net TEXT, dhcp_name TEXT, first REAL, last REAL);
    CREATE TABLE IF NOT EXISTS dests(device TEXT, dest TEXT, first REAL, last REAL, n INTEGER, PRIMARY KEY(device, dest));
    CREATE TABLE IF NOT EXISTS countries(device TEXT, cc TEXT, first REAL, last REAL, PRIMARY KEY(device, cc));
    CREATE TABLE IF NOT EXISTS findings(key TEXT PRIMARY KEY, first REAL, last REAL, n INTEGER, severity TEXT,
                                        kind TEXT, device TEXT, detail TEXT);
    CREATE TABLE IF NOT EXISTS hourly(hour TEXT, device TEXT, bytes_out INTEGER, bytes_in INTEGER, conns INTEGER,
                                      PRIMARY KEY(hour, device));
    CREATE TABLE IF NOT EXISTS feat(hour TEXT, device TEXT, ip TEXT, endt REAL, hod INTEGER, dow INTEGER, dur REAL,
                                    f TEXT, PRIMARY KEY(hour, device));
    CREATE INDEX IF NOT EXISTS feat_dev ON feat(device, endt);
    CREATE TABLE IF NOT EXISTS scores(hour TEXT, device TEXT, endt REAL, score INTEGER, flagged INTEGER,
                                      reasons TEXT, PRIMARY KEY(hour, device));
    CREATE INDEX IF NOT EXISTS scores_dev ON scores(device, endt);
    CREATE TABLE IF NOT EXISTS baselines(device TEXT PRIMARY KEY, updated REAL, hours INTEGER, forest INTEGER,
                                         parts TEXT);
    CREATE TABLE IF NOT EXISTS ja4seen(device TEXT, ja4 TEXT, first REAL, last REAL, n INTEGER, host TEXT,
                                       PRIMARY KEY(device, ja4));
    """)
    if not c.execute("SELECT v FROM meta WHERE k='first_run'").fetchone():
        c.execute("INSERT INTO meta VALUES('first_run', ?)", (str(now()),))
    c.commit()
    return c


def first_run(c):
    return float(c.execute("SELECT v FROM meta WHERE k='first_run'").fetchone()[0])


class Names:
    def __init__(self):
        try:
            self.by_mac = json.load(open(NAMES))
        except (OSError, ValueError):
            self.by_mac = {}
        self.by_ip = {}
        for mac, e in self.by_mac.items():
            if e.get("ip"):
                self.by_ip.setdefault(e["ip"], e.get("name") or e.get("hostname") or mac)

    def label(self, key, ip=None, dhcp=None):
        e = self.by_mac.get(key)
        name = (e or {}).get("name") or (e or {}).get("hostname") or dhcp
        if not name and ip:
            name = self.by_ip.get(ip)
        return f"{name} ({ip or key})" if name else (f"{ip} [{key}]" if ip and ip != key else key)

    def by_own_mac(self, mac, ip):
        """A label from the MAC's own record only: never the name of whoever usually has this IP."""
        e = self.by_mac.get(mac) or {}
        name = e.get("name") or e.get("hostname")
        return f"{name} [{mac}]" if name else f"an unknown device [{mac}]"


def finding(c, severity, kind, device, detail, key=None, dedupe_h=24):
    """Record a finding; emit it to findings.jsonl unless the same key fired within dedupe_h."""
    key = key or f"{kind}|{device}|{detail}"
    t = now()
    row = c.execute("SELECT last, n FROM findings WHERE key=?", (key,)).fetchone()
    if row and t - row[0] < dedupe_h * 3600:
        c.execute("UPDATE findings SET n=n+1 WHERE key=?", (key,))
        return False
    if row:
        c.execute("UPDATE findings SET last=?, n=n+1, severity=?, detail=? WHERE key=?", (t, severity, detail, key))
    else:
        c.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?)", (key, t, t, 1, severity, kind, device, detail))
    with open(FINDINGS, "a") as f:
        f.write(json.dumps({"ts": t, "time": dt.datetime.now().isoformat(timespec="seconds"),
                            "severity": severity, "kind": kind, "device": device, "detail": detail}) + "\n")
    return True


# ---------------------------------------------------------------- logs

ARCH_RE = re.compile(r"^(?P<kind>[a-z_]+)\.(?P<start>\d\d:\d\d:\d\d)-(?P<end>\d\d:\d\d:\d\d)\.log\.gz$")


def archived_hours():
    """{rotation_key: {kind: path, "_end": epoch}} for archived Zeek logs.

    Files from one rotation share their end time (each starts at its own first entry), so the key is
    'YYYY-MM-DD HH:MM:SS' of the end. The folder is the start date: an end earlier than a start means midnight passed.
    """
    hours = collections.defaultdict(dict)
    for d in sorted(glob.glob(os.path.join(LOGDIR, "20??-??-??"))):
        day = os.path.basename(d)
        for p in os.listdir(d):
            m = ARCH_RE.match(p)
            if not m:
                continue
            g = hours[f"{day} {m['end']}"]
            g[m["kind"]] = os.path.join(d, p)
            end = dt.datetime.strptime(f"{day} {m['end']}", "%Y-%m-%d %H:%M:%S")
            if m["end"] < m["start"]:
                end += dt.timedelta(days=1)
            g["_end"] = max(g.get("_end", 0), end.timestamp())
    return hours


def read_json_lines(path):
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", errors="replace") as f:
            for line in f:
                if line.startswith("{"):
                    try:
                        yield json.loads(line)
                    except ValueError:
                        pass
    except (OSError, EOFError):
        return


def hour_logs(files, kind):
    p = files.get(kind)
    return read_json_lines(p) if p else iter(())


# ---------------------------------------------------------------- hourly checks

def router_macs(conns):
    """MACs that originate traffic for many internal IPs: the router's routed copies, not devices."""
    ips_per_mac = collections.defaultdict(set)
    gw = set()
    for r in conns:
        m = (r.get("orig_l2_addr") or "").lower()
        if m and is_internal(r["id.orig_h"]):
            ips_per_mac[m].add(r["id.orig_h"])
            if r["id.orig_h"] in GATEWAYS:
                gw.add(m)  # the router's own MAC, also on quiet hours when it routed for only a few devices
    return {m for m, ips in ips_per_mac.items() if len(ips) > 4} | gw


def analyze_hour(c, names, hour, files, geo):
    conns = list(hour_logs(files, "conn"))
    routers = router_macs(conns)
    dhcp_names = {}
    for r in hour_logs(files, "dhcp"):
        mac = (r.get("mac") or "").lower()
        if mac and (r.get("host_name") or r.get("client_fqdn")):
            dhcp_names[mac] = r.get("host_name") or r.get("client_fqdn")
    uid_host = {}
    uid_ja4 = {}
    for kind, field in (("ssl", "server_name"), ("http", "host")):
        for r in hour_logs(files, kind):
            if r.get(field):
                uid_host[r["uid"]] = r[field].lower()
            if kind == "ssl" and r.get("ja4"):
                uid_ja4[r["uid"]] = r["ja4"]
    ip_name = {}  # (client, answer ip) -> query name
    nx = collections.defaultdict(set)
    long_q = collections.Counter()
    ext_dns = collections.Counter()
    dnsq, nxc = collections.Counter(), collections.Counter()  # per client IP, for the learning model
    for r in hour_logs(files, "dns"):
        q = (r.get("query") or "").lower()
        o = r.get("id.orig_h")
        dnsq[o] += 1
        if lookup_zone(q):
            continue  # a reputation lookup (Zeek's malware-hash check): "no such name" means "not known bad"
        if r.get("rcode_name") == "NXDOMAIN":
            nxc[o] += 1
        for a in r.get("answers") or []:
            if re.fullmatch(r"[0-9.]+|[0-9a-f:]+", a or ""):
                ip_name[(o, a)] = q
        if r.get("rcode_name") == "NXDOMAIN" and q and not common(q):
            nx[o].add(q)
        if q and max((len(x) for x in q.split(".")), default=0) >= LONG_LABEL and not common(q):
            long_q[(o, reg_domain(q))] += 1
        if is_internal(o or "") and is_public(r.get("id.resp_h", "")):
            ext_dns[(o, r["id.resp_h"])] += 1

    relays = tailscale_relays()
    t_hour = now()
    frun = first_run(c)
    learning_dev = t_hour - frun < LEARN_DEVICES_H * 3600
    learning_dst = t_hour - frun < LEARN_DESTS_H * 3600

    up = collections.Counter()           # (device, dest) -> bytes out
    expected_up = collections.Counter()  # (device, why) -> bytes out to a known backup destination
    dev_bytes = collections.defaultdict(lambda: [0, 0, 0])
    failed_hosts = collections.defaultdict(set)
    failed_ports = collections.defaultdict(set)
    into_lan = collections.Counter()
    inbound = collections.defaultdict(lambda: [0, set()])  # (internet address, home device) -> [count, ports]
    inet = collections.defaultdict(lambda: [0, 0, set(), None])  # device -> [tries, answered, servers, an answered one]
    new_dests = collections.defaultdict(set)
    new_cc = collections.defaultdict(set)
    odd_ports = collections.Counter()
    dev_ip = {}
    F = collections.defaultdict(lambda: {"out": 0, "inb": 0, "conns": 0, "dests": set(), "ports": set(), "ccs": set(),
                                         "lpeers": set(), "failed": 0, "newd": 0})
    dev_ja4 = {}        # (device, ja4) -> a host it was used for
    dev_hosts = set()   # (device, ip, registered domain) actually connected to (TLS / HTTP)
    ip_macs = collections.defaultdict(set)  # internal IPv4 -> the device MACs that sent from it this hour
    first_ts = min((r["ts"] for r in conns), default=None)

    for r in conns:
        o, resp, mac = r["id.orig_h"], r["id.resp_h"], (r.get("orig_l2_addr") or "").lower()
        state = r.get("conn_state", "")
        o_int, r_int = is_internal(o), is_internal(resp)
        if o_int and mac in routers:
            continue  # routed second copy of inter-VLAN traffic
        dev = mac if (o_int and mac) else o
        if o_int:
            dev_ip[dev] = o
            if mac and ":" not in o and o != "0.0.0.0" and not o.startswith("169.254."):
                ip_macs[o].add(mac)
            b = dev_bytes[dev]
            b[0] += r.get("orig_bytes") or 0
            b[1] += r.get("resp_bytes") or 0
            b[2] += 1
            fv = F[dev]
            fv["conns"] += 1
            if state in FAILED:
                fv["failed"] += 1
            if r_int and resp not in GATEWAYS:
                fv["lpeers"].add(resp)
        # inbound from the internet that got an answer (behind NAT with no port forwards: should never happen). Only
        # when Zeek saw it start with the outside's SYN: a connection it joined mid-stream (after a restart, history
        # starting with A or D) or turned around ("^") has no known direction, and answers from call-relay ports are
        # replies.
        if not o_int and r_int and r.get("proto") == "tcp" and state in ESTABLISHED:
            hist = r.get("history") or ""
            if hist.startswith("S") and "^" not in hist and r.get("id.orig_p") not in RELAY_PORTS:
                e = inbound[(o, resp)]
                e[0] += 1
                e[1].add(r["id.resp_p"])
            continue
        if not o_int:
            continue
        if r_int:
            if state in FAILED and resp not in GATEWAYS and not tailscale_udp(r):  # Tailscale's path probes aren't a scan
                failed_hosts[dev].add(resp)
                failed_ports[(dev, resp)].add(r["id.resp_p"])
            src_net, dst_net = net_of(o), net_of(resp)
            if state in ESTABLISHED and resp not in GATEWAYS and (o, resp) not in ALLOWED_INTO_LAN and (
                    (src_net in SITE.iot and dst_net in TRUSTED)
                    or (src_net in SITE.guest and dst_net != src_net)):
                into_lan[(dev, o, resp, r["id.resp_p"])] += 1
            continue
        if not is_public(resp):
            continue
        host = uid_host.get(r["uid"]) or ip_name.get((o, resp))
        dest = reg_domain(host) or resp
        ie = inet[dev]  # internet tries vs answers: checks your UniFi block rules against the capture
        ie[0] += 1
        ie[2].add(resp)
        if state in ESTABLISHED:
            ie[1] += 1
            ie[3] = ie[3] or f"{with_owner(dest)}:{r['id.resp_p']}"
        why = expected_upload(host)
        if why:
            expected_up[(dev, why)] += r.get("orig_bytes") or 0
        else:
            up[(dev, dest)] += r.get("orig_bytes") or 0
        if r["uid"] in uid_ja4:
            dev_ja4.setdefault((dev, uid_ja4[r["uid"]]), host or resp)
        if r["uid"] in uid_host and reg_domain(uid_host[r["uid"]]) and not common(uid_host[r["uid"]]):
            dev_hosts.add((dev, o, reg_domain(uid_host[r["uid"]])))
        fv = F[dev]
        if not why:  # a known backup isn't behaviour to learn from
            fv["out"] += r.get("orig_bytes") or 0
        fv["inb"] += r.get("resp_bytes") or 0
        if resp in relays:
            continue  # a Tailscale relay: its bytes count above, but it isn't a place the device chose to go
        fv["dests"].add(dest)
        fv["ports"].add(r["id.resp_p"])
        if r.get("proto") == "tcp" and state in ESTABLISHED and r["id.resp_p"] not in COMMON_PORTS:
            odd_ports[(dev, dest, r["id.resp_p"])] += 1
        row = c.execute("SELECT 1 FROM dests WHERE device=? AND dest=?", (dev, dest)).fetchone()
        if row:
            c.execute("UPDATE dests SET last=?, n=n+1 WHERE device=? AND dest=?", (r["ts"], dev, dest))
        else:
            c.execute("INSERT INTO dests VALUES(?,?,?,?,1)", (dev, dest, r["ts"], r["ts"]))
            fv["newd"] += 1
            if not common(host) and SITE.is_iot(o):
                new_dests[dev].add(dest)
        if geo:
            try:
                cc = ((geo.get(resp) or {}).get("country") or {}).get("iso_code")
            except ValueError:
                cc = None
            if cc:
                fv["ccs"].add(cc)
            if cc and not c.execute("SELECT 1 FROM countries WHERE device=? AND cc=?", (dev, cc)).fetchone():
                c.execute("INSERT INTO countries VALUES(?,?,?,?)", (dev, cc, r["ts"], r["ts"]))
                if SITE.is_iot(o):
                    new_cc[dev].add(f"{cc} ({host or resp})")

    # devices
    for dev, ip in dev_ip.items():
        mac_key = dev if ":" in dev and not is_internal(dev) else None
        dname = dhcp_names.get(mac_key or "", "")
        row = c.execute("SELECT 1 FROM devices WHERE key=?", (dev,)).fetchone()
        if row:
            c.execute("UPDATE devices SET ip=?, last=?, dhcp_name=COALESCE(NULLIF(?, ''), dhcp_name) WHERE key=?",
                      (ip, t_hour, dname, dev))
        else:
            c.execute("INSERT INTO devices VALUES(?,?,?,?,?,?)", (dev, ip, net_of(ip), dname, t_hour, t_hour))
            if not learning_dev:
                finding(c, "medium", "new_device", dev,
                        f"New device on {net_of(ip)}: {names.label(dev, ip, dname)}", dedupe_h=24 * 365)
        b = dev_bytes[dev]
        c.execute("INSERT OR REPLACE INTO hourly VALUES(?,?,?,?,?)", (hour, dev, b[0], b[1], b[2]))

    # Hourly profiles for the learning model (rates per hour; a window under 15 minutes says too little)
    end = files.get("_end") or now()
    dur = min(3600.0, max(60.0, end - first_ts)) if first_ts else 0
    if dur >= 900:
        scale = 3600.0 / dur
        mid = time.localtime(end - dur / 2)
        for dev, ip in dev_ip.items():
            fv = F[dev]
            vec = {"out": fv["out"], "inb": fv["inb"], "conns": fv["conns"], "dests": len(fv["dests"]),
                   "ports": len(fv["ports"]), "ccs": len(fv["ccs"]), "lpeers": len(fv["lpeers"]),
                   "failed": fv["failed"], "dns": dnsq.get(ip, 0), "nx": nxc.get(ip, 0), "newd": fv["newd"]}
            vec = {k: round(v * scale, 1) for k, v in vec.items()}
            c.execute("INSERT OR REPLACE INTO feat VALUES(?,?,?,?,?,?,?,?)",
                      (hour, dev, ip, end, mid.tm_hour, mid.tm_wday, dur, json.dumps(vec)))

    label = lambda d: names.label(d, dev_ip.get(d))

    # New software: a TLS client fingerprint (JA4) this device never used, once it has 3 days of history.
    # IoT firmware rarely changes, so there it's medium; PCs and phones update browsers often: a note.
    for (dev, ja4), host in dev_ja4.items():
        row = c.execute("SELECT 1 FROM ja4seen WHERE device=? AND ja4=?", (dev, ja4)).fetchone()
        if row:
            c.execute("UPDATE ja4seen SET last=?, n=n+1 WHERE device=? AND ja4=?", (t_hour, dev, ja4))
            continue
        hist = c.execute("SELECT MIN(first) FROM ja4seen WHERE device=?", (dev,)).fetchone()[0]
        c.execute("INSERT INTO ja4seen VALUES(?,?,?,?,1,?)", (dev, ja4, t_hour, t_hour, host))
        if hist and t_hour - hist >= 72 * 3600 and dev_ip.get(dev) not in SENSOR_IPS:
            iot = SITE.is_iot(dev_ip.get(dev, ""))
            finding(c, "medium" if iot else "info", "new_software", dev,
                    f"{label(dev)} used TLS software it never used before (JA4 {ja4}) to reach {host}"
                    + (" — unusual for a smart-home device" if iot else ""), key=f"ja4|{dev}|{ja4}", dedupe_h=24 * 365)

    # Newly registered domains (WhoisDS, last 14 days; ids-intel-update keeps them in nrd.db)
    if dev_hosts and os.path.exists(NRD_DB):
        try:
            nrd = sqlite3.connect(f"file:{NRD_DB}?mode=ro", uri=True)
            doms = sorted({d for _, _, d in dev_hosts})
            hits = {}
            for i in range(0, len(doms), 500):
                part = doms[i:i + 500]
                for d, day in nrd.execute(f"SELECT domain, day FROM nrd WHERE domain IN ({','.join('?' * len(part))})", part):
                    hits[d] = day
            nrd.close()
        except sqlite3.Error:
            hits = {}
        for dev, ip, d in dev_hosts:
            if d in hits and ip not in SENSOR_IPS:
                finding(c, "medium", "new_domain", dev, f"{label(dev)} connected to {d}, a domain registered on "
                        f"{hits[d]} (newly registered domains are a common phishing and malware sign)",
                        key=f"nrd|{dev}|{d}", dedupe_h=24 * 14)

    # The capture vs UniFi: a device on the wire that UniFi has no record of (only with the UniFi sync on and while
    # the name list is fresh: ids-unifi-sync rewrites it every 15 minutes), and one IP used by two devices in the
    # same hour (spoofing?).
    try:
        names_fresh = SITE.on("unifi") and now() - os.path.getmtime(NAMES) < 2 * 3600
    except OSError:
        names_fresh = False
    if names_fresh and names.by_mac:
        for dev, ip in dev_ip.items():
            if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", dev) and dev not in names.by_mac and ip not in SENSOR_IPS:
                finding(c, "medium", "unknown_to_unifi", dev,
                        f"A device with MAC {dev} sends traffic as {ip} on {net_of(ip) or 'the network'}, but UniFi has no record "
                        f"of this device (a hidden or spoofed device, or one UniFi hasn't caught up with)",
                        key=f"unifi_unknown|{dev}", dedupe_h=24 * 7)
    for ip, macs in ip_macs.items():
        if len(macs) > 1 and ip not in GATEWAYS:
            ms = sorted(macs)
            finding(c, "medium", "ip_conflict", ip,
                    f"{ip} was used by {len(ms)} different devices in the same hour: "
                    + ", ".join(names.by_own_mac(m, ip) for m in ms) + " (an address change, or one device pretending to be another)",
                    key=f"ipconflict|{ip}|{'|'.join(ms)}", dedupe_h=24)

    for (o, resp), (n, ports) in inbound.items():  # one finding per outside address and home device, not per port
        ps = sorted(ports)
        finding(c, "high", "inbound", resp, f"Connection from the internet answered: {with_owner(o)} -> "
                f"{names.label(resp, resp)}, port{'s' if len(ps) > 1 else ''} {', '.join(map(str, ps[:6]))}"
                f"{'…' if len(ps) > 6 else ''} ({n}x)", key=f"inbound|{resp}|{o}")

    # Your UniFi block rules checked against the capture. A device a rule cuts off from the internet keeps retrying,
    # which Zeek's scan detector reads as a scan (a blocked smart TV can make tens of thousands of unanswered attempts
    # a day). Confirmed = 20+ tries this hour and at most 2% answered: an info note, and its scan notices stay off
    # the phone. A blocked device that DOES get answers means the rule isn't working: medium.
    blocks = internet_blocks()
    confirmed, leaked = {}, set()
    for dev, ip in dev_ip.items():
        rule = blocks.get(dev) or blocks.get(ip)
        if not rule:
            continue
        tries, ok, servers, example = inet.get(dev) or (0, 0, set(), None)
        if tries >= 20 and ok <= tries * 0.02:
            confirmed[dev] = {"ip": ip, "rule": rule, "tries": tries, "answered": ok, "servers": len(servers), "hour": hour}
            finding(c, "info", "blocked_retrying", dev, f"{label(dev)} keeps trying to reach the internet, which your "
                    f"UniFi rule \"{rule}\" blocks: {tries} attempts to {len(servers)} servers in an hour, {ok} answered "
                    f"(checked in the capture). Its scan alerts are this retrying and stay off the phone.",
                    key=f"blocked|{dev}", dedupe_h=24)
        elif ok >= 3:
            leaked.add(dev)
            finding(c, "medium", "unifi_block_leak", dev, f"Your UniFi rule \"{rule}\" should keep {label(dev)} off the "
                    f"internet, but the capture saw {ok} of its {tries} internet connections answered in an hour "
                    f"(e.g. {example})", key=f"block_leak|{dev}", dedupe_h=24)
    hour_end = files.get("_end") or now()
    earlier = save_blocked(confirmed, hour_end, leaked) if (confirmed or blocks or leaked) else {}
    blocked_ips = {e["ip"]: e["rule"] for e in confirmed.values()}
    for e in earlier.values():  # confirmed in the hours before this one, under a rule that still exists
        if 0 <= hour_end - e.get("ts", 0) < BLOCKED_FRESH_H * 3600 and e.get("rule") in set(blocks.values()):
            blocked_ips.setdefault(e["ip"], e["rule"])
    for dev, hosts in failed_hosts.items():
        if len(hosts) >= SCAN_HOSTS:
            finding(c, "high", "scan_hosts", dev, f"{label(dev)} tried {len(hosts)} internal hosts that didn't answer (scan?)",
                    key=f"scan_hosts|{dev}")
    for (dev, resp), ports in failed_ports.items():
        if len(ports) >= SCAN_PORTS:
            finding(c, "high", "scan_ports", dev, f"{label(dev)} probed {len(ports)} ports on {names.label(resp, resp)}",
                    key=f"scan_ports|{dev}|{resp}")
    for (dev, o, resp, port), n in into_lan.items():
        finding(c, "medium", "into_lan", dev,
                f"{label(dev)} on {net_of(o)} connected into {net_of(resp)}: {names.label(resp, resp)} port {port} ({n}x)",
                key=f"into_lan|{dev}|{resp}|{port}")
    for (dev, dest), b in up.items():
        if b >= UPLOAD_BYTES:
            sev = "low" if dest in COMMON_DOMAINS else "medium"
            finding(c, sev, "upload", dev, f"{label(dev)} uploaded {b / 1e6:.0f} MB to {with_owner(dest)} in one hour",
                    key=f"upload|{dev}|{dest}")
    for (dev, why), b in expected_up.items():
        if b >= UPLOAD_BYTES:
            finding(c, "info", "upload", dev, f"{label(dev)} uploaded {b / 1e6:.0f} MB: {why} (expected)",
                    key=f"upload_expected|{dev}|{why}")
    for o, qs in nx.items():
        if len(qs) >= NX_NAMES:
            finding(c, "medium", "dns_nxdomain", o, f"{names.label(o, o)} looked up {len(qs)} names that don't exist "
                    f"in an hour (malware domain generation?), e.g. {', '.join(sorted(qs)[:4])}", key=f"dns_nx|{o}")
    for (o, dom), n in long_q.items():
        if n >= LONG_LABEL_COUNT:
            finding(c, "medium", "dns_tunnel", o, f"{names.label(o, o)} sent {n} DNS queries with long encoded-looking "
                    f"names under {dom} (DNS tunnelling?)", key=f"dns_tunnel|{o}|{dom}")
    if not learning_dst:
        for dev, ds in new_dests.items():
            if ds:
                finding(c, "low", "iot_new_domains", dev, f"IoT device {label(dev)} reached {len(ds)} new domain(s): "
                        f"{', '.join(sorted(ds)[:8])}", key=f"iot_new|{dev}|{hour}")
        for dev, ccs in new_cc.items():
            finding(c, "low", "iot_new_country", dev, f"IoT device {label(dev)} reached a new country: "
                    f"{', '.join(sorted(ccs)[:5])}", key=f"iot_cc|{dev}|{hour}")
    for (dev, dest, port), n in odd_ports.items():
        c.execute("INSERT OR IGNORE INTO findings VALUES(?,?,?,?,?,?,?,?)",
                  (f"odd_port|{dev}|{dest}|{port}", now(), now(), n, "info", "odd_port", dev,
                   f"{label(dev)} -> {with_owner(dest)}:{port}"))
    for (o, server), n in ext_dns.items():
        c.execute("INSERT OR IGNORE INTO findings VALUES(?,?,?,?,?,?,?,?)",
                  (f"ext_dns|{o}|{server}", now(), now(), n, "info", "dns_bypass", o,
                   f"{names.label(o, o)} uses outside DNS server {server}"))

    # Zeek's own detections
    for r in hour_logs(files, "intel"):
        src = ",".join(r.get("sources") or [])
        sev = "medium" if src == "Tor exit list" else "high"
        who = r.get("id.orig_h", "")
        if who in SENSOR_IPS:
            sev = "info"  # the sensor's own feed downloads
        finding(c, sev, "intel", who, f"Threat-intel match: {names.label(who, who)} -> {r.get('seen.indicator')} "
                f"({r.get('seen.where', '')}; {src})", key=f"intel|{who}|{r.get('seen.indicator')}")
    grouped = collections.defaultdict(lambda: [0, set()])  # (note, who) -> [count, servers] for noisy notes
    for r in hour_logs(files, "notice"):
        note = r.get("note", "")
        if note.startswith(("Intel::", "LongConnection::")):
            continue  # intel: reported from intel.log; long connections: the console lists them (conn_long.log)
        who = r.get("src") or r.get("id.orig_h") or ""
        if note.startswith(("SSL::", "CaptureLoss::", "Software::", "Weird::")):
            g = grouped[(note, who)]
            g[0] += 1
            g[1].add((r.get("sub") or r.get("dst") or r.get("id.resp_h") or "")[:80])
            continue
        sev = "high" if note.startswith(("Scan::", "SSH::Password_Guessing", "DomainIntel::")) else "medium"
        extra = ""
        if who in SENSOR_IPS:
            sev = "info"  # the sensor's own lookups (feed downloads, tests)
        elif note.startswith(RETRY_NOTES) and who in blocked_ips:
            sev = "info"
            extra = f" — retrying against your UniFi rule \"{blocked_ips[who]}\" (nothing answered), not a scan"
        finding(c, sev, "notice", who, f"Zeek notice {note} from {names.label(who, who)}: {r.get('msg', '')[:200]}{extra}",
                key=f"notice|{note}|{who}|{r.get('dst') or r.get('id.resp_h') or ''}")
    for (note, who), (n, servers) in grouped.items():
        # Smart-home gear uses its makers' own certificates all the time: a note, listed in the console's Insights
        finding(c, "info" if note.startswith("SSL::") else "low", "notice", who, f"Zeek notice {note} from {names.label(who, who)} ({n}x), e.g. "
                f"{'; '.join(sorted(s for s in servers if s)[:3])}", key=f"notice|{note}|{who}")
    c.execute("INSERT OR REPLACE INTO processed VALUES(?, ?)", (hour, now()))
    c.commit()
    return len(conns)


# ---------------------------------------------------------------- daily

def tailnet_endpoints():
    """{public IP: {device names}} for every address your own Tailscale devices advertise (this sensor's netmap).
    Tailscale tries each of a peer's advertised addresses about once a minute looking for a better path, so a
    steady UDP "check-in" to one of them is Tailscale, even when the address itself looks odd (a peer can advertise
    the address of any adapter it has). Also returns {IP: region} for Tailscale's relay servers (DERP), which every
    Tailscale device measures every few minutes. Only with Tailscale on in site.json (the sensor must be logged in)."""
    if not SITE.on("tailscale"):
        return {}, {}
    try:
        j = json.loads(subprocess.run(["tailscale", "debug", "netmap"], capture_output=True, text=True,
                                      timeout=30).stdout or "{}")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}, {}
    eps = collections.defaultdict(set)
    for p in j.get("Peers") or []:
        name = (p.get("ComputedName") or p.get("Name") or "?").split(".")[0]
        for e in p.get("Endpoints") or []:
            eps[e.rsplit(":", 1)[0].strip("[]")].add(name)
    relays = {}
    for reg in ((j.get("DERPMap") or {}).get("Regions") or {}).values():
        for n in reg.get("Nodes") or []:
            for k in ("IPv4", "IPv6"):
                if n.get(k):
                    relays[n[k]] = reg.get("RegionName") or reg.get("RegionCode") or "?"
    return eps, relays


TAILNET_CACHE = os.path.join(STATE, "tailnet.json")


def write_tailnet_cache():
    """The Tailscale addresses for the console (it runs as idsweb and can't ask tailscaled): Explain's lookup_ip
    says when an address is one of your Tailscale devices or a Tailscale relay. Every hourly run."""
    eps, relays = tailnet_endpoints()
    if not eps and not relays:
        return
    tmp = TAILNET_CACHE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"ts": now(), "endpoints": {ip: sorted(n) for ip, n in eps.items()}, "relays": relays}, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, TAILNET_CACHE)


def beacon_dest(r, host, ip_names, tailnet, relays):
    """What a connection's destination is called in the check-in list. A bare IP only when nothing names it:
    its own TLS/HTTP name, else a name seen for that address in the window (TLS, HTTP, DNS answers: a resumed
    TLS session carries no name), NTP time sync, a Tailscale relay, or one of your Tailscale devices."""
    resp, proto = r["id.resp_h"], r.get("proto")
    if host:
        return reg_domain(host) or resp
    if resp in relays:
        return f"Tailscale relay ({relays[resp]})"
    if proto == "udp" and resp in tailnet:
        who = sorted(tailnet[resp])
        return (f"Tailscale: {', '.join(who)} ({resp})" if len(who) <= 3
                else f"Tailscale: {len(who)} of your devices ({resp})")
    if tailscale_udp(r):  # a peer's address the netmap doesn't list (a phone on cellular changes it all the time)
        return f"Tailscale: a direct link to one of your devices ({resp})"
    if proto == "udp" and r.get("id.resp_p") == 123:
        return f"NTP time server {resp}"
    seen = ip_names.get(resp)
    if seen:
        return seen.most_common(1)[0][0]
    return resp


def beacons(c, names, since):
    """Connections from one device to one destination on a steady timer over the last 24 h."""
    times = collections.defaultdict(list)
    dest_devices = collections.defaultdict(set)
    hours = archived_hours()
    ip_names = collections.defaultdict(collections.Counter)  # public IP -> registered domains seen for it
    rows = []
    for hour, files in sorted(hours.items(), key=lambda kv: kv[1]["_end"]):
        if files["_end"] < since:
            continue
        uid_host = {}
        for kind, field in (("ssl", "server_name"), ("http", "host")):
            for r in hour_logs(files, kind):
                if r.get(field):
                    h = r[field].lower()
                    uid_host[r["uid"]] = h
                    if reg_domain(h):
                        ip_names[r.get("id.resp_h")][reg_domain(h)] += 1
        for r in hour_logs(files, "dns"):
            rd = reg_domain(r.get("query"))
            for a in r.get("answers") or []:
                if rd and is_public(a):
                    ip_names[a][rd] += 1
        conns = list(hour_logs(files, "conn"))
        routers = router_macs(conns)
        for r in conns:
            o, resp, mac = r["id.orig_h"], r["id.resp_h"], (r.get("orig_l2_addr") or "").lower()
            if r["ts"] < since or not is_internal(o) or not is_public(resp) or mac in routers:
                continue
            if ipaddress.ip_address(resp).is_multicast:  # 224.0.0.251 mDNS, 239.255.255.250 SSDP: the LAN, not a server
                continue
            rows.append((r, uid_host.get(r["uid"]), mac or o, o))
    tailnet, _ = tailnet_endpoints()
    relays = tailscale_relays()
    for r, host, dev, o in rows:
        dest = beacon_dest(r, host, ip_names, tailnet, relays)
        if common(host) or common(dest):
            continue
        times[(dev, o, dest)].append(r["ts"])
        dest_devices[dest].add(dev)
    out = []
    for (dev, ip, dest), ts in times.items():
        if len(ts) < 24:
            continue
        ts.sort()
        ev = [ts[0]]
        for t in ts[1:]:
            if t - ev[-1] > 2:
                ev.append(t)
        if len(ev) < 12 or ev[-1] - ev[0] < 6 * 3600:
            continue
        gaps = [b - a for a, b in zip(ev, ev[1:])]
        med = statistics.median(gaps)
        if med < 10:
            continue
        mad = statistics.median(abs(g - med) for g in gaps)
        score = 1 - min(1.0, mad / med)
        if score >= 0.85:
            out.append((score, dev, ip, dest, len(ev), med, len(dest_devices[dest])))
    out.sort(key=lambda x: (-x[0], x[6]))
    return out


def alert_rank(a):
    """Same ranking as the console: ET's own rating first, Suricata's classtype priority only without one."""
    sig_sev = ((a.get("metadata") or {}).get("signature_severity") or [None])[0]
    by_meta = {"Critical": 1, "Major": 2, "Minor": 3, "Informational": 4, "Audit": 4}
    if sig_sev in by_meta:
        return by_meta[sig_sev]
    if (a.get("signature") or "").startswith(("SURICATA ", "ET INFO", "ET POLICY", "ET USER_AGENTS", "ET GAMES")):
        return 4
    return {1: 1, 2: 3}.get(a.get("severity"), 4)


def eve_summary(since):
    sigs = collections.Counter()
    sev = collections.Counter()
    try:
        with open(EVE, errors="replace") as f:
            for line in f:
                if '"event_type":"alert"' not in line:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                t = dt.datetime.fromisoformat(e["timestamp"].replace("+0000", "+00:00")).timestamp()
                if t < since:
                    continue
                a = e.get("alert", {})
                rk = alert_rank(a)
                sigs[(rk, a.get("signature"))] += 1
                sev[rk] += 1
    except OSError:
        pass
    return sev, sigs


def daily(c, names):
    t = now()
    since = t - 86400
    day = dt.date.today().isoformat()
    L = [f"# {SITE.name} daily report, {day}", ""]
    rows = c.execute("SELECT severity, kind, detail, n FROM findings WHERE last >= ? AND severity != 'info' "
                     "ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last DESC",
                     (since,)).fetchall()
    L += [f"## Findings in the last 24 h ({len(rows)})", ""]
    L += [f"- **{s}** {k}: {d}" + (f" (seen {n}x)" if n > 1 else "") for s, k, d, n in rows] or ["- none"]
    sev, sigs = eve_summary(since)
    word = {1: "high", 2: "medium", 3: "low", 4: "info"}
    L += ["", f"## Suricata alerts ({sev.get(1, 0)} high, {sev.get(2, 0)} medium, {sev.get(3, 0)} low, "
              f"{sev.get(4, 0)} informational)", ""]
    shown = sorted(((rk, sig, n) for (rk, sig), n in sigs.items() if rk <= 3), key=lambda x: (x[0], -x[2]))
    L += [f"- **{word[rk]}** {sig} ({n}x)" for rk, sig, n in shown[:25]] or ["- nothing above informational"]
    info = sorted(((sig, n) for (rk, sig), n in sigs.items() if rk == 4), key=lambda x: -x[1])
    if info:
        L += ["", "Most frequent informational: " + "; ".join(f"{sig} ({n}x)" for sig, n in info[:6])]
    b = beacons(c, names, since)
    L += ["", "## Regular check-ins (beacons) to less common destinations", "",
          "Devices calling the same place on a steady timer. Most are normal (apps, IoT clouds); "
          "one device alone calling an unknown host is worth a look.", ""]
    L += [f"- {names.label(dev, ip)} -> {with_owner(dest)}: every {med:.0f} s, {n} times, regularity {score:.2f}, "
          f"{prev} device(s) use it" for score, dev, ip, dest, n, med, prev in b[:20]] or ["- none"]
    for score, dev, ip, dest, n, med, prev in b:
        if prev == 1 and re.fullmatch(r"[0-9.]+|[0-9a-f:]+", dest) and score >= 0.95:
            finding(c, "medium", "beacon_ip", dev, f"{names.label(dev, ip)} checks in with bare IP {with_owner(dest)} every "
                    f"{med:.0f} s ({n}x in 24 h), no other device does", key=f"beacon|{dev}|{dest}", dedupe_h=24 * 7)
    top = c.execute("SELECT device, SUM(bytes_out), SUM(bytes_in), SUM(conns) FROM hourly h JOIN processed p "
                    "ON p.hour = h.hour WHERE p.ts >= ? GROUP BY device ORDER BY SUM(bytes_out)+SUM(bytes_in) DESC "
                    "LIMIT 15", (since,)).fetchall()
    L += ["", "## Busiest devices (last 24 h)", "", "| device | sent | received | connections |", "|---|---|---|---|"]
    ips = dict(c.execute("SELECT key, ip FROM devices").fetchall())
    L += [f"| {names.label(d, ips.get(d))} | {o / 1e6:.0f} MB | {i / 1e6:.0f} MB | {n} |" for d, o, i, n in top]
    info = c.execute("SELECT kind, detail, n FROM findings WHERE severity='info' AND last >= ? ORDER BY kind, n DESC",
                     (since,)).fetchall()
    L += ["", "## Notes", ""]
    L += [f"- {k}: {d} ({n}x)" for k, d, n in info[:40]] or ["- none"]
    path = os.path.join(REPORTS, f"{day}.md")
    open(path, "w").write("\n".join(L) + "\n")
    c.commit()
    return path


# ---------------------------------------------------------------- the learning model

PHRASE = {"out": "uploaded {v}", "inb": "downloaded {v}", "conns": "made {v} connections",
          "dests": "talked to {v} internet destinations", "ports": "used {v} different internet ports",
          "ccs": "reached {v} countries", "lpeers": "connected to {v} devices on your network",
          "failed": "had {v} failed connection attempts", "dns": "made {v} DNS lookups",
          "nx": "looked up {v} names that don't exist", "newd": "reached {v} places it never used before"}


def fmt_feature(k, v):
    if k in ("out", "inb"):
        return f"{v / 1e9:.1f} GB" if v >= 1e9 else f"{v / 1e6:.0f} MB" if v >= 1e6 else f"{v / 1e3:.0f} KB"
    return f"{v:.0f}"


def learn(c, names):
    """Score each device's new hours against its own history; flag what's far outside it (see FEATURES).

    Two views, both per device: a robust baseline (median and MAD of log values, per 4-hour part of the day once
    there are 6 such hours, else the whole history) gives each number a z-score; an Isolation Forest trained on the
    device's earlier hours (11 numbers + time of day) says how rare the whole hour is. An hour is flagged when a number
    is far above normal (z >= 4), big enough to matter (MIN_ABS) and at least 3x its usual, and the forest agrees it
    is rarer than 99% of the device's history (or two numbers are off). Score 0-100 for the console's chart.
    """
    import math
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except Exception:  # the robust baseline still works without them
        np = None
    t = now()
    rows = c.execute("SELECT hour, device, ip, endt, hod, f FROM feat WHERE endt > ? ORDER BY device, endt",
                     (t - HIST_DAYS * 86400,)).fetchall()
    scored = {(h, d) for h, d in c.execute("SELECT hour, device FROM scores")}
    by_dev = collections.defaultdict(list)
    for h, d, ip, endt, hod, f in rows:
        by_dev[d].append((h, ip, endt, hod, json.loads(f)))
    n_scored = n_flagged = 0
    for dev, items in by_dev.items():
        logs = [[math.log1p(max(0.0, it[4].get(k, 0))) for k in FEATURES] for it in items]
        tod = [[math.sin(2 * math.pi * it[3] / 24), math.cos(2 * math.pi * it[3] / 24)] for it in items]
        todo = [i for i, it in enumerate(items) if (it[0], dev) not in scored]
        done = [i for i in range(len(items)) if (items[i][0], dev) in scored]
        forest = train = None
        if np is not None and todo and len(done) >= MIN_FOREST:
            X = np.array([logs[i] + tod[i] for i in done])
            forest = IsolationForest(n_estimators=100, random_state=7).fit(X)
            train = np.sort(forest.score_samples(X))
        for i in todo:
            h, ip, endt, hod, vec = items[i]
            hist = list(range(i))  # items are in time order: everything before this hour
            if len(hist) < MIN_HIST:
                c.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?,?,?)",
                          (h, dev, endt, None, 0, json.dumps({"learning": len(hist)})))
                continue
            same = [j for j in hist if items[j][3] // 4 == hod // 4]
            base = same if len(same) >= 6 else hist
            zs, reasons = {}, []
            for fi, k in enumerate(FEATURES):
                vals = [logs[j][fi] for j in base]
                med = statistics.median(vals)
                mad = statistics.median(abs(v - med) for v in vals)
                z = (logs[i][fi] - med) / max(1.4826 * mad, 0.35)
                zs[k] = z
                raw, usual = vec.get(k, 0), math.expm1(med)
                if z >= Z_FLAG and raw >= MIN_ABS[k] and raw >= 3 * max(usual, 1):
                    reasons.append((z, k, raw, usual))
            # score: how unusual by the stronger view; a normal hour sits near 0 (z <= 2, forest percentile >= 5%)
            s1 = min(100.0, max(0.0, (max(zs.values()) - 2) * 25))
            pct = None
            if forest is not None:
                sc = forest.score_samples(np.array([logs[i] + tod[i]]))[0]
                pct = float(np.searchsorted(train, sc)) / len(train)  # share of its history at least this odd
                s2 = 100 * (1 - min(1.0, pct / 0.05))
                score, rare = round(max(s1, s2)), pct < 0.01
            else:
                score, rare = round(s1), True  # until the forest has enough history, the baseline decides alone
            reasons.sort(reverse=True)
            flag = bool(reasons) and (rare or len(reasons) >= 2)
            c.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?,?,?)", (
                h, dev, endt, score, int(flag),
                json.dumps({"pct": pct, "reasons": [[k, raw, round(usual, 1), round(z, 1)] for z, k, raw, usual in reasons[:4]]})))
            n_scored += 1
            if flag:
                n_flagged += 1
                sev = "medium" if any(k in RISKY for _, k, _, _ in reasons) else "low"
                lt = time.localtime(endt - 1800)  # "Sat 3 AM" (no %-I: glibc only)
                when = f"{time.strftime('%a', lt)} {int(time.strftime('%I', lt))} {time.strftime('%p', lt)}"
                text = "; ".join(PHRASE[k].format(v=fmt_feature(k, raw)) + f" (usually ~{fmt_feature(k, usual)} "
                                 "around this time)" for _, k, raw, usual in reasons[:3])
                finding(c, sev, "anomaly", dev, f"{names.label(dev, ip)} behaved unusually ({when}): {text}",
                        key=f"anomaly|{dev}|{h}")
        parts = {}
        for p in range(6):
            idx = [j for j in range(len(items)) if items[j][3] // 4 == p]
            if len(idx) >= 3:
                parts[p] = {k: round(math.expm1(statistics.median(logs[j][fi] for j in idx)), 1)
                            for fi, k in enumerate(FEATURES)}
        c.execute("INSERT OR REPLACE INTO baselines VALUES(?,?,?,?,?)",
                  (dev, t, len(items), int(len(done) >= MIN_FOREST and np is not None), json.dumps(parts)))
    c.execute("DELETE FROM feat WHERE endt < ?", (t - HIST_DAYS * 86400,))
    c.execute("DELETE FROM scores WHERE endt < ?", (t - HIST_DAYS * 86400,))
    c.commit()
    return n_scored, n_flagged


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--daily", action="store_true", help="write the daily report")
    ap.add_argument("--reprocess", action="store_true", help="forget which hours were processed")
    ap.add_argument("--learn", action="store_true", help="run the learning model even with no new hours")
    a = ap.parse_args()
    c = db()
    names = Names()
    geo = None
    try:
        import maxminddb
        geo = maxminddb.open_database(GEO_DB)
    except Exception:
        pass
    if a.reprocess:
        c.execute("DELETE FROM processed")
    done = {h for (h,) in c.execute("SELECT hour FROM processed")}
    n_hours = n_conns = 0
    for hour, files in sorted(archived_hours().items(), key=lambda kv: kv[1]["_end"]):
        if hour not in done and "conn" in files:
            n_conns += analyze_hour(c, names, hour, files, geo)
            n_hours += 1
    try:
        write_tailnet_cache()
    except OSError:
        pass
    msg = f"processed {n_hours} hour(s), {n_conns} connections"
    if n_hours or a.learn:
        s, f = learn(c, names)
        msg += f"; model scored {s} device-hour(s), flagged {f}"
    if a.daily:
        msg += f"; report {daily(c, names)}"
    print(msg)


if __name__ == "__main__":
    main()
