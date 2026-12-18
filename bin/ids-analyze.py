#!/usr/bin/env python3
"""ids-analyze: behaviour checks over Zeek's logs.

Hourly (default): every completed hour of Zeek logs not yet processed is checked for
  new devices, IoT/guest devices reaching into the LAN, inbound connections from the internet,
  internal scanning, big uploads, DNS tunnelling / DGA patterns, threat-intel hits and notices,
  IoT devices reaching new domains or countries (after a learning period), made-up-looking domain names (DGA),
  and the local network itself from lan.log (ARP sweeps, a device claiming the router's or another device's
  address, unknown DHCP servers, IPv6 routers and DHCPv6 servers; also every 5 minutes with --services).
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
DGA_NAMES = 5            # distinct registered domains whose names look made up, from one device in an hour (a week
                         # of one home's lookups, 1.27 million, had at most 2 in any device-hour: ad servers)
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
# Name lookups and discovery, not connection attempts: a visiting laptop asking its own company's DNS or NetBIOS name
# servers, and every device's mDNS / LLMNR / SSDP / WS-Discovery chatter, are no scan.
LOOKUP_PORTS = {53, 137, 138, 5353, 5355, 1900, 3702}
# Networks whose every address answers for thousands of sites (CDNs and front ends). A device's lookup that pointed
# there names nothing: Google's front ends serve remotedesktop-pa.googleapis.com and update.googleapis.com alike, so
# a Chrome update check would read as Chrome Remote Desktop. Google, Cloudflare (2), Akamai (2), Fastly, Meta,
# Edgecast, CDN77, Bunny. Not the clouds that also rent single servers (AWS, Azure, Google Cloud): there an address
# shared by two sites shows itself in the hour's own names (Lookups.shared).
SHARED_FRONT_ASNS = {15169, 13335, 209242, 20940, 16625, 54113, 32934, 15133, 60068, 200325}
NAME_KEEP_H = 72  # a connection's TLS/HTTP name is kept this long, for connections whose record comes hours later
IP_RE = re.compile(r"[0-9.]+|[0-9a-f:]+")
BLOCKS = SITE.path("unifi", "blocks.json")     # your UniFi block rules (ids-unifi-sync, every 15 minutes)
UNIFI_EVENTS = SITE.path("unifi", "events.jsonl")  # the gateway's blocks (same)
ACCURACY = os.path.join(STATE, "accuracy.json")  # the daily accuracy checks (accuracy_report), for the console
WAN_FILE = SITE.path("unifi", "wan.json")      # the router's internet address + its 100.64/10 block (same)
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
OWN_RANGE_Q = 0.90       # a number the device reaches in at least one hour in ten, at any time of day, is its own
                         # normal, whatever the hour
EVENT_RANGE_Q, EVENT_MARGIN = 0.95, 1.5  # an event-driven device (EVENT_KINDS): above 1.5x its own 95th percentile
NORMAL_MARGIN = 2.0      # after "It's normal" on an Unusual-behaviour alert: only twice that much alerts again
CONSOLE_DB = SITE.path("console", "console.db")  # the console's "It's normal" rules (read only)
# Devices whose activity follows events, not the clock: a motion camera uploads a clip when something moves, which
# is not at the same time every day. Matched on UniFi's name, hostname and maker. They are judged against all their hours, without the time of day, and the alert says why.
EVENT_KINDS = [  # first match wins: the hub before the cameras
    ("camera hub", re.compile(r"sync[ _-]?(2[ _-]?)?module|homebase|home base|base station|smart hub", re.I),
     "it relays its cameras' clips when they see motion, at any hour, so it is judged against its own past traffic, "
     "not the time of day"),
    ("motion camera", re.compile(r"blink|\bring\b|arlo|wyze|eufy|simplisafe|doorbell|\bcamera\b(?!.*light)", re.I),
     "it uploads clips when something moves, at any hour, so it is judged against its own past clips, not the time "
     "of day"),
]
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
    if ip in V6_HOME:
        return V6_HOME[ip] == name
    try:
        return ipaddress.ip_address(ip) in NETS[name]
    except ValueError:
        return False


# A home device's IPv6 addresses -> its network, for this run (home_v6()). The networks above are IPv4, so without it
# every IPv6 connection of a home device would fall outside every check.
V6_HOME = {}


def net_of(ip):
    if ip in V6_HOME:
        return V6_HOME[ip]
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


# The internet provider's shared range (RFC 6598, "CGNAT"; is_global is False for it, so the checks above skip it).
# Tailscale numbers its devices from it too, but Tailscale's traffic travels inside its tunnel: on the mirror, a
# 100.64.x.x address is the router's own internet address (traffic the router loops back) or the provider's
# network, where its other customers are.
SHARED = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_DNS = "100.100.100.100"
WAN_STALE_S = 2 * 86400


def router_wan():
    """The router's internet side, from ids-unifi-sync (every 15 minutes): its own addresses, the home subnets whose
    traffic to the shared range it drops (your rule), and whether that file is there and fresh."""
    try:
        w = json.load(open(WAN_FILE))
    except (OSError, ValueError):
        w = None
    if not isinstance(w, dict):
        return {"addresses": set(), "blocked": [], "known": False}
    blocked = []
    for n in w.get("blocked_subnets") or []:
        try:
            blocked.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            pass
    return {"addresses": set(w.get("addresses") or []), "blocked": blocked,
            "known": now() - (w.get("ts") or 0) < WAN_STALE_S}


def is_shared(ip, wan_addrs=()):
    """In the provider's shared range, and not the router's own address."""
    try:
        return ipaddress.ip_address(ip) in SHARED and ip not in wan_addrs
    except ValueError:
        return False


def _size(b):
    return f"{b / 1e6:.1f} MB" if b >= 1e5 else f"{max(b, 0) / 1e3:.1f} KB"


def isp_shared(c, shared, shared_dns, wan, label):
    """Findings for traffic from home into the shared range (see SHARED), one device at a time:
    - tailscale_leak: Tailscale's DNS address or one of your own Tailscale addresses reached through the home
      network instead of the tunnel (Windows can send its proxy lookups for wpad.<tailnet>.ts.net to
      100.100.100.100 out the wired card every 10 minutes; a phone whose Tailscale is off does the same). Nothing answered: medium, low where the router drops the range. Answered: high.
    - isp_neighbor: anything else in the range, i.e. the provider's other customers. Answered: high (medium while
      the router's own address is unknown). Only tries: medium, low where the router drops the range."""
    if not shared:
        return
    mine = tailnet_addresses()
    answered = lambda x: (x[5] or 0) > 0 or x[3] in ESTABLISHED
    for dev, rows in shared.items():
        o = rows[0][6]
        try:
            blocked = wan["known"] and any(ipaddress.ip_address(o) in n for n in wan["blocked"])
        except ValueError:
            blocked = False
        ours = [x for x in rows if x[0] == TAILSCALE_DNS or x[0] in mine]
        other = [x for x in rows if not (x[0] == TAILSCALE_DNS or x[0] in mine)]
        if ours:
            got = [x for x in ours if answered(x)]
            dns = [x for x in ours if x[0] == TAILSCALE_DNS]
            peers = sorted({mine[x[0]] for x in ours if x[0] in mine})
            asked = shared_dns.get(o) or collections.Counter()
            parts = []
            if dns:
                top = [q for q, _ in asked.most_common(4)]
                parts.append(f"{len(dns)} lookup{'s' if len(dns) != 1 else ''} to {TAILSCALE_DNS}, Tailscale's DNS "
                             f"address" + (f" (for {', '.join(top)}{' and others' if len(asked) > 4 else ''})"
                                           if top else ""))
            if peers:
                n = len(ours) - len(dns)
                parts.append(f"{n} connection{'s' if n != 1 else ''} to {', '.join(peers[:3])} at "
                             f"{'its' if len(peers) == 1 else 'their'} Tailscale address")
            sev = "high" if got else "low" if blocked else "medium"
            text = (f"{label(dev)} sent {' and '.join(parts)} through the home network instead of through Tailscale. "
                    f"Outside the tunnel, 100.64.x.x addresses belong to your internet provider's shared range "
                    f"(CGNAT), where its other customers are")
            if got:
                text += (f", and {len(got)} got an answer: something in your provider's network replied in "
                         f"Tailscale's place. Check this device's Tailscale and what it was told")
            elif blocked:
                text += (". Your router drops that range, so nothing left the house. Tailscale on this device needs "
                         "a look: off, or the system sending some lookups out the wrong network")
            else:
                text += (". Nothing answered, but they left the house. A router rule blocking 100.64.0.0/10 to the "
                         "internet stops that; Tailscale on this device needs a look too")
            finding(c, sev, "tailscale_leak", dev, text, key=f"tailscale_leak|{dev}|{sev}",
                    dedupe_h=24 * 7 if sev == "low" else 24)
        if other:
            got = [x for x in other if answered(x)]
            dests = sorted({x[0] for x in other})
            ports = sorted({x[1] for x in other if x[1] is not None})
            where = (f"{', '.join(dests[:3])}{' and others' if len(dests) > 3 else ''} in your internet provider's "
                     f"shared range (100.64.0.0/10, CGNAT), port{'s' if len(ports) != 1 else ''} "
                     f"{', '.join(map(str, ports[:5]))}")
            if got:
                sev = "high" if wan["known"] else "medium"
                text = (f"{label(dev)} exchanged traffic with {where}: {len(got)} connection{'s' if len(got) != 1 else ''} "
                        f"answered, {_size(sum(x[4] for x in got))} sent. That range holds the provider's other customers")
                text += (", and this isn't your router's own internet address or one of your Tailscale devices"
                         if wan["known"] else ". The IDS can't tell whether it's your router's own internet address "
                         "(no UniFi key, or ids-unifi-sync hasn't run lately) or someone else")
            else:
                sev = "low" if blocked else "medium"
                text = (f"{label(dev)} tried to reach {where}; nothing answered{', and your router drops that range' if blocked else ''}. "
                        f"That range holds the provider's other customers")
            finding(c, sev, "isp_neighbor", dev, text, key=f"isp_neighbor|{dev}|{sev}",
                    dedupe_h=24 * 7 if sev == "low" else 24)



# ---------------------------------------------------------------- coverage gaps
# Traffic that is neither "one of your networks" nor "public internet" would never reach a check. Found by sorting a
# week of connections by what kind of address each side is: a game console's Teredo (IPv6 inside UDP through the
# router), IPv6 in general, private addresses of other networks, and devices with no address of yours.

V6_KEEP_S = 7 * 86400
TUNNEL_KEEP_S = 2 * 86400
TUNNEL_LEARN_S = 24 * 3600
TUNNEL_TYPES = {"TEREDO": "Teredo", "AYIYA": "AYIYA", "GTPV1": "GTP", "IP": "IP-in-IP", "GRE": "GRE",
                "VXLAN": "VXLAN", "GENEVE": "Geneve", "HTTP": "HTTP CONNECT", "SOCKS": "SOCKS"}
ULA, UNICAST6 = ipaddress.ip_network("fc00::/7"), ipaddress.ip_network("2000::/3")  # what devices get
PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _v6_mine(ip):
    """An IPv6 address a home device could own: global unicast (2000::/3, Teredo included) or unique-local. Not
    link-local, multicast or unassigned space, which is_global calls public (a garbled record's '::4739:0:0:2c:7efd'
    would otherwise be mapped to a device)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 6 and (a in UNICAST6 or a in ULA)


def load_v6(c, t):
    V6_HOME.clear()
    for ip, net in c.execute("SELECT ip, net FROM v6home WHERE last > ?", (t - V6_KEEP_S,)):
        if net in NETS:
            V6_HOME[ip] = net


def home_v6(c, conns, tunnel_recs, routers, t):
    """Who the IPv6 addresses on the mirror belong to. Fills V6_HOME (kept in table v6home for a week, so an hour with
    only replies still knows them) and returns {(device, tunnel kind): [connections inside, first ts]}.
    - Native IPv6: a global or unique-local address sent from the MAC of a known home device is that device's.
    - Tunnels Zeek unwraps (Teredo, ...): the connections inside carry no MAC, only their outer connection's id
      (tunnel_parents); its sender in tunnel.log is the home device (the outer conn record adds its MAC). Per tunnel,
      the inner address that starts the most connections is the device's; its inner records get the device's MAC, so
      every check sees them as that device's traffic. Only tunnel.log counts as a tunnel: Zeek's service label alone
      isn't proof (it calls QUIC on UDP 443 "ayiya", and nothing is unwrapped)."""
    load_v6(c, t)
    mac_net, ip_mac = {}, {}
    for key, ip, net in c.execute("SELECT key, ip, net FROM devices"):
        if key and MAC_RE.fullmatch(key) and net in NETS:
            mac_net[key] = net
            if ip and ":" not in ip:
                ip_mac.setdefault(ip, key)
    for r in conns:
        o, m = r.get("id.orig_h") or "", (r.get("orig_l2_addr") or "").lower()
        if m and ":" not in o and m not in routers and net_of(o):
            mac_net[m] = net_of(o)
            ip_mac[o] = m
    outer = {uid: (ip, mac, kind) for uid, ip, mac, kind in
             c.execute("SELECT uid, ip, mac, kind FROM tunnels WHERE t > ?", (t - TUNNEL_KEEP_S,))}

    def note_outer(uid, ip, mac, kind, ts):
        if uid and ip and ":" not in ip and net_of(ip):
            mac = mac or ip_mac.get(ip) or (outer.get(uid) or (None, None, None))[1]
            outer[uid] = (ip, mac, kind)
            c.execute("INSERT OR REPLACE INTO tunnels VALUES(?,?,?,?,?)", (uid, ip, mac, kind, ts or t))

    for r in tunnel_recs:
        kind = TUNNEL_TYPES.get(str(r.get("tunnel_type") or "").split("::")[-1].upper())
        if kind:
            note_outer(r.get("uid"), r.get("id.orig_h"), None, kind, r.get("ts"))
    for r in conns:  # the outer connection's own record gives the MAC (tunnel.log has only addresses)
        u = r.get("uid")
        if u in outer and not outer[u][1] and r.get("orig_l2_addr"):
            note_outer(u, outer[u][0], r["orig_l2_addr"].lower(), outer[u][2], r.get("ts"))
    used = {}
    this_hour = {r.get("uid") for r in conns} | {r.get("uid") for r in tunnel_recs}
    for uid, (ip, mac, kind) in outer.items():
        if uid in this_hour:
            used.setdefault((mac or ip, kind), [0, t])
    inner = collections.defaultdict(list)  # outer uid -> its inner records
    for r in conns:
        for u in r.get("tunnel_parents") or []:
            if u in outer:
                inner[u].append(r)
                break
    for u, rows in inner.items():
        ip, mac, kind = outer[u]
        net = net_of(ip)
        starts = collections.Counter(r.get("id.orig_h") for r in rows if _v6_mine(r.get("id.orig_h") or ""))
        if not starts or not net:
            continue
        mine = starts.most_common(1)[0][0]
        V6_HOME[mine] = net
        c.execute("INSERT OR REPLACE INTO v6home VALUES(?,?,?,?)", (mine, mac or "", net, t))
        for r in rows:
            if r.get("id.orig_h") == mine and mac:
                r["orig_l2_addr"] = mac
        u2 = used.setdefault((mac or ip, kind), [0, t])
        u2[0] += len(rows)
        u2[1] = min(u2[1], min(r.get("ts") or t for r in rows))
    for r in conns:
        o, m = r.get("id.orig_h") or "", (r.get("orig_l2_addr") or "").lower()
        if m and m in mac_net and m not in routers and _v6_mine(o) and not r.get("tunnel_parents"):
            if V6_HOME.get(o) != mac_net[m]:
                V6_HOME[o] = mac_net[m]
            c.execute("INSERT OR REPLACE INTO v6home VALUES(?,?,?,?)", (o, m, mac_net[m], t))
    c.execute("DELETE FROM v6home WHERE last < ?", (t - V6_KEEP_S,))
    c.execute("DELETE FROM tunnels WHERE t < ?", (t - TUNNEL_KEEP_S,))
    return used


def tunnel_seed(c, t):
    """The first time: the last week's tunnel.log archives, learned without findings (a game console's Teredo)."""
    for path in glob.glob(os.path.join(LOGDIR, "20??-??-??", "tunnel.*.log.gz")):
        try:
            if os.path.getmtime(path) < t - 7 * 86400:
                continue
            for r in read_json_lines(path):
                kind = TUNNEL_TYPES.get(str(r.get("tunnel_type") or "").split("::")[-1].upper())
                ip = r.get("id.orig_h") or ""
                if not kind or ":" in ip or not net_of(ip):
                    continue
                row = c.execute("SELECT key FROM devices WHERE ip=? ORDER BY last DESC LIMIT 1", (ip,)).fetchone()
                dev = row[0] if row and MAC_RE.fullmatch(row[0] or "") else ip
                c.execute("INSERT OR IGNORE INTO tunnel_seen VALUES(?,?,?,?)", (dev, kind, r.get("ts") or t, r.get("ts") or t))
        except (OSError, ValueError, EOFError):
            continue


def tunnel_notes(c, used, label, t):
    """A device using a tunnel through the router (Teredo and the like) for the first time. Its first day here is
    learned (info); after that a new device/tunnel pair is medium. What travels inside is checked like any traffic."""
    if not c.execute("SELECT 1 FROM meta WHERE k='tunnel_since'").fetchone():
        c.execute("INSERT OR IGNORE INTO meta VALUES('tunnel_since', ?)", (str(t),))
        tunnel_seed(c, t)
    since = float(c.execute("SELECT v FROM meta WHERE k='tunnel_since'").fetchone()[0])
    for (dev, kind), (n, ts) in used.items():
        if c.execute("SELECT 1 FROM tunnel_seen WHERE device=? AND kind=?", (dev, kind)).fetchone():
            c.execute("UPDATE tunnel_seen SET last=? WHERE device=? AND kind=?", (ts, dev, kind))
            continue
        c.execute("INSERT INTO tunnel_seen VALUES(?,?,?,?)", (dev, kind, ts, ts))
        learning = t - since < TUNNEL_LEARN_S
        inside = (f"{n} connection{'s' if n != 1 else ''} inside it this hour, checked like any other traffic"
                  if n else "nothing inside it yet")
        if learning:
            finding(c, "info", "ip_tunnel", dev, f"{label(dev)} uses a {kind} tunnel through the router ({inside}). "
                    f"Learned: seen in the check's first day", key=f"ip_tunnel|{dev}|{kind}", dedupe_h=24 * 365)
        else:
            finding(c, "medium", "ip_tunnel", dev, f"{label(dev)} started using a {kind} tunnel through the router: "
                    f"traffic (usually IPv6) carried inside ordinary packets, past what the router sees ({inside}). "
                    f"Game consoles use Teredo for multiplayer; on a computer or a smart-home device it's unusual",
                    key=f"ip_tunnel|{dev}|{kind}", dedupe_h=24 * 365)


def is_foreign_private(ip):
    """A private IPv4 address that isn't one of your networks (10/8, 172.16/12, 192.168/16)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in PRIVATE_V4) and net_of(ip) is None


def foreign_findings(c, foreign, label):
    """Answered traffic with a private address that isn't one of your networks. Tries nothing answers are left
    out: Tailscale probing other sites' addresses and Windows looking for update peers do that all day."""
    answered = lambda x: (x[5] or 0) > 0 or x[3] in ESTABLISHED
    for dev, rows in foreign.items():
        got = [x for x in rows if answered(x)]
        if not got:
            continue
        dests = sorted({x[0] for x in got})
        ports = sorted({x[1] for x in got if x[1] is not None})
        sent = sum(x[4] or 0 for x in got)
        sev = "high" if sent >= 5e6 else "medium"
        finding(c, sev, "foreign_private", dev,
                f"{label(dev)} exchanged traffic with {', '.join(dests[:3])}{' and others' if len(dests) > 3 else ''}, "
                f"port{'s' if len(ports) != 1 else ''} {', '.join(map(str, ports[:5]))}: a private address that isn't one "
                f"of your networks. {len(got)} connection{'s' if len(got) != 1 else ''} answered, {_size(sent)} sent. "
                f"Something outside your own networks answered: a device with a fixed address from another network, "
                f"your provider's modem or fiber box, or a route someone set up", key=f"foreign_private|{dev}|{sev}")


def stray_devices(c, conns, lan_recs, routers, names, skip=()):
    """Devices sending from an IPv4 address outside your networks (a console that self-assigned 169.254.x.x when DHCP
    didn't answer, an access point on its factory fallback address). They aren't in the device list, so no other check
    looks at them. From conn.log and lan.log's ARP."""
    seen = collections.Counter()
    known = {k for (k,) in c.execute("SELECT key FROM devices") if k and MAC_RE.fullmatch(k)}
    for r in conns:
        o, m = r.get("id.orig_h") or "", (r.get("orig_l2_addr") or "").lower()
        if m and ":" not in o and net_of(o):
            known.add(m)

    def note(ip, m):
        if not m or not ip or ":" in ip or ip == "0.0.0.0" or m in routers or ip in SENSOR_IPS or ip in skip:
            return
        if net_of(ip) or is_public(ip) or ip.startswith(("127.", "224.", "239.", "255.")):
            return
        seen[(m, ip)] += 1

    for r in conns:
        note(r.get("id.orig_h") or "", (r.get("orig_l2_addr") or "").lower())
    for r in lan_recs:
        if r.get("kind") in ("arp_req", "arp_rep"):
            note(r.get("ip") or "", (r.get("mac") or "").lower())
    for (m, ip), n in seen.items():
        self_assigned = ip.startswith("169.254.")
        if m in known:
            what = (f"used the self-assigned address {ip} (what a network adapter gives itself when no DHCP server "
                    f"answers)" if self_assigned else
                    f"sent from {ip}, an address outside your networks (set by hand, or kept from another network)")
            finding(c, "low", "stray_address", m, f"{names.by_own_mac(m, ip)} {what}: {n} time{'s' if n != 1 else ''} "
                    f"this hour. The other checks only see a device by its address in your networks",
                    key=f"stray_address|{m}|{'169.254' if self_assigned else ip}", dedupe_h=24 * 7)
        else:
            who = names.by_own_mac(m, ip)
            who = f"An unknown device [{m}]" if who.startswith("an unknown") else f"{who}, not in the device list,"
            finding(c, "medium", "stray_address", m, f"{who} is sending from {ip}, an address outside your networks "
                    f"({n} time{'s' if n != 1 else ''} this hour). "
                    f"{'It gave itself that address (no DHCP answer). ' if self_assigned else ''}A device plugged in "
                    f"with a fixed address from another network does this, and so does one that keeps off the device "
                    f"list on purpose", key=f"stray_address|{m}|{'169.254' if self_assigned else ip}", dedupe_h=24 * 7)


# ---------------------------------------------------------------- known exploited vulnerabilities
# CISA's KEV + NVD's version ranges (downloaded daily by ids-intel-update into VULN_DIR) against what your devices name: server banners in Zeek's software.log, and the SERVER line of their UPnP
# announcements (lan.log "ssdp"). Matching from NetSentinel's src/vulns.py (same author, MIT). Most traffic here is
# encrypted, so this sees what devices announce in the clear: web servers, SSH, UPnP stacks. A match is a reason to
# check, not proof: a banner can hide or misstate its version, and distributions patch in place.
VULN_DIR = SITE.path("intel", "vulns")
VULN_MAX_AGE_S = 14 * 86400
VULN_SOFTWARE = (
    (r"Apache/(\d+\.\d+\.\d+)", "Apache HTTP Server", (("apache", "http_server"),)),
    (r"Apache[ -]Tomcat/(\d+\.\d+\.\d+)", "Apache Tomcat", (("apache", "tomcat"),)),
    (r"nginx/(\d+\.\d+\.\d+)", "nginx", (("f5", "nginx"), ("nginx", "nginx"))),
    (r"Microsoft-IIS/(\d+\.\d+)", "Microsoft IIS", (("microsoft", "internet_information_services"),)),
    (r"OpenSSH_(\d+\.\d+)", "OpenSSH", (("openbsd", "openssh"),)),
    (r"dropbear_(\d{4}\.\d+)", "Dropbear SSH", (("dropbear_ssh_project", "dropbear_ssh"),)),
    (r"lighttpd/(\d+\.\d+\.\d+)", "lighttpd", (("lighttpd", "lighttpd"),)),
    (r"PHP/(\d+\.\d+\.\d+)", "PHP", (("php", "php"),)),
    (r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "OpenSSL", (("openssl", "openssl"),)),
    (r"MiniUPnPd/(\d+\.\d+(?:\.\d+)?)", "MiniUPnPd", (("miniupnp_project", "miniupnpd"),)),
    (r"GoAhead-(?:Webs|http)/(\d+\.\d+\.\d+)", "GoAhead", (("embedthis", "goahead"),)),
    (r"RomPager/(\d+\.\d+)", "Allegro RomPager", (("allegrosoft", "rompager"),)),
    (r"Exim (\d+\.\d+(?:\.\d+)?)", "Exim", (("exim", "exim"),)),
    (r"ProFTPD (\d+\.\d+\.\d+[a-z]?)", "ProFTPD", (("proftpd", "proftpd"),)),
    (r"vsFTPd (\d+\.\d+\.\d+)", "vsftpd", (("beasts", "vsftpd"),)),
    (r"Jetty\((\d+\.\d+\.\d+)", "Eclipse Jetty", (("eclipse", "jetty"),)),
    (r"Werkzeug/(\d+\.\d+\.\d+)", "Werkzeug", (("palletsprojects", "werkzeug"),)),
    (r"aiohttp/(\d+\.\d+\.\d+)", "aiohttp", (("aiohttp", "aiohttp"),)),
    (r"Boa/(\d+\.\d+\.\d+)", "Boa web server", (("boa", "boa"),)),
)
_VULN_SW = tuple((re.compile(p), name, pairs) for p, name, pairs in VULN_SOFTWARE)
_DISTRO = re.compile(r"(?i)ubuntu|debian|deb\d|el\d|\.el\d|centos|red ?hat|fedora|raspbian|\bfreebsd\b|suse")
_VULN = None


def version_key(version):
    """Numbers numerically, letters after them: 1.0.2 < 1.0.2k < 1.0.10, and 2.4.9 < 2.4.49."""
    return tuple((1, int(p)) if p.isdigit() else (0, p) for p in re.findall(r"\d+|[a-z]+", (version or "").lower()))


def affects(rule, version):
    """Whether one NVD rule (cve, exact, start incl, start excl, end incl, end excl) takes in this version."""
    _, exact, si, se, ei, ee = rule
    v = version_key(version)
    if exact not in ("*", ""):
        return exact != "-" and version_key(exact) == v
    if si and v < version_key(si):
        return False
    if se and v <= version_key(se):
        return False
    if ei and v > version_key(ei):
        return False
    if ee and v >= version_key(ee):
        return False
    return True


def vuln_catalog():
    """(KEV records by CVE, {'vendor:product': [rule]}), from VULN_DIR; empty when missing or over 14 days old."""
    global _VULN
    if _VULN is None:
        _VULN = ({}, {})
        try:
            paths = [os.path.join(VULN_DIR, n) for n in ("kev.json", "nvd_kev_rules.json")]
            if all(now() - os.path.getmtime(p) < VULN_MAX_AGE_S for p in paths):
                kev, nvd = (json.load(open(p)) for p in paths)
                records = {v["cveID"]: v for v in kev.get("vulnerabilities") or () if v.get("cveID")}
                table = {}
                for key, rows in (nvd.get("rules") or {}).items():
                    kept = [tuple(r) for r in rows if len(r) == 6 and r[0] in records]
                    if kept:
                        table[key] = kept
                _VULN = (records, table)
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return _VULN


def vuln_matches(text):
    """The exploited CVEs a banner's software and version fall in, newest first."""
    records, table = vuln_catalog()
    out, seen = [], set()
    distro = bool(_DISTRO.search(text or ""))
    for pattern, name, pairs in _VULN_SW:
        m = pattern.search(text or "")
        if not (m and m.group(1)):
            continue
        for vendor, product in pairs:
            for rule in table.get(f"{vendor}:{product}", ()):
                if rule[0] in seen or not affects(rule, m.group(1)):
                    continue
                seen.add(rule[0])
                k = records.get(rule[0], {})
                out.append({"product": name, "version": m.group(1), "cve": rule[0],
                            "name": k.get("vulnerabilityName", ""), "added": k.get("dateAdded", ""),
                            "ransomware": k.get("knownRansomwareCampaignUse", "") == "Known",
                            "action": k.get("requiredAction", ""), "distro": distro})
    out.sort(key=lambda x: x["added"], reverse=True)
    return out


def vuln_devices(c, names, software_rows, lan_recs):
    """A home device naming software in a version CISA lists as attacked in the wild: vuln_device, medium (high when
    KEV says ransomware gangs use one and the banner isn't a distribution build). Once a month per device, product
    and version."""
    if not vuln_catalog()[1]:
        return
    banners = {}  # (ip, banner) -> (MAC or None, where it was seen)
    for r in software_rows:
        host, typ = r.get("host") or "", str(r.get("software_type") or "")
        text = r.get("unparsed_version") or ""
        if text and typ.endswith("SERVER") and is_internal(host) and host not in SENSOR_IPS:
            banners.setdefault((host, text), (None, f"{typ.replace('::', ' ').lower()} on port {r.get('host_p') or '?'}"))
    for r in lan_recs:
        ip = r.get("ip") or ""
        if r.get("kind") == "ssdp" and r.get("detail") and is_internal(ip) and ip not in SENSOR_IPS:
            banners.setdefault((ip, r["detail"]), ((r.get("mac") or "").lower() or None, "UPnP announcement"))
    for (ip, text), (mac, where) in banners.items():
        ms = vuln_matches(text)
        if not ms:
            continue
        if not mac:
            row = c.execute("SELECT key FROM devices WHERE ip=? ORDER BY last DESC LIMIT 1", (ip,)).fetchone()
            mac = row[0] if row and MAC_RE.fullmatch(row[0] or "") else None
        dev = mac or ip
        first = ms[0]
        shown = "; ".join(f"{m['cve']} ({m['name'] or 'exploited'})" for m in ms[:4])
        more = f"; and {len(ms) - 4} more" if len(ms) > 4 else ""
        caveat = ("The banner shows a distribution's build, which may carry the fix without a new version number: "
                  "check the distribution's notice before treating it as unpatched" if first["distro"] else
                  "A banner can hide or misstate its version, so confirm the version on the device first")
        sev = "high" if any(m["ransomware"] for m in ms) and not first["distro"] else "medium"
        finding(c, sev, "vuln_device", dev,
                f"{names.label(dev, ip)} runs {first['product']} {first['version']} (its {where}: \"{text[:90]}\"), "
                f"a version in the affected range of {len(ms)} vulnerabilit{'y' if len(ms) == 1 else 'ies'} attackers "
                f"are known to use (CISA KEV): {shown}{more}. Update the device's firmware or software. {caveat}",
                key=f"vuln|{dev}|{first['product']}|{first['version']}", dedupe_h=24 * 30)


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


# ---------------------------------------------------------------- what a connection is called
# A connection is named by what it asked for itself: its TLS server name or HTTP Host, logged by Zeek under the same
# uid (also when that record is in an earlier hour's log: earlier_names). Only when it carries no name does the
# device's OWN lookup name it, and only when that lookup is the one name the device used for that address: never a
# name another device looked up, and never on a CDN front end, where one address serves thousands of sites: the other
# way round lists a Chrome update check as Chrome Remote Desktop, since Google serves both from the same addresses.
def clean_host(h):
    """A TLS server name or HTTP Host as a name: lower case, without the port an HTTP Host can carry
    ("example.com:80" is example.com, found by the accuracy check) or a trailing dot."""
    h = (h or "").strip().lower()
    if h.startswith("["):  # [IPv6]:port
        return h[1:].split("]")[0]
    if h.count(":") == 1:
        h = h.split(":")[0]
    return h.rstrip(".")


def shared_front(ip):
    """An address on a CDN / front-end network (SHARED_FRONT_ASNS)."""
    o = _owners.owner(ip) if _owners and ip else None
    return bool(o and o.get("asn") in SHARED_FRONT_ASNS)


class Lookups:
    """One window's DNS answers, per device. get((client, address)) -> the name that client looked up for it, or
    None when it looked up two different sites there (one company's sites often share addresses: taking the last
    lookup named the wrong one about 5% of the time on a test network). shared(address): two sites seen there in the window
    (any device, lookups and connections' own names), or a CDN front end."""

    def __init__(self):
        self.last, self.doms, self.addr_doms = {}, collections.defaultdict(set), collections.defaultdict(set)

    def add(self, client, query, answers):
        rd = reg_domain(query)
        for a in answers or []:
            if a and re.fullmatch(r"[0-9.]+|[0-9a-f:]+", a):
                self.last[(client, a)] = query
                if rd:
                    self.doms[(client, a)].add(rd)
                    self.addr_doms[a].add(rd)

    def seen(self, addr, host):
        """A connection's own name for addr, so shared() knows the address serves it."""
        rd = reg_domain(host)
        if rd and addr:
            self.addr_doms[addr].add(rd)

    def get(self, key, default=None):
        q = self.last.get(key)
        return q if q and len(self.doms.get(key, ())) <= 1 else default

    def shared(self, addr):
        return len(self.addr_doms.get(addr, ())) > 1 or shared_front(addr)


def remember_names(c, uid_host, uid_ts):
    """Keep this window's TLS/HTTP names by uid: a connection's record is written when it ends, often in a later
    hour's log than its TLS record (a nightly backup that began at 04:54 and ended after 05:00 was reported as an
    upload to a bare Cloudflare address instead of the expected backup)."""
    c.executemany("INSERT OR IGNORE INTO uidnames VALUES(?,?,?)",
                  [(u, h, uid_ts.get(u) or now()) for u, h in uid_host.items()])
    c.execute("DELETE FROM uidnames WHERE ts < ?", (now() - NAME_KEEP_H * 3600,))


def earlier_names(c, uids):
    """{uid: name} from the names kept by remember_names, for connections this window's logs don't name."""
    out, uids = {}, list(uids)
    for i in range(0, len(uids), 500):
        part = uids[i:i + 500]
        out.update(c.execute(f"SELECT uid, host FROM uidnames WHERE uid IN ({','.join('?' * len(part))})", part))
    return out


def seed_names(c, before):
    """The first run after this was added: names from the three archived hours before `before`, so connections that
    began before it are named too."""
    if c.execute("SELECT 1 FROM uidnames LIMIT 1").fetchone():
        return
    hours = [f for f in archived_hours().values() if f["_end"] <= before]
    for files in sorted(hours, key=lambda f: f["_end"])[-3:]:
        uid_host, uid_ts = {}, {}
        for kind, field in (("ssl", "server_name"), ("http", "host")):
            for r in hour_logs(files, kind):
                if r.get(field):
                    uid_host[r["uid"]], uid_ts[r["uid"]] = clean_host(r[field]), r.get("ts") or files["_end"]
        remember_names(c, uid_host, uid_ts)


def lookup_zone(q):
    q = (q or "").rstrip(".").lower()
    return any(q == z or q.endswith("." + z) for z in LOOKUP_ZONES)


def tailscale_udp(r):
    return r.get("proto") == "udp" and TAILSCALE_PORT in (r.get("id.orig_p"), r.get("id.resp_p"))


# ---------------------------------------------------------------- made-up-looking domain names
# Malware that finds its server by trying names a formula makes up (a DGA) looks up many names nobody would type:
# "xkqzvbnmqt.com". Judged by the label someone registered ("xkqzvbnmqt" in a.b.xkqzvbnmqt.com): a DGA's names have to
# be registered to be of use, so the randomness is there, while random labels under a domain someone else owns are
# that owner's naming (CDNs, cloud storage). The score: how much likelier each letter pair is in English than among
# random letters (log2 of that ratio, in bits), summed over the label. Words and names made of words score above zero,
# random letters about 2.3 bits a pair below it. From NetSentinel 1.20 (src/ioc_scanner.py, same author, MIT), where
# it replaced an entropy test that could not flag a random name under 14 letters. Its notes: the table was counted
# from 4.6 million letters of English prose; 72, 82, 90, 96 and 99% of random labels 8, 10, 12, 16 and 20 letters
# long score as generated; none of the registered names it knew of did.
_PAIR_ROWS = (
    'dlnmbhkamaiqmqclapoqkkegla', 'odhgreaaolaqgeofamlhqcaapa',
    'qcjgqeapmaondcrgalipldcaha', 'omkmrlghqddkijojaknonilaha',
    'nioplmjgmbdmlpkliqqohkjkga', 'ogkhnnddraclhiriaolpnehaja',
    'njkjrkipoacmjnnjaonongkafc', 'qfggtfbdpaafhgpfajinhcfafa',
    'llollmlabafnmrojakqpakaiai', 'oaehtgbclbdebfpiackdsaeaea',
    'oijislgfpaelimliaippifmaia', 'pijnrifeqabpgfokaimmnihana',
    'rlggsgccoabhlipqafmkmdfaea', 'ninpokpfmbhkhjojahpqljiaja',
    'kklmjoidjbhmnrkmcrlonkmdab', 'qehiqfbjmabpkdpnapjnobeaoa',
    'ndeddecfgaahiebhdkgnvacaad', 'phklrjjfpajjmlpjamnokijala',
    'nimjqlfmpaijjkomdiormfkaha', 'nijhqidspabjhhpianmmkfkala',
    'lmlkoilalaaqnpfnapqqaaafaa', 'raeeubaapaadealcabhbbabaaa',
    'qegfqfaqsaagflofalljddgaaa', 'ohpjpjeiqccgkhjqahjrggjmha',
    'nlmlllhiodgklloqcopqihmadf', 'qabfueafnaaghdkgadifeddakg',
)  # one row per first letter, one letter per second: 'a' = -6 bits (the floor) up to 'u' = +4, in half bits
_PAIR_BITS = {chr(97 + i) + chr(97 + j): (ord(code) - 97) / 2 - 6
              for i, row in enumerate(_PAIR_ROWS) for j, code in enumerate(row)}
_DIGIT_EDGE_BITS = -3.0   # a letter next to a digit: real names have a number or two, random strings switch often
DGA_SCORE = -10.0         # below this a label is taken for made up (the worst real names: "crazyegg" -10, "buzzfeed" -9.5)
DGA_MIN_LEN = 8           # shorter labels say too little
_VOWELLESS_BITS = 1.2     # "crwdcntrl" (crowd control): words with the vowels left out read as random letters
_RUNS = re.compile(r"[a-z]+|[0-9]+")
# Registered domains whose names mean nothing on purpose: affiliate-link, tracker and ad-server domains (a page of
# links looks up several at once). A DGA can't register a name that's taken, so the registered domain alone is enough.
# The last two turned up in a home network's own lookups.
DGA_MEANINGLESS = {"anrdoezrs.net", "awltovhc.com", "dpbolvw.net", "jdoqocy.com", "kqzyfj.com", "tkqlhce.com",
                   "ftjcfx.com", "lduhtrp.net", "tqlkg.com", "yceml.net", "apmebf.com", "emjcd.com", "crwdcntrl.net",
                   "ezvizlife.com", "mfadsrvr.com", "kueezrtb.com"}
LOCAL_SUFFIXES = (".home.arpa", ".localdomain", ".home", ".corp", ".test", ".invalid", ".example", ".localhost",
                  ".private")


def dga_score(label):
    """How English-like a label's letter pairs are, in bits (below zero: less than random letters); None when there
    is nothing to judge. Hyphens separate words, so no pair is taken across one."""
    label = (label or "").lower()
    if label.startswith("xn--"):
        return None  # an internationalized name, in punycode
    bits, judged = 0.0, 0
    for part in label.split("-"):
        runs = _RUNS.findall(part)
        for i, run in enumerate(runs):
            if run[0].isdigit():
                continue
            for a, b in zip(run, run[1:]):
                bits += _PAIR_BITS[a + b]
                judged += 1
            edges = (i > 0) + (i < len(runs) - 1)
            bits += edges * _DIGIT_EDGE_BITS
            judged += edges
    return bits if judged else None


def _words_without_vowels(label):
    if len(label) < 2 or not (label.isascii() and label.isalpha()) or any(ch in "aeiou" for ch in label):
        return False
    bits = sum(max(_PAIR_BITS[a + b], max(min(_PAIR_BITS[a + v], _PAIR_BITS[v + b]) for v in "aeiou"))
               for a, b in zip(label, label[1:]))
    return bits / (len(label) - 1) >= _VOWELLESS_BITS


def looks_generated(label):
    """Whether a registered label reads as random letters rather than words."""
    if len(label) < DGA_MIN_LEN or not label.isascii():
        return False
    score = dga_score(label)
    return score is not None and score < DGA_SCORE and not _words_without_vowels(label.lower())


def generated_domain(q):
    """The registered domain of a looked-up name when its registered label looks made up, else None."""
    q = (q or "").rstrip(".").lower()
    if not q or common(q) or lookup_zone(q) or q.endswith(LOCAL_SUFFIXES):
        return None
    rd = reg_domain(q)
    if not rd or "." not in rd or rd in DGA_MEANINGLESS:
        return None
    return rd if looks_generated(rd.split(".")[0]) else None


RELAYS_FILE = SITE.path("intel", "tailscale-relays.json")  # Tailscale's public relay map, saved by ids-intel-update
_RELAYS = None
_ENDPOINTS = None


def tailnet_peers():
    """{public IP: [device names]} your Tailscale devices advertise, from this sensor's netmap, else the last saved
    copy (like tailscale_relays)."""
    global _ENDPOINTS
    if _ENDPOINTS is None:
        _ENDPOINTS = tailnet_endpoints()[0]
        if not _ENDPOINTS:
            try:
                with open(TAILNET_CACHE) as f:
                    _ENDPOINTS = json.load(f).get("endpoints") or {}
            except (OSError, ValueError):
                _ENDPOINTS = {}
    return _ENDPOINTS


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
    # More than one job writes here (the hourly run, the 5-minute services check, the watchdog). IMMEDIATE takes
    # the write lock when a transaction starts, so a second writer waits its turn (up to the timeout) instead of
    # failing half-way.
    c = sqlite3.connect(DB_PATH, timeout=60, isolation_level="IMMEDIATE")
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
    CREATE TABLE IF NOT EXISTS svcseen(device TEXT, service TEXT, cls TEXT, name TEXT, first REAL, last REAL,
                                       n INTEGER, sent INTEGER, recv INTEGER, stacks TEXT, host TEXT,
                                       PRIMARY KEY(device, service));
    CREATE TABLE IF NOT EXISTS longconn(uid TEXT PRIMARY KEY, t REAL, ob INTEGER, rb INTEGER, host TEXT);
    CREATE TABLE IF NOT EXISTS v6home(ip TEXT PRIMARY KEY, mac TEXT, net TEXT, last REAL);
    CREATE TABLE IF NOT EXISTS tunnels(uid TEXT PRIMARY KEY, ip TEXT, mac TEXT, kind TEXT, t REAL);
    CREATE TABLE IF NOT EXISTS tunnel_seen(device TEXT, kind TEXT, first REAL, last REAL, PRIMARY KEY(device, kind));
    CREATE TABLE IF NOT EXISTS uidnames(uid TEXT PRIMARY KEY, host TEXT, ts REAL);
    CREATE INDEX IF NOT EXISTS uidnames_ts ON uidnames(ts);
    CREATE TABLE IF NOT EXISTS reached(device TEXT, dest TEXT, first REAL, PRIMARY KEY(device, dest));
    """)
    if not c.execute("SELECT v FROM meta WHERE k='first_run'").fetchone():
        c.execute("INSERT INTO meta VALUES('first_run', ?)", (str(now()),))
    if not c.execute("SELECT v FROM meta WHERE k='reached_seeded'").fetchone():
        # Places a device got an answer from ("dests" also counts tries a firewall blocks, so a blocked TV would have
        # "reached" new domains). Started from dests, so nothing it already knew is new again.
        c.execute("INSERT OR IGNORE INTO reached SELECT device, dest, first FROM dests")
        c.execute("INSERT INTO meta VALUES('reached_seeded', ?)", (str(now()),))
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
        # who holds each address: a client UniFi sees connected now first ("network" comes from stat/sta), then the
        # last address UniFi remembers for the others (an old client's last_ip can be someone else's today)
        for online in (True, False):
            for mac, e in self.by_mac.items():
                if e.get("ip") and ("network" in e) == online:
                    self.by_ip.setdefault(e["ip"], e.get("name") or e.get("hostname") or mac)

    def label(self, key, ip=None, dhcp=None):
        e = self.by_mac.get(key)
        name = (e or {}).get("name") or (e or {}).get("hostname") or dhcp
        # By address only when the key isn't a MAC: a device UniFi doesn't know would otherwise wear the
        # name of whoever UniFi lists at its address, which is just what a device pretending to be another wants.
        if not name and ip and not MAC_RE.fullmatch(key or ""):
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


# ---------------------------------------------------------------- watched services
# Remote-control tools, tunnels, and the ordinary services stolen data leaves through. None of them is malware, so
# threat lists and Suricata's ratings stay quiet about them; what matters is a device using one for the FIRST time.
# One line per service: class | name | server names. A name matches itself and everything under it; "=name" matches
# only that exact host. For remote-control tools and tunnels the maker's website (the bare domain, www, docs, support)
# doesn't count: reading about a tool isn't running it. "app:x" names the domain the real app also talks to.
# Sources: the LOLRMM project's domain list (lolrmm.io), ET's REMOTE_ACCESS rules, the vendors' own firewall pages,
# and 2025-26 reports on remote-tool abuse (Huntress, Red Canary) and stealers posting to Telegram and Discord.
WATCHED = """
remote | AnyDesk | anydesk.com
remote | TeamViewer | teamviewer.com dyngate.com
remote | ScreenConnect (ConnectWise) | screenconnect.com hostedrmm.com control.connectwise.com
remote | Splashtop | splashtop.com splashtop.eu
remote | RustDesk | rustdesk.com
remote | Atera | atera.com atera.pubnubapi.com
remote | LogMeIn / GoTo | logmein.com logmein.eu logmeinrescue.com logmeinrescue.eu logmein-gateway.com gotoassist.com gotoassist.me fastsupport.com gotomypc.com gotoresolve.com
remote | Chrome Remote Desktop | remotedesktop.google.com remotedesktop-pa.googleapis.com
remote | Quick Assist (Windows) | remoteassistance.support.services.microsoft.com remoteassistanceprodacs.communication.azure.com
remote | Zoho Assist | zohoassist.com zohoassist.eu assist.zoho.com assist.zoho.eu
remote | BeyondTrust (Bomgar) | bomgarcloud.com beyondtrustcloud.com
remote | NetSupport | netsupportsoftware.com netsupportmanager.com
remote | NinjaOne | ninjarmm.com ninjaone.com rmmservice.eu rmmservice.ca rmmservice.com.au
remote | Datto RMM | centrastage.net rmm.datto.com
remote | Kaseya | kaseya.net
remote | N-able | remote.management systemmonitor.us systemmonitor.eu.com system-monitor.com n-able.com
remote | Syncro | syncromsp.com syncroapi.com kabutoservices.com kabuto.io
remote | Action1 | action1.com
remote | Level | level.io
remote | PDQ Connect | app.pdq.com cfcdn.pdq.com
remote | Pulseway | pulseway.com
remote | SuperOps | superops.ai
remote | FleetDeck | fleetdeck.io
remote | MeshCentral | meshcentral.com
remote | ITarian (Comodo) | itarian.com cmdm.comodo.com mdmsupport.comodo.com dragonplatform.net
remote | ISL Online | islonline.net islonline.com
remote | DWService | dwservice.net
remote | Getscreen | getscreen.me
remote | HopToDesk | hoptodesk.com
remote | ToDesk | todesk.com
remote | Sunlogin / AweSun | sunlogin.oray.com client.oray.net aweray.com aweray.net
remote | UltraViewer | ultraviewer.net
remote | Supremo | supremocontrol.com
remote | RemotePC | remotepc.com
remote | Ammyy Admin | ammyy.com
remote | AeroAdmin | aeroadmin.com
remote | AnyViewer | anyviewer.com
remote | Iperius Remote | iperiusremote.com iperius-rs.com
remote | LiteManager | litemanager.com litemanager.ru
remote | Remote Utilities | remoteutilities.com internetid.ru rmansys.ru
remote | RuDesktop | rudesktop.ru
remote | Parsec | parsec.app parsecgaming.com
remote | Jump Desktop | jumpdesktop.com jumpto.me
remote | RealVNC | vnc.com
remote | Dataplicity | dataplicity.com
remote | remote.it | remote.it =remote.it
remote | ShellHub | shellhub.io
remote | tmate | tmate.io
tunnel | ngrok | ngrok-agent.com tunnel.ngrok.com tunnel.us.ngrok.com tunnel.eu.ngrok.com tunnel.ap.ngrok.com tunnel.au.ngrok.com tunnel.sa.ngrok.com tunnel.jp.ngrok.com tunnel.in.ngrok.com
tunnel | Cloudflare Tunnel | argotunnel.com cftunnel.com =cftunnel.com =api.trycloudflare.com
tunnel | localtunnel | localtunnel.me =localtunnel.me
tunnel | Pinggy | pinggy.io
tunnel | Serveo | =serveo.net
tunnel | localhost.run | =localhost.run
tunnel | bore | =bore.pub
tunnel | playit.gg | playit.gg
tunnel | zrok | zrok.io
tunnel | LocalXpose | localxpose.io
tunnel | Packetriot | packetriot.com pktriot.net
tunnel | LocalToNet | localtonet.com
tunnel | portmap.io | portmap.io
tunnel | Microsoft dev tunnels (VS Code) | tunnels.api.visualstudio.com devtunnels.ms
tunnel | ZeroTier | zerotier.com
tunnel | NetBird | netbird.io
tunnel | Twingate | twingate.com
hosted | Cloudflare quick tunnels (trycloudflare.com) | trycloudflare.com
hosted | ngrok | ngrok-free.app ngrok-free.dev ngrok.app ngrok.dev ngrok.io ngrok.pizza
hosted | localtunnel (loca.lt) | loca.lt
hosted | Pinggy | pinggy.link pinggy-free.link
hosted | localhost.run | lhr.life lhr.rocks localhost.run
hosted | Serveo | serveousercontent.com serveo.net
hosted | playit.gg | ply.gg joinmc.link
hosted | zrok | share.zrok.io
hosted | LocalXpose | loclx.io
hosted | portmap.io | portmap.host
hosted | LocalToNet | localto.net
bot | Telegram's bot service (api.telegram.org) | api.telegram.org
bot | webhook.site | webhook.site
bot | Pipedream / RequestBin | pipedream.net requestbin.com requestbin.net
bot | Request Catcher | requestcatcher.com
bot | Beeceptor | beeceptor.com
bot | smee.io | smee.io
callback | Interactsh | oast.fun oast.pro oast.live oast.site oast.online oast.me interact.sh interactsh.com
callback | Burp Collaborator | oastify.com burpcollaborator.net
callback | dnslog.cn | dnslog.cn
callback | CEYE | ceye.io
shared | Discord | =discord.com =canary.discord.com =ptb.discord.com app:discord.gg
shared | Discord (old address, discordapp.com) | =discordapp.com app:discord.gg
shared | Pastebin | pastebin.com
shared | paste.ee | paste.ee
shared | Hastebin | hastebin.com
shared | Rentry | rentry.co rentry.org
shared | dpaste | dpaste.com dpaste.org
shared | PrivateBin | privatebin.net
shared | 0bin | 0bin.net
shared | paste.rs | paste.rs
shared | termbin | termbin.com
shared | ix.io | ix.io
shared | sprunge | sprunge.us
shared | pastes.io | pastes.io
shared | JustPaste.it | justpaste.it
shared | ControlC | controlc.com
shared | paste.gg | paste.gg
shared | transfer.sh | transfer.sh
shared | file.io | file.io
shared | Gofile | gofile.io
shared | Catbox | catbox.moe
shared | 0x0.st | 0x0.st
shared | temp.sh | temp.sh
shared | bashupload | bashupload.com
shared | OSHI | oshi.at
shared | tmpfiles.org | tmpfiles.org
shared | Uguu | uguu.se
shared | Pixeldrain | pixeldrain.com
shared | Filebin | filebin.net
shared | MEGA | mega.nz mega.co.nz mega.io
iplookup | ipify | ipify.org
iplookup | ifconfig.me | ifconfig.me ifconfig.co ifconfig.io
iplookup | ip-api.com | ip-api.com
iplookup | icanhazip | icanhazip.com
iplookup | ipinfo.io | ipinfo.io
iplookup | Amazon's checkip | checkip.amazonaws.com
iplookup | Dyn's checkip | checkip.dyndns.org checkip.dyndns.com
iplookup | myexternalip | myexternalip.com
iplookup | wtfismyip | wtfismyip.com
iplookup | ipecho | ipecho.net
iplookup | ident.me | ident.me
iplookup | myip.com | myip.com
iplookup | ip.sb | ip.sb
iplookup | seeip | seeip.org
iplookup | ipwho.is | ipwho.is ipwhois.app
iplookup | ipapi.co | ipapi.co
iplookup | geoplugin | geoplugin.net
iplookup | jsonip | jsonip.com
iplookup | ip.me | ip.me
iplookup | DB-IP's API | api.db-ip.com
iplookup | whatismyipaddress | whatismyipaddress.com
"""
SVC_KIND = {"remote": "remote_tool", "tunnel": "tunnel", "hosted": "tunnel_site", "bot": "drop_site",
            "shared": "drop_site", "callback": "callback"}
# A maker's website, not its tool (remote / tunnel / hosted names only)
SITE_LABELS = {"www", "support", "help", "docs", "doc", "documentation", "blog", "community", "kb", "status", "store",
               "shop", "forum", "forums", "learn", "university", "academy", "news", "careers", "developer", "developers"}
SVC_REARM_DAYS = 30      # unused this long, then used again: reported again
SVC_BRIEF_N = 3          # this many short connections or fewer to a remote-control or tunnel service, and
SVC_BRIEF_BYTES = 100e3  # ... less than this in all: its servers were contacted, not a session (svc_brief)
SVC_BURST_S = 120        # brief contacts with 3+ such services this close together, one program: a test (svc_bursts)
SVC_SENT_MIN = 8000      # one connection that sent this much, and more than it received, "sent data" (a page visit never does)
SVC_SETTLED_H = 72       # a "different program" needs the service known on the device this long ...
SVC_SETTLED_N = 5        # ... and this many connections
# Suricata's remote-access rules name a tool in their text: which watched service that is (its first server name)
SIG_WORDS = {"anydesk": "anydesk.com", "teamviewer": "teamviewer.com", "screenconnect": "screenconnect.com",
             "connectwise": "screenconnect.com", "splashtop": "splashtop.com", "rustdesk": "rustdesk.com",
             "atera": "atera.com", "logmein": "logmein.com", "netsupport": "netsupportsoftware.com",
             "zoho assist": "zohoassist.com", "centrastage": "centrastage.net", "syncro": "syncromsp.com",
             "pulseway": "pulseway.com", "getscreen": "getscreen.me", "itarian": "itarian.com", "ngrok": "ngrok-agent.com"}


def _load_watched():
    exact, suffix, by_id = {}, {}, {}
    for line in WATCHED.strip().splitlines():
        cls, name, pats = (x.strip() for x in line.split("|"))
        pats = pats.split()
        app = next((p[4:] for p in pats if p.startswith("app:")), None)
        pats = [p for p in pats if not p.startswith("app:")]
        svc = {"cls": cls, "name": name, "id": pats[0].lstrip("="), "app": app}
        by_id[svc["id"]] = svc
        for p in pats:
            (exact if p.startswith("=") else suffix)[p.lstrip("=")] = svc
    return exact, suffix, by_id


SVC_EXACT, SVC_SUFFIX, SVC_BY_ID = _load_watched()
_WATCHED_CACHE = {}


def watched(host):
    """The watched service a server name belongs to, or None."""
    h = (host or "").strip(".").lower()
    if h in _WATCHED_CACHE:
        return _WATCHED_CACHE[h]
    svc = SVC_EXACT.get(h)
    if not svc and h and not re.fullmatch(r"[0-9.]+|[0-9a-f:]+", h):
        parts = h.split(".")
        for i in range(len(parts) - 1):  # the longest name first: share.zrok.io before zrok.io
            svc = SVC_SUFFIX.get(".".join(parts[i:]))
            if svc:
                if svc["cls"] in ("remote", "tunnel", "hosted") and (h == reg_domain(h) or parts[0] in SITE_LABELS):
                    svc = None  # the maker's website
                break
    if len(_WATCHED_CACHE) < 200000:
        _WATCHED_CACHE[h] = svc
    return svc


def tls_stack(ja4):
    """Which TLS software made a connection: the cipher-list part of its JA4. The whole fingerprint changes when a
    session is resumed; this part stays the same for one program family (a browser, Python, Go, Windows' own)."""
    m = re.fullmatch(r"[tq]\w{9}_([0-9a-f]{12})_[0-9a-f]{12}", ja4 or "")
    return m.group(1) if m else None


def tls_software(ja4):
    """A JA4 without what changes with the destination rather than the program: whether a name was sent
    (d/i), the counts that follow from it, and the protocol asked for (ALPN, the last two characters of the first
    part). Kept: TCP or QUIC, the TLS version, and the cipher and extension hashes, which leave the name and the
    protocol out. An air quality monitor's "new software" (t12d3907h1_... -> t12d3907xa_...) was its own TLS
    asking Amazon's IoT service for MQTT ("x-amzn-mqtt-ca") instead of HTTP/1.1."""
    m = re.fullmatch(r"([tq]\d\d)[di]\d{4}\w\w_([0-9a-f]{12})_([0-9a-f]{12})", ja4 or "")
    return "_".join(m.groups()) if m else ja4


def svc_note(hits, dev, svc, host, sent=0, recv=0, ts=None, stack=None, n=1, sig=None, dns=0, still_open=0):
    h = hits.get((dev, svc["id"]))
    if h is None:
        h = hits[(dev, svc["id"])] = {"svc": svc, "n": 0, "sent": 0, "recv": 0, "hosts": collections.Counter(),
                                      "stacks": {}, "shaped": False, "sigs": set(), "dns": 0, "open": 0,
                                      "ts": ts, "last": ts}
    shaped = sent >= SVC_SENT_MIN and sent > recv
    h["n"] += n
    h["sent"] += sent
    h["recv"] += recv
    h["dns"] += dns
    h["open"] += still_open
    h["shaped"] = h["shaped"] or shaped
    if host:
        h["hosts"][host] += n or dns or still_open or 1
    if stack:
        h["stacks"][stack] = h["stacks"].get(stack, False) or shaped
    if sig:
        h["sigs"].add(sig)
    if ts:
        h["ts"] = min(h["ts"] or ts, ts)
        h["last"] = max(h["last"] or ts, ts)
    return h


def suricata_remote(since):
    """Suricata's own remote-access detections since a time: [(ts, src, dst, signature, sid)]. ET's REMOTE_ACCESS
    rules recognise the tools' own protocols (a self-hosted ScreenConnect, NetSupport or SimpleHelp server has no
    vendor name to look for), but rate them low, so by themselves they never reach the phone. Rules that only saw a
    name (a DNS lookup, a TLS server name) are left out: the table above does names, and unlike those rules it
    doesn't count a visit to the maker's website."""
    out = []
    for p in [EVE] + sorted(glob.glob(EVE + ".*")):
        try:
            if os.path.getmtime(p) < since:
                continue
            opener = gzip.open if p.endswith(".gz") else open
            with opener(p, "rt", errors="replace") as f:
                for line in f:
                    if "REMOTE_ACCESS" not in line or '"event_type":"alert"' not in line:
                        continue
                    try:
                        e = json.loads(line)
                        t = dt.datetime.strptime(e["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
                    except (ValueError, KeyError):
                        continue
                    a = e.get("alert") or {}
                    sig = a.get("signature") or ""
                    if (t < since or not re.match(r"(ET|GPL) REMOTE_ACCESS ", sig)
                            or re.search(r"DNS (Lookup|Query)|TLS SNI|Domain", sig)):
                        continue
                    out.append((t, e.get("src_ip") or "", e.get("dest_ip") or "", sig, a.get("signature_id")))
        except (OSError, EOFError):
            continue
    return out


_REMOTE = None


def remote_alerts(since):
    """suricata_remote, read once per run (the hours of a backlog come oldest first)."""
    global _REMOTE
    if _REMOTE is None or since < _REMOTE[0]:
        _REMOTE = (since, suricata_remote(since))
    return [a for a in _REMOTE[1] if a[0] >= since]


def sig_service(sig, sid):
    """The watched service a Suricata remote-access rule is about; one made up from the rule itself when it names
    none of them (a tunnelled RDP session, a SimpleHelp or NetSupport check-in)."""
    low = sig.lower()
    for word, service in SIG_WORDS.items():
        if word in low:
            return SVC_BY_ID[service]
    name = re.sub(r"^(ET|GPL) REMOTE_ACCESS\s+", "", sig).strip()
    return {"cls": "remote", "name": name, "id": f"suricata.{sid}", "app": None, "by_rule": True}


def service_inputs(files, c=None):
    """What collect_services needs from one set of Zeek logs (an archived hour, or the hour in progress). With the
    database (c), connections whose TLS/HTTP record is in an earlier hour's log are named from remember_names."""
    x = {"conns": list(hour_logs(files, "conn")), "uid_host": {}, "uid_ja4": {}, "uid_ends": {}, "ip_name": Lookups(),
         "svc_dns": collections.Counter(), "long_rows": list(hour_logs(files, "conn_long"))}
    for kind, field in (("ssl", "server_name"), ("http", "host")):
        for r in hour_logs(files, kind):
            if r.get(field):
                x["uid_host"][r["uid"]] = clean_host(r[field])
                x["uid_ends"][r["uid"]] = (r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"), r.get("ts"))
                x["ip_name"].seen(r.get("id.resp_h"), clean_host(r[field]))
            if kind == "ssl" and r.get("ja4"):
                x["uid_ja4"][r["uid"]] = r["ja4"]
    for r in hour_logs(files, "dns"):
        q, o = (r.get("query") or "").lower(), r.get("id.orig_h")
        x["ip_name"].add(o, q, r.get("answers"))
        if watched(q):
            x["svc_dns"][(o, q)] += 1
    if c is not None:
        x["uid_host"].update(earlier_names(c, {r["uid"] for r in x["conns"]} - set(x["uid_host"])))
    return x


def by_lookup(ip_name, client, addr):
    """The name the device's own lookup gives a connection that carries none, or None: also None on an address that
    serves many sites (a CDN front end, or two sites seen there this hour), where the lookup can't say which."""
    shared = getattr(ip_name, "shared", None)
    if shared and shared(addr):
        return None
    return ip_name.get((client, addr))


def collect_services(conns, routers, uid_host, uid_ja4, ip_name, svc_dns=None, alerts=(), uid_ends=None,
                     long_rows=(), dev_of=None):
    """One set of logs' contacts with watched services: ({(device, service id): hit}, {device: its IP},
    {device: the domains it reached}).
    A server name comes from the connection itself (TLS or HTTP). The name a device looked up just before is used
    only where the tool has no name in its traffic (remote-control tools, tunnels, anything off the web ports), and
    never on an address that serves many sites (by_lookup): there a lookup alone proves nothing. The exception is the attack-test callback
    services, where the lookup IS the signal.
    Zeek writes a connection's record when it ends, and a remote-control session can last hours. So a connection
    that is still open counts too: its TLS or HTTP record (written at the start), or Zeek's "open 10+ minutes"
    record. Not for the chat, paste and file-drop services, where how much was sent decides what it means."""
    hits, dev_ip, doms = {}, {}, collections.defaultdict(set)
    seen = set()
    for r in conns:
        seen.add(r["uid"])
        o, resp, mac = r["id.orig_h"], r["id.resp_h"], (r.get("orig_l2_addr") or "").lower()
        if not is_internal(o) or mac in routers or is_internal(resp) or not is_public(resp):
            continue
        dev = mac or o
        dev_ip[dev] = o
        host = uid_host.get(r["uid"])
        if host:
            doms[dev].add(reg_domain(host))
        svc = watched(host)
        if not svc and not host:
            host = by_lookup(ip_name, o, resp)
            svc = watched(host)
            if svc and not (svc["cls"] in ("remote", "tunnel") or r.get("id.resp_p") not in (80, 443)):
                svc = None
        if not svc or r.get("conn_state") not in ESTABLISHED:
            continue
        svc_note(hits, dev, svc, host, r.get("orig_bytes") or 0, r.get("resp_bytes") or 0, r.get("ts"),
                 tls_stack(uid_ja4.get(r["uid"])))
    ip_dev = {ip: dev for dev, ip in dev_ip.items()}

    def device(ip):
        dev = ip_dev.get(ip) or (dev_of(ip) if dev_of else None) or ip
        dev_ip.setdefault(dev, ip)
        return dev

    still = {}  # uid -> (client, server, port, ts, name): open connections, the TLS/HTTP record first
    for uid, (o, resp, port, ts) in (uid_ends or {}).items():
        if uid not in seen:
            still[uid] = (o, resp, port, ts, uid_host.get(uid))
    for r in long_rows:
        if r.get("uid") not in seen and r.get("uid") not in still:
            still[r["uid"]] = (r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"), r.get("ts"), None)
    for o, resp, port, ts, host in still.values():
        if not is_internal(o or "") or o in GATEWAYS or not is_public(resp or ""):
            continue
        svc = watched(host)
        if not svc and not host:
            host = by_lookup(ip_name, o, resp)
            svc = watched(host)
            if svc and not (svc["cls"] in ("remote", "tunnel") or port not in (80, 443)):
                svc = None
        if svc and svc["cls"] != "shared":
            svc_note(hits, device(o), svc, host, ts=ts, n=0, still_open=1)
    for (o, q), n in (svc_dns or {}).items():
        svc = watched(q)
        if svc and svc["cls"] == "callback" and is_internal(o or "") and o not in GATEWAYS:
            dev = device(o)
            if (dev, svc["id"]) not in hits:
                svc_note(hits, dev, svc, q, n=0, dns=n)
    for t, src, dst, sig, sid in alerts:
        home, other = (src, dst) if is_internal(src) else (dst, src)
        if not is_internal(home) or home in GATEWAYS or not is_public(other):
            continue  # between two home devices (your own remote-desktop session), or nothing of ours
        h = svc_note(hits, device(home), sig_service(sig, sid), None, ts=t, n=0, sig=sig)
        h["other"] = other
    return hits, dev_ip, doms


def svc_severity(cls, iot, guest, shaped, app, lookup):
    """How loud a first use is. Remote control, tunnels, tunnel addresses, bot services and callbacks: medium (the
    phone). Services people also use by hand (Discord, paste and file-drop sites): medium only when data was sent
    and the real app wasn't running, else a low note. One step up for a smart-home device, for a bot service that
    was sent a file, and for either leak class together with a first-ever "what is my IP" check (what a password
    stealer does first). A guest's device: a low note, whatever it was."""
    sev = ("medium" if shaped and not app else "low") if cls == "shared" else "medium"
    if sev == "medium" and (iot or (cls in ("bot", "shared") and lookup) or (cls == "bot" and shaped)):
        sev = "high"
    return "low" if guest else sev


def _amount(b):
    return f"{b / 1e6:.1f} MB" if b >= 1e6 else f"{b / 1e3:.0f} KB"


def svc_traffic(h):
    host = h["hosts"].most_common(1)[0][0] if h["hosts"] else None
    if h["n"]:
        more = f" and {len(h['hosts']) - 1} more" if len(h["hosts"]) > 1 else ""
        return (f"{h['n']} connection{'s' if h['n'] != 1 else ''} to {host}{more}, {_amount(h['sent'])} sent, "
                f"{_amount(h['recv'])} received")
    if h.get("open"):
        return f"a connection to {host} that is still open"
    if h["dns"]:
        return f"{h['dns']} lookup{'s' if h['dns'] != 1 else ''} of {host}, no connection seen"
    sig = sorted(h["sigs"])[0] if h["sigs"] else "a remote-access rule"
    return f"Suricata recognised its traffic (\"{sig}\")" + (f", with {with_owner(h['other'])}" if h.get("other") else "")


def svc_brief(h):
    """A remote-control or tunnel service reached by a few short connections and nothing more: its servers were
    contacted, which isn't the same as the program being used (three "was already using" findings once came from one
    test script, on a PC where none of the three programs is installed)."""
    return (h["svc"]["cls"] in ("remote", "tunnel") and not h["svc"].get("by_rule") and not h.get("open")
            and not h.get("sigs") and 0 < h["n"] <= SVC_BRIEF_N and h["sent"] + h["recv"] < SVC_BRIEF_BYTES)


def svc_bursts(hits):
    """{(device, service id): n} for remote-control and tunnel services one program (one TLS software) on a device
    contacted briefly within SVC_BURST_S of each other, 3 or more of them: a test or a scanner checking which are
    reachable, not that many programs in use."""
    by_dev = collections.defaultdict(list)
    for (dev, sid), h in hits.items():
        if svc_brief(h) and h.get("ts") and h.get("stacks"):
            by_dev[dev].append((h["ts"], sid, frozenset(h["stacks"])))
    out = {}
    for dev, xs in by_dev.items():
        for t, _sid, st in xs:
            grp = [x for x in xs if abs(x[0] - t) <= SVC_BURST_S and x[2] == st]
            if len({x[1] for x in grp}) >= 3:
                for x in grp:
                    out[(dev, x[1])] = max(out.get((dev, x[1]), 0), len({y[1] for y in grp}))
    return out


def svc_text(who, h, how, lookup=None, stack=None, days=None, since=None, burst=0):
    """The finding's sentence. how: "first", "again" (after SVC_REARM_DAYS), "program" (a different program on a
    device that already uses the service) or "baseline" (already in use when the check started). burst: how many
    such services one program contacted within two minutes (svc_bursts), when 3 or more."""
    svc, name, traffic = h["svc"], h["svc"]["name"], svc_traffic(h)
    cls = svc["cls"]
    what = {"remote": "a remote-control program", "tunnel": "a tunnel service", "hosted": "a tunnel address",
            "bot": "a service only programs talk to", "shared": "a chat, paste or file-drop service",
            "callback": "an attack-test callback service"}[cls]
    tested = (f" One program on this device contacted {burst} remote-control and tunnel services within two minutes, "
              f"with the same TLS software each time: a test or a scanner checking which are reachable, not "
              f"{burst} programs in use.") if burst >= 3 else ""
    if how == "baseline":
        if svc.get("by_rule"):
            what = "remote control, by Suricata's rule"
        if svc_brief(h):
            return (f"{who} had contacted {name}'s servers ({what}) before this check started: {traffic}"
                    f"{f' since {since}' if since else ''}. A few short connections are a check-in, an installer or "
                    f"a test, not a session; if nobody here uses {name}, look into it.{tested}")
        return (f"{who} was already using {name} ({what}) when this check started: {traffic}"
                f"{f' since {since}' if since else ''}. If someone here set that up, mark it normal; if nobody did, "
                f"look into it.")
    if svc.get("by_rule"):
        lead = f"{who} made a connection Suricata recognises as remote control ({name})"
        traffic = f"with {with_owner(h['other'])}" if h.get("other") else "seen by its rule"
    elif how == "program":
        lead = f"A different program on {who} talked to {name}"
    elif cls == "remote" and svc_brief(h):
        lead = f"{who} contacted the servers of {name}, a remote-control program"
    elif cls == "remote":
        lead = f"{who} started using {name}, a remote-control program"
    elif cls == "tunnel" and svc_brief(h):
        lead = f"{who} contacted the servers of {name}, a tunnel service"
    elif cls == "tunnel":
        lead = f"{who} opened a tunnel through {name}"
    elif cls == "hosted":
        lead = f"{who} connected to an address served through {name}"
    elif cls == "callback":
        lead = f"{who} contacted {name}, an attack-test callback service"
    elif cls == "bot":
        lead = f"{who} talked to {name}"
    else:
        lead = f"{who} sent data to {name}" if h["shaped"] else f"{who} used {name}"
    if how == "again":
        lead += f" (not used for {days} days before this)"
    elif how == "first" and cls in ("bot", "shared"):
        lead += " for the first time"
    out = f"{lead}: {traffic}. "
    if how == "program":
        out += (f"It isn't the app or browser that has used {name} here until now (TLS software {stack}): a new tool "
                f"or game with it built in, or a program quietly posting data out.")
    elif cls == "remote" and svc_brief(h):
        out += ("A few short connections are the program checking in, an installer, or a test, not yet a session. "
                "Once a session runs, someone outside can see or control this device: expected if someone here set "
                "it up or is being helped by a person they know; a stranger who asked for it is a scam.")
    elif cls == "remote":
        out += ("Someone outside can see or control this device with it. Expected if someone here set it up or is "
                "being helped by a person they know; a stranger who asked for it is a scam.")
    elif cls == "tunnel":
        out += ("A tunnel lets the internet reach a program on this device, or this device join a private network, "
                "around the router's firewall. Expected for a game server or developer tool someone here runs; it is "
                "also how an intruder keeps a way back in.")
    elif cls == "hosted":
        out += ("Anyone can create such an address in seconds: often a friend's demo or game server, and a favourite "
                "for phishing pages and malware downloads.")
    elif cls == "callback":
        out += ("These addresses exist to prove that a command ran on a device. Security testers use them, and so do "
                "attackers checking that a break-in worked. Expected only if someone here ran a security scan from "
                "this device.")
    elif cls == "bot":
        out += ("People don't browse there: it is a script or smart-home integration someone here set up, or "
                "malware sending out what it collected.")
    elif h["shaped"]:
        out += ("Fine if someone here just uploaded or pasted something there; it is also how stolen files and "
                "passwords leave.")
    else:
        out += "Nothing more than a normal visit was sent; noted so that a later change stands out."
    if how != "program" and cls == "bot" and h["shaped"]:
        out += " It sent more than it received."
    if lookup and cls in ("bot", "shared"):
        out += (f" The device also checked its own public address within the hour ({lookup}, which it had never used): "
                f"what a password stealer does first.")
    return out + tested


def service_findings(c, names, hits, dev_ip, hour_end, mode="alert", apps=None, count=True):
    """Remember each device's use of the watched services and report what is new.
    mode "alert": the normal check. "note": the first days of a new install, where everything is new (low notes,
    nothing on the phone). "silent": reading old logs to learn what is already in use (seed_services).
    count=False (the 5-minute check, which reads the same hour again and again): rows and findings are made, but
    the totals are left to the hourly check."""
    made = 0
    bursts = svc_bursts(hits)

    def first_lookup(dev):
        """The "what is my IP" service this device used for the first time ever within the last hour, if any."""
        r = c.execute("SELECT name FROM svcseen WHERE device=? AND cls='iplookup' AND first >= ? ORDER BY first LIMIT 1",
                      (dev, hour_end - 4200)).fetchone()
        return r[0] if r else None

    # the IP-lookup services first, so that a leak found in the same pass can see them
    for (dev, sid), h in sorted(hits.items(), key=lambda kv: (kv[1]["svc"]["cls"] != "iplookup", kv[0])):
        svc = h["svc"]
        row = c.execute("SELECT first, last, n, stacks FROM svcseen WHERE device=? AND service=?", (dev, sid)).fetchone()
        cls, ip = svc["cls"], dev_ip.get(dev) or dev
        if ip in SENSOR_IPS:
            continue  # the sensor's own feed downloads and tests: not remembered, not reported
        t0, t1 = h["ts"] or hour_end, h["last"] or hour_end
        host = h["hosts"].most_common(1)[0][0] if h["hosts"] else ""
        rule = sorted(h["sigs"])[0] if h["sigs"] else ""
        known = set((row[3] or "").split()) if row else set()
        new_stacks = [s for s in h["stacks"] if s not in known]
        stacks = " ".join(sorted(known | set(h["stacks"]))[:60])
        n, sent, recv = (h["n"] or h["dns"] or len(h["sigs"]) or h["open"], h["sent"], h["recv"]) if count else (0, 0, 0)
        if row:
            c.execute("UPDATE svcseen SET last=MAX(last, ?), n=n+?, sent=sent+?, recv=recv+?, stacks=?, "
                      "host=COALESCE(NULLIF(?, ''), NULLIF(host, ''), ?) WHERE device=? AND service=?",
                      (t1, n, sent, recv, stacks, host, rule, dev, sid))
        else:
            c.execute("INSERT INTO svcseen VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (dev, sid, cls, svc["name"], t0, t1, n, sent, recv, stacks, host or rule))
        if cls == "iplookup" or mode == "silent":
            continue
        who = names.label(dev, dev_ip.get(dev))
        kind, key = SVC_KIND[cls], f"{SVC_KIND[cls]}|{dev}|{sid}"
        iot, guest = SITE.is_iot(ip), SITE.is_guest(ip)
        again = row is not None and t0 - row[1] > SVC_REARM_DAYS * 86400
        if row is None or again:
            if mode == "note":
                if cls != "shared":
                    made += finding(c, "low", kind, dev, svc_text(who, h, "baseline", burst=bursts.get((dev, sid), 0)),
                                    key=key, dedupe_h=24 * SVC_REARM_DAYS)
                continue
            app = bool(svc.get("app") and apps and svc["app"] in (apps.get(dev) or ()))
            lookup = first_lookup(dev)
            sev = svc_severity(cls, iot, guest, h["shaped"], app, lookup)
            text = svc_text(who, h, "again" if again else "first", lookup if sev == "high" or cls == "bot" else None,
                            days=int((t0 - row[1]) / 86400) if again else None, burst=bursts.get((dev, sid), 0))
            made += finding(c, sev, kind, dev, text, key=key, dedupe_h=24 * SVC_REARM_DAYS)
        elif cls in ("remote", "tunnel") and mode == "alert" and not svc_brief(h) and (h["n"] or h["open"]):
            # Reported as a brief contact (svc_brief), and now there is more: a session. Said once, as its own finding.
            prev = c.execute("SELECT detail FROM findings WHERE key=?", (key,)).fetchone()
            if prev and " contacted " in prev[0] and not c.execute("SELECT 1 FROM findings WHERE key=?",
                                                                   (key + "|session",)).fetchone():
                app = bool(svc.get("app") and apps and svc["app"] in (apps.get(dev) or ()))
                sev = svc_severity(cls, iot, guest, h["shaped"], app, None)
                made += finding(c, sev, kind, dev, "A session followed the earlier contact. " + svc_text(who, h, "first"),
                                key=key + "|session", dedupe_h=24 * SVC_REARM_DAYS)
        elif (new_stacks and cls in ("bot", "shared") and mode == "alert" and known
              and t0 - row[0] >= SVC_SETTLED_H * 3600 and row[2] >= SVC_SETTLED_N):
            # A program this device never used for this service before (told apart by its TLS software). The device
            # is known to use the service, so only this can show a stealer posting to Discord from a PC that has
            # Discord. Loud only when that program also sent data or checked its public address first.
            for s in new_stacks:
                lookup = first_lookup(dev)
                sev = "medium" if (h["stacks"][s] or lookup) else "low"
                sev = "low" if guest else ("high" if sev == "medium" and iot else sev)
                made += finding(c, sev, kind, dev, svc_text(who, h, "program", lookup, stack=s),
                                key=f"{kind}|{dev}|{sid}|{s}", dedupe_h=24 * SVC_REARM_DAYS)
    return made


def _device_of(c):
    return lambda ip: (c.execute("SELECT key FROM devices WHERE ip=? ORDER BY last DESC LIMIT 1", (ip,)).fetchone()
                       or (None,))[0]


def seed_services(c, names):
    """Once, when this check is new on a sensor that already has logs: read the archived hours to learn which
    watched services each device already uses, without alerting. What turns up is listed once as low notes
    ("was already using ..."), so you see it in the console and nothing buzzes. Only the last SVC_REARM_DAYS days
    are read: anything unused for longer counts as new again anyway.
    Reading weeks of logs takes minutes, so nothing is written until that is done. Then it all goes in as one short
    transaction, and only if no other run (the hourly one, the 5-minute one) got there first."""
    if c.execute("SELECT 1 FROM meta WHERE k='svc_seeded'").fetchone():
        return None
    done = {h for (h,) in c.execute("SELECT hour FROM processed")}
    since = now() - SVC_REARM_DAYS * 86400
    hours = [(h, f) for h, f in sorted(archived_hours().items(), key=lambda kv: kv[1]["_end"])
             if h in done and "conn" in f and f["_end"] >= since]  # hours not processed yet get the normal check
    alerts = suricata_remote(hours[0][1]["_end"] - 7200) if hours else []
    dev_of, found = _device_of(c), []
    for hour, files in hours:
        x = service_inputs(files, c)
        end = files["_end"]
        hits, dev_ip, _ = collect_services(x["conns"], router_macs(x["conns"]), x["uid_host"], x["uid_ja4"],
                                           x["ip_name"], x["svc_dns"], [a for a in alerts if end - 3600 < a[0] <= end],
                                           x["uid_ends"], x["long_rows"], dev_of)
        if hits:
            found.append((hits, dev_ip, end))
    if c.execute("INSERT OR IGNORE INTO meta VALUES('svc_seeded', ?)", (str(now()),)).rowcount != 1:
        c.commit()
        return None  # another run finished first: its list stands
    for hits, dev_ip, end in found:
        service_findings(c, names, hits, dev_ip, end, mode="silent")
    n = 0
    ips = dict(c.execute("SELECT key, ip FROM devices"))
    for dev, sid, cls, name, first, cnt, sent, recv, host in c.execute(
            "SELECT device, service, cls, name, first, n, sent, recv, host FROM svcseen "
            "WHERE cls NOT IN ('iplookup', 'shared') ORDER BY first").fetchall():
        if (ips.get(dev) or dev) in SENSOR_IPS:
            continue
        by_rule = (host or "").startswith(("ET ", "GPL "))  # known only from a Suricata rule
        h = {"svc": SVC_BY_ID.get(sid) or {"cls": cls, "name": name, "id": sid, "by_rule": True},
             "n": 0 if by_rule else cnt, "sent": sent, "recv": recv, "dns": 0, "open": 0, "shaped": False,
             "hosts": collections.Counter() if by_rule else collections.Counter({host: cnt}),
             "sigs": {host} if by_rule else set()}
        d = dt.datetime.fromtimestamp(first)
        n += finding(c, "low", SVC_KIND[cls], dev,
                     svc_text(names.label(dev, ips.get(dev)), h, "baseline", since=f"{d:%b} {d.day}"),
                     key=f"{SVC_KIND[cls]}|{dev}|{sid}", dedupe_h=24 * SVC_REARM_DAYS)
    c.commit()
    return len(hours), n


def services_now(c, names):
    """The same check on the hour in progress, every 5 minutes (ids-services.timer). The hourly run reads an hour
    after Zeek closes it, so a remote-control session would be reported an hour or two after it began: too late to
    hang up on a scammer. Here it is a few minutes."""
    cur = os.path.join(LOGDIR, "current")
    files = {k: os.path.join(cur, k + ".log") for k in ("conn", "ssl", "http", "dns", "conn_long")}
    x = service_inputs({k: p for k, p in files.items() if os.path.exists(p)}, c)
    t = now()
    load_v6(c, t)
    hits, dev_ip, doms = collect_services(x["conns"], router_macs(x["conns"]), x["uid_host"], x["uid_ja4"],
                                          x["ip_name"], x["svc_dns"], suricata_remote(t - 3900), x["uid_ends"],
                                          x["long_rows"], _device_of(c))
    learning = t - first_run(c) < LEARN_DESTS_H * 3600
    made = service_findings(c, names, hits, dev_ip, t, mode="note" if learning else "alert", apps=doms, count=False)
    c.commit()
    lan = lan_safely(c, names, list(read_json_lines(os.path.join(cur, "lan.log"))), x["conns"], t)
    c.commit()
    return len(hits), made, lan


# ---------------------------------------------------------------- the local network itself
# ARP, DHCP and IPv6 router traffic, from lan-watch.zeek (lan.log). The mirror carries every broadcast and multicast
# on the trunk (ARP requests, gratuitous ARP, DHCP, router adverts) and unicast to or from the router, so these see
# into the blind spot of the IP checks: a device mapping its own subnet, or putting itself between devices and the
# router. Rules and numbers from NetSentinel 1.20's lan_threats.py (same author, MIT), where each was tuned against
# real false alarms. Run by the hourly check (that hour's lan.log) and every 5 minutes (the hour in progress).
LAN_LEARN_H = 24          # DHCP servers, IPv6 routers and DHCPv6 servers seen in the first day are this network's own
ARP_CONFIRM_S = 120       # an address changes hands only when the new MAC claims it twice this close together
ARP_CONTEST_S = 600       # ... and is "taken" only if the previous owner was heard this recently
ARP_SWEEP_HOSTS = 24      # one device asking for this many addresses within ARP_SWEEP_WINDOW seconds,
ARP_SWEEP_SILENT = 12     # ... this many of them addresses nothing was heard from in HEARD_DAYS: mapping the network
ARP_SWEEP_WINDOW = 60
SWEEP_LISTEN_S = 3600     # no sweep is judged in the check's first hour: on a new sensor every device is unheard
ARP_MANY_IPS = 5          # one MAC claiming more addresses than this within ARP_MANY_WINDOW seconds (not the router;
ARP_MANY_WINDOW = 600     # one doing it in the first day is learned: a Wi-Fi extender in MAC-translation mode does)
HEARD_DAYS = 7
PIN_STALE_S = 86400       # a router unheard this long while another MAC answers was replaced, not impersonated
# Virtual MACs that move between routers by design (VRRP, HSRP, GLBP): a router address moving to one is a failover.
FAILOVER_MACS = ("00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "00:07:b4:")
MAC_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
LAN_WHAT = {"dhcp": "DHCP server", "ra": "IPv6 router", "dhcp6": "DHCPv6 server",
            "many": "device answering for many addresses (a Wi-Fi extender?)"}


def _mac_ok(m):
    """A MAC worth tracking: well formed, and neither all zeros nor broadcast."""
    return bool(MAC_RE.fullmatch(m or "")) and int(m.replace(":", ""), 16) not in (0, 0xFFFFFFFFFFFF)


def _randomized(m):
    """Locally administered: phones and laptops pick these per network."""
    try:
        return bool(int(m[:2], 16) & 2)
    except (ValueError, TypeError):
        return False


def _failover(m):
    return (m or "").startswith(FAILOVER_MACS)


def gateway_macs(conns):
    """MACs that sent traffic from a router address (its own DNS answers and the like). Not router_macs(): a
    device relaying other devices' traffic, as an ARP spoofer does, also sends for many addresses."""
    return {(r.get("orig_l2_addr") or "").lower() for r in conns
            if r.get("id.orig_h") in GATEWAYS and r.get("orig_l2_addr")}


def lan_state(c):
    row = c.execute("SELECT v FROM meta WHERE k='lan_state'").fetchone()
    try:
        st = json.loads(row[0]) if row else {}
    except ValueError:
        st = {}
    for k in ("pins", "binds", "pending", "heard", "learned"):
        st.setdefault(k, {})
    for k in LAN_WHAT:
        st["learned"].setdefault(k, {})
    st.setdefault("cursor", 0)
    return st


def _confirmed(pending, key, ts):
    """Whether this is the second claim of key within ARP_CONFIRM_S. A spoofer repeats itself every few seconds to
    keep caches poisoned; a device rejoining Wi-Fi announces an address it once had, once (NetSentinel: two plugs
    that both remembered one address took turns "stealing" it hours apart)."""
    first = pending.pop(key, None)
    if first is not None and 0 <= ts - first <= ARP_CONFIRM_S:
        return True
    pending[key] = ts
    return False


def _pin_check(st, ip, mac, ts):
    """A router address (IPv4 gateway, or an IPv6 router from its adverts) pinned to its MAC on first sight.
    Returns None, ("changed", old MAC) or ("claim", pinned MAC)."""
    pins = st["pins"]
    p = pins.get(ip)
    if p is None:
        pins[ip] = {"mac": mac, "first": ts, "last": ts}
        return None
    if p["mac"] == mac:
        p["last"] = max(p["last"], ts)
        return None
    if _failover(mac) or _failover(p["mac"]):
        return None
    if ts - p["last"] > PIN_STALE_S:
        pins[ip] = {"mac": mac, "first": ts, "last": ts}
        return ("changed", p["mac"])
    if _confirmed(st["pending"], f"{ip}|{mac}", ts):
        return ("claim", p["mac"])
    return None


def _bind_check(st, ip, mac, ts):
    """Any other address: which MAC holds it. Returns (previous MAC, flapping) when another MAC took it, twice in
    ARP_CONFIRM_S, while the previous one was still in use."""
    b = st["binds"].get(ip)
    if b is None:
        st["binds"][ip] = {"mac": mac, "last": ts, "hist": [mac]}
        return None
    if b["mac"] == mac:
        b["last"] = max(b["last"], ts)
        return None
    if not _confirmed(st["pending"], f"{ip}|{mac}", ts):
        return None
    prev, prev_last = b["mac"], b["last"]
    flapping = mac in b["hist"][:-1]
    b.update(mac=mac, last=ts, hist=(b["hist"] + [mac])[-6:])
    if _failover(mac) or _failover(prev) or ts - prev_last > ARP_CONTEST_S:
        return None  # a failover, or an address handed on after the previous device left
    return prev, flapping


def _windows(items, width):
    """items: [(ts, value)] sorted by ts. The window of `width` seconds with the most distinct values:
    (distinct values, start ts, end ts)."""
    best, cnt, j = (set(), 0, 0), collections.Counter(), 0
    for i, (ts, v) in enumerate(items):
        cnt[v] += 1
        while ts - items[j][0] > width:
            cnt[items[j][1]] -= 1
            if not cnt[items[j][1]]:
                del cnt[items[j][1]]
            j += 1
        if len(cnt) > len(best[0]):
            best = (set(cnt), items[j][0], ts)
    return best


def lan_check(c, names, recs, conns, t=None):
    """The local-network checks over lan.log records (an archived hour, or the hour in progress) and the same span's
    connections. What depends on order (which MAC holds an address) reads only records past the last run's; the
    windowed rules (sweeps, many addresses) read them all, and finding keys keep them to one alert."""
    t = t or now()
    c.execute("INSERT OR IGNORE INTO meta VALUES('lan_since', ?)", (str(t),))  # also takes the write lock first
    since = float(c.execute("SELECT v FROM meta WHERE k='lan_since'").fetchone()[0])
    st = lan_state(c)
    cursor = st["cursor"]
    recs = sorted((r for r in recs if isinstance(r.get("ts"), (int, float))), key=lambda r: r["ts"])
    pins, heard, learned = st["pins"], st["heard"], st["learned"]
    who = lambda mac, ip=None: names.by_own_mac(mac, ip)
    made = 0
    if not st.get("seeded"):  # the first run: every address a device had, so a sweep isn't judged on minutes of ARP
        for ip, last in c.execute("SELECT ip, last FROM devices WHERE ip IS NOT NULL"):
            if is_internal(ip):
                heard[ip] = max(heard.get(ip, 0), last or 0)
        st["seeded"] = t

    # Addresses in use: anything that sent ARP, started a connection or answered one
    for r in recs:
        ip = r.get("ip")
        if r.get("kind", "").startswith("arp") and ip and is_internal(ip):
            heard[ip] = max(heard.get(ip, 0), r["ts"])
    for r in conns:
        ts = r.get("ts") or 0
        for side, alive in (("id.orig_h", True), ("id.resp_h", (r.get("resp_pkts") or 0) > 0)):
            ip = r.get(side)
            if alive and ip and is_internal(ip):
                heard[ip] = max(heard.get(ip, 0), ts)

    # Who holds which address (in order, new records only)
    gw_macs = gateway_macs(conns)
    for r in recs:
        ts = r["ts"]
        if ts <= cursor:
            continue
        kind, ip, mac = r.get("kind", ""), r.get("ip"), (r.get("mac") or "").lower()
        if kind.startswith("arp") and ip and _mac_ok(mac):
            if ip in GATEWAYS:
                res = None
                if mac in gw_macs:  # the router itself, proven by its own traffic from this address: always the pin
                    p = pins.get(ip) or {"first": ts, "last": ts}
                    pins[ip] = {"mac": mac, "first": p["first"] if p.get("mac") == mac else ts, "last": ts}
                else:
                    res = _pin_check(st, ip, mac, ts)
                if res and res[0] == "changed":
                    made += finding(c, "medium", "gateway_changed", mac,
                                    f"Your router's address {ip} now answers from {who(mac, ip)}; it was "
                                    f"{res[1]}, which hasn't been heard for a day. Probably a replaced router; if "
                                    f"you didn't change it, find this device", key=f"gateway_changed|{ip}|{mac}",
                                    dedupe_h=24 * 7)
                elif res:
                    made += finding(c, "high", "gateway_claim", mac,
                                    f"{who(mac, ip)} claims to be your router {ip} (it said so twice within "
                                    f"{ARP_CONFIRM_S} s); the router has always been {res[1]}. Devices that believe "
                                    f"it send their internet traffic through it first (ARP spoofing)",
                                    key=f"gateway_claim|{ip}|{mac}")
            elif is_internal(ip) and ip not in SENSOR_IPS and mac not in gw_macs and mac not in \
                    {p["mac"] for p in pins.values()}:
                res = _bind_check(st, ip, mac, ts)
                if res:
                    prev, flapping = res
                    both_random = _randomized(mac) and _randomized(prev)
                    made += finding(c, "medium" if both_random and not flapping else "high", "arp_spoof", mac,
                                    f"{who(mac, ip)} took over {ip} from {who(prev, ip)} while it was still using it"
                                    + (", and they keep swapping it back and forth" if flapping else "")
                                    + ". One device pretending to be another (ARP spoofing), or two set to the same "
                                    "address" + (" (both MACs are private ones phones pick, so it may also be one "
                                                 "phone changing its address)" if both_random else ""),
                                    key=f"arp_spoof|{ip}|{mac}")
        elif kind == "na" and r.get("target") in pins and _mac_ok(mac) and mac not in gw_macs:
            tgt = r["target"]
            res = _pin_check(st, tgt, mac, ts)
            if res and res[0] == "claim":
                made += finding(c, "high", "gateway_claim", mac,
                                f"{who(mac, r.get('ip'))} claims your IPv6 router's address {tgt} (twice within "
                                f"{ARP_CONFIRM_S} s); the router has always been {res[1]}. ARP spoofing's IPv6 form",
                                key=f"gateway_claim|{tgt}|{mac}")
            elif res:
                made += finding(c, "medium", "gateway_changed", mac,
                                f"Your IPv6 router {tgt} now answers from {who(mac)}; it was {res[1]}, unheard for a "
                                f"day. Probably a replaced router", key=f"gateway_changed|{tgt}|{mac}", dedupe_h=24 * 7)
        st["cursor"] = max(st["cursor"], ts)

    trusted = gw_macs | {p["mac"] for p in pins.values()}

    # ARP sweeps: one device asking who has address after address, most of which nothing uses
    asks = collections.defaultdict(list)
    for r in recs:
        ip, tgt, mac = r.get("ip"), r.get("target"), (r.get("mac") or "").lower()
        if r.get("kind") != "arp_req" or not ip or not tgt or tgt == ip or mac in trusted or _failover(mac) \
                or ip in GATEWAYS or ip in SENSOR_IPS or not is_internal(ip) or not is_internal(tgt):
            continue
        asks[(mac, ip)].append((r["ts"], tgt))
    for (mac, ip), xs in asks.items():
        if len({v for _, v in xs}) < ARP_SWEEP_HOSTS:
            continue
        targets, start, end = _windows(xs, ARP_SWEEP_WINDOW)
        if start < since + SWEEP_LISTEN_S:
            continue
        silent = sorted(a for a in targets if heard.get(a, 0) < start - HEARD_DAYS * 86400)
        if len(targets) >= ARP_SWEEP_HOSTS and len(silent) >= ARP_SWEEP_SILENT:
            net = net_of(ip)
            made += finding(c, "high" if SITE.is_iot(ip) or SITE.is_guest(ip) else "medium", "arp_sweep", mac,
                            f"{who(mac, ip)} ({ip}) asked who has {len(targets)} addresses on {net or 'its network'} "
                            f"in {max(1, round(end - start))} s, {len(silent)} of them silent for the past "
                            f"{HEARD_DAYS} days (e.g. "
                            f"{', '.join(silent[:5])}): mapping the network, the first step of a scan or of someone "
                            f"looking around. Network inventory tools and some phone apps do it too",
                            key=f"arp_sweep|{mac}")

    # One MAC claiming many addresses: poisoning many devices' entries at the router at once
    claims = collections.defaultdict(list)
    for r in recs:
        ip, mac = r.get("ip"), (r.get("mac") or "").lower()
        if r.get("kind", "").startswith("arp") and ip and is_internal(ip) and _mac_ok(mac) and mac not in trusted \
                and not _failover(mac) and ip not in GATEWAYS:
            claims[mac].append((r["ts"], ip))
    for mac, xs in claims.items():
        if len({v for _, v in xs}) <= ARP_MANY_IPS or mac in learned["many"]:
            continue
        ips, start, end = _windows(xs, ARP_MANY_WINDOW)
        if len(ips) > ARP_MANY_IPS and start < since + LAN_LEARN_H * 3600:
            learned["many"][mac] = start
            made += finding(c, "info", "lan_learned", mac,
                            f"Learned {who(mac)} as this network's own {LAN_WHAT['many']} in the first day of this "
                            f"check: it claimed {len(ips)} addresses ({', '.join(sorted(ips)[:6])})",
                            key=f"lan_learned|many|{mac}", dedupe_h=24 * 365)
        elif len(ips) > ARP_MANY_IPS:
            made += finding(c, "high", "arp_many_ips", mac,
                            f"{who(mac)} claimed {len(ips)} addresses in {max(1, round((end - start) / 60))} min: "
                            f"{', '.join(sorted(ips)[:8])}. A device answering for many others is how a whole "
                            f"network is spoofed at once (a Wi-Fi extender in MAC-translation mode also does it)",
                            key=f"arp_many|{mac}")

    # DHCP servers and IPv6 routers (lan.log), DHCPv6 servers (connections from port 547 to 546): the first day's
    # are this network's own; one that turns up later is reported. The router itself is always known.
    found = []
    for r in recs:
        kind, mac, ip = r.get("kind"), (r.get("mac") or "").lower(), r.get("ip")
        if kind == "dhcp":
            found.append(("dhcp", r["ts"], mac, ip, r.get("target") or ip, r.get("detail") or ""))
        elif kind == "ra":
            found.append(("ra", r["ts"], mac, ip, ip, r.get("detail") or ""))
    for r in conns:
        if r.get("proto") != "udp":
            continue
        op, rp = r.get("id.orig_p"), r.get("id.resp_p")
        if op == 547 and rp == 546:
            found.append(("dhcp6", r.get("ts") or 0, (r.get("orig_l2_addr") or "").lower(), r["id.orig_h"],
                          r["id.orig_h"], ""))
        elif op == 546 and rp == 547 and (r.get("resp_pkts") or 0) > 0 and not r["id.resp_h"].startswith("ff"):
            found.append(("dhcp6", r.get("ts") or 0, (r.get("resp_l2_addr") or "").lower(), r["id.resp_h"],
                          r["id.resp_h"], ""))
    for kind, ts, mac, ip, server, detail in found:
        if not ip or not isinstance(ts, (int, float)) or (mac and not _mac_ok(mac)):
            continue  # nothing to know it by
        ids = {x for x in (mac, ip, server) if x}
        known = learned[kind]
        if mac in trusted or ids & set(known):
            if kind == "ra" and ip and _mac_ok(mac):
                st["pins"].setdefault(ip, {"mac": mac, "first": ts, "last": ts})  # for neighbor-advert claims
            continue
        what = LAN_WHAT[kind]
        if ts < since + LAN_LEARN_H * 3600:
            for x in ids:
                known[x] = ts
            if kind == "ra" and ip and _mac_ok(mac):
                st["pins"].setdefault(ip, {"mac": mac, "first": ts, "last": ts})
            made += finding(c, "info", "lan_learned", mac or ip,
                            f"Learned {who(mac, ip) if mac else ip} ({server}) as this network's own {what} in the "
                            f"first day of this check", key=f"lan_learned|{kind}|{server}|{mac}", dedupe_h=24 * 365)
            continue
        why = {"dhcp": "Whoever answers DHCP tells devices which router and DNS server to use: a travel router, a "
                       "misconfigured access point or an attack tool",
               "ra": "Devices accept IPv6 router adverts even on networks without IPv6, which hands it their IPv6 "
                     "traffic and DNS (how mitm6 works)",
               "dhcp6": "Windows asks for DHCPv6 even without IPv6 and takes the DNS server it's offered (how mitm6 "
                        "takes over name lookups)"}[kind]
        made += finding(c, "high", {"dhcp": "rogue_dhcp", "ra": "rogue_ra", "dhcp6": "rogue_dhcp6"}[kind], mac or ip,
                        f"A {what} this network doesn't know: {who(mac, ip) if mac else ip} ({server}"
                        f"{', ' + detail if detail else ''}). {why}", key=f"rogue_{kind}|{server}|{mac}")

    # Keep the state small: addresses unheard for a month, claims that were never confirmed, idle bindings
    month = t - 30 * 86400
    st["heard"] = {ip: ts for ip, ts in heard.items() if ts >= month}
    st["pending"] = {k: ts for k, ts in st["pending"].items() if ts >= st["cursor"] - ARP_CONFIRM_S}
    st["binds"] = {ip: b for ip, b in st["binds"].items() if b["last"] >= month}
    c.execute("INSERT OR REPLACE INTO meta VALUES('lan_state', ?)", (json.dumps(st, separators=(",", ":")),))
    return made


def lan_safely(c, names, recs, conns, t=None):
    """lan_check, but a fault in it never stops the checks around it (it's new; the journal shows the error)."""
    try:
        return lan_check(c, names, recs, conns, t)
    except sqlite3.OperationalError:
        raise
    except Exception as e:  # noqa: BLE001
        print(f"LAN checks failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 0




# ---------------------------------------------------------------- hourly checks

def router_macs(conns):
    """MACs that originate traffic for many internal IPs: the router's routed copies, not devices."""
    ips_per_mac = collections.defaultdict(set)
    gw = set()
    for r in conns:
        m = (r.get("orig_l2_addr") or "").lower()
        if m and ":" not in r["id.orig_h"] and is_internal(r["id.orig_h"]):
            ips_per_mac[m].add(r["id.orig_h"])
            if r["id.orig_h"] in GATEWAYS:
                gw.add(m)  # the router's own MAC, also on quiet hours when it routed for only a few devices
    return {m for m, ips in ips_per_mac.items() if len(ips) > 4} | gw


LONG_PRORATE_S = 4200  # first seen this long after it started: its earlier snapshots were missed (prorate)


def byte_shares(c, conns, long_rows, hour_start, uid_host):
    """The bytes each connection sent in this hour: {uid: (out, in)}, and the rows of connections still open.

    Zeek writes a connection's totals when it ends, so a connection open for days (Tailscale, a VPN, a stream) put its
    whole lifetime into the hour it ended. Restarting Zeek once closed nine of a PC's Tailscale
    connections at once, up to 4.5 days old, and their 831 MB read as one hour's upload. conn_long.log has every open
    connection's running totals (at 10 and 30 minutes, then hourly); what a connection sent since the last of those
    from an earlier hour (table longconn) belongs to this hour, and a still-open connection's bytes count in the hour
    they were sent, not when it ends. One first seen long after it started (right after this check was added) gets
    the share since the hour began, at its average rate. Connections under 10 minutes have no snapshots: all theirs."""
    obs = collections.defaultdict(list)  # uid -> [(time seen, out, in, row, ended)]
    for r in long_rows:
        if r.get("uid") and isinstance(r.get("ts"), (int, float)):
            obs[r["uid"]].append((r["ts"] + (r.get("duration") or 0), r.get("orig_bytes") or 0,
                                  r.get("resp_bytes") or 0, r, False))
    for r in conns:
        if r.get("uid") and isinstance(r.get("ts"), (int, float)) and (r["uid"] in obs or (r.get("duration") or 0) >= 600):
            obs[r["uid"]].append((r["ts"] + (r.get("duration") or 0), r.get("orig_bytes") or 0,
                                  r.get("resp_bytes") or 0, r, True))
    shares, open_rows, hosts = {}, [], {}
    for uid, xs in obs.items():
        xs.sort(key=lambda x: (x[0], x[4]))
        seen, out, inb, row, ended = xs[-1]
        prev = c.execute("SELECT ob, rb, host FROM longconn WHERE uid=?", (uid,)).fetchone()
        if prev:
            base_o, base_i = prev[0], prev[1]
            if prev[2]:
                hosts[uid] = prev[2]
        else:
            t0, o0, i0, r0, _ = xs[0]
            start = r0["ts"]
            k = (hour_start - start) / (t0 - start) if t0 - start > LONG_PRORATE_S and t0 > hour_start > start else 0
            base_o, base_i = o0 * k, i0 * k
        shares[uid] = (max(0, round(out - base_o)), max(0, round(inb - base_i)))
        if ended:
            c.execute("DELETE FROM longconn WHERE uid=?", (uid,))
        else:
            c.execute("INSERT OR REPLACE INTO longconn VALUES(?,?,?,?,?)",
                      (uid, seen, out, inb, uid_host.get(uid) or hosts.get(uid)))
            open_rows.append(row)
    c.execute("DELETE FROM longconn WHERE t < ?", (hour_start - 3 * 86400,))  # vanished without an end (a crash)
    return shares, open_rows, hosts


def analyze_hour(c, names, hour, files, geo):
    conns = list(hour_logs(files, "conn"))
    long_rows = list(hour_logs(files, "conn_long"))
    routers = router_macs(conns)
    tun_used = home_v6(c, conns + long_rows, list(hour_logs(files, "tunnel")), routers, files.get("_end") or now())
    dhcp_names = {}
    for r in hour_logs(files, "dhcp"):
        mac = (r.get("mac") or "").lower()
        if mac and (r.get("host_name") or r.get("client_fqdn")):
            dhcp_names[mac] = r.get("host_name") or r.get("client_fqdn")
    uid_host = {}
    uid_ja4 = {}
    uid_ends = {}  # uid -> (client, server, port, ts): a connection still open has no conn record yet
    uid_ts = {}
    ip_name = Lookups()  # (client, answer ip) -> the name that client looked up for it, when only one
    for kind, field in (("ssl", "server_name"), ("http", "host")):
        for r in hour_logs(files, kind):
            if r.get(field):
                uid_host[r["uid"]] = clean_host(r[field])
                uid_ends[r["uid"]] = (r.get("id.orig_h"), r.get("id.resp_h"), r.get("id.resp_p"), r.get("ts"))
                uid_ts[r["uid"]] = r.get("ts")
                ip_name.seen(r.get("id.resp_h"), clean_host(r[field]))
            if kind == "ssl" and r.get("ja4"):
                uid_ja4[r["uid"]] = r["ja4"]
    # Names logged in an earlier hour, for connections that began then
    seed_names(c, files.get("_end") or now())
    remember_names(c, uid_host, uid_ts)
    uid_host.update(earlier_names(c, {r["uid"] for r in conns + long_rows} - set(uid_host)))
    # Each connection's bytes in this hour; still-open ones count as they go (byte_shares)
    shares, open_rows, long_hosts = byte_shares(c, conns, long_rows, (files.get("_end") or now()) - 3600, uid_host)
    nx = collections.defaultdict(set)
    long_q = collections.Counter()
    ext_dns = collections.Counter()
    dnsq, nxc = collections.Counter(), collections.Counter()  # per client IP, for the learning model
    svc_dns = collections.Counter()  # (client IP, name) for lookups of watched services
    made_up = collections.defaultdict(lambda: [set(), set()])  # client IP -> [made-up-looking domains, those NXDOMAIN]
    wan = router_wan()
    shared_dns = collections.defaultdict(collections.Counter)  # client IP -> names it asked of a shared-range server
    for r in hour_logs(files, "dns"):
        q = (r.get("query") or "").lower()
        o = r.get("id.orig_h")
        dnsq[o] += 1
        if watched(q):
            svc_dns[(o, q)] += 1
        if lookup_zone(q):
            continue  # a reputation lookup (Zeek's malware-hash check): "no such name" means "not known bad"
        g = generated_domain(q)
        if g:
            made_up[o][0].add(g)
            if r.get("rcode_name") == "NXDOMAIN":
                made_up[o][1].add(g)
        if r.get("rcode_name") == "NXDOMAIN":
            nxc[o] += 1
        ip_name.add(o, q, r.get("answers"))
        if r.get("rcode_name") == "NXDOMAIN" and q and not common(q):
            nx[o].add(q)
        if q and max((len(x) for x in q.split(".")), default=0) >= LONG_LABEL and not common(q):
            long_q[(o, reg_domain(q))] += 1
        if is_internal(o or "") and is_public(r.get("id.resp_h", "")):
            ext_dns[(o, r["id.resp_h"])] += 1
        if q and is_internal(o or "") and is_shared(r.get("id.resp_h") or "", wan["addresses"]):
            shared_dns[o][q] += 1

    relays = tailscale_relays()
    t_hour = now()
    frun = first_run(c)
    learning_dev = t_hour - frun < LEARN_DEVICES_H * 3600
    learning_dst = t_hour - frun < LEARN_DESTS_H * 3600

    up = collections.Counter()           # (device, dest) -> bytes out
    tailnet_up = set()                   # (device, dest) pairs that were Tailscale traffic
    tailnet_ips = {}                     # (device, dest) -> the addresses of that Tailscale traffic
    own_dests, looked_dests = set(), set()  # (device, dest) named by a connection's own name / only by a lookup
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
    shared = collections.defaultdict(list)  # device -> [(dest, port, proto, state, out, in, client IP)] in 100.64/10
    foreign = collections.defaultdict(list)  # the same for private addresses that aren't your networks
    first_ts = min((r["ts"] for r in conns), default=None)

    for r in conns:
        o, resp, mac = r["id.orig_h"], r["id.resp_h"], (r.get("orig_l2_addr") or "").lower()
        state = r.get("conn_state", "")
        o_int, r_int = is_internal(o), is_internal(resp)
        if o_int and mac in routers:
            continue  # routed second copy of inter-VLAN traffic
        ob, rb = shares.get(r.get("uid")) or (r.get("orig_bytes") or 0, r.get("resp_bytes") or 0)
        dev = mac if (o_int and mac) else o
        if o_int:
            if ":" not in o or dev not in dev_ip:  # a device's IPv4 address names it when it has one
                dev_ip[dev] = o
            if mac and ":" not in o and o != "0.0.0.0" and not o.startswith("169.254."):
                ip_macs[o].add(mac)
            b = dev_bytes[dev]
            b[0] += ob
            b[1] += rb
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
        if not o_int and r_int and r.get("proto") == "tcp" and state in ESTABLISHED and o not in wan["addresses"]:
            hist = r.get("history") or ""
            if hist.startswith("S") and "^" not in hist and r.get("id.orig_p") not in RELAY_PORTS:
                e = inbound[(o, resp)]
                e[0] += 1
                e[1].add(r["id.resp_p"])
            continue
        if not o_int:
            continue
        if r_int:
            # Tailscale's path probes aren't a scan, and name lookups and discovery aren't either (LOOKUP_PORTS)
            if state in FAILED and resp not in GATEWAYS and not tailscale_udp(r) \
                    and not (r.get("proto") == "udp" and r.get("id.resp_p") in LOOKUP_PORTS):
                failed_hosts[dev].add(resp)
                failed_ports[(dev, resp)].add(r["id.resp_p"])
            src_net, dst_net = net_of(o), net_of(resp)
            if state in ESTABLISHED and resp not in GATEWAYS and (o, resp) not in ALLOWED_INTO_LAN and (
                    (src_net in SITE.iot and dst_net in TRUSTED)
                    or (src_net in SITE.guest and dst_net != src_net)):
                into_lan[(dev, o, resp, r["id.resp_p"])] += 1
            continue
        if is_shared(resp, wan["addresses"]):
            shared[dev].append((resp, r.get("id.resp_p"), r.get("proto"), state, ob, rb, o))
            continue
        if is_foreign_private(resp):
            foreign[dev].append((resp, r.get("id.resp_p"), r.get("proto"), state, ob, rb, o))
            continue
        if not is_public(resp):
            continue
        own = uid_host.get(r["uid"]) or long_hosts.get(r["uid"])
        host = own or ip_name.get((o, resp))
        dest = reg_domain(host) or resp
        (own_dests if own else looked_dests).add((dev, dest))
        ie = inet[dev]  # internet tries vs answers: checks your UniFi block rules against the capture
        ie[0] += 1
        ie[2].add(resp)
        if state in ESTABLISHED:
            ie[1] += 1
            ie[3] = ie[3] or f"{with_owner(dest)}:{r['id.resp_p']}"
        why = expected_upload(host)
        if why:
            expected_up[(dev, why)] += ob
        else:
            up[(dev, dest)] += ob
            if tailscale_udp(r) or resp in relays:
                tailnet_up.add((dev, dest))  # your own devices over Tailscale (a phone's address changes daily)
                tailnet_ips.setdefault((dev, dest), set()).add(resp)
        if r["uid"] in uid_ja4:
            dev_ja4.setdefault((dev, uid_ja4[r["uid"]]), host or resp)
        if r["uid"] in uid_host and reg_domain(uid_host[r["uid"]]) and not common(uid_host[r["uid"]]):
            dev_hosts.add((dev, o, reg_domain(uid_host[r["uid"]])))
        fv = F[dev]
        if not why:  # a known backup isn't behaviour to learn from
            fv["out"] += ob
        fv["inb"] += rb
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
        # "Reached" needs an answer: a device a firewall rule blocks only tried (the reached table, not dests)
        if state in ESTABLISHED and not c.execute("SELECT 1 FROM reached WHERE device=? AND dest=?",
                                                  (dev, dest)).fetchone():
            c.execute("INSERT INTO reached VALUES(?,?,?)", (dev, dest, r["ts"]))
            if not common(host) and SITE.is_iot(o):
                new_dests[dev].add(dest)
        if geo:
            try:
                cc = ((geo.get(resp) or {}).get("country") or {}).get("iso_code")
            except ValueError:
                cc = None
            if cc:
                fv["ccs"].add(cc)
            if cc and state in ESTABLISHED and \
                    not c.execute("SELECT 1 FROM countries WHERE device=? AND cc=?", (dev, cc)).fetchone():
                c.execute("INSERT INTO countries VALUES(?,?,?,?)", (dev, cc, r["ts"], r["ts"]))
                if SITE.is_iot(o):
                    new_cc[dev].add((cc, dest))

    # Connections still open: what they sent this hour (their snapshots in conn_long.log), where they sent it
    for r in open_rows:
        o, resp, mac = r.get("id.orig_h"), r.get("id.resp_h"), (r.get("orig_l2_addr") or "").lower()
        if not o or not resp or not is_internal(o) or mac in routers:
            continue
        dev = mac or o
        ob, rb = shares.get(r["uid"], (0, 0))
        b = dev_bytes[dev]
        b[0] += ob
        b[1] += rb
        if is_shared(resp, wan["addresses"]):
            shared[dev].append((resp, r.get("id.resp_p"), r.get("proto"), "open", ob, rb, o))
            continue
        if is_foreign_private(resp):
            foreign[dev].append((resp, r.get("id.resp_p"), r.get("proto"), "open", ob, rb, o))
            continue
        if not is_public(resp):
            continue
        host = uid_host.get(r["uid"]) or long_hosts.get(r["uid"]) or ip_name.get((o, resp))
        dest = reg_domain(host) or resp
        why = expected_upload(host)
        if why:
            expected_up[(dev, why)] += ob
        else:
            up[(dev, dest)] += ob
            F[dev]["out"] += ob
        F[dev]["inb"] += rb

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
    # The same software asking for another protocol or connecting without a name isn't new (tls_software).
    for (dev, ja4), host in dev_ja4.items():
        row = c.execute("SELECT 1 FROM ja4seen WHERE device=? AND ja4=?", (dev, ja4)).fetchone()
        if row:
            c.execute("UPDATE ja4seen SET last=?, n=n+1 WHERE device=? AND ja4=?", (t_hour, dev, ja4))
            continue
        hist = c.execute("SELECT MIN(first) FROM ja4seen WHERE device=?", (dev,)).fetchone()[0]
        known = {tls_software(j) for (j,) in c.execute("SELECT ja4 FROM ja4seen WHERE device=?", (dev,))}
        c.execute("INSERT INTO ja4seen VALUES(?,?,?,?,1,?)", (dev, ja4, t_hour, t_hour, host))
        if hist and t_hour - hist >= 72 * 3600 and dev_ip.get(dev) not in SENSOR_IPS \
                and tls_software(ja4) not in known:
            iot = SITE.is_iot(dev_ip.get(dev, ""))
            finding(c, "medium" if iot else "info", "new_software", dev,
                    f"{label(dev)} used TLS software it never used before (JA4 {ja4}) to reach {host}"
                    + (" — unusual for a smart-home device" if iot else ""), key=f"ja4|{dev}|{ja4}", dedupe_h=24 * 365)

    # Watched services: a device's first use of a remote-control tool, a tunnel, or one of the places stolen data
    # leaves through. The 5-minute check (services_now) usually got there first; this adds the totals.
    s_hits, s_ip, s_doms = collect_services(
        conns, routers, uid_host, uid_ja4, ip_name, svc_dns,
        [a for a in remote_alerts(end - 3600) if a[0] <= end], uid_ends,
        long_rows, _device_of(c))
    service_findings(c, names, s_hits, dict(s_ip, **dev_ip), end, mode="note" if learning_dst else "alert",
                     apps=s_doms)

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

    def place(dev, dest):
        """A destination as a finding names it: as the connections named it, or "an address it looked up as X" when
        only the device's lookup did (a lookup is not what the connection asked for)."""
        if (dev, dest) in looked_dests and (dev, dest) not in own_dests and not IP_RE.fullmatch(dest):
            return f"an address it looked up as {dest}"
        return with_owner(dest)

    for (dev, dest), b in up.items():
        if b >= UPLOAD_BYTES:
            ips = tailnet_ips.get((dev, dest)) or set()
            eps = tailnet_peers() if ips else {}
            mine = sorted({n for ip in ips for n in eps.get(ip, ())})
            if (dev, dest) in tailnet_up and (mine or ips & set(relays)):
                # Tailscale's port, to an address one of your Tailscale devices uses: your own devices' direct link
                # (a PC syncing with one at the office). Said so, as a note: data among your own devices.
                who = (", ".join(mine[:4]) + (f" and {len(mine) - 4} more" if len(mine) > 4 else "")
                       if mine else "your own devices (through a Tailscale relay)")
                finding(c, "info", "upload", dev, f"{label(dev)} sent {b / 1e6:.0f} MB in one hour over Tailscale to "
                        f"{who} at {with_owner(dest)}: a direct link between your own devices (copying files, "
                        f"backups, remote work)", key=f"upload|{dev}|{dest}")
                continue
            sev = "low" if dest in COMMON_DOMAINS else "medium"
            finding(c, sev, "upload", dev, f"{label(dev)} uploaded {b / 1e6:.0f} MB to {place(dev, dest)} in one hour"
                    + (" (Tailscale's port, but not an address any of your Tailscale devices uses)"
                       if (dev, dest) in tailnet_up else ""), key=f"upload|{dev}|{dest}")
    for (dev, why), b in expected_up.items():
        if b >= UPLOAD_BYTES:
            finding(c, "info", "upload", dev, f"{label(dev)} uploaded {b / 1e6:.0f} MB: {why} (expected)",
                    key=f"upload_expected|{dev}|{why}")
    for o, qs in nx.items():
        if len(qs) >= NX_NAMES:
            finding(c, "medium", "dns_nxdomain", o, f"{names.label(o, o)} looked up {len(qs)} names that don't exist "
                    f"in an hour (malware domain generation?), e.g. {', '.join(sorted(qs)[:4])}", key=f"dns_nx|{o}")
    # Made-up-looking names: far fewer than NX_NAMES, since each one is already odd. Mostly "no such
    # name" = still searching for its server: high.
    for o, (gs, nxs) in made_up.items():
        if len(gs) >= DGA_NAMES and o not in SENSOR_IPS:
            finding(c, "high" if len(nxs) >= DGA_NAMES else "medium", "dns_dga", o,
                    f"{names.label(o, o)} looked up {len(gs)} domains with made-up-looking names in an hour "
                    f"({len(nxs)} of them don't exist), e.g. {', '.join(sorted(gs)[:5])}. Malware that finds its "
                    f"server by trying names a formula makes up (a DGA) does this", key=f"dns_dga|{o}")
    isp_shared(c, shared, shared_dns, wan, label)
    foreign_findings(c, foreign, label)
    tunnel_notes(c, tun_used, label, files.get("_end") or now())
    for (o, dom), n in long_q.items():
        if n >= LONG_LABEL_COUNT:
            finding(c, "medium", "dns_tunnel", o, f"{names.label(o, o)} sent {n} DNS queries with long encoded-looking "
                    f"names under {dom} (DNS tunnelling?)", key=f"dns_tunnel|{o}|{dom}")
    if not learning_dst:
        def tag(dev, d):
            return f"{d} (looked up)" if (dev, d) in looked_dests and (dev, d) not in own_dests \
                and not IP_RE.fullmatch(d) else d
        for dev, ds in new_dests.items():
            if ds:
                finding(c, "low", "iot_new_domains", dev, f"IoT device {label(dev)} got answers from {len(ds)} new "
                        f"place(s): {', '.join(tag(dev, d) for d in sorted(ds)[:8])}"
                        + (f" and {len(ds) - 8} more" if len(ds) > 8 else ""), key=f"iot_new|{dev}|{hour}")
        for dev, ccs in new_cc.items():
            finding(c, "low", "iot_new_country", dev, f"IoT device {label(dev)} got answers from a new country: "
                    f"{', '.join(f'{cc} ({tag(dev, d)})' for cc, d in sorted(ccs)[:5])}", key=f"iot_cc|{dev}|{hour}")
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
    # The local network itself: ARP, DHCP and IPv6 routers from lan.log
    lan_recs = list(hour_logs(files, "lan"))
    lan_safely(c, names, lan_recs, conns, end)
    stray_devices(c, conns, lan_recs, routers, names, wan["addresses"])  # the router's own address: looped back
    vuln_devices(c, names, list(hour_logs(files, "software")), lan_recs)
    c.execute("INSERT OR REPLACE INTO processed VALUES(?, ?)", (hour, now()))
    c.commit()
    return len(conns)


# ---------------------------------------------------------------- daily

_NETMAP = None


def netmap():
    """This sensor's Tailscale netmap, asked once per run (only with Tailscale on in site.json)."""
    global _NETMAP
    if _NETMAP is None:
        _NETMAP = {}
        if SITE.on("tailscale"):
            try:
                _NETMAP = json.loads(subprocess.run(["tailscale", "debug", "netmap"], capture_output=True, text=True,
                                                    timeout=30).stdout or "{}")
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
    return _NETMAP


def tailnet_addresses():
    """{Tailscale address: device name} for this sensor and every device on your tailnet (IPv4 and IPv6)."""
    j = netmap()
    out = {}
    for p in [j.get("SelfNode") or {}] + list(j.get("Peers") or []):
        name = (p.get("ComputedName") or p.get("Name") or "?").split(".")[0]
        for a in p.get("Addresses") or []:
            out[a.split("/")[0]] = name
    return out


def tailnet_endpoints():
    """{public IP: {device names}} for every address your own Tailscale devices advertise (this sensor's netmap).
    Tailscale tries each of a peer's advertised addresses about once a minute looking for a better path, so a
    steady UDP "check-in" to one of them is Tailscale, even when the address itself looks odd (a peer can advertise
    the address of any adapter it has). Also returns {IP: region} for Tailscale's relay servers (DERP), which every
    Tailscale device measures every few minutes. Only with Tailscale on in site.json (the sensor must be logged in)."""
    if not SITE.on("tailscale"):
        return {}, {}
    j = netmap()
    if not j:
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
    says when an address is one of your Tailscale devices or a Tailscale relay. Every hourly run. Also each
    device's own Tailscale address."""
    eps, relays = tailnet_endpoints()
    addrs = tailnet_addresses()
    if not eps and not relays and not addrs:
        return
    tmp = TAILNET_CACHE + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"ts": now(), "endpoints": {ip: sorted(n) for ip, n in eps.items()}, "relays": relays,
                   "addresses": addrs}, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, TAILNET_CACHE)


def beacon_dest(r, host, ip_names, tailnet, relays):
    """What a connection's destination is called in the check-in list. A bare IP only when nothing names it:
    its own TLS/HTTP name, NTP time sync, a Tailscale relay, one of your Tailscale devices, else what this same
    device looked up for that address in the window ("looked up as X", or "X or Y" when it looked up more than one
    site there). Never a name another device used for the address: that named connections after other devices'
    traffic, and hid many of them from this check as "common"."""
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
    seen = ip_names.get((r.get("id.orig_h"), resp))
    if seen:
        doms = sorted(seen)
        return "looked up as " + " or ".join(doms[:3]) + (f" (+{len(doms) - 3})" if len(doms) > 3 else "")
    return resp


def common_dest(dest):
    """A check-in destination that is a big well-known service: its own name, or every site the lookup named."""
    if dest.startswith("looked up as "):
        return all(common(d) for d in dest[13:].split(" (+")[0].split(" or "))
    return common(dest)


def beacons(c, names, since):
    """Connections from one device to one destination on a steady timer over the last 24 h."""
    times = collections.defaultdict(list)
    dest_devices = collections.defaultdict(set)
    hours = archived_hours()
    ip_names = collections.defaultdict(collections.Counter)  # (device IP, public IP) -> domains it looked up there
    rows = []
    uid_host = {}  # kept across the hours: a connection's record can come in a later hour than its TLS record
    for hour, files in sorted(hours.items(), key=lambda kv: kv[1]["_end"]):
        if files["_end"] < since:
            continue
        for kind, field in (("ssl", "server_name"), ("http", "host")):
            for r in hour_logs(files, kind):
                if r.get(field):
                    uid_host[r["uid"]] = clean_host(r[field])
        for r in hour_logs(files, "dns"):
            rd = reg_domain(r.get("query"))
            for a in r.get("answers") or []:
                if rd and is_public(a):
                    ip_names[(r.get("id.orig_h"), a)][rd] += 1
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
        if common(host) or common_dest(dest):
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


def accuracy_report(c, names, since):
    """The daily accuracy checks: checking what the sensor reports, not only what it covers. Each check
    puts something this sensor reports beside an independent source over the last 24 h, counts where they disagree,
    and says what it checked:
      - connection names: a device's own lookup vs the name the connection itself asked for (TLS/HTTP), wherever
        both exist: how often the "looked up as" names are a different site (sister domains, shared addresses);
      - service sightings named by a lookup vs the names the same device's other connections to that address carry;
      - device addresses: UniFi's record of each device vs the address the capture saw it use;
      - UniFi's blocks: the device name in the gateway's event vs that device's own record, and whether the capture saw
        the blocked traffic answered;
      - scans: the scan findings' attempts on lookup and discovery ports (none expected).
    Written to accuracy.json for the console's Status page and to the daily report."""
    t = now()
    uid_host = {}
    look_n = own_n = none_n = 0
    checked = differ = 0
    pairs = collections.Counter()
    svc_checked = svc_differ = 0
    svc_examples = []
    events = []
    try:
        with open(UNIFI_EVENTS) as fh:
            for line in fh:
                e = json.loads(line)
                if e.get("ts", 0) >= since and e.get("src") and e.get("dst"):
                    events.append(e)
    except (OSError, ValueError):
        pass
    want = {(e["src"], e["dst"]) for e in events} | {(e["dst"], e["src"]) for e in events}
    seen_pairs = collections.defaultdict(list)  # (a, b) -> [(ts, answered)]
    dev_ip = {}
    for hour, files in sorted(archived_hours().items(), key=lambda kv: kv[1]["_end"]):
        if files["_end"] < since:
            continue
        lk = Lookups()
        for kind, field in (("ssl", "server_name"), ("http", "host")):
            for r in hour_logs(files, kind):
                if r.get(field):
                    uid_host[r["uid"]] = clean_host(r[field])
                    lk.seen(r.get("id.resp_h"), clean_host(r[field]))
        for r in hour_logs(files, "dns"):
            lk.add(r.get("id.orig_h"), (r.get("query") or "").lower(), r.get("answers"))
        conns = list(hour_logs(files, "conn"))
        routers = router_macs(conns)
        own_by = collections.defaultdict(set)  # (device IP, address) -> sites its connections named there
        for r in conns:
            if r["uid"] in uid_host and reg_domain(uid_host[r["uid"]]):
                own_by[(r["id.orig_h"], r["id.resp_h"])].add(reg_domain(uid_host[r["uid"]]))
        for r in conns:
            o, resp, mac = r["id.orig_h"], r["id.resp_h"], (r.get("orig_l2_addr") or "").lower()
            if (o, resp) in want:
                seen_pairs[(o, resp)].append((r["ts"], r.get("conn_state") in ESTABLISHED and (r.get("resp_bytes") or 0) > 0))
            if not is_internal(o) or mac in routers:
                continue
            if mac and ":" not in o:
                dev_ip[mac] = o
            if is_internal(resp) or not is_public(resp):
                continue
            own, look = uid_host.get(r["uid"]), lk.get((o, resp))
            if own:
                own_n += 1
            elif look:
                look_n += 1
            else:
                none_n += 1
            if own and look and reg_domain(own) and reg_domain(look):
                checked += 1
                if reg_domain(own) != reg_domain(look):
                    differ += 1
                    pairs[(reg_domain(look), reg_domain(own))] += 1
            svc = watched(look) if not own and look and not lk.shared(resp) else None
            if svc and svc["cls"] in ("remote", "tunnel") and r.get("conn_state") in ESTABLISHED:
                others = own_by.get((o, resp), set())
                if others:
                    svc_checked += 1
                    if reg_domain(look) not in others:
                        svc_differ += 1
                        svc_examples.append(f"{look} vs {', '.join(sorted(others)[:2])}")
    checks = [{
        "id": "conn_names", "title": "Connection names from lookups",
        "what": "where a connection carried its own name and its device had also looked up one site at that address, "
                "whether the lookup named the same site",
        "checked": checked, "differ": differ, "expect": "a few %",
        "detail": f"{own_n:,} connections named by themselves, {look_n:,} only by their device's lookup (shown as "
                  f"\"looked up as\"), {none_n:,} with no name",
        "examples": [f"lookup {a}, connection {b} ({n})" for (a, b), n in pairs.most_common(5)]}, {
        "id": "service_lookups", "title": "Remote-control and tunnel sightings from lookups",
        "what": "sightings named by a lookup, against the names the same device's other connections to that address "
                "carried that hour",
        "checked": svc_checked, "differ": svc_differ, "expect": "none", "examples": svc_examples[:5]}]
    # device addresses: UniFi's record vs the capture
    dn = dd = 0
    ex = []
    for mac, ip in sorted(dev_ip.items()):
        e = names.by_mac.get(mac)
        if not e or not e.get("ip") or ip in GATEWAYS:
            continue
        dn += 1
        if e["ip"] != ip:
            dd += 1
            ex.append(f"{e.get('name') or mac}: UniFi {e['ip']}, capture {ip}")
    checks.append({"id": "device_addresses", "title": "Device addresses: UniFi vs the capture",
                   "what": "each device the capture saw, by MAC: the address UniFi lists for it against the one it used",
                   "checked": dn, "differ": dd, "expect": "few (a device that moved within the day)",
                   "examples": ex[:5]})
    # the gateway's blocks: its naming and the capture
    bn = bd = nn = nd = 0
    ex, nex = [], []
    for e in events:
        rec = names.by_mac.get((e.get("src_mac") or "").lower())
        if rec and e.get("src_name"):
            nn += 1
            mine = [x for x in (rec.get("name"), rec.get("hostname")) if x]
            if mine and not any(e["src_name"].startswith(x) for x in mine):
                nd += 1
                nex.append(f"event {e['src_name']}, record {mine[0]}")
        rows = [a for ts, a in seen_pairs.get((e["src"], e["dst"]), []) + seen_pairs.get((e["dst"], e["src"]), [])
                if e["ts"] - 900 <= ts <= e["ts"] + 120]
        if rows:
            bn += 1
            if any(rows):
                bd += 1
                ex.append(f"{e.get('src_name') or e['src']} -> {e['dst']} at {dt.datetime.fromtimestamp(e['ts']):%H:%M}")
    checks.append({"id": "block_names", "title": "UniFi block events: device names",
                   "what": "the device name in each UniFi block event against that device's own UniFi record",
                   "checked": nn, "differ": nd, "expect": "none", "examples": nex[:5]})
    checks.append({"id": "blocks_held", "title": "UniFi blocks vs the capture",
                   "what": "UniFi block events whose traffic the capture saw (LAN side): whether any of it was answered",
                   "checked": bn, "differ": bd, "expect": "none (an answer before a block can be normal for an "
                                                          "intrusion-prevention block)", "examples": ex[:5]})
    sc = c.execute("SELECT detail FROM findings WHERE kind IN ('scan_hosts', 'scan_ports') AND last >= ?",
                   (since,)).fetchall()
    checks.append({"id": "scans", "title": "Scan findings",
                   "what": "scan findings counted from connection attempts only (name lookups and discovery on "
                           f"ports {', '.join(map(str, sorted(LOOKUP_PORTS)))} are left out)",
                   "checked": len(sc), "differ": 0, "expect": "none", "examples": []})
    out = {"ts": t, "since": since, "checks": checks, "not_checked": [
        "Remote-control and tunnel findings against the programs installed on each device: needs an installed-"
        "program list from an endpoint agent or inventory tool."]}
    tmp = ACCURACY + ".tmp"
    with open(tmp, "w") as f:
        json.dump(out, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, ACCURACY)
    return out


def accuracy_lines(rep):
    L = []
    for k in rep["checks"]:
        share = f" ({k['differ'] / k['checked']:.1%})" if k["checked"] else ""
        L.append(f"- **{k['title']}**: {k['differ']:,} of {k['checked']:,} disagree{share}; expected {k['expect']}. "
                 f"Checked: {k['what']}." + (f" {k['detail']}." if k.get("detail") else "")
                 + (f" E.g. {'; '.join(k['examples'][:3])}." if k["examples"] else ""))
    L += [f"- Not checked here: {x}" for x in rep["not_checked"]]
    return L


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
    try:
        L += ["", "## Accuracy checks (what this sensor reports, against other sources)", ""]
        L += accuracy_lines(accuracy_report(c, names, since))
    except (OSError, ValueError, sqlite3.Error) as e:
        L += [f"- could not run: {e}"]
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


def device_kind(names, dev):
    """(kind, why) for a device whose activity follows events (EVENT_KINDS), from UniFi's record; else (None, None)."""
    e = (getattr(names, "by_mac", None) or {}).get(dev) or {}
    text = " ".join(str(e.get(k) or "") for k in ("name", "hostname", "oui"))
    for kind, rx, why in EVENT_KINDS:
        if text.strip() and rx.search(text):
            return kind, why
    return None, None


def normal_allowances(c):
    """{(device, feature): the most marked normal} from the console's "It's normal" rules on Unusual-behaviour
    alerts (their keys name the device and the hour; the hour's scores say what was unusual). Such a rule matches
    only its own hour, which never comes again: this is what makes the button mean something."""
    out = {}
    try:
        k = sqlite3.connect(f"file:{CONSOLE_DB}?mode=ro", uri=True, timeout=10)
        pats = [r[0] for r in k.execute("SELECT pattern FROM normal_rules WHERE pattern LIKE 'anomaly|%'")]
        k.close()
    except sqlite3.Error:
        return out
    for pat in pats:
        parts = pat.split("|", 2)
        if len(parts) != 3:
            continue
        row = c.execute("SELECT reasons FROM scores WHERE device=? AND hour=?", (parts[1], parts[2])).fetchone()
        try:
            reasons = json.loads(row[0]).get("reasons") or [] if row else []
        except ValueError:
            reasons = []
        for feat, raw, *_ in reasons:
            key = (parts[1], feat)
            out[key] = max(out.get(key, 0), raw or 0)
    return out


def learn(c, names):
    """Score each device's new hours against its own history; flag what's far outside it (see FEATURES).

    Two views, both per device: a robust baseline (median and MAD of log values, per 4-hour part of the day once
    there are 6 such hours, else the whole history) gives each number a z-score; an Isolation Forest trained on the
    device's earlier hours (11 numbers + time of day) says how rare the whole hour is. An hour is flagged when a number
    is far above normal (z >= 4), big enough to matter (MIN_ABS) and at least 3x its usual, and the forest agrees it
    is rarer than 99% of the device's history (or two numbers are off). Score 0-100 for the console's chart.
    A number is not unusual when the device reaches it in at least one hour in ten at any time of day (its own range,
    OWN_RANGE_Q), when it is a volume (not one of RISKY) the device has topped before at some hour, or when you
    marked as much normal before (normal_allowances). Devices whose activity follows
    events (EVENT_KINDS, motion cameras) are judged against all their hours, without the time of day, above 1.5x
    their own 95th percentile, and the alert says so.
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
    allow = normal_allowances(c)
    for dev, items in by_dev.items():
        kind, kind_why = device_kind(names, dev)
        logs = [[math.log1p(max(0.0, it[4].get(k, 0))) for k in FEATURES] for it in items]
        tod = [[math.sin(2 * math.pi * it[3] / 24), math.cos(2 * math.pi * it[3] / 24)] if not kind else []
               for it in items]  # an event-driven device: the time of day says nothing
        todo = [i for i, it in enumerate(items) if (it[0], dev) not in scored]
        done = [i for i in range(len(items)) if (items[i][0], dev) in scored]
        forest = train = None
        if np is not None and todo and len(done) >= MIN_FOREST:  # (tod is empty for an event-driven device)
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
            base = same if len(same) >= 6 and not kind else hist
            zs, reasons = {}, []
            for fi, k in enumerate(FEATURES):
                vals = [logs[j][fi] for j in base]
                med = statistics.median(vals)
                mad = statistics.median(abs(v - med) for v in vals)
                z = (logs[i][fi] - med) / max(1.4826 * mad, 0.35)
                zs[k] = z
                raw, usual = vec.get(k, 0), math.expm1(med)
                if z >= Z_FLAG and raw >= MIN_ABS[k] and raw >= 3 * max(usual, 1):
                    every = sorted(math.expm1(logs[j][fi]) for j in hist)
                    top = every[-1] if every else 0
                    own = every[min(len(every) - 1, int(OWN_RANGE_Q * len(every)))] if every else 0
                    if kind:
                        own = EVENT_MARGIN * every[min(len(every) - 1, int(EVENT_RANGE_Q * len(every)))]
                    if raw <= own:
                        continue  # it does this often enough, at some hour: its own normal
                    if k not in RISKY and raw <= top:
                        continue  # a volume it has topped before, at some hour (a TV's evening films)
                    if raw <= NORMAL_MARGIN * allow.get((dev, k), 0):
                        continue  # you marked as much normal before
                    reasons.append((z, k, raw, usual, top))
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
                json.dumps({"pct": pct, "kind": kind, "reasons": [[k, raw, round(usual, 1), round(z, 1)]
                                                                  for z, k, raw, usual, top in reasons[:4]]})))
            n_scored += 1
            if flag:
                n_flagged += 1
                sev = "medium" if any(r[1] in RISKY for r in reasons) else "low"
                lt = time.localtime(endt - 1800)  # "Sat 3 AM" (no %-I: glibc only)
                when = f"{time.strftime('%a', lt)} {int(time.strftime('%I', lt))} {time.strftime('%p', lt)}"
                if kind:
                    text = "; ".join(PHRASE[k].format(v=fmt_feature(k, raw)) + f" (usually ~{fmt_feature(k, usual)}"
                                     f" an hour, its most in an hour before: {fmt_feature(k, top)})"
                                     for _, k, raw, usual, top in reasons[:3]) + f". It's a {kind}: {kind_why}"
                else:
                    text = "; ".join(PHRASE[k].format(v=fmt_feature(k, raw)) + f" (usually ~{fmt_feature(k, usual)} "
                                     f"around this time, its most in an hour before: {fmt_feature(k, top)})"
                                     for _, k, raw, usual, top in reasons[:3])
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
    ap.add_argument("--services", action="store_true",
                    help="only check the hour in progress for remote-control tools, tunnels and drop services")
    ap.add_argument("--accuracy", action="store_true",
                    help="only run the accuracy checks over the last 24 h (also part of --daily) and print them")
    a = ap.parse_args()
    c = db()
    names = Names()
    if a.accuracy:
        print("\n".join(accuracy_lines(accuracy_report(c, names, now() - 86400))))
        return
    try:
        seeded = seed_services(c, names)
        if seeded and seeded[0]:
            print(f"watched services: learned what is already in use from {seeded[0]} hour(s) of logs, "
                  f"{seeded[1]} note(s)")
        if a.services:
            n, made, lan = services_now(c, names)
            print(f"watched services, hour in progress: {n} in use, {made} new finding(s); "
                  f"local network: {lan} new finding(s)")
            return
    except sqlite3.OperationalError as e:
        if not a.services:
            raise
        print(f"watched services, hour in progress: skipped ({e})")  # the hourly run held the database: the next
        return                                                        # try is 5 minutes away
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
