#!/usr/bin/env python3
"""ids-console: the web UI for an ids-pi sensor.

One process, two listeners (ports from site.json "console"):
  0.0.0.0:8443    HTTPS (self-signed) for your network, with a password set by `app.py passwd`.
                  It also takes read-only monitor keys (`app.py monitor-key`, docs/api.md) for another program,
                  such as a monitoring hub: a few GET pages, nothing that changes anything.
  127.0.0.1:8099  plain HTTP on loopback only. It lets in (a) the sensor's own tools (ids-notify, ids-ha-push),
                  which present the token in /etc/ids/local-api-token, and (b) with Tailscale on in site.json,
                  requests that `tailscale serve` has signed with the Tailscale-User-Login header (only a logged-in
                  member of your tailnet gets one).

A background thread follows Zeek's logs and Suricata's eve.json into SQLite (14 days) so pages are fast; a second
thread samples the capture port's counters every 5 s for the live traffic graph.

`app.py demo [port]` serves made-up data (console/demo.py) on 127.0.0.1 without a login: for screenshots and for
trying the pages on any computer, no sensor needed.
"""
import collections, datetime as dt, getpass, glob, gzip, hashlib, hmac, http.server, ipaddress, json, os, re
import secrets, socket, socketserver, sqlite3, ssl, subprocess, sys, threading, time, urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [_HERE, os.path.join(_HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402  the site settings (/etc/ids/site.json)
import investigate  # noqa: E402  Explain through the Claude API (console/investigate.py)
import owners  # noqa: E402  who runs an internet address (DB-IP ASN, offline)

EVIDENCE_ID = re.compile(r"^\d{8}-\d{6}-[a-z0-9_]{1,24}-[0-9a-f]{6}$")
MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
STATIC = os.path.join(_HERE, "static")
RETAIN_DAYS = 14
SESSION_DAYS = 30
DEMO = False  # set by `app.py demo`: made-up data, no system calls


def configure(site):
    """Point every path and network setting at `site` (normally /etc/ids/site.json; demo mode and tests use a
    temporary root). Called once at import, and again by demo mode."""
    global SITE, ZEEK_CUR, ZEEK_LOGS, EVE, DATA, DB_PATH, CONF, NAMES, ANALYZE_DB, REPORTS, INTEL_FILE, GEO_DB
    global PCAP_RING, PCAP_ALERTS, EVIDENCE_DIR, EVIDENCE_STATE, PCAP_BUDGET, CERT, KEY, IFACE, SERVICES, TIMERS
    global NETS, SENSOR_IPS, GATEWAY_IPS, RULES_FILE, NOTIFY_STATE, UNIFI_EVENTS, UNIFI_STATE, UNIFI_BLOCKS
    global BLOCKED_STATE, BACKUP_STATE, LOCAL_TOKEN_FILE, RESPOND_DIR, RESPOND_REQ, RESPOND_STATE, WIFI_DB, ACCURACY
    SITE = site
    ZEEK_LOGS = site.path("zeek_logs")
    ZEEK_CUR = os.path.join(ZEEK_LOGS, "current")
    EVE = site.path("eve")
    DATA = site.path("console")
    DB_PATH = os.path.join(DATA, "console.db")
    CONF = os.path.join(DATA, "console.json")  # password hash; owned by the console's user
    NAMES = site.path("etc", "names.json")
    ANALYZE_DB = site.path("analyze", "state.db")
    REPORTS = site.path("analyze", "reports")
    INTEL_FILE = site.path("zeek_intel", "feeds.intel")
    GEO_DB = site.path("geoip", "dbip-country-lite.mmdb")
    PCAP_RING = site.path("pcap_ring")
    PCAP_ALERTS = site.path("pcap_starts")
    EVIDENCE_DIR = site.path("evidence")                  # ids-evidence: the packets of each detection
    EVIDENCE_STATE = site.path("evidence_state", "state.json")
    PCAP_BUDGET = float(site.get("pcap.max_gb", 120)) * 1e9
    CERT = os.path.join(DATA, "tls.crt")
    KEY = os.path.join(DATA, "tls.key")
    IFACE = site.iface
    SERVICES = ["suricata", "zeek", "pcap-ring", "capture-nic", "ids-console"] + (["ids-decoy"] if site.on("decoy") else [])
    TIMERS = ["suricata-update.timer", "ids-intel-update.timer", "ids-analyze.timer", "ids-report.timer",
              "pcap-prune.timer", "ids-evidence.timer"]
    NETS = site.networks
    SENSOR_IPS = site.sensor_ips  # the sensor itself: its feed downloads and tests aren't threats
    GATEWAY_IPS = tuple(sorted(site.gateways))
    RULES_FILE = site.path("suricata_rules")
    NOTIFY_STATE = site.path("analyze", "notify.json")
    ACCURACY = site.path("analyze", "accuracy.json")  # the daily accuracy checks (ids-analyze accuracy_report)
    UNIFI_EVENTS = site.path("unifi", "events.jsonl")
    UNIFI_STATE = site.path("unifi", "state.json")
    UNIFI_BLOCKS = site.path("unifi", "blocks.json")     # your device block rules (ids-unifi-sync)
    WIFI_DB = site.path("unifi", "wifi.db")              # the Wi-Fi record (ids-unifi-sync --wifi)
    BLOCKED_STATE = site.path("analyze", "blocked.json")  # blocks the capture confirmed (ids-analyze, hourly)
    BACKUP_STATE = site.path("analyze", "backup.json")
    LOCAL_TOKEN_FILE = site.path("etc", "local-api-token")
    RESPOND_DIR = os.path.join(DATA, "respond")               # blocking: requests for ids-respond (root) ...
    RESPOND_REQ = os.path.join(RESPOND_DIR, "requests")
    RESPOND_STATE = site.path("respond", "blocks.json")      # ... and its record of every block
    investigate.configure(site)
    owners.ASN_DB = site.path("geoip", "dbip-asn-lite.mmdb")
    _cache.clear() if "_cache" in globals() else None


BLOCK_HOURS = (1, 24, 168, 0)  # 0 = until you unblock it


def blocking_on():
    return SITE.on("unifi") and SITE.on("respond")


def features():
    """Which optional parts are on, for the page (it hides what isn't)."""
    return {"tailscale": SITE.on("tailscale"), "unifi": SITE.on("unifi"), "notify": SITE.on("notify"),
            "claude": SITE.on("claude"), "ollama": SITE.on("ollama"),
            "explain": SITE.on("claude") or SITE.on("ollama"), "decoy": SITE.on("decoy"),
            "home_assistant": SITE.on("home_assistant"), "demo": DEMO, "sensor": SITE.name,
            "blocking": blocking_on(),
            "home_country": (SITE.get("home_country") or "").upper(), "version": ids_site.VERSION,
            "docs": ids_site.DOCS, "homepage": ids_site.HOMEPAGE, "repo": ids_site.REPO,
            "latest": LATEST.get("tag") if LATEST.get("newer") else None, "latest_url": LATEST.get("url")}


LATEST = {}  # the newest release on GitHub, asked once a day when site.json update_check is on


def check_for_update():
    """Once a day: the newest release's number (GitHub's API; nothing about this network is sent). A newer one shows
    a note in the console; installing it is always `sudo ids-pi update`."""
    import urllib.request
    while True:
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{ids_site.REPO}/releases/latest",
                                         headers={"Accept": "application/vnd.github+json",
                                                  "User-Agent": f"IDS-Pi/{ids_site.VERSION}"})
            with urllib.request.urlopen(req, timeout=20) as r:
                d = json.loads(r.read())
            tag = (d.get("tag_name") or "").lstrip("v")
            num = lambda v: tuple(int(x) for x in re.findall(r"\d+", v.split("-")[0])[:3])
            LATEST.update(tag=tag, url=d.get("html_url"), newer=bool(tag) and num(tag) > num(ids_site.VERSION),
                          checked=time.time())
        except Exception:
            pass  # offline, or no release yet: try again tomorrow
        time.sleep(86400)


# ------------------------------------------------------------------ helpers

def net_of(ip):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    for name, net in NETS.items():
        if a in net:
            return name
    return None


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


# Destination domain (suffix) -> (app, kind). First match wins, so specific names go before their parents.
APP_RULES = [
    (("googlevideo.com", "youtube.com", "ytimg.com", "youtubei.googleapis.com", "youtube-nocookie.com"), "YouTube", "video"),
    (("netflix.com", "nflxvideo.net", "nflxso.net", "nflxext.com", "nflximg.net"), "Netflix", "video"),
    (("primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "amazonvideo.com", "media-amazon.com"), "Prime Video", "video"),
    (("disneyplus.com", "dssott.com", "bamgrid.com", "disney-plus.net"), "Disney+", "video"),
    (("hulu.com", "hulustream.com", "huluim.com"), "Hulu", "video"),
    (("max.com", "hbomax.com", "hbo.com"), "Max", "video"),
    (("peacocktv.com",), "Peacock", "video"), (("paramountplus.com", "cbsivideo.com"), "Paramount+", "video"),
    (("twitch.tv", "ttvnw.net", "jtvnw.net"), "Twitch", "video"), (("plex.tv", "plex.direct"), "Plex", "video"),
    (("roku.com",), "Roku", "video"), (("tiktokcdn.com", "tiktokv.com", "tiktok.com", "byteoversea.com", "ibytedtos.com"), "TikTok", "social"),
    (("spotify.com", "scdn.co", "spotifycdn.com", "spotify.net"), "Spotify", "music"),
    (("pandora.com",), "Pandora", "music"), (("music.apple.com", "itunes.apple.com"), "Apple Music", "music"),
    (("steampowered.com", "steamcontent.com", "steamstatic.com", "steamserver.net", "valvesoftware.com", "steamcommunity.com"), "Steam", "games"),
    (("xboxlive.com", "xbox.com", "xboxservices.com", "gamepass.com"), "Xbox", "games"),
    (("playstation.net", "playstation.com", "sonyentertainmentnetwork.com"), "PlayStation", "games"),
    (("epicgames.com", "epicgames.dev", "unrealengine.com"), "Epic Games", "games"),
    (("nintendo.net", "nintendo.com"), "Nintendo", "games"), (("riotgames.com", "riotcdn.net"), "Riot Games", "games"),
    (("discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"), "Discord", "chat"),
    (("whatsapp.net", "whatsapp.com"), "WhatsApp", "chat"),
    (("facebook.com", "fbcdn.net", "facebook.net", "instagram.com", "cdninstagram.com", "messenger.com"), "Meta (Facebook/Instagram)", "social"),
    (("snapchat.com", "sc-cdn.net", "snap-dev.net"), "Snapchat", "social"), (("reddit.com", "redd.it", "redditmedia.com"), "Reddit", "social"),
    (("twitter.com", "x.com", "twimg.com"), "X (Twitter)", "social"), (("pinterest.com", "pinimg.com"), "Pinterest", "social"),
    (("zoom.us", "zoom.com"), "Zoom", "calls"), (("teams.microsoft.com", "teams.live.com", "skype.com"), "Teams/Skype", "calls"),
    (("slack.com", "slack-edge.com"), "Slack", "work"),
    (("windowsupdate.com", "delivery.mp.microsoft.com", "update.microsoft.com", "dl.delivery.mp.microsoft.com"), "Windows Update", "updates"),
    (("events.data.microsoft.com", "telemetry.microsoft.com", "vortex.data.microsoft.com"), "Windows telemetry", "updates"),
    (("office.com", "office.net", "office365.com", "sharepoint.com", "onedrive.com", "live.com", "outlook.com", "microsoftonline.com"), "Microsoft 365", "work"),
    (("microsoft.com", "windows.com", "msn.com", "bing.com", "azure.com", "azureedge.net", "msedge.net", "msftconnecttest.com"), "Microsoft", "platform"),
    (("icloud.com", "icloud-content.com", "apple-cloudkit.com"), "iCloud", "cloud"),
    (("apple.com", "mzstatic.com", "apple-dns.net", "cdn-apple.com", "aaplimg.com"), "Apple", "platform"),
    (("photos.google.com", "photos.googleapis.com", "lh3.googleusercontent.com"), "Google Photos", "cloud"),
    (("drive.google.com", "docs.google.com"), "Google Drive", "cloud"),
    (("google.com", "googleapis.com", "gstatic.com", "1e100.net", "googleusercontent.com", "gvt1.com", "gvt2.com",
      "gvt3.com", "android.com", "googlesyndication.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com",
      "app-measurement.com", "firebaseio.com", "crashlytics.com", "pki.goog", "dns.google"), "Google", "platform"),
    (("amazonalexa.com", "alexa.com", "amazon-dss.com"), "Alexa", "smart home"),
    (("amazon.com", "a2z.com", "amazon-adsystem.com", "ssl-images-amazon.com"), "Amazon", "platform"),
    (("amazonaws.com",), "Amazon Web Services", "cloud"), (("cloudfront.net",), "CloudFront (CDN)", "cdn"),
    (("akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "edgekey.net", "edgesuite.net", "akadns.net"), "Akamai (CDN)", "cdn"),
    (("fastly.net", "fastly-edge.com", "fastlylb.net"), "Fastly (CDN)", "cdn"),
    (("cloudflare.com", "cloudflare-dns.com", "cloudflareinsights.com", "cloudflare.net"), "Cloudflare", "cdn"),
    (("immedia-semi.com", "blinkforhome.com"), "Blink cameras", "smart home"), (("ring.com",), "Ring", "smart home"),
    (("tplinkcloud.com", "tplinknbu.com", "kasasmart.com", "tplinkra.com", "tplinkcloud.com.cn"), "TP-Link / Kasa", "smart home"),
    (("meethue.com",), "Philips Hue", "smart home"), (("govee.com",), "Govee", "smart home"),
    (("yosmart.com",), "YoLink", "smart home"), (("vesync.com",), "Levoit / VeSync", "smart home"),
    (("ecoflow.com",), "EcoFlow", "smart home"), (("tempestwx.com", "weatherflow.com"), "Tempest weather", "smart home"),
    (("nest.com", "nestlabs.com"), "Google Nest", "smart home"), (("tuya.com", "tuyaus.com"), "Tuya", "smart home"),
    (("samsung.com", "samsungcloud.com", "samsungcloudsolution.com", "samsungqbe.com", "samsungosp.com", "samsungelectronics.com"), "Samsung", "devices"),
    (("lgtvsdp.com", "lgappstv.com", "lge.com"), "LG", "devices"), (("sonos.com",), "Sonos", "devices"),
    (("bambulab.com",), "Bambu Lab", "devices"), (("shelly.cloud",), "Shelly", "smart home"),
    (("nabucasa.com", "home-assistant.io"), "Home Assistant", "smart home"),
    (("ui.com", "ubnt.com", "ubiquiti.com"), "UniFi", "network"), (("tailscale.com", "tailscale.io"), "Tailscale", "network"),
    (("anthropic.com", "claude.ai", "claudeusercontent.com"), "Claude", "work"), (("openai.com", "chatgpt.com"), "ChatGPT", "work"),
    (("github.com", "githubusercontent.com", "githubassets.com"), "GitHub", "work"),
    (("speedtest.net", "ookla.com"), "Speedtest", "network"), (("ntp.org",), "Time (NTP)", "network"),
    (("digicert.com", "letsencrypt.org", "lencr.org", "globalsign.com", "sectigo.com", "usertrust.com"), "Certificate checks", "network"),
]


TWO_PART = {"co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"}  # as ids-analyze


def clean_host(h):
    """An HTTP Host as a name: lower case, without its port or a trailing dot (as ids-analyze's); None if empty."""
    h = (h or "").strip().lower()
    if h.startswith("["):
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:
        h = h.split(":")[0]
    return h.rstrip(".") or None


def reg_domain(host):
    """'a.b.example.co.uk' -> 'example.co.uk'; None for an address or nothing (as ids-analyze's)."""
    host = (host or "").strip(".").lower()
    if not host or re.fullmatch(r"[0-9.]+|[0-9a-f:]+", host):
        return None
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in TWO_PART:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def app_of(dest):
    """(app, kind) for a destination name or IP; ("Other", None) when unknown."""
    d = (dest or "").lower().rstrip(".")
    for suffixes, app, kind in APP_RULES:
        for s in suffixes:
            if d == s or d.endswith("." + s):
                return app, kind
    return "Other", None


def load_conf():
    try:
        return json.load(open(CONF))
    except (OSError, ValueError):
        return {}


def save_conf(conf):
    tmp = CONF + ".tmp"
    with open(tmp, "w") as f:
        json.dump(conf, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONF)


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return salt.hex() + "$" + h.hex()


def check_pw(pw, stored):
    try:
        salt, h = stored.split("$")
        return hmac.compare_digest(hash_pw(pw, bytes.fromhex(salt)).split("$")[1], h)
    except (ValueError, AttributeError):
        return False


class Names:
    """Device names exported from UniFi (MAC -> name), reloaded when the file changes."""

    def __init__(self):
        self.mtime = 0
        self.by_mac, self.by_ip = {}, {}

    def refresh(self):
        try:
            m = os.path.getmtime(NAMES)
        except OSError:
            return
        if m == self.mtime:
            return
        self.mtime = m
        try:
            data = json.load(open(NAMES))
        except (OSError, ValueError):
            return
        self.by_mac = {k.lower(): v for k, v in data.items()}
        self.by_ip = {}
        # a client UniFi sees connected now first ("network" is from stat/sta), then the last address it remembers
        # for the others: an old client's last_ip can be someone else's today
        for online in (True, False):
            for mac, e in self.by_mac.items():
                if e.get("ip") and ("network" in e) == online:
                    self.by_ip.setdefault(e["ip"], mac)

    def name(self, mac=None, ip=None):
        """A device's name from UniFi: by its MAC; by its address only when no MAC is known (a device
        UniFi doesn't know must not wear the name of whoever UniFi lists at its address)."""
        self.refresh()
        e = self.by_mac.get((mac or "").lower())
        if not e and ip and not MAC_RE.match((mac or "").lower()):
            e = self.by_mac.get(self.by_ip.get(ip, ""))
        if e:
            return e.get("name") or e.get("hostname") or ""
        return ""


NAMES_DB = Names()


def db_connect(path=None, ro=False, any_thread=False):
    path = path or DB_PATH
    if ro:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
    else:
        c = sqlite3.connect(path, timeout=30, check_same_thread=not any_thread)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
    c.row_factory = sqlite3.Row
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS tails(path TEXT PRIMARY KEY, ino INTEGER, off INTEGER);
CREATE TABLE IF NOT EXISTS ingested(path TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS device_notes(mac TEXT PRIMARY KEY, note TEXT, updated REAL, user TEXT);
CREATE TABLE IF NOT EXISTS conn(uid TEXT PRIMARY KEY, ts REAL, orig_h TEXT, orig_p INTEGER, resp_h TEXT, resp_p INTEGER,
  proto TEXT, service TEXT, duration REAL, orig_bytes INTEGER, resp_bytes INTEGER, state TEXT, history TEXT,
  orig_pkts INTEGER, resp_pkts INTEGER, community_id TEXT, orig_mac TEXT, resp_mac TEXT, vlan INTEGER,
  local_orig INTEGER, local_resp INTEGER, host TEXT, cc TEXT);
CREATE INDEX IF NOT EXISTS conn_ts ON conn(ts);
CREATE INDEX IF NOT EXISTS conn_orig ON conn(orig_h, ts);
CREATE INDEX IF NOT EXISTS conn_resp ON conn(resp_h, ts);
CREATE INDEX IF NOT EXISTS conn_mac ON conn(orig_mac, ts);
CREATE INDEX IF NOT EXISTS conn_cid ON conn(community_id);
CREATE INDEX IF NOT EXISTS conn_host ON conn(host);
CREATE TABLE IF NOT EXISTS dns(ts REAL, uid TEXT, orig_h TEXT, resp_h TEXT, query TEXT, qtype TEXT, rcode TEXT,
  answers TEXT, UNIQUE(uid, ts, query, qtype));
CREATE INDEX IF NOT EXISTS dns_ts ON dns(ts);
CREATE INDEX IF NOT EXISTS dns_orig ON dns(orig_h, ts);
CREATE INDEX IF NOT EXISTS dns_query ON dns(query);
CREATE TABLE IF NOT EXISTS uid_host(uid TEXT PRIMARY KEY, ts REAL, host TEXT, ja4 TEXT, tls_version TEXT,
  validation TEXT, uri TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS alerts(ts REAL, flow_id INTEGER, sig_id INTEGER, signature TEXT, category TEXT,
  severity INTEGER, src_ip TEXT, src_port INTEGER, dest_ip TEXT, dest_port INTEGER, proto TEXT, app_proto TEXT,
  community_id TEXT, host TEXT, vlan INTEGER, sig_sev TEXT, rank INTEGER, UNIQUE(ts, flow_id, sig_id));
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS alerts_sig ON alerts(sig_id, ts);
CREATE TABLE IF NOT EXISTS notices(ts REAL, note TEXT, msg TEXT, src TEXT, dst TEXT, port INTEGER, uid TEXT,
  UNIQUE(ts, note, src, dst));
CREATE TABLE IF NOT EXISTS intel(ts REAL, uid TEXT, orig_h TEXT, resp_h TEXT, indicator TEXT, itype TEXT,
  seen_where TEXT, sources TEXT, UNIQUE(ts, uid, indicator));
CREATE TABLE IF NOT EXISTS dhcp(ts REAL, mac TEXT, ip TEXT, host_name TEXT, UNIQUE(ts, mac));
CREATE TABLE IF NOT EXISTS conn_long(uid TEXT PRIMARY KEY, ts REAL, orig_h TEXT, orig_p INTEGER, resp_h TEXT,
  resp_p INTEGER, proto TEXT, service TEXT, duration REAL, orig_bytes INTEGER, resp_bytes INTEGER, orig_mac TEXT,
  local_orig INTEGER, local_resp INTEGER, host TEXT, cc TEXT, seen REAL);
CREATE TABLE IF NOT EXISTS software(host TEXT, stype TEXT, name TEXT, version TEXT, unparsed TEXT, ts REAL,
  UNIQUE(host, name, version));
CREATE TABLE IF NOT EXISTS roll_dev(hour INTEGER, mac TEXT, ip TEXT, up INTEGER, down INTEGER, local INTEGER,
  n INTEGER, first REAL, last REAL, PRIMARY KEY(hour, mac));
CREATE TABLE IF NOT EXISTS roll_dest(hour INTEGER, mac TEXT, dest TEXT, cc TEXT, up INTEGER, down INTEGER, n INTEGER,
  PRIMARY KEY(hour, mac, dest));
CREATE INDEX IF NOT EXISTS roll_dest_dest ON roll_dest(dest, hour);
CREATE TABLE IF NOT EXISTS rates(ts INTEGER PRIMARY KEY, bps REAL, pps REAL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, expires REAL);
CREATE TABLE IF NOT EXISTS acks(key TEXT PRIMARY KEY, ts REAL, note TEXT, until REAL);
CREATE TABLE IF NOT EXISTS muted(sig_id INTEGER PRIMARY KEY, ts REAL, signature TEXT);
CREATE TABLE IF NOT EXISTS explanations(key TEXT PRIMARY KEY, ts REAL, status TEXT, engine TEXT, model TEXT, text TEXT,
  sources TEXT, usage TEXT, cost REAL, error TEXT, progress TEXT, facts TEXT, user TEXT);
CREATE TABLE IF NOT EXISTS normal_rules(id INTEGER PRIMARY KEY, pattern TEXT UNIQUE, created REAL, user TEXT, label TEXT,
  hits INTEGER DEFAULT 0, last_hit REAL);
CREATE TABLE IF NOT EXISTS evidence_pins(id TEXT PRIMARY KEY, ts REAL, user TEXT);
CREATE TABLE IF NOT EXISTS monitor_use(name TEXT PRIMARY KEY, ts REAL, ip TEXT);
"""


# ------------------------------------------------------------------ ingest

class Tail:
    """Follow a log file across rotation (rename) and truncation (copytruncate)."""

    def __init__(self, c, path):
        self.c, self.path = c, path
        self.f, self.ino, self.buf = None, None, b""
        row = c.execute("SELECT ino, off FROM tails WHERE path=?", (path,)).fetchone()
        self.saved = (row["ino"], row["off"]) if row else (None, 0)

    def _open(self):
        try:
            st = os.stat(self.path)
            self.f = open(self.path, "rb")
        except OSError:
            self.f = None
            return
        self.ino = st.st_ino
        if self.saved[0] == st.st_ino and self.saved[1] <= st.st_size:
            self.f.seek(self.saved[1])
        self.buf = b""

    def _read(self):
        out = []
        while True:
            chunk = self.f.read(1 << 20)
            if not chunk:
                break
            self.buf += chunk
            if b"\n" in self.buf:
                lines, self.buf = self.buf.rsplit(b"\n", 1)
                out.extend(lines.split(b"\n"))
        return out

    def poll(self):
        if self.f is None:
            self._open()
            if self.f is None:
                return []
        lines = self._read()
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        if st is None or st.st_ino != self.ino:
            lines += self._read()
            if self.buf.strip():
                lines.append(self.buf)
            self.f.close()
            self.f, self.saved = None, (None, 0)
        elif st.st_size < self.f.tell():
            self.f.seek(0)
            self.buf = b""
        else:
            self.saved = (self.ino, self.f.tell() - len(self.buf))
        self.c.execute("INSERT OR REPLACE INTO tails VALUES(?,?,?)", (self.path, self.saved[0], self.saved[1]))
        return lines


def eve_ts(s):
    try:
        return dt.datetime.strptime(s[:26] + s[-5:], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except (ValueError, TypeError):
        try:
            return dt.datetime.fromisoformat(s).timestamp()
        except (ValueError, TypeError):
            return time.time()


def alert_rank(sig_sev, severity, signature):
    """1 high, 2 medium, 3 low, 4 info. ET rules carry their own rating, far better than Suricata's
    classtype priority (which calls every 'policy violation' severity 1). Rules without one (abuse.ch,
    Stamus) keep Suricata's severity: their severity 1 means malware or C2."""
    by_meta = {"Critical": 1, "Major": 2, "Minor": 3, "Informational": 4, "Audit": 4}
    if sig_sev in by_meta:
        return by_meta[sig_sev]
    if (signature or "").startswith(("SURICATA ", "ET INFO", "ET POLICY", "ET USER_AGENTS", "ET GAMES")):
        return 4
    return {1: 1, 2: 3}.get(severity, 4)


class Ingest:
    KINDS = ["dns", "ssl", "http", "dhcp", "notice", "intel", "software", "conn", "conn_long"]  # names known before conn

    def __init__(self):
        os.makedirs(DATA, exist_ok=True)
        self.c = db_connect(any_thread=True)  # made here, used only by the ingest thread from now on
        self.c.executescript(SCHEMA)
        cols = {r[1] for r in self.c.execute("PRAGMA table_info(alerts)")}
        if "rank" not in cols:  # v1 had no rank: re-read eve.json so every alert gets one
            self.c.execute("ALTER TABLE alerts ADD COLUMN sig_sev TEXT")
            self.c.execute("ALTER TABLE alerts ADD COLUMN rank INTEGER")
            self.c.execute("DELETE FROM alerts")
            self.c.execute("DELETE FROM tails WHERE path=?", (EVE,))
            self.c.commit()
        if "payload" not in cols:  # v3: what the packet said and the URL, for "why did this fire?"
            self.c.execute("ALTER TABLE alerts ADD COLUMN payload TEXT")
            self.c.execute("ALTER TABLE alerts ADD COLUMN http_url TEXT")
            self.c.commit()
        if "until" not in {r[1] for r in self.c.execute("PRAGMA table_info(acks)")}:  # v4: snoozes
            self.c.execute("ALTER TABLE acks ADD COLUMN until REAL")
            self.c.commit()
        self.dirty = None  # earliest connection start ingested since the last rollup
        self.c.execute("CREATE INDEX IF NOT EXISTS alerts_rank ON alerts(rank, ts)")
        self.dns_cache = {}     # (client, answer ip) -> (name, ts, {registered domain: ts})
        self.geo = None
        try:
            import maxminddb
            self.geo = maxminddb.open_database(GEO_DB)
        except Exception:
            pass
        self.suricata = {}
        self.rates = collections.deque(maxlen=720)  # 1 h of 5 s samples
        self.tails = {k: Tail(self.c, os.path.join(ZEEK_CUR, k + ".log")) for k in self.KINDS}
        self.eve = Tail(self.c, EVE)
        self.last_purge = 0
        self.lock = threading.Lock()

    # ---- record handlers
    def country(self, ip):
        if not self.geo or not is_public(ip):
            return None
        try:
            return ((self.geo.get(ip) or {}).get("country") or {}).get("iso_code")
        except Exception:
            return None

    def h_dns(self, r):
        q = (r.get("query") or "").lower()
        o = r.get("id.orig_h")
        answers = r.get("answers") or []
        rd = reg_domain(q)
        for a in answers:
            if a and re.fullmatch(r"[0-9.]+|[0-9a-f:]+", a):
                old = self.dns_cache.get((o, a))
                doms = {d: t for d, t in (old[2] if old else {}).items() if r["ts"] - t < 3600}
                if rd:
                    doms[rd] = r["ts"]
                self.dns_cache[(o, a)] = (q, r["ts"], doms)
        if len(self.dns_cache) > 200000:  # a day of a busy house is ~60k; drop the oldest half
            keep = sorted(self.dns_cache.items(), key=lambda kv: kv[1][1])[len(self.dns_cache) // 2:]
            self.dns_cache = dict(keep)
        self.c.execute("INSERT OR IGNORE INTO dns VALUES(?,?,?,?,?,?,?,?)",
                       (r["ts"], r.get("uid"), o, r.get("id.resp_h"), q, r.get("qtype_name"), r.get("rcode_name"),
                        " ".join(answers)[:500]))

    def h_ssl(self, r):
        self.c.execute("INSERT INTO uid_host(uid, ts, host, ja4, tls_version, validation) VALUES(?,?,?,?,?,?) "
                       "ON CONFLICT(uid) DO UPDATE SET host=COALESCE(excluded.host, host), ja4=excluded.ja4, "
                       "tls_version=excluded.tls_version, validation=excluded.validation",
                       (r["uid"], r["ts"], (r.get("server_name") or None), r.get("ja4"), r.get("version"),
                        r.get("validation_status")))

    def h_http(self, r):
        self.c.execute("INSERT INTO uid_host(uid, ts, host, uri, user_agent) VALUES(?,?,?,?,?) "
                       "ON CONFLICT(uid) DO UPDATE SET host=COALESCE(host, excluded.host), uri=excluded.uri, "
                       "user_agent=excluded.user_agent",
                       (r["uid"], r["ts"], clean_host(r.get("host")), (r.get("uri") or "")[:300],
                        (r.get("user_agent") or "")[:200]))

    def h_dhcp(self, r):
        if r.get("mac"):
            self.c.execute("INSERT OR IGNORE INTO dhcp VALUES(?,?,?,?)",
                           (r["ts"], r["mac"].lower(), r.get("assigned_addr") or r.get("client_addr"),
                            r.get("host_name") or r.get("client_fqdn")))

    def h_notice(self, r):
        self.c.execute("INSERT OR IGNORE INTO notices VALUES(?,?,?,?,?,?,?)",
                       (r["ts"], r.get("note"), r.get("msg"), r.get("src") or r.get("id.orig_h"),
                        r.get("dst") or r.get("id.resp_h"), r.get("p") or r.get("id.resp_p"), r.get("uid")))

    def h_intel(self, r):
        self.c.execute("INSERT OR IGNORE INTO intel VALUES(?,?,?,?,?,?,?,?)",
                       (r["ts"], r.get("uid"), r.get("id.orig_h"), r.get("id.resp_h"), r.get("seen.indicator"),
                        r.get("seen.indicator_type"), r.get("seen.where"), ",".join(r.get("sources") or [])))

    def host_for(self, r):
        """A connection's name: its own TLS/HTTP name, else what this same device looked up for the address within
        the hour, when that was one site (never another device's lookup, which named connections after
        whatever else the house reached at a shared address; never a pick between two sites looked up there)."""
        o, resp = r["id.orig_h"], r["id.resp_h"]
        row = self.c.execute("SELECT host FROM uid_host WHERE uid=?", (r["uid"],)).fetchone()
        host = row["host"] if row and row["host"] else None
        if not host:
            hit = self.dns_cache.get((o, resp))
            if hit and r["ts"] - hit[1] < 3600 and len(hit[2]) <= 1:
                host = hit[0]
        return host

    def mark(self, ts):
        if ts and (self.dirty is None or ts < self.dirty):
            self.dirty = ts

    def h_conn_long(self, r):
        """An in-progress connection's bytes so far (Zeek logs it at 10 min, 30 min, then hourly)."""
        o, resp = r["id.orig_h"], r["id.resp_h"]
        self.c.execute("INSERT OR REPLACE INTO conn_long VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            r["uid"], r["ts"], o, r.get("id.orig_p"), resp, r.get("id.resp_p"), r.get("proto"), r.get("service"),
            r.get("duration"), r.get("orig_bytes"), r.get("resp_bytes"), (r.get("orig_l2_addr") or "").lower() or None,
            int(bool(r.get("local_orig"))), int(bool(r.get("local_resp"))), self.host_for(r),
            self.country(resp) or self.country(o), time.time()))
        self.mark(r["ts"])

    def h_software(self, r):
        ver = ".".join(str(r[k]) for k in ("version.major", "version.minor", "version.minor2") if r.get(k) is not None)
        self.c.execute("INSERT OR REPLACE INTO software VALUES(?,?,?,?,?,?)",
                       (r.get("host"), r.get("software_type"), r.get("name"), ver, (r.get("unparsed_version") or "")[:200],
                        r["ts"]))

    def h_conn(self, r):
        o, resp = r["id.orig_h"], r["id.resp_h"]
        host = self.host_for(r)
        self.mark(r["ts"])
        self.c.execute("INSERT OR IGNORE INTO conn VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            r["uid"], r["ts"], o, r.get("id.orig_p"), resp, r.get("id.resp_p"), r.get("proto"), r.get("service"),
            r.get("duration"), r.get("orig_bytes"), r.get("resp_bytes"), r.get("conn_state"), r.get("history"),
            r.get("orig_pkts"), r.get("resp_pkts"), r.get("community_id"), (r.get("orig_l2_addr") or "").lower() or None,
            (r.get("resp_l2_addr") or "").lower() or None, r.get("vlan"), int(bool(r.get("local_orig"))),
            int(bool(r.get("local_resp"))), host, self.country(resp) or self.country(o)))

    def h_eve(self, e):
        et = e.get("event_type")
        if et == "alert":
            a = e.get("alert") or {}
            host = ((e.get("tls") or {}).get("sni") or (e.get("http") or {}).get("hostname")
                    or ((e.get("dns") or {}).get("rrname") if isinstance(e.get("dns"), dict) else None))
            vlan = (e.get("vlan") or [None])[0]
            sig_sev = ((a.get("metadata") or {}).get("signature_severity") or [None])[0]
            http = e.get("http") or {}
            url = ((http.get("hostname") or "") + (http.get("url") or ""))[:500] or None
            self.c.execute("INSERT OR IGNORE INTO alerts VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
                eve_ts(e.get("timestamp")), e.get("flow_id"), a.get("signature_id"), a.get("signature"),
                a.get("category"), a.get("severity"), e.get("src_ip"), e.get("src_port"), e.get("dest_ip"),
                e.get("dest_port"), e.get("proto"), e.get("app_proto"), e.get("community_id"), host, vlan,
                sig_sev, alert_rank(sig_sev, a.get("severity"), a.get("signature")),
                (e.get("payload_printable") or "")[:1500] or None, url))
        elif et == "stats":
            s = e.get("stats") or {}
            cap = s.get("capture") or {}
            dec = s.get("decoder") or {}
            self.suricata = {"ts": eve_ts(e.get("timestamp")), "uptime": s.get("uptime"),
                             "kernel_packets": cap.get("kernel_packets"), "kernel_drops": cap.get("kernel_drops", 0),
                             "bytes": dec.get("bytes"), "pkts": dec.get("pkts"),
                             "rules": ((s.get("detect") or {}).get("engines") or [{}])[0].get("rules_loaded")}
            self.c.execute("INSERT OR REPLACE INTO meta VALUES('suricata', ?)", (json.dumps(self.suricata),))

    # ---- loops
    def ingest_lines(self, kind, lines):
        h = getattr(self, "h_" + kind)
        n = 0
        for line in lines:
            if not line.startswith(b"{"):
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            try:
                h(r)
                n += 1
            except (KeyError, sqlite3.Error):
                pass
        return n

    def backfill(self):
        """Archived Zeek hours from the last RETAIN_DAYS that were never read (first start, downtime)."""
        cutoff = time.time() - RETAIN_DAYS * 86400
        files = []
        for d in sorted(glob.glob(os.path.join(ZEEK_LOGS, "20??-??-??"))):
            try:
                if dt.datetime.strptime(os.path.basename(d), "%Y-%m-%d").timestamp() < cutoff - 86400:
                    continue
            except ValueError:
                continue
            for p in sorted(os.listdir(d)):
                parts = p.split(".")
                kind = parts[0]
                if kind in self.KINDS and p.endswith(".log.gz") and "-" in parts[1]:
                    # one rotation = same folder + same end time; within it DNS/TLS before conn so names attach
                    files.append(((os.path.basename(d), parts[1].split("-")[1], self.KINDS.index(kind)),
                                  os.path.join(d, p), kind))
        done = {r[0] for r in self.c.execute("SELECT path FROM ingested")}
        for _, path, kind in sorted(files):
            if path in done:
                continue
            try:
                with gzip.open(path, "rb") as f:
                    self.ingest_lines(kind, f.read().split(b"\n"))
            except (OSError, EOFError):
                pass
            self.c.execute("INSERT OR IGNORE INTO ingested VALUES(?)", (path,))
            self.c.commit()

    def mark_archived(self):
        for p in glob.glob(os.path.join(ZEEK_LOGS, "20??-??-??", "*.log.gz")):
            self.c.execute("INSERT OR IGNORE INTO ingested VALUES(?)", (p,))

    def rollup(self, since):
        """Hourly totals per device and per (device, destination), for every hour from `since` on.

        A connection counts in the hour it started (Zeek's ts); one still running counts with its bytes so far
        (conn_long) until its final conn record replaces it. Routed second copies (the router's MAC) are left out.
        """
        start = int(since // 3600 * 3600)
        rows = self.c.execute("SELECT orig_mac FROM conn WHERE ts > ? AND local_orig=1 AND orig_mac IS NOT NULL "
                              "GROUP BY orig_mac HAVING COUNT(DISTINCT orig_h) > 4", (time.time() - 3 * 3600,)).fetchall()
        gw = ",".join("?" * len(GATEWAY_IPS))  # the router's own MAC, even when it routed for only a few devices
        rows += self.c.execute(f"SELECT DISTINCT orig_mac FROM conn WHERE ts > ? AND orig_h IN ({gw}) AND orig_mac IS NOT NULL",
                               (time.time() - 3 * 3600, *GATEWAY_IPS)).fetchall()
        routers = sorted({r[0] for r in rows}) or ["--"]
        ph = ",".join("?" * len(routers))
        src = f"""(SELECT ts, duration, orig_h, orig_mac, local_orig, local_resp, orig_bytes, resp_bytes, host, resp_h, cc
                    FROM conn WHERE ts >= :s
                   UNION ALL
                   SELECT ts, duration, orig_h, orig_mac, local_orig, local_resp, orig_bytes, resp_bytes, host, resp_h, cc
                    FROM conn_long l WHERE ts >= :s AND NOT EXISTS (SELECT 1 FROM conn c WHERE c.uid = l.uid))"""
        args = {"s": start, **{f"r{i}": m for i, m in enumerate(routers)}}
        rph = ",".join(f":r{i}" for i in range(len(routers)))
        self.c.execute("DELETE FROM roll_dev WHERE hour >= ?", (start,))
        self.c.execute("DELETE FROM roll_dest WHERE hour >= ?", (start,))
        # the device's address for the hour: a real IPv4 first (not 0.0.0.0 from a DHCP request, not 169.254.x)
        self.c.execute(f"""INSERT INTO roll_dev SELECT CAST(ts/3600 AS INT)*3600, orig_mac,
            COALESCE(MIN(CASE WHEN orig_h != '0.0.0.0' AND orig_h NOT LIKE '169.254.%' AND orig_h NOT LIKE '%:%'
                         THEN orig_h END), MIN(orig_h)),
            SUM(CASE WHEN local_resp=0 THEN COALESCE(orig_bytes,0) ELSE 0 END),
            SUM(CASE WHEN local_resp=0 THEN COALESCE(resp_bytes,0) ELSE 0 END),
            SUM(CASE WHEN local_resp=1 THEN COALESCE(orig_bytes,0)+COALESCE(resp_bytes,0) ELSE 0 END),
            COUNT(*), MIN(ts), MAX(ts + COALESCE(duration, 0))
            FROM {src} WHERE local_orig=1 AND orig_mac IS NOT NULL AND orig_mac NOT IN ({rph})
            GROUP BY 1, 2""", args)
        self.c.execute(f"""INSERT INTO roll_dest SELECT CAST(ts/3600 AS INT)*3600, orig_mac, COALESCE(host, resp_h), MAX(cc),
            SUM(COALESCE(orig_bytes,0)), SUM(COALESCE(resp_bytes,0)), COUNT(*)
            FROM {src} WHERE local_orig=1 AND local_resp=0 AND orig_mac IS NOT NULL GROUP BY 1, 2, 3""", args)
        self.c.commit()

    def purge(self):
        cut = time.time() - RETAIN_DAYS * 86400
        for t in ("conn", "dns", "uid_host", "alerts", "notices", "intel", "dhcp", "conn_long", "software"):
            self.c.execute(f"DELETE FROM {t} WHERE ts < ?", (cut,))
        for t in ("roll_dev", "roll_dest"):
            self.c.execute(f"DELETE FROM {t} WHERE hour < ?", (cut,))
        self.c.execute("DELETE FROM rates WHERE ts < ?", (time.time() - 7 * 86400,))
        self.c.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
        cutoff_age = time.time() - 3 * 3600
        self.dns_cache = {k: v for k, v in self.dns_cache.items() if v[1] > cutoff_age}
        self.c.commit()

    def run(self):
        try:
            self.backfill()
        except Exception as e:
            print("backfill:", e, file=sys.stderr)
        ver = self.c.execute("PRAGMA user_version").fetchone()[0]
        if ver < ROLLUP_VERSION or not self.c.execute("SELECT 1 FROM roll_dev LIMIT 1").fetchone():
            first = self.c.execute("SELECT MIN(ts) FROM conn").fetchone()[0]
            if first:
                self.rollup(first)  # first start, or the totals' rules changed: rebuild them all
            self.c.execute(f"PRAGMA user_version = {ROLLUP_VERSION}")
            self.c.commit()
        self.dirty, last_roll = None, time.time()
        while True:
            if self.dirty is not None and time.time() - last_roll >= 60:
                try:
                    self.rollup(self.dirty)
                except sqlite3.Error as e:
                    print("rollup:", e, file=sys.stderr)
                self.dirty, last_roll = None, time.time()
            try:
                for k in self.KINDS:
                    self.ingest_lines(k, self.tails[k].poll())
                for line in self.eve.poll():
                    if line.startswith(b"{"):
                        try:
                            self.h_eve(json.loads(line))
                        except (ValueError, KeyError, sqlite3.Error):
                            pass
                self.c.commit()
                if time.time() - self.last_purge > 3600:
                    self.mark_archived()
                    self.purge()
                    self.last_purge = time.time()
            except Exception as e:
                print("ingest:", repr(e), file=sys.stderr)
            time.sleep(5)

    def sample_rates(self):
        prev = None
        minute = []
        c = db_connect()
        while True:
            try:
                rb = int(open(f"/sys/class/net/{IFACE}/statistics/rx_bytes").read())
                rp = int(open(f"/sys/class/net/{IFACE}/statistics/rx_packets").read())
                t = time.time()
                if prev:
                    dtm = t - prev[0]
                    bps, pps = (rb - prev[1]) * 8 / dtm, (rp - prev[2]) / dtm
                    if bps >= 0:
                        self.rates.append((t, bps, pps))
                        minute.append((bps, pps))
                prev = (t, rb, rp)
                if len(minute) >= 12:
                    c.execute("INSERT OR REPLACE INTO rates VALUES(?,?,?)",
                              (int(t // 60 * 60), sum(m[0] for m in minute) / len(minute),
                               sum(m[1] for m in minute) / len(minute)))
                    c.commit()
                    minute = []
            except (OSError, ValueError, sqlite3.Error):
                pass
            time.sleep(5)


INGEST = None


# ------------------------------------------------------------------ queries

_cache = {}


def cached(key, ttl, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    v = fn()
    _cache[key] = (time.time(), v)
    return v


_refreshing = set()
_refresh_lock = threading.Lock()


def cached_bg(key, ttl, build, keep=6 * 3600):
    """For slow queries (Insights took seconds for a day of lookups and longer for a week): an answer newer than
    `ttl` is returned as it is; an older one (up to `keep`) is returned at once while one thread builds the next; with
    nothing kept, the caller waits. build() opens its own database connection (the request's is closed by then)."""
    hit = _cache.get(key)
    now = time.time()
    if hit and now - hit[0] < ttl:
        return hit[1]
    if hit and now - hit[0] < keep:
        with _refresh_lock:
            start = key not in _refreshing
            if start:
                _refreshing.add(key)
        if start:
            def work():
                try:
                    _cache[key] = (time.time(), build())
                except Exception as e:  # the old answer stays; the next request tries again
                    print(f"refresh {key}: {type(e).__name__}: {e}", file=sys.stderr)
                finally:
                    _refreshing.discard(key)
            threading.Thread(target=work, daemon=True).start()
        return hit[1]
    v = build()
    _cache[key] = (time.time(), v)
    return v


def router_macs(c):
    def f():
        rows = c.execute("SELECT orig_mac FROM conn WHERE ts > ? AND local_orig=1 AND orig_mac IS NOT NULL "
                         "GROUP BY orig_mac HAVING COUNT(DISTINCT orig_h) > 4", (time.time() - 3 * 3600,)).fetchall()
        return tuple(r[0] for r in rows) or ("--",)
    return cached("routers", 300, f)


def device_label(mac, ip):
    return NAMES_DB.name(mac, ip)


def svc_state(name):
    try:
        out = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        out = "unknown"
    return out


def timers_info():
    """{unit: {"next": epoch, "last": epoch}} from systemctl's JSON (covers calendar and interval timers)."""
    try:
        out = subprocess.run(["systemctl", "list-timers", "--all", "--output=json"], capture_output=True, text=True,
                             timeout=5).stdout
        return {t["unit"]: {"next": (t.get("next") or 0) / 1e6 or None, "last": (t.get("last") or 0) / 1e6 or None}
                for t in json.loads(out or "[]")}
    except (OSError, ValueError, subprocess.TimeoutExpired, KeyError, TypeError):
        return {}


def pcap_files():
    out = []
    for d, pat in ((PCAP_RING, "mirror-*.pcap"), (PCAP_ALERTS, "log.pcap*")):
        for p in glob.glob(os.path.join(d, pat)):
            try:
                st = os.stat(p)
            except OSError:
                continue
            start = None
            m = re.search(r"mirror-(\d{8}-\d{6})\.pcap$", p)
            if m:
                start = time.mktime(time.strptime(m[1], "%Y%m%d-%H%M%S"))
            else:
                m = re.search(r"log\.pcap\.(\d+)", p)
                start = float(m[1]) if m else st.st_mtime
            out.append({"path": p, "kind": "ring" if d == PCAP_RING else "starts", "start": start,
                        "end": st.st_mtime, "size": st.st_size})
    for m in evidence_meta():
        if m.get("pcap"):
            out.append({"path": os.path.join(EVIDENCE_DIR, m["pcap"]), "kind": "evidence", "start": m.get("t0") or 0,
                        "end": m.get("t1") or 0, "size": m.get("bytes") or 0})
    out.sort(key=lambda x: x["start"])
    return out


def evidence_meta():
    """The evidence store's records (ids-evidence's <id>.json files), oldest first."""
    def f():
        out = []
        for j in glob.glob(os.path.join(EVIDENCE_DIR, "*.json")):
            try:
                m = json.load(open(j))
            except (OSError, ValueError):
                continue
            if isinstance(m, dict) and EVIDENCE_ID.match(m.get("id") or ""):
                out.append(m)
        out.sort(key=lambda m: m.get("ts") or 0)
        return out
    return cached("evidence_meta", 30, f)


def verdict_of(text):
    m = re.match(r"\s*\**\s*Verdict\s*\**\s*:?\s*\**\s*([^\n*]+)", text or "", re.I)
    v = m.group(1).strip().lower() if m else ""
    return next((x for x in investigate.VERDICTS if v.startswith(x.lower())), None)


def q_evidence(c, p):
    """The Evidence page: every saved detection, newest first, with the pins and Explain's verdict."""
    items = [dict(m) for m in evidence_meta()][::-1]
    pins = {r[0] for r in c.execute("SELECT id FROM evidence_pins")}
    keys = sorted({m["key"] for m in items if m.get("key")})
    verdicts = {}
    for i in range(0, len(keys), 500):
        part = keys[i:i + 500]
        for k, status, text in c.execute(f"SELECT key, status, text FROM explanations WHERE key IN "
                                         f"({','.join('?' * len(part))})", part):
            if status == "done":
                verdicts[k] = verdict_of(text)
    for m in items:
        m["pinned"] = m["id"] in pins
        m["verdict"] = verdicts.get(m.get("key"))
        m["dev_name"] = NAMES_DB.name(ip=m.get("dev")) or ""
        m["peer_name"] = NAMES_DB.name(ip=m["peer"]) or "" if m.get("peer") else ""  # the page labels public owners
    try:
        state = json.load(open(EVIDENCE_STATE))
    except (OSError, ValueError):
        state = {}
    return {"items": items, "count": len(items), "bytes": sum(m.get("bytes") or 0 for m in items),
            "pinned": sum(1 for m in items if m["pinned"]), "cap": state.get("cap_bytes") or 20e9,
            "keep_days": state.get("keep_days") or 90,
            "job": {"last_run": state.get("last_run"), "waiting": len(state.get("pending") or []),
                    "error": state.get("error"), "note": state.get("prune_note")}}


def health(c):
    if DEMO:
        import demo
        return demo.health(c)

    def f():
        h = {"services": {s: svc_state(s) for s in SERVICES}}
        try:
            h["link"] = {"carrier": open(f"/sys/class/net/{IFACE}/carrier").read().strip() == "1",
                         "speed": int(open(f"/sys/class/net/{IFACE}/speed").read())}
        except (OSError, ValueError):
            h["link"] = {"carrier": False, "speed": 0}
        try:
            h["tx_packets"] = int(open(f"/sys/class/net/{IFACE}/statistics/tx_packets").read())
        except (OSError, ValueError):
            pass
        h["suricata"] = INGEST.suricata if INGEST and INGEST.suricata else {}
        if not h["suricata"]:
            row = c.execute("SELECT v FROM meta WHERE k='suricata'").fetchone()
            h["suricata"] = json.loads(row[0]) if row else {}
        try:  # each Zeek worker logs its own line: combine every worker's latest (all gaps / all acks)
            latest = {}
            for line in open(os.path.join(ZEEK_CUR, "capture_loss.log"), "rb").read().strip().split(b"\n"):
                if b"percent_lost" in line:
                    r = json.loads(line)
                    latest[r.get("peer", "zeek")] = r
            tmax = max(r.get("ts", 0) for r in latest.values())
            live = [r for r in latest.values() if tmax - r.get("ts", 0) < 1100]
            acks, gaps = sum(r.get("acks") or 0 for r in live), sum(r.get("gaps") or 0 for r in live)
            h["zeek_loss"] = 100 * gaps / acks if acks else max(r.get("percent_lost") or 0 for r in live)
            h["zeek_workers"] = len(live)
        except (OSError, ValueError, IndexError):
            h["zeek_loss"] = None
        st = os.statvfs("/")
        h["disk"] = {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize}
        allf = pcap_files()
        files = [p for p in allf if p["kind"] == "ring"]
        starts = [p for p in allf if p["kind"] == "starts"]
        ev = [p for p in allf if p["kind"] == "evidence"]
        h["pcap"] = {"files": len(files), "bytes": sum(p["size"] for p in files),
                     "oldest": files[0]["start"] if files else None, "newest": files[-1]["end"] if files else None,
                     "starts_bytes": sum(p["size"] for p in starts), "starts_oldest": starts[0]["start"] if starts else None,
                     "budget": PCAP_BUDGET, "starts_budget": 80e9,
                     "evidence": len(evidence_meta()), "evidence_bytes": sum(p["size"] for p in ev)}
        try:
            n = sum(1 for _ in open(INTEL_FILE)) - 1
            h["intel"] = {"indicators": n, "updated": os.path.getmtime(INTEL_FILE)}
        except OSError:
            h["intel"] = {}
        try:
            a = db_connect(ANALYZE_DB, ro=True)
            h["analyzer"] = {"last": a.execute("SELECT MAX(ts) FROM processed").fetchone()[0],
                             "since": float(a.execute("SELECT v FROM meta WHERE k='first_run'").fetchone()[0])}
            a.close()
        except (sqlite3.Error, TypeError):
            h["analyzer"] = {}
        try:
            h["load"] = os.getloadavg()
            mem = dict(l.split(":", 1) for l in open("/proc/meminfo"))
            h["mem"] = {"total": int(mem["MemTotal"].split()[0]) * 1024, "avail": int(mem["MemAvailable"].split()[0]) * 1024}
            h["temp"] = int(open("/sys/class/thermal/thermal_zone0/temp").read()) / 1000
        except (OSError, ValueError, KeyError):
            pass
        h["db_oldest"] = c.execute("SELECT MIN(ts) FROM conn").fetchone()[0]
        h["unifi"] = unifi_state()
        try:
            h["backup"] = json.load(open(BACKUP_STATE))
        except (OSError, ValueError):
            h["backup"] = {}
        try:  # an NVMe drive's own health log, read by ids-watchdog every 5 minutes
            h["ssd"] = json.load(open(SITE.path("analyze", "watchdog.json"))).get("ssd") or {}
        except (OSError, ValueError, AttributeError):
            h["ssd"] = {}
        return h
    return cached("health", 10, f)


def q_overview(c, p):
    hours = float(p.get("hours", 24))
    since = time.time() - hours * 3600
    hs = int(since // 3600 * 3600)  # hourly totals: whole hours

    def f():
        o = {"health": health(c), "hours": hours}
        rows = c.execute("""SELECT mac, MIN(ip) ip, SUM(up) up, SUM(down) down, SUM(n) n FROM roll_dev WHERE hour >= ?
            GROUP BY mac ORDER BY SUM(up) + SUM(down) DESC LIMIT 12""", (hs,)).fetchall()
        o["top_devices"] = [{"mac": r["mac"], "ip": r["ip"], "name": device_label(r["mac"], r["ip"]),
                             "net": net_of(r["ip"]), "up": r["up"], "down": r["down"], "n": r["n"]} for r in rows]
        dest_rows = c.execute("""SELECT dest, SUM(up) up, SUM(down) down, SUM(n) n, COUNT(DISTINCT mac) devs, MAX(cc) cc
            FROM roll_dest WHERE hour >= ? GROUP BY dest""", (hs,)).fetchall()
        top = sorted(dest_rows, key=lambda r: -(r["up"] + r["down"]))[:12]
        o["top_dests"] = [{"dest": r["dest"], "b": r["up"] + r["down"], "n": r["n"], "devs": r["devs"], "cc": r["cc"],
                           "app": app_of(r["dest"])[0]} for r in top]
        o["apps"] = apps_from(c.execute("SELECT dest, mac, SUM(up) up, SUM(down) down, SUM(n) n FROM roll_dest "
                                        "WHERE hour >= ? GROUP BY dest, mac", (hs,)).fetchall())[:12]
        tot = c.execute("SELECT SUM(up) up, SUM(down) down, SUM(n) n FROM roll_dest WHERE hour >= ?", (hs,)).fetchone()
        o["internet"] = {"up": tot["up"] or 0, "down": tot["down"] or 0, "n": tot["n"] or 0}
        o["dns_count"] = c.execute("SELECT COUNT(*) FROM dns WHERE ts > ?", (since,)).fetchone()[0]
        o["alert_counts"] = {str(r[0]): r[1] for r in c.execute(
            "SELECT rank, COUNT(*) FROM alerts WHERE ts > ? AND sig_id NOT IN (SELECT sig_id FROM muted) "
            "GROUP BY rank", (since,))}
        o["hourly"] = [dict(r) for r in c.execute("""SELECT hour, SUM(up) up, SUM(down) down, SUM(local) local
            FROM roll_dev WHERE hour >= ? GROUP BY hour ORDER BY hour""", (hs,))]
        o["countries"] = [dict(r) for r in c.execute("""SELECT cc, SUM(up + down) b, SUM(n) n FROM roll_dest
            WHERE hour >= ? AND cc IS NOT NULL GROUP BY cc ORDER BY b DESC LIMIT 15""", (hs,))]
        o["long_running"] = long_running(c)[:8]
        udm = udm_events(since)
        for e in udm[:60]:
            e["verify"] = udm_verify(c, e)
        checked = [e for e in udm[:60] if e.get("verify", {}).get("verdict") not in (None, "before", "unknown")]
        o["udm"] = {"threats": sum(1 for e in udm if e["event"] == "THREAT_BLOCKED"),
                    "firewall": sum(1 for e in udm if e["event"] == "BLOCKED_BY_FIREWALL"), "latest": udm[:8],
                    "checked": len(checked),
                    "confirmed": sum(1 for e in checked if e["verify"]["verdict"] in ("confirmed", "data"))}
        o["model"] = model_summary()
        o["notify"] = notify_state()
        everything = attention(c, since, include_acked=True)
        o["attention"] = [i for i in everything if not i["acked"]]
        o["attention_acked"] = [i for i in everything if i["acked"]][:20]
        return o
    return cached(f"overview{hours}", 20, f)


def apps_from(rows):
    """[{app, kind, b, up, down, n, devs}] from (dest, mac, up, down, n) rows."""
    apps = {}
    for r in rows:
        app, kind = app_of(r["dest"])
        a = apps.setdefault(app, {"app": app, "kind": kind, "b": 0, "up": 0, "down": 0, "n": 0, "macs": set()})
        a["up"] += r["up"] or 0
        a["down"] += r["down"] or 0
        a["b"] += (r["up"] or 0) + (r["down"] or 0)
        a["n"] += r["n"] or 0
        a["macs"].add(r["mac"])
    out = sorted(apps.values(), key=lambda a: (a["app"] == "Other", -a["b"]))  # the unknown rest goes last
    for a in out:
        a["devs"] = len(a.pop("macs"))
    return out


def long_running(c):
    """Connections still open (Zeek's conn_long updates), biggest first."""
    rows = c.execute("""SELECT * FROM conn_long l WHERE l.seen > ? AND NOT EXISTS (SELECT 1 FROM conn c WHERE c.uid = l.uid)
        ORDER BY COALESCE(l.orig_bytes, 0) + COALESCE(l.resp_bytes, 0) DESC LIMIT 60""", (time.time() - 2 * 3600,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["orig_name"] = device_label(r["orig_mac"], r["orig_h"])
        d["resp_name"] = "" if is_public(r["resp_h"]) else NAMES_DB.name(ip=r["resp_h"])
        d["app"] = app_of(r["host"] or r["resp_h"])[0]
        out.append(d)
    return out


def blocked_ips():
    """{home IP: rule name}: devices one of your UniFi rules cuts off from the internet, where ids-analyze saw in the
    capture within 24 h that nothing got answered (a leak removes it at once). Their address-scan notices are
    retrying, not scanning: out of "Needs a look", and ids-notify doesn't send them. Same test as ids-notify's."""
    def f():
        try:
            rules = json.load(open(UNIFI_BLOCKS))
            st = json.load(open(BLOCKED_STATE))
        except (OSError, ValueError):
            return {}
        if time.time() - (rules.get("ts") or 0) > 2 * 3600:
            return {}
        live = {r.get("name") for r in rules.get("rules") or []}
        return {e["ip"]: e["rule"] for e in st.values()
                if e.get("ip") and e.get("rule") in live and time.time() - e.get("ts", 0) < 24 * 3600}
    return cached("blocked_ips", 60, f)


def udm_events(since):
    """The UniFi gateway's own blocks (from ids-unifi-sync), newest first, with names."""
    def f():
        out = []
        try:
            for line in open(UNIFI_EVENTS):
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
        except OSError:
            pass
        return out
    evs = [e for e in cached("udm_events", 60, f) if e.get("ts", 0) > since]
    evs.sort(key=lambda e: -e["ts"])
    for e in evs:
        e["src_label"] = e.get("src_name") or NAMES_DB.name(ip=e.get("src")) or ""
        e["dst_label"] = NAMES_DB.name(ip=e.get("dst")) or ""
    return evs


def unifi_state():
    try:
        return json.load(open(UNIFI_STATE))
    except (OSError, ValueError):
        return {"configured": False}


ROLLUP_VERSION = 2  # raise when the hourly totals' rules change: the store rebuilds them on start
EST_STATES = ("SF", "S1", "S2", "S3", "RSTO", "RSTR")
VERIFY_CACHE = {}


def udm_verify(c, e):
    """What the sensor's own capture saw between the two addresses around a UniFi block: confirms it, or adds to it.

    verdict: confirmed (attempts, nothing came back: the block held) | data (some connections exchanged data: the
    gateway's intrusion prevention acts on what it sees, often the reply, then blocks) | unseen (nothing on the LAN
    side: stopped at the internet edge, which this sensor can't see) | unknown (no addresses in the event).
    Also: ports, the destination's name (TLS/HTTP/DNS), country, Suricata's own alerts on the pair, a packet link."""
    eid = e.get("id")
    hit = VERIFY_CACHE.get(eid)
    if hit and time.time() - e["ts"] > 1800:  # older events don't change any more
        return hit
    src, dst = e.get("src"), e.get("dst")
    if not src or not dst:
        return {"verdict": "unknown", "summary": "The gateway's event names no addresses."}
    oldest = cached("conn_oldest", 600, lambda: c.execute("SELECT MIN(ts) FROM conn").fetchone()[0] or time.time())
    if e["ts"] < oldest + 900:
        return {"verdict": "before", "summary": "This happened before the sensor's capture starts, so there's nothing to check it against."}
    t0, t1 = e["ts"] - 900, e["ts"] + 120  # the gateway logs repeated blocks once in a while: look back 15 minutes
    rows = c.execute("""SELECT ts, orig_h, orig_p, resp_h, resp_p, proto, service, state, orig_bytes, resp_bytes, host,
        cc, duration FROM conn WHERE ts BETWEEN ? AND ? AND ((orig_h = ? AND resp_h = ?) OR (orig_h = ? AND resp_h = ?))
        ORDER BY ts""", (t0, t1, src, dst, dst, src)).fetchall()
    alerts = [dict(r) for r in c.execute("""SELECT sig_id, signature, MIN(rank) rank, COUNT(*) n FROM alerts
        WHERE ts BETWEEN ? AND ? AND ((src_ip = ? AND dest_ip = ?) OR (src_ip = ? AND dest_ip = ?)) GROUP BY sig_id""",
        (t0, t1 + 60, src, dst, dst, src))]
    ext = dst if is_public(dst) else (src if is_public(src) else None)
    name = next((r["host"] for r in rows if r["host"]), None)
    if not name and ext:
        # what the home device itself looked up for that address, when one site (not any device's
        # latest lookup, matched as text, so 1.2.3.4 also found 11.2.3.45)
        home = src if ext == dst else dst
        exact = re.compile(r"(^|\s)" + re.escape(ext) + r"(\s|$)")
        qs = [q for q, ans in c.execute("SELECT query, answers FROM dns WHERE ts BETWEEN ? AND ? AND orig_h = ? "
                                        "AND answers LIKE ? ORDER BY ts DESC LIMIT 50", (t0 - 3600, t1, home, f"%{ext}%"))
              if exact.search(ans or "")]
        if qs and len({reg_domain(q) for q in qs}) == 1:
            name = f"looked up as {qs[0]}"
    n = len(rows)
    flowed = [r for r in rows if r["state"] in EST_STATES and (r["resp_bytes"] or 0) > 0]
    bin_, bout = sum(r["resp_bytes"] or 0 for r in rows), sum(r["orig_bytes"] or 0 for r in rows)
    ports = sorted({f'{r["resp_p"]}/{r["proto"]}' for r in rows})
    if n == 0:
        verdict = "unseen"
        summary = ("Nothing between these two addresses crossed the LAN side in that window: it was stopped at the "
                   "internet edge (this sensor sees the LAN side of the router only)." if e["event"] == "THREAT_BLOCKED"
                   else "The capture has no connection between these two in that window (it may have been a single "
                   "packet the gateway dropped, or traffic that stays on one switch).")
    elif not flowed:
        verdict = "confirmed"
        states = sorted({r["state"] for r in rows if r["state"]})
        summary = (f"The capture confirms it: {n} attempt{'s' if n > 1 else ''} on {', '.join(ports[:4])}, nothing "
                   f"came back ({'/'.join(states)}). The block held.")
    else:
        verdict = "data"
        summary = (f"{len(flowed)} of {n} connection{'s' if n > 1 else ''} exchanged data first "
                   f"({fmt_bytes(bout)} out, {fmt_bytes(bin_)} back) on {', '.join(ports[:4])}: the gateway acted on "
                   f"what it saw in that traffic and blocked after it.")
    if alerts:
        summary += " The sensor's Suricata flagged it too: " + "; ".join(a["signature"] for a in alerts[:3]) + "."
    out = {"verdict": verdict, "summary": summary, "n": n, "ports": ports, "name": name,
           "cc": next((r["cc"] for r in rows if r["cc"]), None), "bytes_in": bin_, "bytes_out": bout,
           "alerts": alerts, "first": rows[0]["ts"] if rows else None, "last": rows[-1]["ts"] if rows else None,
           "pcap": {"ts": t0, "end": t1, "a": src, "b": dst}}
    VERIFY_CACHE[eid] = out
    return out


def fmt_bytes(b):
    b = float(b or 0)
    for u in ("B", "KB", "MB", "GB"):
        if b < 1000:
            return f"{b:.0f} {u}" if u == "B" else f"{b:.1f} {u}"
        b /= 1000
    return f"{b:.1f} TB"


def analyzer_db():
    try:
        return db_connect(ANALYZE_DB, ro=True)
    except sqlite3.Error:
        return None


def model_summary():
    a = analyzer_db()
    if not a:
        return {}
    try:
        b = a.execute("SELECT COUNT(*) n, SUM(hours >= 36) ready, SUM(forest) forest FROM baselines").fetchone()
        fl = a.execute("SELECT COUNT(*) FROM scores WHERE flagged=1 AND endt > ?", (time.time() - 86400,)).fetchone()[0]
        return {"devices": b["n"] or 0, "ready": b["ready"] or 0, "forest": b["forest"] or 0, "flagged_24h": fl,
                "need": 36, "need_forest": 72}
    except sqlite3.Error:
        return {}
    finally:
        a.close()


def notify_state():
    try:
        return json.load(open(NOTIFY_STATE))
    except (OSError, ValueError):
        return {"configured": False}


REALTIME_NOTES = ("DomainIntel::", "Scan::", "SSH::Password_Guessing")
KIND_TITLES = {"anomaly": "Unusual behaviour", "new_device": "New device", "into_lan": "IoT device reached into the LAN",
               "upload": "Big upload", "scan_hosts": "Possible scan", "scan_ports": "Possible port scan",
               "dns_nxdomain": "Suspicious DNS lookups", "dns_tunnel": "Possible DNS tunnelling",
               "inbound": "Connection from the internet", "beacon_ip": "Regular check-ins to a bare IP",
               "decoy": "Something touched the decoy", "retro_intel": "Past contact with a newly listed threat",
               "new_software": "New software on a device", "new_domain": "Newly registered domain",
               "sensor": "Sensor problem", "sensor_ok": "Sensor back to normal", "udm_blocked": "Blocked by UniFi",
               "iot_new_domains": "IoT device reached new domains", "iot_new_country": "IoT device reached a new country",
               "notice": "Zeek notice", "intel": "Threat-intel match",
               "unknown_to_unifi": "Device UniFi doesn't know", "ip_conflict": "One IP address, two devices",
               "blocked_retrying": "Blocked by your UniFi rule, retrying", "unifi_block_leak": "A UniFi block isn't working",
               "remote_tool": "Remote-control program in use", "tunnel": "Tunnel opened from inside",
               "tunnel_site": "Connected to a tunnel address",
               "drop_site": "Bot, paste or file-drop service used",
               "callback": "Callback to an attack-testing service",
               "dns_dga": "Made-up domain names looked up", "arp_sweep": "Something mapping the network",
               "gateway_claim": "A device claiming to be your router", "gateway_changed": "Your router's MAC changed",
               "arp_spoof": "One device took over another's address", "arp_many_ips": "One device answering for many",
               "rogue_dhcp": "Unknown DHCP server", "rogue_ra": "Unknown IPv6 router", "rogue_dhcp6": "Unknown DHCPv6 server",
               "lan_learned": "Learned part of your network",
               "tailscale_leak": "Tailscale traffic leaking out the home network",
               "isp_neighbor": "Traffic to another customer of your internet provider",
               "unifi_wan": "Your router's internet address changed",
               "ip_tunnel": "A device tunnelling through the router",
               "foreign_private": "Reached a private network that isn't yours",
               "stray_address": "A device using an address outside your networks",
               "vuln_device": "A device runs software with a known exploited flaw",
               "dns_bypass": "DNS that goes around the router", "odd_port": "Unusual port"}
# Zeek's own names for what it noticed, in plain words (the console and the phone alert both use these)
NOTE_TITLES = {"DomainIntel::Malicious_Domain": "Lookup of a known-bad domain",
               "Scan::Address_Scan": "Possible scan: one port on many addresses",
               "Scan::Port_Scan": "Possible port scan", "SSH::Password_Guessing": "Password guessing over SSH",
               "SSL::Invalid_Server_Cert": "Certificate that doesn't check out",
               "SSL::Certificate_Expired": "Expired certificate",
               "SSL::Certificate_Expires_Soon": "Certificate about to expire",
               "SSL::Certificate_Not_Valid_Yet": "Certificate not valid yet",
               "SSL::Weak_Key": "Weak encryption key", "SSL::Old_Version": "Old TLS version",
               "SSL::Weak_Cipher": "Weak encryption", "CaptureLoss::Too_Much_Loss": "Zeek lost packets",
               "Conn::Content_Gap": "Gap in a connection's data", "DNS::External_Name": "Outside name pointing inside",
               "Weird::Activity": "Odd network behaviour",
               "PacketFilter::Dropped_Packets": "Packets dropped before Zeek saw them"}
NOTICE_RE = re.compile(r"^Zeek notice (\S+) from (.*)$", re.S)


def note_title(note):
    return NOTE_TITLES.get(note) or "Zeek notice: " + note.replace("::", ": ").replace("_", " ")


def note_detail(rest):
    """What follows "Zeek notice X from " in a stored finding, tidied: a notice about the sensor itself has no
    device, which left ": 730474 packets dropped" or " (1x), e.g. "."""
    rest = re.sub(r",? e\.g\.\s*$", "", rest.strip().lstrip(":").strip())
    m = re.fullmatch(r"\((\d+)x\)", rest)
    return f"Seen {m.group(1)} time{'' if m.group(1) == '1' else 's'} this hour, by the sensor itself." if m else rest


def finding_title(kind, detail):
    """(title, detail) as shown: a Zeek notice gets its own plain title, and the detail loses the "Zeek notice
    X from" lead (the stored text keeps it: ids-notify and the normal-rules match on it)."""
    if kind == "notice":
        m = NOTICE_RE.match(detail or "")
        if m:
            return note_title(m.group(1)), note_detail(m.group(2))
    return KIND_TITLES.get(kind, kind.replace("_", " ").capitalize()), detail


class InvestigateCtx:
    """What console/investigate.py's tools may use from the console (read-only lookups + the explanations table)."""
    names = NAMES_DB

    @staticmethod
    def site():
        return SITE

    @staticmethod
    def db():
        return db_connect(any_thread=True)

    net_of = staticmethod(net_of)
    is_public = staticmethod(is_public)

    @staticmethod
    def udm_events(since):
        return udm_events(since)

    @staticmethod
    def model_of(mac):
        return model_by_device().get(mac)


def explain_facts(b):
    """The item as the page sent it, plus the Suricata rule text when it names one."""
    facts = {k: (v if isinstance(v, (int, float)) else str(v)[:2000]) for k, v in (b.get("facts") or {}).items()
             if isinstance(v, (str, int, float)) and v not in ("",)}
    try:  # your own notes on the devices this item names (its key and facts: MACs, home addresses)
        k = db_connect()
        notes = device_notes(k)
        k.close()
    except sqlite3.Error:
        notes = {}
    if notes:
        text = (str(b.get("key") or "") + " " + " ".join(str(v) for v in facts.values())).lower()
        macs = set(re.findall(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", text))
        NAMES_DB.refresh()
        macs |= {NAMES_DB.by_ip[ip] for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text) if ip in NAMES_DB.by_ip}
        found = [(m, notes[m]["text"]) for m in sorted(macs) if m in notes]
        if found:
            facts["owner_notes_on_these_devices"] = "; ".join(f"{NAMES_DB.name(m) or m}: {t}" for m, t in found)[:2000]
    if facts.get("sid"):
        try:
            rule = find_rule(int(facts["sid"]))
            if rule:
                facts["suricata_rule"] = rule[:1500]
        except ValueError:
            pass
    return facts


def normal_rules(c):
    """Your "It's normal" rules. A rule is an item key with "*" for any part, e.g. beacon|*|203.0.113.7 = that
    check-in from any device. Matching items leave "Needs a look" and never alert the phone (ids-notify reads the
    same table and counts the hits); the findings themselves are still recorded."""
    try:
        return [dict(r) for r in c.execute("SELECT * FROM normal_rules ORDER BY created DESC")]
    except sqlite3.Error:
        return []


def device_notes(c):
    """{mac: {"text", "updated", "user"}}: what you wrote about your own devices on their pages. Shown there and
    beside their alerts and findings, given to Explain and the phone-alert check, and listed by
    `sudo ids-console notes`."""
    try:
        return {r[0]: {"text": r[1], "updated": r[2], "user": r[3]}
                for r in c.execute("SELECT mac, note, updated, user FROM device_notes")}
    except sqlite3.Error:
        return {}


def notes_cli(argv):
    """`sudo ids-console notes`: every device note, newest first (for you, or a program reading the sensor)."""
    c = db_connect(ro=True)
    notes = device_notes(c)
    c.close()
    if not notes:
        print("No device notes yet. Add one on a device's page in the console (Notes).")
        return 0
    for mac, n in sorted(notes.items(), key=lambda kv: -(kv[1]["updated"] or 0)):
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(n["updated"] or 0))
        print(f"{NAMES_DB.name(mac) or '(no name)'} [{mac}]  {when}{' by ' + n['user'] if n['user'] else ''}")
        for line in (n["text"] or "").splitlines() or [""]:
            print("    " + line)
    return 0


def rule_matches(pattern, key):
    p, k = pattern.split("|"), (key or "").split("|")
    return len(p) == len(k) and all(a == "*" or a == b for a, b in zip(p, k))


def normal_rule_for(rules, key):
    return next((r for r in rules if rule_matches(r["pattern"], key)), None)


def device_part(key):
    """Index of the part of an item key that names a home device (a MAC or a home IP), or None."""
    for i, x in enumerate(key.split("|")[1:], 1):
        if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", x) or (re.fullmatch(r"[0-9.]+", x) and net_of(x)):
            return i
    return None


def can_widen(key):
    """'Any device' only when the item also names a specific destination (an address or a domain): widening a
    decoy touch or a malicious-domain notice would silence the whole kind of alert."""
    i = device_part(key)
    if i is None:
        return False
    return any("." in x and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", x)
               for j, x in enumerate(key.split("|")[1:], 1) if j != i)


def normal_pattern(key, scope):
    parts = key.split("|")
    if scope == "any_device" and can_widen(key):
        parts[device_part(key)] = "*"
    return "|".join(parts)


def ack_states(c):
    """{key: (acked_at, snoozed_until or None)}. Keys: alert|<sid>, intel|<ip>|<indicator>, notice|<note>|<ip>, or a
    finding's own key. Acknowledged = hidden until it happens again; snoozed = hidden until the time, whatever happens."""
    return {r[0]: (r[1], r[2]) for r in c.execute("SELECT key, ts, until FROM acks")}


def hidden_by_ack(acks, key, last):
    a = acks.get(key)
    if not a:
        return False
    at, until = a
    if until:
        return until > time.time()
    return (last or 0) <= at


def q_blocks(c, p):
    """Every block: in place, waiting for the sensor's helper, removed or refused (the last 30 days)."""
    try:
        st = json.load(open(RESPOND_STATE))
    except (OSError, ValueError):
        st = {}
    pending = []
    try:
        for n in sorted(os.listdir(RESPOND_REQ)):
            if n.endswith(".json"):
                try:
                    r = json.load(open(os.path.join(RESPOND_REQ, n)))
                    pending.append({k: r.get(k) for k in ("id", "action", "target", "hours", "by", "ts", "reason")})
                except (OSError, ValueError):
                    pass
    except OSError:
        pass
    blocks = [b for b in st.get("blocks") or [] if isinstance(b, dict)]
    for b in blocks:
        if b.get("action") == "block_device" and not b.get("label"):
            b["label"] = NAMES_DB.name(mac=b.get("target")) or b.get("target")
    blocks.sort(key=lambda b: -(b.get("started") or b.get("asked") or 0))
    last = st.get("last_run")
    return {"blocks": blocks, "pending": pending, "last_run": last, "available": blocking_on(),
            "helper_ok": bool(last) and time.time() - last < 300}


def file_block_request(b, user):
    """A block or unblock for ids-respond to carry out. Shape only here: the helper checks everything again."""
    action = b.get("action")
    if action != "unblock" and not blocking_on():
        raise ValueError("blocking is off: UNIFI=yes and UNIFI_BLOCKING=yes in site.env turn it on")
    if action not in ("block_device", "block_address", "unblock"):
        raise ValueError("unknown action")
    target = str(b.get("target") or "").strip().lower()[:60]
    if action == "block_device" and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", target):
        raise ValueError("not a device's MAC address")
    if action == "block_address":
        target = str(ipaddress.ip_address(target))
    if action == "unblock" and not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", target):
        raise ValueError("bad block id")
    hours = b.get("hours")
    if action != "unblock" and hours not in BLOCK_HOURS:
        raise ValueError("pick 1 hour, 1 day, 1 week or until you unblock it")
    rid = secrets.token_hex(8)
    req = {"id": rid, "action": action, "target": target, "hours": hours, "by": user,
           "reason": str(b.get("reason") or "")[:240], "ts": time.time()}
    os.makedirs(RESPOND_REQ, exist_ok=True)
    os.makedirs(RESPOND_DIR, exist_ok=True)
    tmp = os.path.join(RESPOND_DIR, rid + ".tmp")  # written beside the folder, moved in whole: the helper never sees half
    with open(tmp, "w") as f:
        json.dump(req, f)
    os.replace(tmp, os.path.join(RESPOND_REQ, rid + ".json"))
    return {"ok": True, "id": rid}


def attention(c, since, include_acked=False):
    items = []
    sensor = tuple(SENSOR_IPS)
    sph = ",".join("?" * len(sensor))
    acks = ack_states(c)
    for r in c.execute(f"""SELECT signature, sig_id, MIN(rank) rank, COUNT(*) n, MAX(ts) last, MIN(src_ip) src, MIN(dest_ip) dst
            FROM alerts WHERE ts > ? AND rank <= 2 AND sig_id NOT IN (SELECT sig_id FROM muted)
            AND src_ip NOT IN ({sph}) GROUP BY sig_id ORDER BY rank, last DESC LIMIT 15""", (since, *sensor)):
        items.append({"type": "alert", "severity": "high" if r["rank"] == 1 else "medium", "title": r["signature"],
                      "detail": f'{NAMES_DB.name(ip=r["src"]) or r["src"]} → {NAMES_DB.name(ip=r["dst"]) or r["dst"]}',
                      "n": r["n"], "ts": r["last"], "sig_id": r["sig_id"], "key": f'alert|{r["sig_id"]}'})
    for f in findings_rows(since, include_acked=True):
        if f["severity"] not in ("high", "medium"):
            continue
        if f["kind"] == "intel" or (f["kind"] == "notice" and any(n in f["detail"] for n in REALTIME_NOTES)):
            continue  # shown below as they happen, not an hour later
        title, detail = finding_title(f["kind"], f["detail"])
        dev = f["device"] or ""
        items.append({"type": "finding", "severity": f["severity"], "title": title,
                      "device_mac": dev if MAC_RE.match(dev) else NAMES_DB.by_ip.get(dev),
                      "detail": detail, "n": f["n"], "ts": f["last"], "key": f["key"], "device": f["device"]})
    for r in c.execute(f"""SELECT orig_h, indicator, sources, COUNT(*) n, MAX(ts) ts FROM intel WHERE ts > ?
            AND orig_h NOT IN ({sph}) GROUP BY orig_h, indicator ORDER BY ts DESC LIMIT 10""", (since, *sensor)):
        items.append({"type": "intel", "severity": "medium" if r["sources"] == "Tor exit list" else "high",
                      "title": "Threat-intel match", "n": r["n"], "ts": r["ts"], "key": f'intel|{r["orig_h"]}|{r["indicator"]}',
                      "detail": f'{NAMES_DB.name(ip=r["orig_h"]) or r["orig_h"]} → {r["indicator"]} ({r["sources"]})'})
    blocked = blocked_ips()
    for r in c.execute(f"""SELECT note, src, MAX(msg) msg, COUNT(*) n, MAX(ts) ts FROM notices WHERE ts > ?
            AND (note LIKE 'DomainIntel::%' OR note LIKE 'Scan::%' OR note = 'SSH::Password_Guessing')
            AND COALESCE(src, '') NOT IN ({sph}) GROUP BY note, src ORDER BY ts DESC LIMIT 10""", (since, *sensor)):
        it = {"type": "notice", "severity": "high", "n": r["n"], "ts": r["ts"], "key": f'notice|{r["note"]}|{r["src"]}',
              "device_mac": NAMES_DB.by_ip.get(r["src"] or ""),
              "title": note_title(r["note"]),
              "detail": f'{NAMES_DB.name(ip=r["src"]) or r["src"]}: {r["msg"]}'}
        if r["note"] == "Scan::Address_Scan" and r["src"] in blocked:  # retrying looks like this; a port scan doesn't
            it.update(severity="low", blocked=blocked[r["src"]], detail=it["detail"] + " — retrying against your UniFi "
                      f'rule "{blocked[r["src"]]}" (nothing answered, checked in the capture), not a scan')
        items.append(it)
    rules = normal_rules(c)
    for it in items:
        it["acked"] = hidden_by_ack(acks, it["key"], it["ts"])
        a = acks.get(it["key"])
        it["snoozed_until"] = a[1] if a and a[1] and a[1] > time.time() else None
        r = normal_rule_for(rules, it["key"])
        it["normal"] = r["id"] if r else None
        it["any_device"] = can_widen(it["key"])
        if r or it.get("blocked"):
            it["acked"] = True  # out of "Needs a look", listed with the acknowledged ones
    notes = device_notes(c)
    for it in items:
        if it.get("device_mac") in notes:
            it["device_note"] = notes[it["device_mac"]]["text"]
    if not include_acked:
        items = [it for it in items if not it["acked"]]
    rank = {"high": 0, "medium": 1, "low": 2}
    items.sort(key=lambda x: (rank.get(x["severity"], 3), -(x["ts"] or 0)))
    return items[:30]


def findings_rows(since, include_acked=True):
    try:
        a = db_connect(ANALYZE_DB, ro=True)
        rows = [dict(r) for r in a.execute("SELECT * FROM findings WHERE last > ? ORDER BY last DESC LIMIT 1000", (since,))]
        a.close()
    except sqlite3.Error:
        return []
    c = db_connect()
    acks = ack_states(c)
    rules = normal_rules(c)
    c.close()
    for r in rows:
        r["acked"] = hidden_by_ack(acks, r["key"], r["last"])
        st = acks.get(r["key"])
        r["snoozed_until"] = st[1] if st and st[1] and st[1] > time.time() else None
        nr = normal_rule_for(rules, r["key"])
        r["normal"] = nr["id"] if nr else None
        r["any_device"] = can_widen(r["key"])
        if nr:
            r["acked"] = True
    return rows if include_acked else [r for r in rows if not r["acked"]]


def window(p, hours):
    """Where a list starts: `hours` back (the page's choice), or later when the caller passes `since` (Unix
    seconds), as a monitoring hub does to read only what changed since its last look (docs/api.md)."""
    start = time.time() - float(p.get("hours", hours)) * 3600
    return max(start, float(p["since"])) if p.get("since") else start


def device_ips():
    """{device key: its latest address} from the analyzer (a device's key is its MAC, or its IP without one)."""
    def f():
        try:
            a = db_connect(ANALYZE_DB, ro=True)
            out = {r[0]: r[1] for r in a.execute("SELECT key, ip FROM devices")}
            a.close()
            return out
        except sqlite3.Error:
            return {}
    return cached("device_ips", 60, f)


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def q_findings(c, p):
    now = time.time()
    rows = findings_rows(window(p, 168))
    if p.get("all") != "1":
        rows = [r for r in rows if r["severity"] != "info"]
    ips = device_ips()
    notes = device_notes(c)
    for r in rows:
        r["title"], r["detail"] = finding_title(r["kind"], r["detail"])
        dev = r["device"] or ""
        r["device_name"] = (NAMES_DB.name(mac=dev) if MAC_RE.match(dev) else NAMES_DB.name(ip=dev)) if dev else None
        r["device_mac"] = dev if MAC_RE.match(dev) else (NAMES_DB.by_ip.get(dev) if dev else None)
        r["device_ip"] = ips.get(dev) or (dev if is_ip(dev) else None)
        if r["device_mac"] in notes:
            r["device_note"] = notes[r["device_mac"]]["text"]
    return {"findings": rows, "now": now}


def q_alerts(c, p):
    now = time.time()
    since = window(p, 24)
    args = [since]
    where = "ts > ?"
    if p.get("sev"):
        where += " AND rank <= ?"
        args.append(int(p["sev"]))
    if p.get("q"):
        where += " AND (signature LIKE ? OR src_ip = ? OR dest_ip = ? OR host LIKE ?)"
        args += [f"%{p['q']}%", p["q"], p["q"], f"%{p['q']}%"]
    if p.get("sig"):
        where += " AND sig_id = ?"
        args.append(int(p["sig"]))
    muted = {r[0] for r in c.execute("SELECT sig_id FROM muted")}
    groups = [dict(r) for r in c.execute(f"""SELECT sig_id, signature, category, MIN(rank) rank, MAX(sig_sev) sig_sev,
        COUNT(*) n, MIN(ts) first, MAX(ts) last, COUNT(DISTINCT src_ip) srcs, COUNT(DISTINCT dest_ip) dsts FROM alerts
        WHERE {where} GROUP BY sig_id ORDER BY rank, n DESC""", args)]
    acks = ack_states(c)
    rules = normal_rules(c)
    for g in groups:
        g["muted"] = g["sig_id"] in muted
        g["key"] = f'alert|{g["sig_id"]}'
        g["acked"] = hidden_by_ack(acks, g["key"], g["last"])
        nr = normal_rule_for(rules, g["key"])
        g["normal"] = nr["id"] if nr else None
        g["any_device"] = False
        if nr:
            g["acked"] = True
    events = [dict(r) for r in c.execute(f"SELECT * FROM alerts WHERE {where} ORDER BY ts DESC LIMIT 300", args)]
    blocks = [(e["ts"], {e.get("src"), e.get("dst")}) for e in udm_events(since - 600) if e["event"] == "THREAT_BLOCKED"]
    for e in events:
        e["src_name"] = NAMES_DB.name(ip=e["src_ip"])
        e["dest_name"] = NAMES_DB.name(ip=e["dest_ip"])
        # the UniFi gateway's intrusion prevention stopped the same pair within 3 minutes
        e["udm_blocked"] = any(abs(t - e["ts"]) < 180 and {e["src_ip"], e["dest_ip"]} == pair for t, pair in blocks)
    hidden = None
    if p.get("sev"):  # what the severity filter leaves out, so the page can say so
        h = c.execute("SELECT COUNT(*), COUNT(DISTINCT sig_id) FROM alerts WHERE ts > ? AND rank > ?",
                      (since, int(p["sev"]))).fetchone()
        hidden = {"n": h[0], "kinds": h[1]}
    return {"groups": groups, "events": events, "hidden": hidden, "now": now}


def model_by_device():
    """{mac: {hours, forest, score, flagged_24h}} from the learning model."""
    a = analyzer_db()
    if not a:
        return {}
    out = {}
    try:
        for r in a.execute("SELECT device, hours, forest FROM baselines"):
            out[r["device"]] = {"hours": r["hours"], "forest": r["forest"], "score": None, "flagged_24h": 0}
        for r in a.execute("""SELECT device, score, MAX(endt) FROM scores WHERE score IS NOT NULL GROUP BY device"""):
            out.setdefault(r["device"], {})["score"] = r["score"]
        for r in a.execute("SELECT device, COUNT(*) FROM scores WHERE flagged=1 AND endt > ? GROUP BY device",
                           (time.time() - 86400,)):
            out.setdefault(r[0], {})["flagged_24h"] = r[1]
    except sqlite3.Error:
        pass
    finally:
        a.close()
    return out


def dhcp_names(c):
    """{mac: latest DHCP host name} as the capture saw them."""
    return {r[0]: r[1] for r in c.execute("""SELECT mac, host_name FROM dhcp d WHERE host_name IS NOT NULL AND host_name != ''
        AND ts = (SELECT MAX(ts) FROM dhcp x WHERE x.mac = d.mac AND host_name IS NOT NULL AND host_name != '')""")}


def unifi_check(mac, ips, dhcp_name=None):
    """UniFi's record of a device next to what the capture sees: confirmed, different, or missing."""
    NAMES_DB.refresh()
    e = NAMES_DB.by_mac.get((mac or "").lower())
    # real addresses only: 0.0.0.0 is a device asking DHCP for one, 169.254.x one it gave itself
    v4 = [i for i in ips if ":" not in i and i != "0.0.0.0" and not i.startswith("169.254.")]
    seen_net = net_of(v4[0]) if v4 else None
    if not e:
        return {"known": False, "dhcp_name": dhcp_name, "issues": [
            "UniFi has no record of this device, but the capture sees it on " + (seen_net or "the network")]}
    uip, unet = e.get("ip") or None, e.get("network") or None
    ip_ok = (uip in ips) if uip and v4 else None
    net_ok = (unet == seen_net) if unet and seen_net and unet != "infrastructure" else None
    issues = []
    if ip_ok is False:
        issues.append(f"UniFi says {uip}; the capture sees {', '.join(v4)}")
    if net_ok is False:
        issues.append(f"UniFi says {unet}; its traffic is on {seen_net}")
    if dhcp_name and e.get("hostname") and dhcp_name.lower() != e["hostname"].lower():
        issues.append(f"its DHCP name is {dhcp_name}; UniFi has {e['hostname']}")
    return {"known": True, "name": e.get("name"), "ip": uip, "network": unet, "hostname": e.get("hostname"),
            "ip_ok": ip_ok, "net_ok": net_ok, "dhcp_name": dhcp_name, "issues": issues}


def q_devices(c, p):
    since = time.time() - float(p.get("hours", 24)) * 3600
    hs = int(since // 3600 * 3600)
    rows = c.execute("""SELECT mac, ip, MIN(first) first, MAX(last) last, SUM(up) up, SUM(down) down, SUM(local) local,
        SUM(n) n FROM roll_dev WHERE hour >= ? GROUP BY mac, ip""", (hs,)).fetchall()
    dests = {r[0]: r[1] for r in c.execute("SELECT mac, COUNT(DISTINCT dest) FROM roll_dest WHERE hour >= ? GROUP BY mac", (hs,))}
    model = model_by_device()
    alerts = collections.Counter()
    for r in c.execute("SELECT src_ip, dest_ip FROM alerts WHERE ts > ? AND rank <= 3 AND "
                       "sig_id NOT IN (SELECT sig_id FROM muted)", (since,)):
        alerts[r[0]] += 1
        alerts[r[1]] += 1
    first_seen = {}
    try:
        a = db_connect(ANALYZE_DB, ro=True)
        first_seen = {r[0]: r[1] for r in a.execute("SELECT key, first FROM devices")}
        a.close()
    except sqlite3.Error:
        pass
    devs = {}
    for r in rows:
        d = devs.setdefault(r["mac"], {"mac": r["mac"], "ips": [], "up": 0, "down": 0, "local": 0, "n": 0,
                                      "dests": dests.get(r["mac"], 0), "last": 0, "first": r["first"]})
        if r["ip"] not in d["ips"]:
            d["ips"].append(r["ip"])
        for k in ("up", "down", "local", "n"):
            d[k] += r[k] or 0
        d["last"] = max(d["last"], r["last"] or 0)
    out = []
    dhcp = dhcp_names(c)
    for mac, d in devs.items():
        d["ips"].sort(key=lambda i: (":" in i, i == "0.0.0.0" or i.startswith("169.254."), i))  # real IPv4 first
        ip = d["ips"][0]
        e = NAMES_DB.by_mac.get(mac, {})
        name = device_label(mac, ip)
        d.update(name=name or (dhcp.get(mac) and dhcp[mac] + " (DHCP)") or "", ip=ip, net=net_of(ip),
                 alerts=sum(alerts[i] for i in d["ips"]), vendor=e.get("oui", ""), first_seen=first_seen.get(mac),
                 model=model.get(mac), unifi=unifi_check(mac, d["ips"], dhcp.get(mac)))
        out.append(d)
    out.sort(key=lambda d: -(d["up"] + d["down"] + d["local"]))
    return {"devices": out}


def q_device(c, p):
    mac = (p.get("mac") or "").lower()
    hours = float(p.get("hours", 24))
    since = time.time() - hours * 3600
    ips = sorted((r[0] for r in c.execute("SELECT DISTINCT orig_h FROM conn WHERE orig_mac=? AND ts > ?", (mac, since))),
                 key=lambda i: (":" in i, i == "0.0.0.0" or i.startswith("169.254."), i))
    real = [i for i in ips if i not in ("0.0.0.0", "::")]
    ips = real or ips  # the placeholders a device uses while asking for an address, only if there's nothing else
    if not ips and p.get("ip"):
        ips = [p["ip"]]
    ph = ",".join("?" * len(ips)) or "''"
    d = {"mac": mac, "ips": ips, "name": device_label(mac, ips[0] if ips else None),
         "vendor": NAMES_DB.by_mac.get(mac, {}).get("oui", ""), "net": net_of(ips[0]) if ips else None,
         "note": device_notes(c).get(mac)}
    hs = int(since // 3600 * 3600)
    d["hourly"] = [dict(r) for r in c.execute("""SELECT hour, SUM(up) up, SUM(down) down, SUM(n) n FROM roll_dev
        WHERE mac=? AND hour >= ? GROUP BY hour ORDER BY hour""", (mac, hs))]
    d["apps"] = apps_from(c.execute("""SELECT dest, mac, SUM(up) up, SUM(down) down, SUM(n) n FROM roll_dest
        WHERE mac=? AND hour >= ? GROUP BY dest""", (mac, hs)).fetchall())
    d["long_running"] = [r for r in long_running(c) if r["orig_mac"] == mac]
    d["model"] = model_by_device().get(mac)
    d["unifi"] = unifi_check(mac, ips, dhcp_names(c).get(mac))
    if not d["name"] and d["unifi"].get("dhcp_name"):
        d["name"] = d["unifi"]["dhcp_name"] + " (DHCP)"
    d["dests"] = [dict(r) for r in c.execute("""SELECT COALESCE(host, resp_h) dest, MAX(cc) cc, COUNT(*) n,
        SUM(COALESCE(orig_bytes,0)) up, SUM(COALESCE(resp_bytes,0)) down, MAX(ts) last,
        GROUP_CONCAT(DISTINCT resp_p) ports FROM conn WHERE orig_mac=? AND ts > ? AND local_resp=0
        GROUP BY dest ORDER BY up+down DESC LIMIT 200""", (mac, since))]
    for r in d["dests"]:
        r["app"] = app_of(r["dest"])[0]
    d["local_peers"] = [dict(r) for r in c.execute("""SELECT resp_h peer, COUNT(*) n, GROUP_CONCAT(DISTINCT resp_p) ports,
        SUM(COALESCE(orig_bytes,0)+COALESCE(resp_bytes,0)) b FROM conn WHERE orig_mac=? AND ts > ? AND local_resp=1
        GROUP BY resp_h ORDER BY n DESC LIMIT 50""", (mac, since))]
    for r in d["local_peers"]:
        r["name"] = NAMES_DB.name(ip=r["peer"])
    d["inbound"] = [dict(r) for r in c.execute(f"""SELECT orig_h peer, resp_p port, COUNT(*) n FROM conn
        WHERE resp_h IN ({ph}) AND ts > ? GROUP BY orig_h, resp_p ORDER BY n DESC LIMIT 50""", (*ips, since))]
    for r in d["inbound"]:
        r["name"] = NAMES_DB.name(ip=r["peer"])
    d["countries"] = [dict(r) for r in c.execute("""SELECT cc, COUNT(*) n, SUM(COALESCE(orig_bytes,0)+COALESCE(resp_bytes,0)) b
        FROM conn WHERE orig_mac=? AND ts > ? AND cc IS NOT NULL GROUP BY cc ORDER BY b DESC""", (mac, since))]
    d["dns"] = [dict(r) for r in c.execute(f"""SELECT query, qtype, rcode, COUNT(*) n, MAX(ts) last FROM dns
        WHERE orig_h IN ({ph}) AND ts > ? GROUP BY query, qtype ORDER BY n DESC LIMIT 300""", (*ips, since))]
    d["alerts"] = [dict(r) for r in c.execute(f"""SELECT * FROM alerts WHERE (src_ip IN ({ph}) OR dest_ip IN ({ph}))
        AND ts > ? ORDER BY rank, ts DESC LIMIT 200""", (*ips, *ips, since))]
    d["fingerprints"] = [dict(r) for r in c.execute("""SELECT u.ja4, COUNT(*) n, GROUP_CONCAT(DISTINCT u.host) hosts
        FROM conn c JOIN uid_host u ON u.uid = c.uid WHERE c.orig_mac=? AND c.ts > ? AND u.ja4 IS NOT NULL
        GROUP BY u.ja4 ORDER BY n DESC LIMIT 20""", (mac, since))]
    for r in d["fingerprints"]:
        r["hosts"] = ", ".join(sorted(set((r["hosts"] or "").split(",")))[:6])
    d["user_agents"] = [dict(r) for r in c.execute("""SELECT u.user_agent ua, COUNT(*) n FROM conn c JOIN uid_host u
        ON u.uid = c.uid WHERE c.orig_mac=? AND c.ts > ? AND u.user_agent IS NOT NULL AND u.user_agent != ''
        GROUP BY ua ORDER BY n DESC LIMIT 20""", (mac, since))]
    d["dhcp"] = [dict(r) for r in c.execute("SELECT * FROM dhcp WHERE mac=? ORDER BY ts DESC LIMIT 5", (mac,))]
    keys = set([mac] + ips)
    d["findings"] = [f for f in findings_rows(time.time() - 30 * 86400) if f["device"] in keys]
    for f in d["findings"]:
        f["title"], f["detail"] = finding_title(f["kind"], f["detail"])
    return d


def q_conns(c, p):
    hours = float(p.get("hours", 24))
    since = float(p["since"]) if p.get("since") else time.time() - hours * 3600
    where, args = ["ts > ?"], [since]
    q = (p.get("q") or "").strip()
    if q:
        try:
            ipaddress.ip_address(q)
            where.append("(orig_h = ? OR resp_h = ?)")
            args += [q, q]
        except ValueError:
            if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", q.lower()):
                where.append("(orig_mac = ? OR resp_mac = ?)")
                args += [q.lower(), q.lower()]
            elif q.isdigit():
                where.append("(resp_p = ? OR orig_p = ?)")
                args += [int(q), int(q)]
            elif q.startswith("1:") and len(q) > 20:
                where.append("community_id = ?")
                args.append(q)
            else:
                where.append("host LIKE ?")
                args.append(f"%{q.lower()}%")
    if p.get("mac"):
        where.append("orig_mac = ?")
        args.append(p["mac"].lower())
    if p.get("external") == "1":
        where.append("local_resp = 0")
    limit = min(int(p.get("limit", 300)), 2000)
    rows = [dict(r) for r in c.execute(f"SELECT * FROM conn WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?",
                                       (*args, limit))]
    for r in rows:
        r["orig_name"] = device_label(r["orig_mac"], r["orig_h"])
        r["resp_name"] = NAMES_DB.name(ip=r["resp_h"]) if not is_public(r["resp_h"]) else ""
    return {"conns": rows}


def q_dns(c, p):
    since = time.time() - float(p.get("hours", 24)) * 3600
    where, args = ["ts > ?"], [since]
    q = (p.get("q") or "").strip().lower()
    if q:
        try:
            ipaddress.ip_address(q)
            where.append("(orig_h = ? OR answers LIKE ?)")
            args += [q, f"%{q}%"]
        except ValueError:
            where.append("query LIKE ?")
            args.append(f"%{q}%")
    if p.get("nx") == "1":
        where.append("rcode = 'NXDOMAIN'")
    rows = [dict(r) for r in c.execute(f"SELECT * FROM dns WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?",
                                       (*args, min(int(p.get("limit", 300)), 2000)))]
    if q and any(r["orig_h"] != q for r in rows):
        try:
            ipaddress.ip_address(q)
            rows = [r for r in rows if r["orig_h"] == q or q in (r["answers"] or "").split()]
        except ValueError:
            pass
    for r in rows:
        r["orig_name"] = NAMES_DB.name(ip=r["orig_h"])
    return {"dns": rows}


def q_rates(c, p):
    window = float(p.get("window", 3600))
    if window <= 3600 and INGEST:
        return {"step": 5, "points": [(round(t), round(b), round(pp)) for t, b, pp in INGEST.rates if t > time.time() - window]}
    rows = c.execute("SELECT ts, bps, pps FROM rates WHERE ts > ? ORDER BY ts", (time.time() - window,)).fetchall()
    return {"step": 60, "points": [(r[0], round(r[1]), round(r[2])) for r in rows]}


def q_reports(c, p):
    if p.get("day"):
        day = re.sub(r"[^0-9-]", "", p["day"])
        try:
            return {"day": day, "text": open(os.path.join(REPORTS, day + ".md")).read()}
        except OSError:
            return {"day": day, "text": "No report for this day."}
    days = sorted((os.path.basename(f)[:-3] for f in glob.glob(os.path.join(REPORTS, "*.md"))), reverse=True)
    return {"days": days}


def q_capture(c, p):
    files = pcap_files()
    return {"files": [dict(f, name=os.path.basename(f["path"])) for f in files[-400:]][::-1],
            "health": health(c)["pcap"]}


VERDICT_RE = re.compile(r"Verdict:\**\s*(Probably harmless|Harmless|Worth a look|Concerning)", re.I)
# Alerts that report an event for your awareness rather than a suspected problem: a new device, a UniFi sign-in or
# change, new software, new places. "Harmless" is their usual, correct outcome, so they are never "noisy" and stay
# out of the overall false-alarm rate (a "New device" alert is accurate even when Explain calls it harmless).
AWARENESS_KINDS = {"new_device", "unifi_signin", "unifi_change", "unifi_mirror", "unifi_wan", "iot_new_domains",
                   "iot_new_country", "new_software", "udm_blocked", "blocked_retrying", "vuln_device", "lan_learned"}


def alert_outcomes(c, days=30):
    """How each kind of alert turned out over the last `days`. Every alert above "info" (the analysis's findings,
    and each Suricata rule the console shows) gets one outcome, your own judgment first:
      false alarm: "It's normal", or Explain's verdict Harmless / Probably harmless (also the phone-alert check's);
      real: a block on that device within a day of it, or Explain's Worth a look / Concerning;
      acknowledged: handled without a verdict;  untouched: nothing yet.
    The false-alarm rate is false / (false + real); a type is "noisy" at 50% or more of 3+ judged, except the
    AWARENESS_KINDS, which report events rather than problems. Suricata alerts reach back as far as the console keeps
    them (14 days)."""
    since = time.time() - days * 86400
    NAMES_DB.refresh()
    items = []  # (key, type, title, device MAC, first, last, text)
    try:
        a = db_connect(ANALYZE_DB, ro=True)
        rows = a.execute("SELECT key, kind, device, first, last, detail FROM findings WHERE last > ? "
                         "AND severity != 'info' AND kind != 'sensor_ok'", (since,)).fetchall()
        a.close()
    except sqlite3.Error:
        rows = []
    for key, kind, dev, first, last, detail in rows:
        title, text = finding_title(kind, detail)
        typ = f"notice|{title}" if kind == "notice" else kind
        mac = dev if MAC_RE.match(dev or "") else NAMES_DB.by_ip.get(dev or "")
        items.append((key, typ, title, mac, first, last, text))
    for sid, sig, first, last in c.execute("SELECT sig_id, signature, MIN(ts), MAX(ts) FROM alerts WHERE ts > ? "
                                           "AND rank <= 3 GROUP BY sig_id", (since,)):
        items.append((f"alert|{sid}", "suricata", "Suricata alert", None, first, last, sig))
    # threat-intel matches and Zeek's real-time notices, as Needs attention lists them (same keys)
    for ip, ind, src, first, last in c.execute("SELECT orig_h, indicator, sources, MIN(ts), MAX(ts) FROM intel "
                                               "WHERE ts > ? GROUP BY orig_h, indicator", (since,)):
        items.append((f"intel|{ip}|{ind}", "intel_match", "Threat-intel match", NAMES_DB.by_ip.get(ip or ""), first,
                      last, f"{ip} and {ind} ({src})"))
    for note, src, first, last, msg in c.execute(
            "SELECT note, src, MIN(ts), MAX(ts), MAX(msg) FROM notices WHERE ts > ? AND (note LIKE 'DomainIntel::%' "
            "OR note LIKE 'Scan::%' OR note = 'SSH::Password_Guessing') GROUP BY note, src", (since,)):
        title = note_title(note)
        items.append((f"notice|{note}|{src}", f"notice|{title}", title, NAMES_DB.by_ip.get(src or ""), first, last,
                      msg or ""))
    seen_keys = set()
    items = [it for it in items if not (it[0] in seen_keys or seen_keys.add(it[0]))]  # one outcome per key
    verdicts = {}
    for key, text in c.execute("SELECT key, text FROM explanations WHERE status = 'done'"):
        m = VERDICT_RE.search(text or "")
        if m:
            verdicts[key] = m.group(1).lower()
    acks, rules = ack_states(c), normal_rules(c)
    try:
        with open(RESPOND_STATE) as f:
            blocks = [b for b in json.load(f).get("blocks") or [] if b.get("action") == "block_device"]
    except (OSError, ValueError):
        blocks = []
    types = {}
    for key, typ, title, mac, first, last, text in items:
        t = types.setdefault(typ, {"type": typ, "title": title, "n": 0, "false": 0, "real": 0, "acked": 0,
                                   "open": 0, "by": collections.Counter(), "false_examples": []})
        t["n"] += 1
        v = verdicts.get(key)
        if normal_rule_for(rules, key):
            out, why = "false", "it's normal"
        elif mac and any(b.get("target") == mac and (first or 0) - 3600 <= (b.get("ts") or 0) <= (last or 0) + 86400
                         for b in blocks):
            out, why = "real", "blocked"
        elif v in ("harmless", "probably harmless"):
            out, why = "false", "explain: " + v
        elif v in ("worth a look", "concerning"):
            out, why = "real", "explain: " + v
        elif key in acks:
            out, why = "acked", None
        else:
            out, why = "open", None
        t[out] += 1
        if why:
            t["by"][why] += 1
        if out == "false" and len(t["false_examples"]) < 3:
            t["false_examples"].append(f"{text[:140]} ({why})")
    out = []
    for t in types.values():
        judged = t["false"] + t["real"]
        t["awareness"] = t["type"] in AWARENESS_KINDS
        t["rate"] = round(t["false"] / judged, 3) if judged else None
        t["noisy"] = bool(not t["awareness"] and judged >= 3 and t["false"] / judged >= 0.5)
        t["by"] = dict(t["by"])
        out.append(t)
    out.sort(key=lambda t: (t["awareness"], -t["false"], -t["n"]))
    tot = {k: sum(t[k] for t in out) for k in ("n", "false", "real", "acked", "open")}
    judged = sum(t["false"] + t["real"] for t in out if not t["awareness"])
    tot["false_problems"] = sum(t["false"] for t in out if not t["awareness"])
    tot["rate"] = round(tot["false_problems"] / judged, 3) if judged else None  # alerts about suspected problems only
    return {"days": days, "since": since, "types": out, "total": tot}


def q_status(c, p):
    h = dict(health(c))
    info = timers_info()
    h["timers"] = {t: info.get(t, {}) for t in TIMERS}
    h["counts"] = {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("conn", "dns", "alerts", "notices", "intel")}
    h["notices"] = [dict(r) for r in c.execute("SELECT * FROM notices ORDER BY ts DESC LIMIT 100")]
    h["intel_hits"] = [dict(r) for r in c.execute("SELECT * FROM intel ORDER BY ts DESC LIMIT 100")]
    h["muted"] = [dict(r) for r in c.execute("SELECT * FROM muted ORDER BY ts DESC")]
    h["model"] = model_summary()
    h["notify"] = notify_state()
    try:  # the watchdog's findings: problems, brief spikes (info) and recoveries, newest first
        a = db_connect(ANALYZE_DB, ro=True)
        h["sensor_events"] = [dict(r) for r in a.execute(
            """SELECT first, last, n, severity, kind, detail FROM findings WHERE kind IN ('sensor', 'sensor_ok')
               AND last > ? ORDER BY last DESC LIMIT 50""", (time.time() - 7 * 86400,))]
        a.close()
    except sqlite3.Error:
        h["sensor_events"] = []
    sizes = {}
    for name, path in (("Suricata log", EVE), ("Console database", DB_PATH), ("Analysis database", ANALYZE_DB)):
        try:
            sizes[name] = os.path.getsize(path)
        except OSError:
            pass
    h["sizes"] = sizes
    h["outcomes"] = cached("outcomes", 300, lambda: alert_outcomes(c))  # how each kind of alert turned out
    try:  # what the sensor reports, checked against other sources once a day (also for a monitor key)
        h["accuracy"] = json.load(open(ACCURACY))
    except (OSError, ValueError):
        h["accuracy"] = None
    h.update(sensor=SITE.name, version=ids_site.VERSION, latest=LATEST.get("tag") if LATEST.get("newer") else None,
             now=time.time())
    return h


def q_help(c, p):
    """What the Help page's tests need: this sensor's address, and a domain that is on the bad-domain list right
    now (the list is replaced every 6 hours, so a name written into the page could stop working)."""
    def f():
        pick = "bad-example.test" if DEMO else None
        try:
            with open(SITE.path("zeek_intel", "bad-domains.txt")) as fh:
                for line in fh:
                    if re.fullmatch(r"[a-z][a-z0-9-]{5,20}\.(xyz|top|click|icu)", line.strip()):
                        pick = line.strip()
                        break
        except OSError:
            pass
        return {"test_domain": pick, "sensor_ip": next(iter(sorted(SENSOR_IPS)), None)}
    return cached("help", 3600, f)


def q_rule(c, p):
    """The Suricata rule behind an alert (from the loaded rules file)."""
    sid = int(p["sid"])
    return {"sid": sid, "rule": find_rule(sid)[:4000]}


def find_rule(sid):
    """The loaded rule with this signature id (grep is much faster on the ~40 MB file; Python if there's none)."""
    needle = f"sid:{int(sid)};"
    try:
        return subprocess.run(["grep", "-m1", "-F", needle, RULES_FILE], capture_output=True, text=True,
                              timeout=10).stdout.strip()
    except subprocess.TimeoutExpired:
        return ""
    except OSError:
        try:
            with open(RULES_FILE, errors="replace") as f:
                return next((line.strip() for line in f if needle in line), "")
        except OSError:
            return ""


def q_behaviour(c, p):
    """What the learning model thinks of one device: its scores, flagged hours and usual values."""
    mac = (p.get("mac") or "").lower()
    a = analyzer_db()
    if not a:
        return {"available": False}
    try:
        since = time.time() - float(p.get("days", 7)) * 86400
        scores = [dict(r) for r in a.execute("""SELECT endt, score, flagged, reasons FROM scores WHERE device=? AND endt > ?
            ORDER BY endt""", (mac, since))]
        for s in scores:
            s["reasons"] = json.loads(s["reasons"] or "{}")
        b = a.execute("SELECT * FROM baselines WHERE device=?", (mac,)).fetchone()
        recent = [dict(r) for r in a.execute("""SELECT endt, f FROM feat WHERE device=? ORDER BY endt DESC LIMIT 1""", (mac,))]
        return {"available": True, "scores": scores, "hours": b["hours"] if b else 0, "forest": bool(b and b["forest"]),
                "parts": json.loads(b["parts"]) if b else {}, "need": 36, "need_forest": 72,
                "latest": json.loads(recent[0]["f"]) if recent else None}
    except sqlite3.Error as e:
        return {"available": False, "error": str(e)}
    finally:
        a.close()


# ------------------------------------------------------------------ connection health
# "The video keeps stopping" is hard to trace afterwards: the Wi-Fi, or further out? A device's connections show how
# its downloads went (on a good night a few long video downloads of gigabytes each; on a bad one dozens of short
# ones, cut off, with the servers resending data), and the Wi-Fi record (ids-unifi-sync --wifi, with UniFi on) shows
# the access point's link to it: which access point, the signal, and how much of what it sent the device it had to
# send again. This report puts the two side by side for any device and any time in the last 14 days: the device
# page's "Connection health" tab, and `sudo ids-pi health <device>` on the sensor.

HEALTH_STEP = 300               # 5-minute rows, like the Wi-Fi samples
BIG_DOWNLOAD = 1_000_000        # a connection that brought at least this much is a download (video, an update)
RESET_BY_DEVICE = {"RSTO"}      # (RSTOS0 and RSTRH never had a whole handshake: no download to cut off)
RESET_BY_SERVER = {"RSTR"}
NO_ANSWER = {"S0", "SH", "SHR"}
RESTART_MIN = 3                 # this many downloads cut off in 5 minutes, or ...
RESTART_RESENT = 20             # ... the servers resending at least this many times while it downloaded ...
RESENT_PER_GB = 200             # ... and this many per GB it got: clean links stay under 50, video that kept
                                # stopping ran 700-12,000. (No fixed speed test: 5-8 Mbit/s per video download is
                                # normal for some players, and "much slower than usual" compares a device with itself.)
STRUGGLE_MIN_DOWN = 50e6        # ... in a stretch that brought at least this much (not a few app syncs on waking)
WIFI_RESENT_PCT = 15            # an access point resending this share of its sends to a device: a bad link ...
WIFI_BUSY_BYTES = 1_000_000     # ... when it sent the device at least this much in those 5 minutes. An idle device's
                                # few sends say nothing: an idle streaming stick (~16 KB per 5 minutes) can show
                                # 15-40% resent on a link that is fine.
WIFI_WEAK_DBM = -75
BANDS = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz"}
HELD_OPEN_BPS = 100e3           # a "download" averaging less than this was a connection held open, not downloading


def resends(history, letter):
    """Zeek writes a repeated event's letter again at 10, 100 and 1000 times: k letters mean at least 10**(k-1)."""
    k = (history or "").count(letter)
    return 10 ** (k - 1) if k else 0


def cut_off_by(state, history):
    """Who cut a connection off: "device", "server" or None. Only a reset before either side closed it counts. A
    reset after a close is ordinary tidying up: many video servers answer a device's close with a reset (Zeek history
    ...Fr), which would otherwise read as "cut off by the server". A real cut-off looks like ShADadtR: the device
    gives up on a download partway. Upper-case letters are the device's (the originator's), lower-case the
    server's; F is a close, R a reset."""
    who = "device" if state in RESET_BY_DEVICE else "server" if state in RESET_BY_SERVER else None
    if who:
        h = history or ""
        reset = h.find("R" if who == "device" else "r")
        closed = [i for i in (h.find("F"), h.find("f")) if i >= 0]
        if closed and (reset < 0 or min(closed) < reset):
            return None
    return who


def download_speed(conns):
    """A device's download speed from (bytes, seconds) of its downloads: all their bytes over all their seconds,
    leaving out connections held open (under HELD_OPEN_BPS) and those under 2 seconds. With them, one web connection
    held open an hour with 1 MB pulls a device's 6-8 Mbit/s down to under 1 and calls it much slower than usual. Two
    other measures were tried on real good and bad nights: the middle download misreads video players that keep
    paced connections open, and weighting by size lets big game downloads set the usual too high."""
    kept = [(down, secs) for down, secs in conns if down and secs and secs >= 2 and 8 * down / secs >= HELD_OPEN_BPS]
    secs = sum(s for _, s in kept)
    return 8 * sum(d for d, _ in kept) / secs if secs else None


def _multicast(ip):
    return (ip or "").startswith(("224.", "239.", "255.", "ff"))


def wifi_record(mac, since, until):
    """The device's Wi-Fi samples and events between two times, the last event before them (where and when it joined)
    and when the record starts. Each sample gets the share of the access point's sends that were resent since the
    sample before (the counters restart when the device reconnects) and what the access point sent it since then."""
    out = {"samples": [], "events": [], "before": None, "first": None}
    if not os.path.exists(WIFI_DB):
        return out
    try:
        w = db_connect(WIFI_DB, ro=True)
    except sqlite3.Error:
        return out
    try:
        samples = [dict(r) for r in w.execute("SELECT * FROM samples WHERE mac=? AND t BETWEEN ? AND ? ORDER BY t",
                                              (mac, since - 2 * HEALTH_STEP, until))]
        radios = {}
        for r in w.execute("SELECT * FROM radios WHERE t BETWEEN ? AND ?", (since - 2 * HEALTH_STEP, until)):
            radios[(r["t"], r["ap"], r["band"])] = dict(r)
        out["events"] = [dict(r) for r in w.execute("SELECT * FROM events WHERE mac=? AND t BETWEEN ? AND ? ORDER BY t",
                                                    (mac, since, until))]
        b = w.execute("SELECT * FROM events WHERE mac=? AND t < ? AND kind != 'disconnected' ORDER BY t DESC LIMIT 1",
                      (mac, since)).fetchone()
        out["before"] = dict(b) if b else None
        out["first"] = (w.execute("SELECT MIN(t) FROM samples").fetchone() or [None])[0]
    except sqlite3.Error:
        return out
    finally:
        w.close()
    prev = None
    for s in samples:
        s["resent_pct"] = s["down_bps"] = s["down_bytes"] = None
        if prev and s["assoc"] == prev["assoc"] and s["ap"] == prev["ap"]:
            sends = (s["attempts"] or 0) - (prev["attempts"] or 0)
            again = (s["retries"] or 0) - (prev["retries"] or 0)
            if sends >= 50 and again >= 0:
                s["resent_pct"] = round(100 * again / sends, 1)
            if (s["tx_bytes"] or 0) >= (prev["tx_bytes"] or 0):
                s["down_bytes"] = (s["tx_bytes"] or 0) - (prev["tx_bytes"] or 0)
            dt_ = s["t"] - prev["t"]
            if 0 < dt_ <= 3 * HEALTH_STEP and s["down_bytes"] is not None:
                s["down_bps"] = 8 * s["down_bytes"] / dt_
        # the share counts only when the access point sent it enough to judge (unknown, after a counter restart: counts)
        s["resent_bad"] = (s["resent_pct"] or 0) >= WIFI_RESENT_PCT and (
            s["down_bytes"] is None or s["down_bytes"] >= WIFI_BUSY_BYTES)
        r = radios.get((s["t"], s["ap"], s["band"]))
        s["busy"], s["busy_other"], s["clients"] = (r["busy"], (r["busy"] or 0) - (r["busy_self"] or 0),
                                                    r["clients"]) if r else (None, None, None)
        prev = s
    out["samples"] = [s for s in samples if s["t"] >= since - HEALTH_STEP]
    for e in out["events"] + ([out["before"]] if out["before"] else []):
        try:
            e["detail"] = json.loads(e.get("detail") or "{}")
        except ValueError:
            e["detail"] = {}
    return out


def _median(v):
    v = sorted(v)
    return (v[len(v) // 2] + v[(len(v) - 1) // 2]) / 2 if v else None


def _hm(t):
    return time.strftime("%H:%M", time.localtime(t))


def _when(t):
    return time.strftime("%b %d %H:%M", time.localtime(t))


def wifi_words(s):
    """One sample in words: 'Hall AP, 5 GHz ch 149, -68 dBm, 29 Mbit/s to it, 13 back, 41% resent'. A share from the
    few sends to an idle device says how little it was ('42% resent of just 19.5 KB'), and a sample with no access
    point reads 'not on Wi-Fi' (UniFi still lists a client for a moment after it leaves)."""
    if not s:
        return ""
    if not s.get("ap"):
        return "not on Wi-Fi"
    parts = [s.get("ap") or "?", f"{BANDS.get(s.get('band'), s.get('band') or '')} ch {s.get('channel')}".strip(),
             f"{s.get('signal')} dBm"]
    if s.get("tx_rate"):
        parts.append(f"{s['tx_rate'] / 1000:.0f} Mbit/s to it, {(s.get('rx_rate') or 0) / 1000:.0f} back")
    if s.get("resent_pct") is not None:
        little = s.get("down_bytes") is not None and s["down_bytes"] < WIFI_BUSY_BYTES
        parts.append(f"{s['resent_pct']:.0f}% resent" + (f" of just {fmt_bytes(s['down_bytes'])}" if little else ""))
    return ", ".join(parts)


def _wifi_worse(s):
    """Sorts Wi-Fi samples worst last: the higher resent share that counts, then the weaker signal."""
    return ((s.get("resent_pct") or 0) if s.get("resent_bad") else 0, -(s.get("signal") or 0))


def event_words(e):
    who = e.get("ap") or "?"
    sig = f" at {e['signal']} dBm" if e.get("signal") is not None else ""
    if e["kind"] == "moved":
        return f"moved from {e.get('ap_from') or '?'} to {who}{sig}"
    if e["kind"] == "connected":
        return f"connected to {who}{sig}"
    d = e.get("detail") or {}
    return f"disconnected from {who}{sig}" + (f" after {d['connected_for']}" if (d.get("connected_for") or "").strip()
                                              else "")


def conn_health(c, mac, since, until):
    """Connection health of one device: its internet connections per 5 minutes beside its Wi-Fi record, DNS failures
    and the UniFi gateway's blocks, with the stretches that look wrong put in words."""
    mac = (mac or "").lower()
    ips = [r[0] for r in c.execute("SELECT DISTINCT orig_h FROM conn WHERE orig_mac=? AND ts BETWEEN ? AND ?",
                                   (mac, since - 3600, until)) if r[0] and r[0] not in ("0.0.0.0", "::")]
    rows = {}

    def row(t):
        k = int(t // HEALTH_STEP * HEALTH_STEP)
        if k not in rows:
            rows[k] = {"t": k, "down": 0, "up": 0, "conns": 0, "big": 0, "reset_dev": 0, "reset_srv": 0,
                       "resent_srv": 0, "resent_dev": 0, "no_answer": 0, "rates": [], "hosts": collections.Counter(),
                       "dns_fail": 0, "dns_nx": 0, "flags": []}
        return rows[k]

    servers, downloads = {}, []
    for r in c.execute("""SELECT ts, duration, orig_bytes, resp_bytes, state, history, proto, host, resp_h FROM conn
                          WHERE orig_mac=? AND ts >= ? AND ts < ? AND local_resp=0""", (mac, since, until)):
        if _multicast(r["resp_h"]):
            continue
        if r["proto"] == "tcp" and (r["resp_bytes"] or 0) >= BIG_DOWNLOAD:
            v = servers.setdefault(r["resp_h"], {"ip": r["resp_h"], "host": r["host"], "down": 0, "secs": 0.0,
                                                 "downloads": 0, "resent": 0, "cut": 0})
            v["down"] += r["resp_bytes"]
            v["secs"] += r["duration"] or 0
            v["downloads"] += 1
            downloads.append((r["resp_bytes"], r["duration"]))
            v["resent"] += resends(r["history"], "t")
            v["cut"] += cut_off_by(r["state"], r["history"]) is not None
            v["host"] = v["host"] or r["host"]
        x, down = row(r["ts"]), r["resp_bytes"] or 0
        x["down"] += down
        x["up"] += r["orig_bytes"] or 0
        x["conns"] += 1
        st = r["state"] or ""
        x["no_answer"] += st in NO_ANSWER
        if r["proto"] == "tcp":
            x["resent_srv"] += resends(r["history"], "t")
            x["resent_dev"] += resends(r["history"], "T")
        if down >= BIG_DOWNLOAD:  # cut-offs count on downloads only: services drop small idle connections all the time
            x["big"] += 1
            cut = cut_off_by(st, r["history"])
            x["reset_dev"] += cut == "device"
            x["reset_srv"] += cut == "server"
            if r["proto"] == "tcp" and (r["duration"] or 0) >= 2:
                x["rates"].append(8 * down / r["duration"])
        x["hosts"][r["host"] or r["resp_h"]] += down
    dns_names = collections.Counter()
    if ips:
        ph = ",".join("?" * len(ips))
        for r in c.execute(f"""SELECT ts, query, rcode, answers FROM dns WHERE orig_h IN ({ph}) AND ts >= ? AND ts < ?
                               AND query NOT LIKE '%.local' AND query NOT LIKE '%.arpa'""", (*ips, since, until)):
            ans = (r["answers"] or "").split()
            if r["rcode"] in ("SERVFAIL", "REFUSED") or "0.0.0.0" in ans or "::" in ans:
                row(r["ts"])["dns_fail"] += 1
                dns_names[r["query"]] += 1
            elif r["rcode"] == "NXDOMAIN":
                row(r["ts"])["dns_nx"] += 1
    blocks = []
    try:
        with open(UNIFI_EVENTS) as fh:
            for line in fh:
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if since <= (e.get("ts") or 0) < until and ((e.get("src_mac") or "").lower() == mac
                                                            or e.get("src") in ips):
                    blocks.append({k: e.get(k) for k in ("ts", "event", "dst", "policy", "title")})
    except OSError:
        pass
    wifi = wifi_record(mac, since, until)
    for s in wifi["samples"]:  # a sample at t describes the 5 minutes before it: it goes to the row holding most of
        k = int((s["t"] - HEALTH_STEP / 2) // HEALTH_STEP * HEALTH_STEP)  # them (samples come ~20 s past the mark)
        if since <= k < until:
            row(k).setdefault("wifi", s)

    out_rows, spans, wifi_bad = [], [], []
    for k in sorted(rows):
        x = rows[k]
        x["rate"] = _median(x.pop("rates"))
        hosts = x.pop("hosts")
        x["top"] = hosts.most_common(1)[0][0] if hosts and hosts.most_common(1)[0][1] > 0 else None
        resets = x["reset_dev"] + x["reset_srv"]
        if x["big"] and (resets >= RESTART_MIN or (
                x["resent_srv"] >= RESTART_RESENT and x["resent_srv"] >= RESENT_PER_GB * x["down"] / 1e9
                and x["down"] >= STRUGGLE_MIN_DOWN)):
            x["flags"].append("restarting")
        if x["dns_fail"] >= 3:
            x["flags"].append("dns")
        w = x.get("wifi")
        if w and (w.get("resent_bad") or (w.get("signal") or 0) <= WIFI_WEAK_DBM):
            x["flags"].append("wifi")
            wifi_bad.append(w)
        if x["flags"] and "restarting" in x["flags"]:
            if spans and spans[-1]["end"] == k:
                spans[-1]["end"] = k + HEALTH_STEP
                spans[-1]["rows"].append(x)
            else:
                spans.append({"start": k, "end": k + HEALTH_STEP, "rows": [x]})
        if x["conns"] or x["flags"] or w:
            out_rows.append(x)

    notes = []
    for sp in spans:
        rs = sp["rows"]
        rates = [r["rate"] for r in rs if r["rate"] is not None]
        tops = collections.Counter(r["top"] for r in rs if r["top"])
        ws = [r["wifi"] for r in rs if r.get("wifi")]
        worst = max(ws, key=_wifi_worse) if ws else None
        resent, gb = sum(r["resent_srv"] for r in rs), sum(r["down"] for r in rs) / 1e9
        cut_dev, cut_srv = sum(r["reset_dev"] for r in rs), sum(r["reset_srv"] for r in rs)
        notes.append(
            f"{_hm(sp['start'])}-{_hm(sp['end'])}: downloads struggled: {sum(r['big'] for r in rs)} downloads, "
            f"the servers resent data at least {resent:,} times" + (f" (about {resent / gb:,.0f} per GB)" if gb else "")
            + (f", {cut_dev + cut_srv} cut off (by the device {cut_dev}, by the server {cut_srv})" if cut_dev + cut_srv
               else ", none cut off")
            + (f", about {_median(rates) / 1e6:.1f} Mbit/s per download" if rates else "")
            + (f" ({tops.most_common(1)[0][0]})" if tops else "")
            + (f". Wi-Fi then: {wifi_words(worst)}" if worst else
               (". No Wi-Fi record for then" if not wifi["samples"] else "")) + ".")
    if wifi_bad:
        worst = max(wifi_bad, key=_wifi_worse)
        notes.append(f"Wi-Fi trouble in {len(wifi_bad)} five-minute stretch(es); the worst "
                     f"{_hm(worst['t'] - HEALTH_STEP)}-{_hm(worst['t'])}: {wifi_words(worst)}.")
    for e in wifi["events"]:
        if e["kind"] in ("moved", "disconnected"):
            notes.append(f"{_when(e['t'])}: {event_words(e)}.")
    if dns_names:
        notes.append(f"{sum(dns_names.values())} DNS lookup(s) failed or were blocked, most often "
                     f"{', '.join(n for n, _ in dns_names.most_common(3))}.")
    if blocks:
        notes.append(f"The UniFi gateway blocked {len(blocks)} of its connection(s).")
    srv = sorted(servers.values(), key=lambda v: -v["down"])[:12]
    for v in srv:
        v["bps"] = 8 * v["down"] / v["secs"] if v["secs"] > 0 else None
        v["resent_per_gb"] = round(v["resent"] / (v["down"] / 1e9))
        o = owners.owner(v["ip"]) or {}
        v["owner"] = o.get("short") or o.get("org")
    usual = usual_downloads(c, ips, since)
    if srv and usual:
        down = sum(v["down"] for v in servers.values())
        res = sum(v["resent"] for v in servers.values())
        bps = download_speed(downloads)
        if bps and usual["bps"] and bps < usual["bps"] / 2:
            notes.insert(0, f"Its downloads ran at {bps / 1e6:.1f} Mbit/s with {res / (down / 1e9):,.0f} "
                            f"resends per GB; usual for it: {usual['bps'] / 1e6:.1f} Mbit/s and "
                            f"{usual['resent_per_gb']:,} per GB (the 14 days before). By server below.")
    last = wifi["samples"][-1] if wifi["samples"] else None
    joined = wifi["before"]
    return {"mac": mac, "name": NAMES_DB.name(mac, ips[0] if ips else None), "ips": ips, "since": since,
            "until": until, "notes": notes, "rows": out_rows, "events": wifi["events"], "blocks": blocks,
            "wifi_last": last, "wifi_last_words": wifi_words(last), "joined": joined,
            "joined_words": f"{_when(joined['t'])}: {event_words(joined)}" if joined else "",
            "wifi_first": wifi["first"], "dns_failed": dns_names.most_common(10), "servers": srv, "usual": usual}


def usual_downloads(c, ips, before, days=RETAIN_DAYS):
    """The device's downloads in the days before: their speed (download_speed) and server resends per GB (from its
    addresses, which are indexed; None without at least 100 MB of downloads)."""
    if not ips:
        return None
    ph = ",".join("?" * len(ips))
    down = res = 0
    conns = []
    for r in c.execute(f"""SELECT duration, resp_bytes, history FROM conn WHERE orig_h IN ({ph}) AND ts >= ? AND ts < ?
                           AND proto='tcp' AND resp_bytes >= ? AND local_resp=0""",
                       (*ips, before - days * 86400, before, BIG_DOWNLOAD)):
        down += r["resp_bytes"]
        conns.append((r["resp_bytes"], r["duration"]))
        res += resends(r["history"], "t")
    bps = download_speed(conns)
    if down < 100e6 or not bps:
        return None
    return {"bps": bps, "resent_per_gb": round(res / (down / 1e9)), "down": down}


def q_health(c, p):
    mac = (p.get("mac") or "").lower()
    if not MAC_RE.match(mac):
        return {"error": "mac"}
    try:
        hours = min(max(float(p.get("hours", 24)), 0.25), RETAIN_DAYS * 24)
        until = float(p["until"]) if p.get("until") else time.time()
    except ValueError:
        return {"error": "hours"}
    return conn_health(c, mac, until - hours * 3600, until)


def find_device(c, who):
    """A MAC address for a name (or part of one), an IP address or a MAC: (mac, None), or (None, why not)."""
    who = (who or "").strip().lower()
    if MAC_RE.match(who):
        return who, None
    try:
        ipaddress.ip_address(who)
        r = c.execute("SELECT orig_mac FROM conn WHERE orig_h=? AND orig_mac IS NOT NULL ORDER BY ts DESC LIMIT 1",
                      (who,)).fetchone()
        mac = (r[0] if r else "") or NAMES_DB.by_ip.get(who, "")
        return (mac, None) if mac else (None, f"No device found for {who}")
    except ValueError:
        pass
    hits = sorted({m for m, e in NAMES_DB.by_mac.items()
                   if who in (e.get("name") or "").lower() or who in (e.get("hostname") or "").lower()})
    if len(hits) > 1:
        exact = [m for m in hits if (NAMES_DB.by_mac[m].get("name") or "").lower() == who]
        hits = exact or hits
    if len(hits) == 1:
        return hits[0], None
    return None, "No device by that name." if not hits else "Which one?\n" + "\n".join(
        f"  {m}  {NAMES_DB.by_mac[m].get('name') or NAMES_DB.by_mac[m].get('hostname')}" for m in hits)


def health_cli(argv):
    """`sudo ids-pi health <device> [--hours H] [--at "YYYY-MM-DD HH:MM" | "HH:MM"] [--span MINUTES]`"""
    import argparse
    ap = argparse.ArgumentParser(prog="ids-pi health", description="A device's connection health: its downloads "
                                 "per 5 minutes beside its Wi-Fi (access point, signal, resent share) and what stands out.")
    ap.add_argument("device", help="a name (or part of one), an IP address or a MAC address")
    ap.add_argument("--hours", type=float, default=3, help="the last this many hours (default 3)")
    ap.add_argument("--at", help='centre on this time instead: "18:50" (today) or "2026-01-31 18:50"')
    ap.add_argument("--span", type=float, default=60, help="minutes around --at (default 60)")
    a = ap.parse_args(argv)
    c = db_connect(DB_PATH, ro=True)
    NAMES_DB.refresh()
    mac, why = find_device(c, a.device)
    if not mac:
        print(why)
        return 2
    if a.at:
        try:
            t = time.strptime(a.at if "-" in a.at else time.strftime("%Y-%m-%d ") + a.at, "%Y-%m-%d %H:%M")
        except ValueError:
            print('--at takes "HH:MM" or "YYYY-MM-DD HH:MM"')
            return 2
        mid = time.mktime(t)
        since, until = mid - a.span * 30, mid + a.span * 30
    else:
        until = time.time()
        since = until - a.hours * 3600
    h = conn_health(c, mac, since, until)
    print(f"{h['name'] or '(no name)'}  {mac}  {', '.join(h['ips'][:3])}")
    print(f"{_when(since)} to {_when(until)}")
    if h["wifi_last_words"]:
        print("Wi-Fi (latest sample):", h["wifi_last_words"])
    if h["joined_words"]:
        print("Before that:", h["joined_words"])
    if not h["wifi_first"]:
        print("No Wi-Fi record yet: it needs UniFi (UNIFI=yes in site.env); ids-wifi.timer then writes one every "
              "5 minutes.")
    print("\nWhat stands out:" if h["notes"] else "\nNothing stands out.")
    for n in h["notes"]:
        print(" -", n)
    if h["servers"]:
        print("\nDownloads by server:" + (f"  (usual for it: {h['usual']['bps'] / 1e6:.1f} Mbit/s, "
                                         f"{h['usual']['resent_per_gb']:,} resends per GB)" if h["usual"] else ""))
        for v in h["servers"]:
            speed = "%.1f Mbit/s" % (v["bps"] / 1e6) if v["bps"] else "-"
            print(f"  {v['ip']:15} {fmt_bytes(v['down']):>9} {v['downloads']:3d} downloads {speed:>12} "
                  f"{v['resent_per_gb']:7,} resends/GB  {v['owner'] or '?'}  {v['host'] or ''}")
    print("\n time   down      conns big  cut off   resent      speed      Wi-Fi")
    print("                             dev/srv   srv/dev     per dl")
    for x in h["rows"]:
        w = x.get("wifi")
        speed = "%.1f Mb/s" % (x["rate"] / 1e6) if x["rate"] else "-"
        flags = "  <- " + ", ".join(x["flags"]) if x["flags"] else ""
        print(f" {_hm(x['t'])}  {fmt_bytes(x['down']):>8}  {x['conns']:5d} {x['big']:3d}  "
              f"{x['reset_dev']:3d}/{x['reset_srv']:<3d}  {x['resent_srv']:5d}/{x['resent_dev']:<5d} "
              f"{speed:>9}  {wifi_words(w) if w else '-'}{flags}")
    return 0


DOH_HOSTS = ("dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
             "dns.quad9.net", "dns11.quad9.net", "doh.opendns.com", "dns.nextdns.io", "dns.adguard-dns.com",
             "doh.cleanbrowsing.org", "dns.controld.com", "doh.mullvad.net", "dns.mullvad.net", "1dot1dot1dot1.cloudflare-dns.com")


WATCHED_WHAT = {"remote": "remote control", "tunnel": "tunnel", "hosted": "tunnel address", "bot": "bot service",
                "shared": "chat, paste or file drop", "callback": "attack-test callback"}


def watched_services():
    """The remote-control tools, tunnels and drop services each device has used (ids-analyze keeps the list and
    makes a finding of every first use)."""
    try:
        a = db_connect(ANALYZE_DB, ro=True)
        rows = [dict(r) for r in a.execute("""SELECT s.device, s.cls, s.name, s.first, s.last, s.n, s.sent, s.recv,
            s.host, d.ip FROM svcseen s LEFT JOIN devices d ON d.key = s.device WHERE s.cls != 'iplookup'
            ORDER BY s.cls IN ('remote', 'tunnel') DESC, s.last DESC LIMIT 300""")]
        a.close()
    except sqlite3.Error:
        return []
    for r in rows:
        r["mac"] = r["device"] if MAC_RE.match(r["device"]) else None
        r["dev_name"] = device_label(r["mac"], r["ip"] or r["device"]) or r["ip"] or r["device"]
        r["what"] = WATCHED_WHAT.get(r["cls"], r["cls"])
    return rows


def q_insights(c, p):
    hours = float(p.get("hours", 24))

    def build():
        db = db_connect(any_thread=True)
        try:
            out = insights(db, time.time() - hours * 3600)
        finally:
            db.close()
        out["as_of"] = time.time()
        return out
    return cached_bg(f"insights{hours}", 300, build)


def insights(c, since):
    out = {}
    real = ("query != '' AND query NOT LIKE '%.local' AND query NOT LIKE '%.arpa' AND query NOT LIKE '%.internal' "
            "AND query NOT LIKE '%.lan'")  # internet names only: no local discovery (mDNS) or reverse lookups
    names = c.execute(f"""SELECT query, COUNT(*) n, COUNT(DISTINCT orig_h) devs, SUM(rcode = 'NXDOMAIN') nx,
        COUNT(DISTINCT CASE WHEN rcode = 'NXDOMAIN' THEN orig_h END) nxdevs FROM dns
        WHERE ts > ? AND {real} GROUP BY query""", (since,)).fetchall()
    out["top_queries"] = [{"query": r["query"], "n": r["n"], "devs": r["devs"]}
                          for r in sorted(names, key=lambda r: -r["n"])[:30]]
    out["top_nx"] = [{"query": r["query"], "n": r["nx"], "devs": r["nxdevs"]}
                     for r in sorted((r for r in names if r["nx"]), key=lambda r: -r["nx"])[:30]]
    out["resolvers"] = [dict(r) for r in c.execute("""SELECT orig_mac, orig_h, resp_h, resp_p, MAX(cc) cc, COUNT(*) n
        FROM conn WHERE ts > ? AND local_resp = 0 AND resp_p IN (53, 853) GROUP BY orig_mac, resp_h, resp_p
        ORDER BY n DESC LIMIT 40""", (since,))]
    ph = ",".join("?" * len(DOH_HOSTS))
    out["doh"] = [dict(r) for r in c.execute(f"""SELECT orig_mac, orig_h, host, COUNT(*) n FROM conn WHERE ts > ?
        AND host IN ({ph}) GROUP BY orig_mac, host ORDER BY n DESC LIMIT 40""", (since, *DOH_HOSTS))]
    for r in out["resolvers"] + out["doh"]:
        r["name"] = device_label(r["orig_mac"], r["orig_h"])
    out["services"] = [dict(r) for r in c.execute("""SELECT resp_h, resp_p, proto, MAX(service) service,
        COUNT(DISTINCT orig_h) clients, COUNT(*) n FROM conn WHERE ts > ? AND local_orig = 1 AND local_resp = 1
        AND state IN ('SF','S1','S2','S3','RSTO','RSTR') GROUP BY resp_h, resp_p, proto
        ORDER BY clients DESC, n DESC LIMIT 80""", (since,))]
    for r in out["services"]:
        r["name"] = NAMES_DB.name(ip=r["resp_h"])
    out["software"] = [dict(r) for r in c.execute("""SELECT host, stype, name, version, unparsed, MAX(ts) ts FROM software
        GROUP BY host, name, version ORDER BY host, name LIMIT 300""")]
    for r in out["software"]:
        r["host_name"] = NAMES_DB.name(ip=r["host"])
    out["certs"] = [dict(r) for r in c.execute("""SELECT src, msg, COUNT(*) n, MAX(ts) ts FROM notices WHERE ts > ?
        AND note LIKE 'SSL::%' GROUP BY src, msg ORDER BY n DESC LIMIT 40""", (since,))]
    for r in out["certs"]:
        r["name"] = NAMES_DB.name(ip=r["src"])
    out["long_running"] = long_running(c)
    out["watched"] = watched_services()
    out["udm_events"] = udm_events(since)[:200]
    for e in out["udm_events"]:
        e["verify"] = udm_verify(c, e)
    return out


def pcap_extract(p):
    """Packets of one connection (or one host) in a time window, from the ring and alert captures."""
    t0 = float(p["ts"]) - 5
    t1 = float(p.get("end") or (float(p["ts"]) + float(p.get("dur") or 0))) + 5
    parts = []
    for k in ("a", "b"):
        if p.get(k):
            ipaddress.ip_address(p[k])  # ValueError on anything else
            parts.append(f"host {p[k]}")
    for k in ("ap", "bp"):
        if p.get(k):
            parts.append(f"port {int(p[k])}")
    if not parts:
        raise ValueError("need at least one host")
    filt = " and ".join(parts)
    bpf = f"({filt}) or (vlan and ({filt}))"
    files = [f for f in pcap_files() if f["end"] >= t0 and f["start"] <= t1]
    files.sort(key=lambda f: f["start"])
    # The full recording has everything; once it has rolled past, a detection's saved evidence (its device, whole
    # flagged connection) and then the connection starts. The first that has packets for this wins.
    empty = b""
    for kind in ("ring", "evidence", "starts"):
        out = []
        for f in (f for f in files if f["kind"] == kind):
            try:
                r = subprocess.run(["tcpdump", "-r", f["path"], "-w", "-", bpf], capture_output=True, timeout=120)
            except (subprocess.TimeoutExpired, OSError):  # OSError: no tcpdump (demo mode)
                continue
            header, records = pcap_window(r.stdout, t0, t1)
            if header and not out:
                out.append(header)
                empty = empty or header
            out.extend(records)
        if len(out) > 1:
            return b"".join(out)
    return empty  # nothing in any of them: a valid, empty capture file


def pcap_window(data, t0, t1):
    """Split a classic pcap into (global header, [records inside t0..t1]); tcpdump can't filter by time."""
    import struct
    if len(data) < 24:
        return None, []
    magic = data[:4]
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(magic)
    if not endian:
        return None, []
    scale = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    rec = struct.Struct(endian + "IIII")
    keep, i, n = [], 24, len(data)
    while i + 16 <= n:
        sec, frac, incl, _ = rec.unpack_from(data, i)
        end = i + 16 + incl
        if end > n:
            break
        ts = sec + frac / scale
        if t0 <= ts <= t1:
            keep.append(data[i:end])
        elif ts > t1:
            break
        i = end
    return data[:24], keep


# ------------------------------------------------------------------ monitor keys

# What a read-only monitor key may GET (docs/api.md). Everything else, and every POST, is refused for it.
MONITOR_API = {"/api/status": q_status, "/api/findings": q_findings, "/api/alerts": q_alerts,
               "/api/overview": q_overview}
MONITOR_KEY_RE = re.compile(r"[A-Za-z0-9_-]{32,128}")
MONITOR_NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,40}")
_monitor_seen = {}  # name -> when its last use was written down (once every 5 minutes is plenty)


def monitor_key_name(key):
    """The name of the monitor key `key` is (made by `ids-pi monitor-key`), or None. Only a hash of each key is
    kept, in console.json; the file is read on each request, so a new or revoked key counts at once."""
    if not MONITOR_KEY_RE.fullmatch(key or ""):
        return None
    h = hashlib.sha256(key.encode()).hexdigest()
    for k in load_conf().get("monitor_keys") or []:
        if hmac.compare_digest(h, str(k.get("hash", ""))):
            return str(k.get("name") or "monitor")
    return None


def note_monitor_use(name, ip):
    now = time.time()
    if now - _monitor_seen.get(name, 0) < 300:
        return
    _monitor_seen[name] = now
    try:
        c = db_connect()
        c.execute("INSERT OR REPLACE INTO monitor_use VALUES(?,?,?)", (name, now, ip))
        c.commit()
        c.close()
    except sqlite3.Error:
        pass


def cert_fingerprint():
    """The console certificate's SHA-256 fingerprint, for a program that pins it (the certificate is self-signed)."""
    try:
        der = ssl.PEM_cert_to_DER_cert(open(CERT).read())
    except (OSError, ValueError):
        return None
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def monitor_key_cli(argv):
    """`sudo ids-pi monitor-key [NAME] [--revoke] [--list]` (runs as the console's user, like passwd)."""
    import argparse
    ap = argparse.ArgumentParser(prog="ids-pi monitor-key",
                                 description="A read-only key for another program, such as a monitoring hub: it can "
                                             "read the sensor's status, findings and alerts and change nothing.")
    ap.add_argument("name", nargs="?", default="monitor", help="a name for the key (default: monitor); making a key "
                                                               "with a name that exists replaces that key")
    ap.add_argument("--revoke", action="store_true", help="remove the key with this name")
    ap.add_argument("--list", action="store_true", help="list the keys (names, when made, when last used)")
    a = ap.parse_args(argv)
    conf = load_conf()
    keys = conf.get("monitor_keys") or []
    used = {}
    try:
        c = db_connect()
        used = {r[0]: (r[1], r[2]) for r in c.execute("SELECT name, ts, ip FROM monitor_use")}
        c.close()
    except sqlite3.Error:
        pass
    when = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))  # noqa: E731
    if a.list:
        if not keys:
            print("No monitor keys. Make one with: sudo ids-pi monitor-key <name>")
        for k in keys:
            u = used.get(k.get("name"))
            print(f"  {k.get('name')}: made {when(k.get('created') or 0)}, "
                  + (f"last used {when(u[0])} from {u[1]}" if u else "not used yet"))
        return 0
    if not MONITOR_NAME_RE.fullmatch(a.name):
        print("A name is letters, digits, dots, dashes or underscores (up to 40).", file=sys.stderr)
        return 2
    if a.revoke:
        left = [k for k in keys if k.get("name") != a.name]
        if len(left) == len(keys):
            print(f'There is no monitor key called "{a.name}". See them with: sudo ids-pi monitor-key --list',
                  file=sys.stderr)
            return 1
        conf["monitor_keys"] = left
        save_conf(conf)
        try:
            c = db_connect()
            c.execute("DELETE FROM monitor_use WHERE name=?", (a.name,))
            c.commit()
            c.close()
        except sqlite3.Error:
            pass
        print(f'Revoked "{a.name}". The console refuses it from now on (no restart needed).')
        return 0
    key = secrets.token_urlsafe(32)
    replaced = any(k.get("name") == a.name for k in keys)
    conf["monitor_keys"] = [k for k in keys if k.get("name") != a.name] + [
        {"name": a.name, "hash": hashlib.sha256(key.encode()).hexdigest(), "created": time.time()}]
    save_conf(conf)
    port = SITE.get("console.lan_port", 8443)
    fp = cert_fingerprint()
    print(f'Monitor key "{a.name}"' + (" (replaces the old one, which stops working now)" if replaced else "")
          + ". It's shown this once: copy it now.\n\n"
          f"  {key}\n\n"
          f"It reads, and changes nothing. Send it as the header\n"
          f"  Authorization: Bearer <key>\n"
          f"with GET requests to https://{SITE.name}:{port}" + " (or the sensor's address):\n  "
          + ", ".join(MONITOR_API) + "\n"
          + (f"The console's certificate is self-signed; to pin it, its SHA-256 fingerprint is\n  {fp}\n" if fp else "")
          + f"What each answer holds: {ids_site.DOCS.rstrip('/')}/api.md\n"
          f"Revoke it with: sudo ids-pi monitor-key {a.name} --revoke")
    return 0


# ------------------------------------------------------------------ http

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "ids-console"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # --- auth
    def via_tailscale(self):
        """A request `tailscale serve` passed on with the logged-in tailnet member's identity (Tailscale on only)."""
        return (SITE.on("tailscale") and self.server.local_only and self.client_address[0] == "127.0.0.1"
                and bool(self.headers.get("Tailscale-User-Login")))

    def via_local_tool(self):
        """One of the sensor's own programs (ids-notify, ids-ha-push) with the token only root and the console read."""
        if not (self.server.local_only and self.client_address[0] == "127.0.0.1"):
            return False
        sent = self.headers.get("X-IDS-Token") or ""
        try:
            token = open(LOCAL_TOKEN_FILE).read().strip()
        except OSError:
            return False
        return bool(token) and hmac.compare_digest(sent.encode(), token.encode())

    def session_ok(self):
        cookie = self.headers.get("Cookie", "")
        m = re.search(r"ids_session=([A-Za-z0-9_-]+)", cookie)
        if not m:
            return False
        c = db_connect()
        row = c.execute("SELECT expires FROM sessions WHERE token=?", (hashlib.sha256(m[1].encode()).hexdigest(),)).fetchone()
        c.close()
        return bool(row and row[0] > time.time())

    def authed(self):
        if self.server.dev:
            return True
        if self.server.local_only:
            return self.via_local_tool() or self.via_tailscale()
        return self.session_ok()

    def bearer(self):
        """The key in an `Authorization: Bearer` header on the HTTPS port (a monitor key), or None."""
        h = self.headers.get("Authorization") or ""
        if self.server.local_only or self.server.dev or h[:7].lower() != "bearer ":
            return None
        return h[7:].strip()

    def monitor_get(self, route, p, key):
        """A GET with a monitor key: the listed reads only, whatever else the request carries (a cookie too)."""
        name = monitor_key_name(key)
        if not name:
            return self.send(401, {"error": "unknown or revoked monitor key"}, extra={"WWW-Authenticate": "Bearer"})
        fn = MONITOR_API.get(route)
        if not fn:
            return self.send(403, {"error": "a monitor key reads only " + ", ".join(MONITOR_API)})
        note_monitor_use(name, self.client_address[0])
        c = db_connect()
        try:
            return self.send(200, fn(c, p))
        except (ValueError, sqlite3.Error) as e:
            return self.send(400, {"error": str(e)})
        finally:
            c.close()

    def user(self):
        if self.server.local_only and self.via_local_tool():
            return self.headers.get("X-IDS-Client") or "sensor"
        if self.via_tailscale():
            return self.headers.get("Tailscale-User-Name") or self.headers.get("Tailscale-User-Login") or "you"
        return "you"

    # --- responses
    def send(self, code, body, ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, default=str).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def static(self, name):
        path = os.path.realpath(os.path.join(STATIC, name))
        if not path.startswith(os.path.realpath(STATIC)) or not os.path.isfile(path):
            return self.send(404, {"error": "not found"})
        ctype = {"html": "text/html; charset=utf-8", "js": "text/javascript; charset=utf-8",
                 "css": "text/css; charset=utf-8", "svg": "image/svg+xml", "png": "image/png"}.get(name.rsplit(".", 1)[-1],
                                                                                                   "application/octet-stream")
        self.send(200, open(path, "rb").read(), ctype)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        p = dict(urllib.parse.parse_qsl(u.query))
        route = u.path
        key = self.bearer()
        if key is not None:
            return self.monitor_get(route, p, key)
        if route in ("/login", "/login.html"):
            return self.static("login.html")
        if route in ("/app.css", "/favicon.svg"):
            return self.static(route[1:])
        if not self.authed():
            if self.server.local_only:
                return self.send(403, "This port is for the sensor's own tools and Tailscale Serve. Open the console "
                                      f"at https://<sensor>:{SITE.get('console.lan_port', 8443)} instead.", "text/plain")
            if route.startswith("/api/"):
                return self.send(401, {"error": "login"})
            return self.send(302, "", "text/plain", {"Location": "/login"})
        if route == "/" or route == "/index.html":
            return self.static("index.html")
        if route in ("/app.js",):
            return self.static(route[1:])
        api = {"/api/overview": q_overview, "/api/alerts": q_alerts, "/api/findings": q_findings,
               "/api/devices": q_devices, "/api/device": q_device, "/api/conns": q_conns, "/api/dns": q_dns,
               "/api/rates": q_rates, "/api/reports": q_reports, "/api/capture": q_capture, "/api/status": q_status,
               "/api/rule": q_rule, "/api/behaviour": q_behaviour, "/api/insights": q_insights,
               "/api/evidence": q_evidence, "/api/help": q_help, "/api/blocks": q_blocks,
               "/api/health": q_health}
        if route == "/api/me":
            return self.send(200, {"user": self.user(), "tailscale": self.via_tailscale(), "features": features()})
        if route == "/api/explanations":  # ?k=<item key>&k=... : stored explanations, running ones included
            keys = urllib.parse.parse_qs(u.query).get("k", [])
            return self.send(200, investigate.get(InvestigateCtx, keys))
        if route == "/api/settings":
            c = db_connect()
            rules = normal_rules(c)
            c.close()
            return self.send(200, {"claude": investigate.public_settings(), "usage": investigate.month_usage(InvestigateCtx),
                                   "rules": rules})
        if route == "/api/owners":  # ?ip=a&ip=b : who runs each public address
            ips = urllib.parse.parse_qs(u.query).get("ip", [])[:300]
            return self.send(200, {ip: owners.owner(ip) for ip in ips})
        if route == "/api/pcap":
            try:
                data = pcap_extract(p)
            except (ValueError, KeyError) as e:
                return self.send(400, {"error": str(e)})
            name = f"ids-{p.get('a', 'x')}-{p.get('b', 'x')}-{int(float(p['ts']))}.pcap".replace(":", "_")
            return self.send(200, data, "application/vnd.tcpdump.pcap",
                             {"Content-Disposition": f'attachment; filename="{name}"'})
        if route == "/api/evidencefile":  # ?id=<evidence id>: that detection's saved packets
            eid = p.get("id", "")
            path = os.path.join(EVIDENCE_DIR, eid + ".pcap")
            if not EVIDENCE_ID.match(eid) or not os.path.isfile(path):
                return self.send(404, {"error": "no such evidence"})
            return self.send(200, open(path, "rb").read(), "application/vnd.tcpdump.pcap",
                             {"Content-Disposition": f'attachment; filename="ids-evidence-{eid}.pcap"'})
        if route == "/api/pcapfile":
            files = {os.path.basename(f["path"]): f["path"] for f in pcap_files()}
            path = files.get(p.get("name", ""))
            if not path:
                return self.send(404, {"error": "no such file"})
            return self.send(200, open(path, "rb").read(), "application/vnd.tcpdump.pcap",
                             {"Content-Disposition": f'attachment; filename="{os.path.basename(path)}"'})
        fn = api.get(route)
        if not fn:
            return self.send(404, {"error": "not found"})
        c = db_connect()
        try:
            return self.send(200, fn(c, p))
        except (ValueError, sqlite3.Error) as e:
            return self.send(400, {"error": str(e)})
        finally:
            c.close()

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 65536:
            raise ValueError("too big")
        raw = self.rfile.read(n) if n else b""
        if "json" in (self.headers.get("Content-Type") or ""):
            return json.loads(raw or b"{}")
        return dict(urllib.parse.parse_qsl(raw.decode()))

    def same_origin(self):
        origin = self.headers.get("Origin")
        return not origin or urllib.parse.urlsplit(origin).netloc == self.headers.get("Host")

    def do_POST(self):
        route = urllib.parse.urlsplit(self.path).path
        if self.bearer() is not None:
            try:
                self.body()  # read it first: refusing with it unread resets the connection under the answer
            except (ValueError, json.JSONDecodeError):
                self.close_connection = True
            return self.send(403, {"error": "a monitor key is read-only"})
        if not self.same_origin():
            return self.send(403, {"error": "cross-site request"})
        try:
            b = self.body()
        except (ValueError, json.JSONDecodeError):
            return self.send(400, {"error": "bad body"})
        if route == "/login" and not self.server.local_only:
            conf = load_conf()
            time.sleep(0.5)
            if conf.get("password") and check_pw(b.get("password", ""), conf["password"]):
                token = secrets.token_urlsafe(32)
                c = db_connect()
                c.execute("INSERT INTO sessions VALUES(?,?)", (hashlib.sha256(token.encode()).hexdigest(),
                                                               time.time() + SESSION_DAYS * 86400))
                c.commit()
                c.close()
                return self.send(200, {"ok": True}, extra={"Set-Cookie": f"ids_session={token}; Path=/; HttpOnly; "
                                                           f"Secure; SameSite=Strict; Max-Age={SESSION_DAYS * 86400}"})
            return self.send(401, {"error": "Wrong password" if conf.get("password") else
                                   "No password set yet. On the Pi run: sudo ids-console passwd "
                                   "(or open the console through Tailscale, which needs none)"})
        if not self.authed():
            return self.send(401, {"error": "login"})
        if route == "/api/explain":  # {key, facts}: starts one in the background; the page polls /api/explanations
            try:
                if not (SITE.on("claude") or SITE.on("ollama")):
                    raise ValueError("Explain is off: set CLAUDE=yes (or OLLAMA_URL) in site.env.")
                if not b.get("key"):
                    raise ValueError("no item key")
                return self.send(200, investigate.start(InvestigateCtx, b["key"], explain_facts(b), self.user()))
            except ValueError as e:
                return self.send(503, {"error": str(e)})
        if route == "/api/settings":  # the Claude key and options; the key itself never comes back
            try:
                if DEMO and b.get("api_key"):
                    raise ValueError("Demo mode: keys aren't saved.")
                return self.send(200, {"claude": investigate.save_settings(b, self.user()),
                                       "usage": investigate.month_usage(InvestigateCtx)})
            except (ValueError, TypeError) as e:
                return self.send(400, {"error": str(e)})
        if route == "/api/block":  # {action: block_device|block_address|unblock, target, hours, reason}
            try:
                return self.send(200, file_block_request(b, self.user()))
            except (ValueError, OSError) as e:
                return self.send(400, {"error": str(e)})
        if route == "/api/settings/test":
            return self.send(200, investigate.test_key())
        c = db_connect()
        try:
            if route == "/api/ack":
                key = str(b["key"])[:300]
                if b.get("undo"):
                    c.execute("DELETE FROM acks WHERE key=?", (key,))
                else:
                    hours = float(b.get("snooze_h") or 0)
                    until = time.time() + min(hours, 24 * 30) * 3600 if hours > 0 else None
                    c.execute("INSERT OR REPLACE INTO acks(key, ts, note, until) VALUES(?,?,?,?)",
                              (key, time.time(), str(b.get("note", ""))[:200], until))
            elif route == "/api/normal":  # {key, scope: exact|any_device, label} or {id, remove: true}
                if b.get("remove"):
                    c.execute("DELETE FROM normal_rules WHERE id=?", (int(b["id"]),))
                else:
                    key = str(b["key"])[:300]
                    pattern = normal_pattern(key, b.get("scope", "exact"))
                    c.execute("INSERT OR IGNORE INTO normal_rules(pattern, created, user, label, hits) VALUES(?,?,?,?,0)",
                              (pattern, time.time(), self.user(), str(b.get("label") or key)[:300]))
                    c.execute("DELETE FROM acks WHERE key=?", (key,))  # the rule covers it now
            elif route == "/api/evidence/pin":  # {id, keep: true|false}: kept past 90 days and the 20 GB cap
                eid = str(b["id"])
                if not EVIDENCE_ID.match(eid):
                    raise ValueError("bad id")
                if b.get("keep", True):
                    c.execute("INSERT OR REPLACE INTO evidence_pins(id, ts, user) VALUES(?,?,?)", (eid, time.time(), self.user()))
                else:
                    c.execute("DELETE FROM evidence_pins WHERE id=?", (eid,))
            elif route == "/api/mute":
                if b.get("undo"):
                    c.execute("DELETE FROM muted WHERE sig_id=?", (int(b["sig_id"]),))
                else:
                    c.execute("INSERT OR REPLACE INTO muted VALUES(?,?,?)", (int(b["sig_id"]), time.time(),
                                                                            b.get("signature", "")))
            elif route == "/api/device-note":  # {mac, note}: your own note on a device ("" removes it)
                mac = str(b.get("mac") or "").lower()
                if not MAC_RE.match(mac):
                    raise ValueError("bad device")
                note = str(b.get("note") or "").strip()[:2000]
                if note:
                    c.execute("INSERT OR REPLACE INTO device_notes VALUES(?,?,?,?)", (mac, note, time.time(), self.user()))
                else:
                    c.execute("DELETE FROM device_notes WHERE mac=?", (mac,))
            elif route == "/logout":
                m = re.search(r"ids_session=([A-Za-z0-9_-]+)", self.headers.get("Cookie", ""))
                if m:
                    c.execute("DELETE FROM sessions WHERE token=?", (hashlib.sha256(m[1].encode()).hexdigest(),))
            else:
                return self.send(404, {"error": "not found"})
            c.commit()
            _cache.clear()
            return self.send(200, {"ok": True})
        except (KeyError, ValueError) as e:
            return self.send(400, {"error": str(e)})
        finally:
            c.close()


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, local_only, tls=None, dev=False):
        self.local_only = local_only
        self.dev = dev
        super().__init__(addr, Handler)
        if tls:
            self.socket = tls.wrap_socket(self.socket, server_side=True)

    def handle_error(self, request, client_address):
        pass


def ensure_cert():
    if os.path.exists(CERT) and os.path.exists(KEY):
        return
    n = SITE.name
    san = ",".join([f"DNS:{n}", f"DNS:{n}.local"] + [f"IP:{ip}" for ip in sorted(SENSOR_IPS)])
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", KEY, "-out", CERT, "-days", "3650", "-subj", f"/CN={n}",
                    "-addext", f"subjectAltName={san}"],
                   check=True, capture_output=True)
    os.chmod(KEY, 0o600)


def serve():
    global INGEST
    INGEST = Ingest()
    threading.Thread(target=INGEST.run, daemon=True).start()
    threading.Thread(target=INGEST.sample_rates, daemon=True).start()
    if SITE.get("update_check", True):
        threading.Thread(target=check_for_update, daemon=True).start()
    ensure_cert()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(CERT, KEY)
    lan_port, local_port = int(SITE.get("console.lan_port", 8443)), int(SITE.get("console.local_port", 8099))
    lan = Server((SITE.get("console.lan_bind", "0.0.0.0"), lan_port), local_only=False, tls=tls)
    threading.Thread(target=lan.serve_forever, daemon=True).start()
    local = Server(("127.0.0.1", local_port), local_only=True)
    print(f"ids-console: https://<sensor>:{lan_port} (password) and http://127.0.0.1:{local_port} (the sensor's own "
          f"tools{', Tailscale Serve' if SITE.on('tailscale') else ''})", flush=True)
    local.serve_forever()


def passwd():
    pw = getpass.getpass("New password for the IDS console: ")
    if len(pw) < 8:
        sys.exit("Use at least 8 characters.")
    if getpass.getpass("Again: ") != pw:
        sys.exit("They don't match.")
    conf = load_conf()
    conf["password"] = hash_pw(pw)
    save_conf(conf)
    c = db_connect()
    c.executescript(SCHEMA)
    c.execute("DELETE FROM sessions")
    c.commit()
    print("Password set. Other browsers are signed out.")


def dev(port):
    """Test instance for checking the UI: loopback only, no login, reads the live service's database."""
    srv = Server(("127.0.0.1", port), local_only=False, dev=True)
    print(f"ids-console dev view on http://127.0.0.1:{port} (no login; loopback only)", flush=True)
    srv.serve_forever()


def run_demo(port, root=None):
    """Made-up data in a temporary folder, served on loopback without a login (console/demo.py)."""
    global DEMO
    import demo
    DEMO = True
    configure(demo.build(root))
    demo.patch(sys.modules[__name__])
    srv = Server(("127.0.0.1", port), local_only=False, dev=True)
    print(f"ids-console DEMO on http://127.0.0.1:{port} (made-up data in {SITE.path('console')}; no login; "
          "loopback only). Ctrl+C to stop.", flush=True)
    srv.serve_forever()


configure(ids_site.load())

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "passwd":
        passwd()
    elif len(sys.argv) > 1 and sys.argv[1] == "monitor-key":
        sys.exit(monitor_key_cli(sys.argv[2:]))
    elif len(sys.argv) > 1 and sys.argv[1] == "health":
        sys.exit(health_cli(sys.argv[2:]))
    elif len(sys.argv) > 1 and sys.argv[1] == "notes":
        sys.exit(notes_cli(sys.argv[2:]))
    elif len(sys.argv) > 2 and sys.argv[1] == "dev":
        dev(int(sys.argv[2]))
    elif len(sys.argv) > 1 and sys.argv[1] == "demo":
        run_demo(int(sys.argv[2]) if len(sys.argv) > 2 else 8100, sys.argv[3] if len(sys.argv) > 3 else None)
    else:
        serve()
