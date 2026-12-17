#!/usr/bin/env python3
"""ids_site: the one place every ids-pi program gets its site settings from.

The settings live in /etc/ids/site.json (or the file named by $IDS_SITE, used by the tests and demo mode). The
installer writes that file from site.env:

    python3 ids_site.py from-env site.env > /etc/ids/site.json     # convert (and check) site.env
    python3 ids_site.py check [site.json]                           # check a site.json
    python3 ids_site.py get pcap.max_gb                             # one value, for shell scripts

In a program:

    import ids_site
    SITE = ids_site.load()
    SITE.net_of("192.168.1.20")       # -> "LAN"
    SITE.path("analyze", "state.db")  # -> /var/lib/ids-analyze/state.db

Only the Python standard library is used, so every program (and the tests, on any OS) can import it.
"""
import copy, ipaddress, json, os, re, shlex, sys

VERSION = "0.9.3"
REPO = "jamesccupps/IDS-Pi"                        # where releases, docs and updates come from
HOMEPAGE = "https://jamesccupps.github.io/IDS-Pi/"
DOCS = f"https://github.com/{REPO}/blob/main/docs"
PATH = "/etc/ids/site.json"
ENV_PATH = "/etc/ids/site.env"                     # your answers to `ids-pi setup` (site.json is made from it)

# Every setting with its default. Optional integrations are all off until site.env (or site.json) turns them on.
DEFAULTS = {
    "sensor_name": "ids-pi",
    "sensor_ips": [],          # the sensor's own management address(es): its own traffic is never alerted on
    "capture_iface": "eth0",   # the port plugged into the switch's mirror port
    "zeek_workers": 2,         # Zeek processes sharing the capture port (1 = standalone)
    "kernel_bypass": True,     # Suricata drops flows it's done with in the kernel (eBPF, built by the installer)
    "ics": False,              # building automation: Zeek's BACnet analyzer (installer only)
    "networks": {},            # name -> CIDR: everything on these counts as "your network"
    "gateways": [],            # the router's address on each network
    "iot_networks": [],        # stricter checks (new domains/countries, reaching into the LAN, new TLS software)
    "guest_networks": [],      # any connection from here into another of your networks is a finding
    "allowed_into_lan": [],    # [[source IP, destination IP], ...]: IoT -> LAN pairs your firewall allows on purpose
    "expected_uploads": [],    # [{"pattern": regex on the server name, "why": text}]: known big uploads (backups)
    "network_notes": "",       # a sentence or two about your network for Explain (router, CGNAT, ...)
    "home_country": "",        # two-letter code: the console marks other countries (empty = mark none)
    "console_url": "",         # where links in phone alerts point, e.g. https://192.168.1.250:8443
    "console": {"lan_bind": "0.0.0.0", "lan_port": 8443, "local_port": 8099},
    "notify": {
        "enabled": False,
        "url": "https://ntfy.sh",           # an ntfy server (ntfy.sh, self-hosted) or anything that accepts ntfy's JSON
        "topic_file": "/etc/ids/notify-topic",
        "token_file": "/etc/ids/notify-token",  # optional: an ntfy access token (sent as a Bearer token)
        "quiet_hours": [22, 7],             # medium alerts arrive silently between these hours
        "actions": False,                   # Acknowledge / Snooze / It's normal buttons (see the README)
        "max_per_run": 6, "max_per_hour": 20, "cooldown_min": 30,
    },
    "tailscale": {"enabled": False},        # the console behind `tailscale serve`; Tailscale-aware labels
    "unifi": {"enabled": False, "env_file": "/etc/ids/unifi.env"},
    "respond": {"enabled": False, "protect": []},  # one-click blocking through UniFi (needs a key that can change settings)
    "home_assistant": {"enabled": False, "url": "", "webhook_file": "/etc/ids/ha-webhook"},
    "claude": {"enabled": False},           # Explain with the Claude API (the key is pasted on the Settings page)
    "ollama": {"enabled": False, "url": "", "model": "llama3.1:8b"},  # Explain with a local model instead
    "decoy": {"enabled": True, "ignore": []},
    "update_check": True,      # the console asks GitHub once a day whether a newer release exists
    "pcap": {"max_gb": 120, "min_free_gb": 30, "starts_gb": 80},
    "evidence": {"keep_days": 90, "max_gb": 20},
    "backup": {"dir": "/mnt/sdbackup", "keep": 14},
    "paths": {
        "etc": "/etc/ids",
        "zeek": "/opt/zeek",
        "zeek_logs": "/opt/zeek/logs",
        "zeek_intel": "/opt/zeek/share/zeek/site/intel",
        "eve": "/var/log/suricata/eve.json",
        "suricata_rules": "/var/lib/suricata/rules/suricata.rules",
        "pcap_ring": "/srv/pcap",
        "pcap_starts": "/var/log/suricata/pcap",
        "evidence": "/srv/evidence",
        "evidence_state": "/var/lib/ids-evidence",
        "analyze": "/var/lib/ids-analyze",
        "console": "/var/lib/ids-console",
        "console_app": "/opt/ids-console",
        "intel": "/var/lib/ids-intel",
        "unifi": "/var/lib/ids-unifi",
        "respond": "/var/lib/ids-respond",
        "decoy": "/var/lib/ids-decoy",
        "geoip": "/var/lib/GeoIP",
        "sbin": "/usr/local/sbin",
    },
}


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Site:
    """The settings, with the network helpers every program needs."""

    def __init__(self, data=None):
        self.data = _merge(DEFAULTS, data or {})
        d = self.data
        self.name = d["sensor_name"]
        self.networks = {n: ipaddress.ip_network(c, strict=False) for n, c in d["networks"].items()}
        self.gateways = set(d["gateways"])
        self.sensor_ips = set(d["sensor_ips"])
        self.iface = d["capture_iface"]
        self.iot = set(d["iot_networks"])
        self.guest = set(d["guest_networks"])
        self.allowed_into_lan = {tuple(p) for p in d["allowed_into_lan"]}

    # ---- values
    def get(self, dotted, default=None):
        cur = self.data
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def on(self, feature):
        """Is an optional integration turned on? (notify, tailscale, unifi, home_assistant, claude, ollama, decoy)"""
        return bool(self.get(feature + ".enabled", False))

    def path(self, key, *parts):
        return os.path.join(self.data["paths"][key], *parts)

    # ---- networks
    def net_of(self, ip):
        """The name of your network an address belongs to, or None (the internet, or not an address)."""
        try:
            a = ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return None
        for name, net in self.networks.items():
            if a in net:
                return name
        return None

    def is_internal(self, ip):
        return self.net_of(ip) is not None

    def is_iot(self, ip):
        return self.net_of(ip) in self.iot

    def is_guest(self, ip):
        return self.net_of(ip) in self.guest

    def trusted_networks(self):
        """Your own networks that are neither IoT nor guest (the ones an IoT device shouldn't reach into)."""
        return [n for n in self.networks if n not in self.iot and n not in self.guest]


def load(path=None):
    """The site settings: $IDS_SITE, else /etc/ids/site.json. A missing file gives the defaults (no networks), so a
    program still starts; `ids_site.py check` says what's wrong."""
    path = path or os.environ.get("IDS_SITE") or PATH
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    return Site(data)


def for_root(root, data=None):
    """Settings with every path moved under `root` (tests and demo mode: never the real system's files)."""
    d = _merge(DEFAULTS, data or {})
    d["paths"] = {k: os.path.join(root, v.lstrip("/")) for k, v in DEFAULTS["paths"].items()}
    d["notify"]["topic_file"] = os.path.join(root, "etc/ids/notify-topic")
    d["notify"]["token_file"] = os.path.join(root, "etc/ids/notify-token")
    d["unifi"]["env_file"] = os.path.join(root, "etc/ids/unifi.env")
    d["home_assistant"]["webhook_file"] = os.path.join(root, "etc/ids/ha-webhook")
    d["backup"]["dir"] = os.path.join(root, "mnt/backup")
    return d


# ------------------------------------------------------------------ checks

def problems(d):
    """Mistakes in a settings dict, as sentences (empty = fine)."""
    out = []
    nets = {}
    for name, cidr in (d.get("networks") or {}).items():
        try:
            nets[name] = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            out.append(f"network {name}: {cidr!r} isn't a network (use e.g. 192.168.1.0/24)")
    if not nets:
        out.append("no networks: set NETWORKS to your own networks, e.g. \"LAN=192.168.1.0/24\"")
    inside = lambda ip: any(ipaddress.ip_address(ip) in n for n in nets.values())
    for key in ("sensor_ips", "gateways"):
        for ip in d.get(key) or []:
            try:
                if nets and not inside(ip):
                    out.append(f"{key}: {ip} isn't in any of your networks")
            except ValueError:
                out.append(f"{key}: {ip!r} isn't an IP address")
    for key in ("iot_networks", "guest_networks"):
        for n in d.get(key) or []:
            if n not in nets:
                out.append(f"{key}: no network called {n!r} (names: {', '.join(nets) or 'none'})")
    for pair in d.get("allowed_into_lan") or []:
        try:
            [ipaddress.ip_address(x) for x in pair]
            if len(pair) != 2:
                raise ValueError
        except (ValueError, TypeError):
            out.append(f"allowed_into_lan: {pair!r} should be two addresses (source, destination)")
    for e in d.get("expected_uploads") or []:
        try:
            re.compile(e["pattern"])
        except (re.error, KeyError, TypeError):
            out.append(f"expected_uploads: {e!r} needs a valid 'pattern'")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", str(d.get("sensor_name", ""))):
        out.append("sensor_name: lower-case letters, digits and dashes only")
    if (d.get("respond") or {}).get("enabled") and not (d.get("unifi") or {}).get("enabled"):
        out.append("UNIFI_BLOCKING needs UNIFI=yes (blocking goes through your UniFi gateway)")
    for x in (d.get("respond") or {}).get("protect") or []:
        if not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", str(x)):
            try:
                ipaddress.ip_address(str(x))
            except ValueError:
                out.append(f"BLOCK_PROTECT: {x!r} isn't a MAC or an IP address")
    for feat, key in (("home_assistant", "url"), ("ollama", "url")):
        if (d.get(feat) or {}).get("enabled") and not (d.get(feat) or {}).get(key):
            out.append(f"{feat} is on but has no {key}")
    return out


# ------------------------------------------------------------------ site.env -> site.json

def parse_env(text):
    """KEY=value lines (shell-style quotes and # comments) -> dict. Nothing is executed."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        try:
            parts = shlex.split(v, comments=True)
        except ValueError:
            parts = [v]
        out[k] = " ".join(parts)
    return out


def _num(v):
    f = float(v)
    return int(f) if f.is_integer() else f


def _yes(v):
    return str(v).strip().lower() in ("1", "yes", "y", "true", "on")


def from_env(env):
    """site.env's variables (see site.env.example) -> a settings dict for site.json."""
    g = lambda k, d="": (env.get(k) or d).strip()
    words = lambda k: g(k).split()
    nets = {}
    for item in words("NETWORKS"):
        name, _, cidr = item.partition("=")
        nets[name.replace("_", " ")] = cidr
    d = {
        "sensor_name": g("SENSOR_NAME", "ids-pi"),
        "sensor_ips": words("SENSOR_IP"),
        "capture_iface": g("CAPTURE_IFACE", "eth0"),
        "zeek_workers": int(g("ZEEK_WORKERS", "2")),
        "kernel_bypass": _yes(g("KERNEL_BYPASS", "yes")),
        "ics": _yes(g("ICS", "no")),
        "networks": nets,
        "gateways": words("GATEWAYS"),
        "iot_networks": [n.replace("_", " ") for n in words("IOT_NETS")],
        "guest_networks": [n.replace("_", " ") for n in words("GUEST_NETS")],
        "allowed_into_lan": [p.split(">", 1) for p in words("ALLOWED_INTO_LAN") if ">" in p],
        "network_notes": g("NETWORK_NOTES"),
        "home_country": g("HOME_COUNTRY").upper(),
        "console_url": g("CONSOLE_URL").rstrip("/"),
        "notify": {"enabled": _yes(g("NOTIFY", "no")), "url": g("NTFY_URL", "https://ntfy.sh").rstrip("/"),
                   "actions": _yes(g("NTFY_ACTIONS", "no"))},
        "tailscale": {"enabled": _yes(g("TAILSCALE", "no"))},
        "unifi": {"enabled": _yes(g("UNIFI", "no"))},
        "respond": {"enabled": _yes(g("UNIFI_BLOCKING", "no")), "protect": words("BLOCK_PROTECT")},
        "home_assistant": {"enabled": bool(g("HOME_ASSISTANT_URL")), "url": g("HOME_ASSISTANT_URL").rstrip("/")},
        "claude": {"enabled": _yes(g("CLAUDE", "no"))},
        "ollama": {"enabled": bool(g("OLLAMA_URL")), "url": g("OLLAMA_URL").rstrip("/"),
                   "model": g("OLLAMA_MODEL", "llama3.1:8b")},
        "decoy": {"enabled": _yes(g("DECOY", "yes")), "ignore": words("DECOY_IGNORE")},
        "update_check": _yes(g("UPDATE_CHECK", "yes")),
        "pcap": {"max_gb": _num(g("PCAP_MAX_GB", "120")), "min_free_gb": _num(g("PCAP_MIN_FREE_GB", "30")),
                 "starts_gb": _num(g("STARTS_MAX_GB", "80"))},
        "evidence": {"keep_days": int(g("EVIDENCE_KEEP_DAYS", "90")), "max_gb": _num(g("EVIDENCE_MAX_GB", "20"))},
        "backup": {"dir": g("BACKUP_DIR", "/mnt/sdbackup")},
    }
    qh = words("QUIET_HOURS")
    if len(qh) == 2:
        d["notify"]["quiet_hours"] = [int(qh[0]), int(qh[1])]
    if not d["console_url"] and d["sensor_ips"]:
        d["console_url"] = f"https://{d['sensor_ips'][0]}:8443"
    return d


def main(argv):
    if len(argv) >= 2 and argv[0] == "from-env":
        with open(argv[1], encoding="utf-8") as f:
            d = from_env(parse_env(f.read()))
        bad = problems(d)
        if bad:
            sys.stderr.write("site.env has problems:\n  - " + "\n  - ".join(bad) + "\n")
            return 1
        print(json.dumps(d, indent=1))
        return 0
    if argv and argv[0] == "check":
        path = argv[1] if len(argv) > 1 else (os.environ.get("IDS_SITE") or PATH)
        with open(path, encoding="utf-8") as f:
            bad = problems(_merge(DEFAULTS, json.load(f)))
        print("\n".join(bad) if bad else f"{path}: OK")
        return 1 if bad else 0
    if len(argv) == 2 and argv[0] == "get":
        v = load().get(argv[1])
        if v is None:
            return 1
        print(" ".join(map(str, v)) if isinstance(v, list) else (str(v).lower() if isinstance(v, bool) else v))
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
