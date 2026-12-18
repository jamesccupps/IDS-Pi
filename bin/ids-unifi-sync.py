#!/usr/bin/env python3
"""ids-unifi-sync: device names and the gateway's own blocks, from the UniFi Network API (read only; every 15 min).

Optional: on with UNIFI=yes in site.env, plus a key in /etc/ids/unifi.env. Written for a UniFi OS gateway whose
Network application uses zone-based firewall policies; older versions may name things differently.

- names: every client UniFi knows (its name, hostname, last IP) + UniFi devices -> /etc/ids/names.json, which the
  console, the analysis and the alerts use. New devices get their UniFi name without anyone exporting anything.
- blocks: the system log's SECURITY events (THREAT_BLOCKED = the gateway's intrusion prevention stopped something;
  BLOCKED_BY_FIREWALL = a firewall policy did) -> <unifi>/events.jsonl (14 days) for the console. A THREAT_BLOCKED
  also becomes a low finding (kind "udm_blocked"): the dashboard shows it; no phone alert, because UniFi can
  already send its own.
- rules: your own enabled block/reject firewall policies that name devices (MACs or single IPs) -> <unifi>/
  blocks.json. ids-analyze checks them against the capture: a device cut off from the internet keeps retrying,
  which Zeek's scan detector reads as a scan.
- internet address: the router's own internet address(es), and the home subnets whose traffic to 100.64.0.0/10 (the
  provider's shared CGNAT range) your own block rules drop -> <unifi>/wan.json. ids-analyze uses it to tell
  traffic the router loops back from the provider's other customers. Leaving CGNAT for a public address is a
  finding (kind "unifi_wan"; high when port forwards or UPnP are on: the internet reaches them now).
- Wi-Fi record: <unifi>/wifi.db, 14 days, read by the console's connection-health report (a device page's
  "Connection health" tab, `sudo ids-pi health <device>`). UniFi keeps none of this per device itself.
  - samples: every wireless client every 5 minutes (`--wifi`, ids-wifi.timer; 2 API reads): access point, band,
    channel, signal, both link rates, the retry and send counters (their difference between two samples is the
    share of the access point's sends that had to be resent: a bad link shows 30-40%, a good one 0-2%) and the byte
    counters (tx = towards the device). Plus each access point radio's channel use and client count.
  - events: Wi-Fi connects, disconnects and moves between access points, from the same system log the 15-minute
    run reads anyway (the first run also copies the last 14 days UniFi still has).

Key: /etc/ids/unifi.env (UNIFI_URL=https://<gateway address>, UNIFI_API_KEY=...), ideally a View Only admin's key
(UniFi Network: Settings -> Control Plane -> Integrations). Every API read shows up in UniFi's own audit log, hence
15 minutes and few calls (7, and 2 more when the router's
internet address turns public), plus the Wi-Fi sample's 2 every 5 minutes. Overrides for a run on another machine: UNIFI_ENV, IDS_NAMES_OUT, IDS_UNIFI_DIR,
--no-findings.
"""
import argparse, ipaddress, json, os, re, sqlite3, ssl, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
ENV = os.environ.get("UNIFI_ENV", SITE.get("unifi.env_file"))
NAMES_OUT = os.environ.get("IDS_NAMES_OUT", SITE.path("etc", "names.json"))
DIR = os.environ.get("IDS_UNIFI_DIR", SITE.path("unifi"))
EVENTS = os.path.join(DIR, "events.jsonl")
BLOCKS = os.path.join(DIR, "blocks.json")
STATE = os.path.join(DIR, "state.json")
WAN_OUT = os.path.join(DIR, "wan.json")
WIFI_DB = os.path.join(DIR, "wifi.db")
WIFI_DAYS = 14
CGNAT = ipaddress.ip_network("100.64.0.0/10")
KEEP_DAYS = 14
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # the gateway's certificate is self-signed


def conf():
    out = {}
    try:
        for line in open(ENV, encoding="utf-8-sig"):
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    return out.get("UNIFI_URL", "").rstrip("/"), out.get("UNIFI_API_KEY", "")


def call(base, key, path, body=None):
    req = urllib.request.Request(base + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-API-KEY": key, "Accept": "application/json", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30, context=CTX) as r:
        return json.loads(r.read() or b"null")


def write_json(path, data, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def sync_names(base, key):
    S = "/proxy/network/api/s/default"
    out = {}
    for c in call(base, key, S + "/stat/alluser").get("data", []):
        mac = (c.get("mac") or "").lower()
        if mac:
            out[mac] = {"name": c.get("name") or c.get("hostname") or "", "hostname": c.get("hostname") or "",
                        "ip": c.get("last_ip") or c.get("fixed_ip") or "", "oui": c.get("oui") or ""}
    for c in call(base, key, S + "/stat/sta").get("data", []):
        mac = (c.get("mac") or "").lower()
        e = out.setdefault(mac, {"name": "", "hostname": "", "ip": "", "oui": c.get("oui") or ""})
        e["name"] = c.get("name") or e["name"] or c.get("hostname") or ""
        e["ip"] = c.get("ip") or e["ip"]
        e["network"] = c.get("network") or ""
    devices = call(base, key, S + "/stat/device").get("data", [])
    for d in devices:
        mac = (d.get("mac") or "").lower()
        out[mac] = {"name": d.get("name") or d.get("model") or "", "hostname": "", "ip": d.get("ip") or "",
                    "oui": "Ubiquiti", "network": "infrastructure", "unifi_device": True}
    if len(out) < 5:
        raise ValueError("UniFi returned almost no clients; names.json left as it was")
    write_json(NAMES_OUT, out)
    return len(out), devices


def sync_rules(base, key):
    """Your block/reject policies that name devices, with where they block to (zone name and key)."""
    V2 = "/proxy/network/v2/api/site/default"
    zones = {z.get("_id"): z for z in call(base, key, V2 + "/firewall/zone") or []}
    rules = []
    policies = call(base, key, V2 + "/firewall-policies") or []
    for p in policies:
        if not p.get("enabled") or p.get("predefined") or p.get("action") not in ("BLOCK", "REJECT"):
            continue
        s, d = p.get("source") or {}, p.get("destination") or {}
        macs = [m.lower() for m in s.get("client_macs") or []] if s.get("matching_target") == "CLIENT" else []
        ips = [i for i in s.get("ips") or [] if "/" not in i and "-" not in i] if s.get("matching_target") == "IP" else []
        if not (macs or ips):
            continue
        z = zones.get(d.get("zone_id")) or {}
        rules.append({"name": p.get("name") or "", "action": p.get("action"), "macs": macs, "ips": ips,
                      "dst_zone": z.get("name") or "", "dst_key": z.get("zone_key") or "",
                      "dst_any": d.get("matching_target") == "ANY",
                      "always": (p.get("schedule") or {}).get("mode", "ALWAYS") == "ALWAYS"})
    write_json(BLOCKS, {"ts": time.time(), "rules": rules})
    return len(rules), policies, zones


def wan_addresses(devices):
    """The router's own internet addresses (each WAN port that is up), from UniFi's device list."""
    out = []
    for d in devices or []:
        for k in ("wan1", "wan2"):
            w = d.get(k)
            if not isinstance(w, dict) or not w.get("ip") or w.get("up") is False:
                continue
            try:
                ipaddress.ip_address(w["ip"])
            except ValueError:
                continue
            if w["ip"] not in out:
                out.append(w["ip"])
    return out


def _covers_shared(x):
    try:
        return ipaddress.ip_network(x, strict=False).supernet_of(CGNAT)
    except (ValueError, TypeError):
        return False


def shared_blocks(policies, zones, nets):
    """Home subnets whose traffic to the whole 100.64.0.0/10 range, out to the internet, your own enabled
    block/reject rules drop (any device, any port, all the time). nets: {network id: subnet}."""
    out = []
    for p in policies or []:
        if not p.get("enabled") or p.get("predefined") or p.get("action") not in ("BLOCK", "REJECT"):
            continue
        if (p.get("schedule") or {}).get("mode", "ALWAYS") != "ALWAYS" or (p.get("protocol") or "all") != "all":
            continue
        s, d = p.get("source") or {}, p.get("destination") or {}
        dz = zones.get(d.get("zone_id")) or {}
        if dz.get("zone_key") != "external" and dz.get("name") != "External":
            continue
        if d.get("matching_target") != "IP" or d.get("match_opposite_ips") or d.get("port_matching_type", "ANY") != "ANY":
            continue
        if not any(_covers_shared(x) for x in d.get("ips") or []) or s.get("matching_target", "ANY") != "ANY":
            continue
        for nid in (zones.get(s.get("zone_id")) or {}).get("network_ids") or []:
            if nets.get(nid) and nets[nid] not in out:
                out.append(nets[nid])
    return sorted(out)


def _public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def wan_change(prev, addrs, snap):
    """(severity or None, text) for a new router internet address. Leaving CGNAT for a public address is the one
    that matters: from then on the internet can reach the router, and whatever it forwards."""
    was, now_ = ", ".join(prev), ", ".join(addrs)
    pub = [a for a in addrs if _public(a)]
    if pub and not any(_public(a) for a in prev):
        text = (f"Your router now has its own public internet address, {', '.join(pub)}. Until now it was behind your "
                f"internet provider's shared address (CGNAT: {was}), which nothing on the internet can reach; now "
                f"the internet can reach the router directly.")
        if snap is None:
            return "medium", text + " The IDS couldn't read the port forwards and UPnP this time: check them in UniFi."
        fwd = [f for f in (snap.get("forwards") or {}).values() if f.get("enabled")]
        upnp = bool(snap.get("upnp"))
        if fwd:
            text += (f" {len(fwd)} port forward{'s are' if len(fwd) != 1 else ' is'} on ("
                     f"{', '.join(f.get('name') or f.get('dst_port') or '?' for f in fwd[:4])}): what "
                     f"{'they lead' if len(fwd) != 1 else 'it leads'} to is reachable from the internet now.")
        else:
            text += " No port forwards are on."
        text += " UPnP is on: programs at home can open more ports by themselves." if upnp else " UPnP is off."
        text += " If you didn't ask your provider for a public address, ask them why it changed."
        return ("high" if fwd or upnp else "medium"), text
    if any(_public(a) for a in prev) and not pub:
        return None, f"Your router is behind your internet provider's shared address (CGNAT) again: {now_} (was {was})."
    return None, f"Your router's internet address changed from {was} to {now_}."


def sync_wan(base, key, devices, policies, zones):
    """The router's internet address(es) and the home subnets your rules stop from reaching 100.64.0.0/10 ->
    wan.json. Returns findings: leaving CGNAT for a public address (port forwards and UPnP are read only then)."""
    addrs = wan_addresses(devices)
    try:
        old = json.load(open(WAN_OUT))
    except (OSError, ValueError):
        old = {}
    old = old if isinstance(old, dict) else {}
    blocked = old.get("blocked_subnets") or []
    if policies is not None and zones is not None:
        nets = {}
        for n in call(base, key, "/proxy/network/api/s/default/rest/networkconf").get("data", []):
            try:  # only the id and the subnet are read (VPN networks carry keys in their other fields)
                nets[n.get("_id")] = str(ipaddress.ip_network(n.get("ip_subnet") or "", strict=False))
            except ValueError:
                pass
        blocked = shared_blocks(policies, zones, nets)
    found = []
    if not addrs:
        return found
    prev = old.get("addresses") or []
    if prev and set(prev) != set(addrs):
        snap = None
        if any(_public(a) for a in addrs) and not any(_public(a) for a in prev):
            S = "/proxy/network/api/s/default"
            try:
                fwd = call(base, key, S + "/rest/portforward").get("data", [])
                usg = next((d for d in call(base, key, S + "/get/setting").get("data", []) if d.get("key") == "usg"), {})
                snap = {"forwards": {str(i): {"name": f.get("name") or "", "dst_port": str(f.get("dst_port") or ""),
                                              "enabled": bool(f.get("enabled", True))} for i, f in enumerate(fwd)},
                        "upnp": bool(usg.get("upnp_enabled"))}
            except (urllib.error.URLError, OSError, ValueError, AttributeError):
                snap = None
        sev, text = wan_change(prev, addrs, snap)
        if sev:
            found.append((sev, "unifi_wan", addrs[0], text, f"unifi_wan|{','.join(sorted(addrs))}", 24 * 30))
    write_json(WAN_OUT, {"ts": time.time(), "addresses": addrs,
                         "cgnat": all(ipaddress.ip_address(a) in CGNAT for a in addrs), "blocked_subnets": blocked})
    return found


def fetch_log(base, key, since, until, pages=20):
    """The system log between two times (ms), all categories."""
    rows, page = [], 0
    while page < pages:
        js = call(base, key, "/proxy/network/v2/api/site/default/system-log/all",
                  {"timestampFrom": since, "timestampTo": until, "pageSize": 200, "pageNumber": page})
        data = js.get("data", []) if isinstance(js, dict) else []
        rows += data
        if len(data) < 200:
            break
        page += 1
    return rows


def sync_events(base, key, st):
    """The gateway's blocks (SECURITY events) since the last run; also returns every row fetched (the Wi-Fi record
    takes its connects, disconnects and moves from them)."""
    now = int(time.time() * 1000)
    since = max(st.get("cursor", 0), now - KEEP_DAYS * 86400000)
    rows = fetch_log(base, key, since, now)
    old = []
    try:
        old = [json.loads(l) for l in open(EVENTS) if l.strip()]
    except (OSError, ValueError):
        pass
    known = set(st.get("ids", [])) | {e.get("id") for e in old}  # also what an earlier run stored
    new = []
    for r in rows:
        if r.get("category") != "SECURITY" or r.get("id") in known:
            continue
        p = r.get("parameters") or {}
        src_client = p.get("SRC_CLIENT") or {}
        ev = {"id": r.get("id"), "ts": (r.get("timestamp") or 0) / 1000, "event": r.get("event"),
              "severity": r.get("severity"), "title": r.get("title_raw"),
              "src": (p.get("SRC_IP") or {}).get("id") or src_client.get("ip"),
              "src_name": src_client.get("name") or src_client.get("hostname"),
              "src_mac": src_client.get("id"), "dst": (p.get("DST_IP") or {}).get("id"),
              "policy": (p.get("TRIGGER") or {}).get("name")}
        new.append(ev)
    os.makedirs(DIR, exist_ok=True)
    cut = time.time() - KEEP_DAYS * 86400
    keep = [e for e in old if e.get("ts", 0) > cut] + sorted(new, key=lambda e: e["ts"])
    tmp = EVENTS + ".tmp"
    with open(tmp, "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in keep)
    os.chmod(tmp, 0o644)
    os.replace(tmp, EVENTS)
    st["ids"] = [e["id"] for e in keep][-5000:]
    st["cursor"] = now - 600_000  # overlap 10 minutes: events can be logged a little late
    return new, rows


# ---------------------------------------------------------------- the Wi-Fi record

def wifi_db():
    os.makedirs(DIR, exist_ok=True)
    c = sqlite3.connect(WIFI_DB, timeout=60)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS samples(t REAL, mac TEXT, ip TEXT, ap TEXT, band TEXT, channel INTEGER, signal INTEGER,
        noise INTEGER, tx_rate INTEGER, rx_rate INTEGER, retries INTEGER, attempts INTEGER, retry_pct REAL,
        satisfaction INTEGER, tx_bytes INTEGER, rx_bytes INTEGER, assoc REAL, PRIMARY KEY(mac, t));
    CREATE TABLE IF NOT EXISTS radios(t REAL, ap TEXT, band TEXT, channel INTEGER, busy INTEGER, busy_self INTEGER,
        clients INTEGER, retry_pct REAL, PRIMARY KEY(ap, band, t));
    CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, t REAL, mac TEXT, kind TEXT, ap TEXT, ap_from TEXT,
        band TEXT, channel TEXT, signal INTEGER, prev_signal INTEGER, detail TEXT);
    CREATE INDEX IF NOT EXISTS events_mac ON events(mac, t);
    """)
    try:
        os.chmod(WIFI_DB, 0o644)  # the console (another user) reads it
    except OSError:
        pass
    return c


def _int(v):
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def wifi_sample(base, key, t=None):
    """One sample of every wireless client and every access point radio. Returns (clients, radios)."""
    S = "/proxy/network/api/s/default"
    t = round(t or time.time(), 1)
    devices = call(base, key, S + "/stat/device").get("data", [])
    aps = {(d.get("mac") or "").lower(): d.get("name") or d.get("model") or d.get("mac") for d in devices}
    rows = []
    for x in call(base, key, S + "/stat/sta").get("data", []):
        mac = (x.get("mac") or "").lower()
        if x.get("is_wired") is not False or not mac:
            continue
        ap_mac = (x.get("ap_mac") or "").lower()
        rows.append((t, mac, x.get("ip"), aps.get(ap_mac, ap_mac), x.get("radio"), x.get("channel"), x.get("signal"),
                     x.get("noise"), x.get("tx_rate"), x.get("rx_rate"), x.get("tx_retries"), x.get("wifi_tx_attempts"),
                     x.get("wifi_tx_retries_percentage"), x.get("satisfaction"), x.get("tx_bytes"), x.get("rx_bytes"),
                     x.get("latest_assoc_time") or x.get("assoc_time")))
    radios = []
    for d in devices:
        if d.get("type") != "uap":
            continue
        for r in d.get("radio_table_stats") or []:
            busy = r.get("cu_total")
            own = (r.get("cu_self_rx") or 0) + (r.get("cu_self_tx") or 0)
            radios.append((t, d.get("name") or d.get("mac"), r.get("radio"), r.get("channel"), busy, own,
                           r.get("num_sta"), r.get("tx_retries_pct")))
    c = wifi_db()
    try:
        with c:
            c.executemany("INSERT OR REPLACE INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            c.executemany("INSERT OR REPLACE INTO radios VALUES(?,?,?,?,?,?,?,?)", radios)
            cut = t - WIFI_DAYS * 86400
            c.execute("DELETE FROM samples WHERE t < ?", (cut,))
            c.execute("DELETE FROM radios WHERE t < ?", (cut,))
    finally:
        c.close()
    return len(rows), len(radios)


WIFI_EVENTS = {"CLIENT_CONNECTED_WIRELESS": "connected", "CLIENT_DISCONNECTED_WIRELESS": "disconnected",
               "CLIENT_ROAMED": "moved"}


def wifi_event(r):
    """A system-log row -> an events row, or None when it isn't a Wi-Fi connect, disconnect or move."""
    if r.get("category") != "CLIENT_DEVICES":
        return None
    kind = WIFI_EVENTS.get(re.sub(r"_\d+$", "", r.get("key") or r.get("event") or ""))
    if not kind or not r.get("id"):
        return None
    p = r.get("parameters") or {}
    val = lambda k: (p.get(k) or {}).get("name") if isinstance(p.get(k), dict) else None  # noqa: E731
    mac = ((p.get("CLIENT") or {}).get("id") or "").lower() if isinstance(p.get("CLIENT"), dict) else ""
    if not mac:
        return None
    detail = {}
    if kind == "disconnected":
        detail = {"connected_for": val("DURATION"), "up": val("DATA_UP"), "down": val("DATA_DOWN"),
                  "busy": val("AVG_UTILIZATION"), "interference": val("AVG_INTERFERENCE")}
    elif kind == "connected":
        detail = {"how": val("WIFI_STATS")}
    detail["name"] = (p.get("CLIENT") or {}).get("name") or (p.get("CLIENT") or {}).get("hostname")
    detail = {k: v.strip() for k, v in detail.items() if isinstance(v, str) and v.strip()}
    return (r["id"], (r.get("timestamp") or 0) / 1000, mac, kind, val("DEVICE") or val("DEVICE_TO"), val("DEVICE_FROM"),
            val("RADIO_BAND"), val("CHANNEL"), _int(val("SIGNAL_STRENGTH")), _int(val("PREVIOUS_SIGNAL_STRENGTH")),
            json.dumps(detail, sort_keys=True))


def wifi_events(base, key, rows):
    """Store the Wi-Fi rows of this run's system log; on the first run also the last 14 days UniFi still keeps."""
    c = wifi_db()
    try:
        if not c.execute("SELECT 1 FROM events LIMIT 1").fetchone():
            now = int(time.time() * 1000)
            rows = list(rows) + fetch_log(base, key, now - WIFI_DAYS * 86400000, now, pages=100)
        evs = [e for e in map(wifi_event, rows) if e]
        with c:
            c.executemany("INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?,?,?,?,?)", evs)
            c.execute("DELETE FROM events WHERE t < ?", (time.time() - WIFI_DAYS * 86400,))
        return len(evs)
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-findings", action="store_true")
    ap.add_argument("--wifi", action="store_true", help="only record a Wi-Fi sample (every 5 minutes, ids-wifi.timer)")
    a = ap.parse_args()
    base, key = conf()
    os.makedirs(DIR, exist_ok=True)
    if a.wifi:  # its own small run: state.json stays the 15-minute run's
        if not SITE.on("unifi") and "UNIFI_ENV" not in os.environ:
            print("off: UNIFI=no in site.env")
        elif not (base and key):
            print("off: no key in", ENV)
        else:
            n, r = wifi_sample(base, key)
            print(f"Wi-Fi sample: {n} wireless client(s), {r} radio(s)")
        return
    try:
        st = json.load(open(STATE))
    except (OSError, ValueError):
        st = {}
    if not SITE.on("unifi") and "UNIFI_ENV" not in os.environ:
        st.update(configured=False, last_run=time.time())
        write_json(STATE, st)
        print("off: UNIFI=no in site.env")
        return
    if not (base and key):
        st.update(configured=False, last_run=time.time())
        write_json(STATE, st)
        print("off: no key in", ENV)
        return
    st["configured"] = True
    msg, found = [], []
    devices, policies, zones, rows = [], None, None, []
    try:
        n, devices = sync_names(base, key)
        msg.append(f"{n} names")
        new, rows = sync_events(base, key, st)
        msg.append(f"{len(new)} new UniFi block event(s)")
        st["error"] = None
    except (urllib.error.URLError, OSError, ValueError) as e:
        st["error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
        new = []
    try:  # separate: a failure here leaves blocks.json to go stale (then nothing counts as blocked)
        n, policies, zones = sync_rules(base, key)
        msg.append(f"{n} device block rule(s)")
        st["rules_error"] = None
    except (urllib.error.URLError, OSError, ValueError, AttributeError, TypeError) as e:
        st["rules_error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
    try:  # separate too: names and rules don't depend on it
        found = sync_wan(base, key, devices, policies, zones)
        msg.append("internet address " + ("read" if devices else "unknown"))
        st["wan_error"] = None
    except (urllib.error.URLError, OSError, ValueError, AttributeError, TypeError, KeyError) as e:
        st["wan_error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
    try:  # the Wi-Fi record's connects, disconnects and moves (the samples are the 5-minute run's)
        if rows:
            msg.append(f"{wifi_events(base, key, rows)} Wi-Fi event(s)")
        st["wifi_error"] = None
    except (urllib.error.URLError, OSError, ValueError, sqlite3.Error) as e:
        st["wifi_error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
    st["last_run"] = time.time()
    write_json(STATE, st)
    threats = [e for e in new if e["event"] == "THREAT_BLOCKED"]
    if a.no_findings:
        for f in found:
            print("(finding, not recorded)", f[0], f[1], f[2], "|", f[3])
    elif threats or found:
        import importlib.util
        spec = importlib.util.spec_from_file_location("ida", os.path.join(HERE, "ids-analyze.py"))
        ida = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ida)
        c, names = ida.db(), ida.Names()
        for e in threats:
            ida.finding(c, "low", "udm_blocked", e.get("dst") or e.get("src") or "",
                        f"The UniFi gateway blocked an intrusion attempt from {names.label(e['src'], e['src'])} to "
                        f"{names.label(e['dst'], e['dst'])}", key=f"udm|{e['id']}", dedupe_h=24 * 365)
        for sev, kind, dev, text, k, dedupe in found:
            ida.finding(c, sev, kind, dev, text, key=k, dedupe_h=dedupe)
        c.commit()
        c.close()
    print("; ".join(msg) + "".join(f"; {k}: {st[k]}" for k in ("error", "rules_error", "wan_error", "wifi_error")
                                   if st.get(k)))


if __name__ == "__main__":
    main()
