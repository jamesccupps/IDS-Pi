#!/usr/bin/env python3
"""ids-notify: send what needs a look to your phone through ntfy (every 2 minutes, ids-notify.timer).

Sources since the last run: Suricata alerts ranked high/medium (not muted), threat-intel matches, malicious-domain /
scan notices (the console's database, as they happen), and the analysis's medium/high findings (anomalies, new
devices, IoT into the LAN, uploads, sensor problems...). Nothing from the sensor's own IP, nothing marked fine.

Delivery: ntfy's JSON publishing (https://docs.ntfy.sh/publish/): POST <url> {topic, title, message, priority, tags,
click, actions, sequence_id}. Works with ntfy.sh, a self-hosted ntfy, or anything else that accepts that format.
site.json "notify": url, quiet_hours, actions; the topic (which works like a password on a public server) is kept in
/etc/ids/notify-topic and an optional access token in /etc/ids/notify-token (both root-only; `ids-notify-setup`
writes them). Off until notify is enabled in site.json and the topic file exists.

Priorities: high 4, medium 3; in the quiet hours medium is 2 (listed, no pop-up). Sensor problems use a sequence id,
so "back to normal" clears the alert. `--test` sends one test alert; `--status` prints the state; `--dry HOURS`
prints what the last HOURS would have sent.

- "It's normal" rules (console table normal_rules): matching items are never sent; each skip counts as a hit.
- Claude triage: with Explain set up and triage on (console Settings), each medium/high item first gets an
  explanation through the console's local API (the same item key the dashboard uses, so the answer is there too).
  This run waits up to 75 s for it; what isn't ready waits in state["pending"] for the next runs, at most ~100 s
  for a high item and ~200 s for a medium one, then goes out without a verdict. The message starts with the verdict
  and a one-line summary. Harmless / Probably harmless: sent quietly (priority 2), not at all, or as usual
  (Settings); Concerning: always priority 4. A recent explanation of the same item (24 h) is reused.
- Buttons (site.json notify.actions): Acknowledge, Snooze 1h, It's normal. The phone's ntfy app sends them straight
  to the console, so console_url must be reachable from the phone and let the request in (see the README).
- An address-scan notice from a device your own UniFi rule cuts off from the internet is not sent when ids-analyze
  confirmed the block in the capture within the last 24 hours (blocked.json; an hour with answered connections
  removes it) and the rule still exists (blocks.json, kept fresh by ids-unifi-sync): the device is retrying, not
  scanning. Port scans and the hourly LAN-scan check still alert. The console marks it too.
"""
import argparse, json, os, re, sqlite3, sys, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
NCONF = SITE.get("notify")
TOPIC_FILE = NCONF["topic_file"]
TOKEN_FILE = NCONF["token_file"]
STATE = SITE.path("analyze", "notify.json")
CONSOLE_DB = SITE.path("console", "console.db")
ANALYZE_DB = SITE.path("analyze", "state.db")
NAMES_FILE = SITE.path("etc", "names.json")
SENSOR_IPS = SITE.sensor_ips
REALTIME_NOTES = ("DomainIntel::", "Scan::", "SSH::Password_Guessing")
MAX_PER_RUN, MAX_PER_HOUR = int(NCONF.get("max_per_run", 6)), int(NCONF.get("max_per_hour", 20))
# Zeek's own names for what it noticed, in plain words (the same list as the console's NOTE_TITLES)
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


COOLDOWN = int(NCONF.get("cooldown_min", 30)) * 60  # same kind, same device: one alert per 30 min (the console shows all)
BLOCKED_STATE = SITE.path("analyze", "blocked.json")
BLOCK_RULES = SITE.path("unifi", "blocks.json")
BLOCKED_FRESH = 24 * 3600  # ids-analyze's BLOCKED_FRESH_H: a quiet night mustn't bring the morning alert back
RETRY_NOTES = ("Scan::Address_Scan",)  # many servers, few ports: retrying looks like this (a port scan still alerts)
skipped_blocked = []  # scan notices left off the phone this run (blocked devices retrying)


def blocked_ips():
    """{home IP: rule name} for devices whose UniFi internet block the capture confirmed recently."""
    rules = load(BLOCK_RULES, {})
    if time.time() - (rules.get("ts") or 0) > 2 * 3600:
        return {}
    live = {r.get("name") for r in rules.get("rules") or []}
    return {e["ip"]: e["rule"] for e in load(BLOCKED_STATE, {}).values()
            if e.get("ip") and e.get("rule") in live and time.time() - e.get("ts", 0) < BLOCKED_FRESH}


def load(path, default):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return default


def save_state(st):
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE)


def ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)


def name_of(ip, names):
    e = names.get(ip)
    return f"{e} ({ip})" if e else ip


def hidden_by_ack(acks, key, last):
    """The console's rule: acknowledged = hidden until it happens again; snoozed = hidden until the time."""
    a = acks.get(key)
    if not a:
        return False
    at, until = a
    return until > time.time() if until else (last or 0) <= at


def rule_matches(pattern, key):
    p, k = pattern.split("|"), (key or "").split("|")
    return len(p) == len(k) and all(a == "*" or a == b for a, b in zip(p, k))


def normal_rules():
    try:
        c = ro(CONSOLE_DB)
        rules = c.execute("SELECT id, pattern FROM normal_rules").fetchall()
        c.close()
        return rules
    except sqlite3.Error:
        return []


def drop_normal(items, hits=None):
    """Items no "It's normal" rule covers. hits: {rule id: count} filled with what was dropped."""
    rules = normal_rules()
    out = []
    for it in items:
        r = next((rid for rid, pat in rules if it[7] and rule_matches(pat, it[7])), None)
        if r is None:
            out.append(it)
        elif hits is not None:
            hits[r] = hits.get(r, 0) + 1
    return out


def count_hits(hits, now):
    if not hits:
        return
    try:
        c = sqlite3.connect(CONSOLE_DB, timeout=10)
        c.executemany("UPDATE normal_rules SET hits = COALESCE(hits, 0) + ?, last_hit = ? WHERE id = ?",
                      [(n, now, rid) for rid, n in hits.items()])
        c.commit()
        c.close()
    except sqlite3.Error:
        pass


# ---------------------------------------------------------------- Claude triage (through the console)

LOCAL = f"http://127.0.0.1:{SITE.get('console.local_port', 8099)}"  # the console's loopback listener
LOCAL_TOKEN_FILE = SITE.path("etc", "local-api-token")  # proves to it that a request comes from this sensor's tools
VERDICTS = ("Probably harmless", "Harmless", "Worth a look", "Concerning")


def local_api(path, body=None, timeout=15):
    try:
        token = open(LOCAL_TOKEN_FILE).read().strip()
    except OSError:
        token = ""
    req = urllib.request.Request(LOCAL + path, data=json.dumps(body).encode() if body is not None else None,
                                 method="POST" if body is not None else "GET",
                                 headers={"Content-Type": "application/json", "X-IDS-Token": token,
                                          "X-IDS-Client": "ids-notify"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def triage_settings():
    """The console's Claude settings when triage applies (a key is saved and triage is on), else None."""
    try:
        s = local_api("/api/settings")["claude"]
        return s if s.get("configured") and s.get("triage", True) else None
    except Exception:
        return None


def explanations(keys):
    if not keys:
        return {}
    try:
        return local_api("/api/explanations?" + "&".join("k=" + urllib.parse.quote(k, safe="") for k in keys))
    except Exception:
        return {}


def verdict_of(text):
    m = re.match(r"\s*\**\s*Verdict\s*\**\s*:?\s*\**\s*([^\n*]+)", text or "", re.I)
    if not m:
        return None
    v = m.group(1).strip().lower()
    return next((x for x in VERDICTS if v.startswith(x.lower())), None)


def in_short(text):
    m = re.search(r"^\s*\**In short\**\s*:?\s*\**\s*(.+)$", text or "", re.I | re.M)
    if m:
        return m.group(1).strip(" *")[:240]
    body = re.sub(r"^\s*\**\s*Verdict[^\n]*\n?", "", text or "", flags=re.I).strip()
    first = re.split(r"(?<=[.!?])\s", body, maxsplit=1)[0] if body else ""
    return first[:240]


def collect(cursor, now, names, hits=None):
    """[(severity, title, message, click_path, seq, clear_seq, cooldown_key, ack_key)] new since cursor."""
    items = []
    c = ro(CONSOLE_DB)
    acks = {r[0]: (r[1], r[2]) for r in c.execute("SELECT key, ts, until FROM acks")}
    muted = {r[0] for r in c.execute("SELECT sig_id FROM muted")}
    for sig, sigid, rank, n, src, dst, host, last in c.execute(
            """SELECT signature, sig_id, MIN(rank), COUNT(*), MIN(src_ip), MIN(dest_ip), MAX(host), MAX(ts) FROM alerts
               WHERE ts > ? AND ts <= ? AND rank <= 2 GROUP BY sig_id""", (cursor, now)):
        if sigid in muted or src in SENSOR_IPS or hidden_by_ack(acks, f"alert|{sigid}", last):
            continue
        items.append(("high" if rank == 1 else "medium", sig,
                      f"{name_of(src, names)} → {name_of(dst, names)}{' (' + host + ')' if host else ''}"
                      f"{f' · {n} times' if n > 1 else ''}", f"#/alerts?sig={sigid}&sev=0", None, None,
                      f"alert|{sigid}|{src}", f"alert|{sigid}"))
    for orig, ind, srcs, n, last in c.execute("""SELECT orig_h, indicator, sources, COUNT(*), MAX(ts) FROM intel
            WHERE ts > ? AND ts <= ? GROUP BY orig_h, indicator""", (cursor, now)):
        key = f"intel|{orig}|{ind}"
        if orig in SENSOR_IPS or hidden_by_ack(acks, key, last):
            continue
        items.append(("medium" if srcs == "Tor exit list" else "high", "Threat-intel match",
                      f"{name_of(orig, names)} reached {ind} (on {srcs})", "#/overview", None, None, key, key))
    blocked = blocked_ips()
    for note, src, msg, n, last in c.execute("""SELECT note, src, MAX(msg), COUNT(*), MAX(ts) FROM notices WHERE ts > ? AND ts <= ?
            AND (note LIKE 'DomainIntel::%' OR note LIKE 'Scan::%' OR note = 'SSH::Password_Guessing')
            GROUP BY note, src""", (cursor, now)):
        key = f"notice|{note}|{src}"
        if src in SENSOR_IPS or hidden_by_ack(acks, key, last):
            continue
        if note.startswith(RETRY_NOTES) and src in blocked:
            skipped_blocked.append((key, blocked[src]))
            continue
        title = note_title(note)
        items.append(("high", title, f"{name_of(src, names)}: {msg}" + (f" (+{n - 1} more)" if n > 1 else ""),
                      "#/overview", None, None, key, key))
    c.close()
    a = ro(ANALYZE_DB)
    for key, sev, kind, detail, last in a.execute("""SELECT key, severity, kind, detail, last FROM findings
            WHERE last > ? AND last <= ? AND (severity IN ('high', 'medium') OR kind = 'sensor_ok')""", (cursor, now)):
        if hidden_by_ack(acks, key, last) or kind == "intel" or (kind == "notice" and any(x in detail for x in REALTIME_NOTES)):
            continue
        if kind == "sensor":
            check = key.split("|")[1]
            items.append((sev, "Sensor problem", detail, "#/status", "ids-sensor-" + check, None, None, key))
        elif kind == "sensor_ok":
            check = key.split("|")[1]
            items.append(("low", "Sensor OK", detail, "#/status", None, "ids-sensor-" + check, None, None))
        else:
            title = {"anomaly": "Unusual behaviour", "new_device": "New device", "into_lan": "IoT device reached into the LAN",
                     "upload": "Big upload", "scan_hosts": "Possible scan", "scan_ports": "Possible port scan",
                     "dns_nxdomain": "Suspicious DNS lookups", "dns_tunnel": "Possible DNS tunnelling",
                     "inbound": "Connection from the internet", "beacon_ip": "Regular check-ins to a bare IP",
                     "decoy": "Something touched the decoy", "retro_intel": "Past contact with a newly listed threat",
                     "new_software": "New software on a device", "ja4_malware": "Known-malware fingerprint",
                     "new_domain": "Newly registered domain", "notice": "Zeek notice",
                     "unknown_to_unifi": "Device UniFi doesn't know", "ip_conflict": "One IP address, two devices",
                     "unifi_block_leak": "A UniFi block isn't working",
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
                     "vuln_device": "A device runs software with a known exploited flaw"
                     }.get(kind, kind.replace("_", " ").capitalize())
            m = NOTICE_RE.match(detail) if kind == "notice" else None
            if m:  # "Zeek notice X from <device>: ..." reads as its own title + the rest
                title, detail = note_title(m.group(1)), note_detail(m.group(2))
            items.append((sev, title, detail, "#/findings", None, None, None, key))  # findings are deduplicated already
    a.close()
    return drop_normal(items, hits)


def ack_actions(console, key, label=""):
    """ntfy http action buttons: the phone's ntfy app sends the request to the console (site.json notify.actions)."""
    def one(text, path, body):
        return {"action": "http", "label": text, "url": console + path, "method": "POST",
                "headers": {"Content-Type": "application/json"}, "body": json.dumps(body), "clear": True}
    return [one("Acknowledge", "/api/ack", {"key": key}), one("Snooze 1h", "/api/ack", {"key": key, "snooze_h": 1}),
            one("It's normal", "/api/normal", {"key": key, "scope": "exact", "label": label[:200]})]


def clock(ts):
    lt = time.localtime(ts)
    return f"{int(time.strftime('%I', lt))}:{time.strftime('%M %p', lt)}"


def gb(b):
    return f"{(b or 0) / 1e9:.1f} GB"


def digest(names):
    """The morning summary (after the 6:30 report): one quiet note."""
    now = time.time()
    since = now - 86400
    c = ro(CONSOLE_DB)
    acks = {r[0]: (r[1], r[2]) for r in c.execute("SELECT key, ts, until FROM acks")}
    lines = []
    look = [i for i in collect(since, now, names) if i[0] in ("high", "medium") and not i[5]]
    titles = sorted({i[1] for i in look})
    lines.append(f"Needs a look: {len(look)}" + (f" ({', '.join(titles[:4])}{'…' if len(titles) > 4 else ''})" if look else " · all clear"))
    ranks = dict(c.execute("SELECT rank, COUNT(*) FROM alerts WHERE ts > ? GROUP BY rank", (since,)).fetchall())
    lines.append(f"Alerts: {ranks.get(1, 0)} high · {ranks.get(2, 0)} medium · {ranks.get(3, 0)} low · {ranks.get(4, 0):,} info")
    hs = int(since // 3600 * 3600)
    up, down = c.execute("SELECT SUM(up), SUM(down) FROM roll_dev WHERE hour >= ?", (hs,)).fetchone()
    top = c.execute("SELECT mac, MIN(ip), SUM(up + down) b FROM roll_dev WHERE hour >= ? GROUP BY mac ORDER BY b DESC LIMIT 1",
                    (hs,)).fetchone()
    dev_names = load(NAMES_FILE, {})
    top_name = ((dev_names.get(top[0]) or {}).get("name") or names.get(top[1]) or top[1]) if top else "—"
    lines.append(f"Internet: {gb(down)} down, {gb(up)} up · busiest: {top_name} ({gb(top[2]) if top else '—'})")
    c.close()
    a = ro(ANALYZE_DB)
    devs, ready = a.execute("SELECT COUNT(*), SUM(hours >= 36) FROM baselines").fetchone()
    unusual = a.execute("SELECT COUNT(*) FROM scores WHERE flagged = 1 AND endt > ?", (since,)).fetchone()[0]
    newdev = a.execute("SELECT COUNT(*) FROM findings WHERE kind = 'new_device' AND first > ?", (since,)).fetchone()[0]
    earlier = a.execute("SELECT COUNT(*) FROM findings WHERE kind = 'sensor' AND last > ?", (since,)).fetchone()[0]
    a.close()
    current = [p[1] for p in (load(SITE.path("analyze", "watchdog.json"), {}).get("problems") or {}).values()]
    sensor_txt = ("; ".join(current[:2]) if current else "all good") + (
        f" ({earlier} note{'s' if earlier != 1 else ''} from the last day on the Status page)" if earlier and not current else "")
    lines.append(f"Learning: {ready or 0} of {devs or 0} devices learned · {unusual} unusual hour(s) · {newdev} new device(s)")
    try:
        ring = SITE.path("pcap_ring")
        oldest = min(os.path.getmtime(os.path.join(ring, f)) for f in os.listdir(ring))
        keep = f"every packet for the last {(now - oldest) / 86400:.1f} days"
    except (OSError, ValueError):
        keep = "packet store unknown"
    bk = load(SITE.path("analyze", "backup.json"), {})
    bk_txt = f"backup {clock(bk['last'])} ({bk.get('size', '?')})" \
        if bk.get("last") and now - bk["last"] < 36 * 3600 else "NO backup in the last day"
    lines.append(f"Sensor: {sensor_txt} · {keep} · {bk_txt}")
    return {"title": "Network summary", "message": "\n".join(lines), "priority": 2, "tags": ["bar_chart"]}


def _headers():
    h = {"Content-Type": "application/json", "User-Agent": "ids-pi-notify/1.0"}
    try:
        token = open(TOKEN_FILE).read().strip()
    except OSError:
        token = ""
    if token:
        h["Authorization"] = "Bearer " + token
    return h


def post(server, payload):
    """Publish one message: ntfy's JSON publishing (POST to the server's root URL with the topic in the body)."""
    req = urllib.request.Request(server.rstrip("/"), data=json.dumps(payload).encode(), method="POST",
                                 headers=_headers())
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.status


def clear(server, topic, seq):
    """Clear an earlier message by its sequence id (ntfy: PUT /<topic>/<sequence_id>/clear). Some ntfy-compatible
    servers only accept POST there; a server that can't clear at all is fine: the "back to normal" note still goes."""
    url = f"{server.rstrip('/')}/{urllib.parse.quote(topic, safe='')}/{urllib.parse.quote(seq, safe='')}/clear"
    for method in ("PUT", "POST"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=b"", method=method, headers=_headers()),
                                        timeout=15) as r:
                return r.status
        except urllib.error.HTTPError as e:
            if e.code not in (404, 405):
                return e.code
    return None


def read_topic():
    """The ntfy topic, or "" when notifications are off (site.json) or not set up yet (ids-notify-setup)."""
    if not SITE.on("notify"):
        return ""
    try:
        return open(TOPIC_FILE).read().strip()
    except OSError:
        return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true", help="send one test alert")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--dry", type=float, metavar="HOURS", help="print what the last HOURS would send; send nothing")
    ap.add_argument("--digest", action="store_true", help="send the morning summary")
    ap.add_argument("--print-digest", action="store_true", help="print the morning summary; send nothing")
    a = ap.parse_args()
    server = NCONF["url"]
    console = (SITE.get("console_url") or "").rstrip("/")
    q0, q1 = NCONF.get("quiet_hours") or [22, 7]
    buttons = bool(NCONF.get("actions")) and bool(console)
    st = load(STATE, {})
    if a.status:
        print(json.dumps(st, indent=1))
        return
    now = time.time()
    if a.print_digest or a.digest:
        names = {e["ip"]: e.get("name") or e.get("hostname") for e in load(NAMES_FILE, {}).values()
                 if e.get("ip") and (e.get("name") or e.get("hostname"))}
        d = digest(names)
        if a.print_digest:
            print(d["title"] + "\n" + d["message"])
            return
        topic = read_topic()
        if not topic:
            print("off: notify isn't enabled in site.json, or no topic in", TOPIC_FILE)
            return
        post(server, {"topic": topic, **({"click": console + "/#/reports"} if console else {}), **d})
        print("digest sent")
        return
    if a.dry:
        names = {e["ip"]: e.get("name") or e.get("hostname") for e in load(NAMES_FILE, {}).values()
                 if e.get("ip") and (e.get("name") or e.get("hostname"))}
        for item in collect(now - a.dry * 3600, now, names):
            print(" | ".join(str(x) for x in item if x is not None))
        for key, rule in skipped_blocked:
            print(f"(not sent: {key}, a device retrying against your UniFi rule \"{rule}\")")
        return
    topic = read_topic()
    if not topic:
        st.update(configured=False, last_run=now)
        st.pop("error", None)
        save_state(st)
        print("off: notify isn't enabled in site.json, or no topic in", TOPIC_FILE)
        return
    st["configured"] = True
    sent = [t for t in st.get("sent", []) if now - t < 86400]
    if a.test:
        msg = {"topic": topic, "title": f"{SITE.name} test", "priority": 3, "tags": ["white_check_mark"],
               "message": "Phone alerts from your network monitor work."
               + (" Try a button: it reaches the dashboard and clears this alert." if buttons else "")}
        if console:
            msg["click"] = console + "/"
        if buttons:
            msg["actions"] = ack_actions(console, "test|buttons")
        post(server, msg)
        sent.append(now)
        st.update(sent=sent, sent_24h=len(sent), last_sent=now, error=None)
        save_state(st)
        print("test alert sent")
        return
    cursor = st.get("cursor") or now - 600  # first run: only the last 10 minutes
    names = {}
    try:
        for mac, e in load(NAMES_FILE, {}).items():
            if e.get("ip") and (e.get("name") or e.get("hostname")):
                names.setdefault(e["ip"], e.get("name") or e.get("hostname"))
    except AttributeError:
        pass
    hits = {}
    try:
        items = collect(cursor, now, names, hits)
    except sqlite3.Error as e:
        st.update(error=f"database: {e}", last_run=now)
        save_state(st)
        print("database error:", e)
        return
    count_hits(hits, now)
    hour_local = time.localtime(now).tm_hour
    quiet = hour_local >= q0 or hour_local < q1
    rank = {"high": 0, "medium": 1, "low": 2}
    recent = {k: t for k, t in st.get("recent", {}).items() if now - t < COOLDOWN}
    items = [i for i in items if not (i[6] and i[6] in recent)]

    # Claude triage: new medium/high items wait for an explanation (or a time limit) before they go out
    tri = triage_settings()
    pend = st.get("pending", {})
    ready = []  # (item, explanation or None)
    started = False
    for it in items:
        sev, title, msg, path, seq, clear_seq, ckey, akey = it
        if not (tri and akey and not clear_seq and sev in ("high", "medium") and not akey.startswith("sensor|")):
            ready.append((it, None))
            continue
        if akey not in pend:
            pend[akey] = {"item": list(it), "since": now, "started": False}
    if tri and pend:
        have = explanations(list(pend))
        for k, p in pend.items():
            ex = have.get(k)
            if p["started"] or (ex and ex.get("status") == "done" and now - (ex.get("ts") or 0) < 86400):
                p["started"] = True  # running, or a recent answer to reuse
                continue
            it = p["item"]
            facts = {"what": it[1], "title": it[1], "detail": it[2], "severity": it[0]}
            if k.startswith("alert|"):
                facts["sid"] = k.split("|")[1]
            try:
                local_api("/api/explain", {"key": k, "facts": facts})
                p["started"] = started = True
            except urllib.error.HTTPError as e:
                if e.code != 503:  # 503 = busy or the daily limit: stays queued until its time is up
                    p["started"] = True
            except (urllib.error.URLError, OSError):
                pass
        deadline = now + (75 if started else 0)
        while True:
            have = explanations(list(pend))
            waiting = [k for k in pend if (have.get(k) or {}).get("status") == "running"]
            if not waiting or time.time() >= deadline:
                break
            time.sleep(5)
        t = time.time()
        for k, p in list(pend.items()):
            ex = have.get(k)
            limit = 100 if p["item"][0] == "high" else 200
            if (ex and ex.get("status") in ("done", "error") and p["started"]) or t - p["since"] > limit or not tri:
                ready.append((tuple(p["item"]), ex if ex and ex.get("status") == "done" else None))
                del pend[k]
    elif not tri:
        for k, p in list(pend.items()):  # triage switched off meanwhile: send what was waiting
            ready.append((tuple(p["item"]), None))
            del pend[k]
    st["pending"] = pend

    ready.sort(key=lambda x: (rank.get(x[0][0], 3), x[1] is None))
    last_hour = [t for t in sent if now - t < 3600]
    error, n_sent, n_hidden = None, 0, 0
    budget = max(0, min(MAX_PER_RUN, MAX_PER_HOUR - len(last_hour)))
    plain = [i for i, _ in ready if not i[5]]
    harmless_mode = (tri or {}).get("harmless", "quiet")
    for (sev, title, msg, path, seq, clear_seq, ckey, akey), ex in ready:
        try:
            if clear_seq:  # a sensor problem went away: clear its alert, then say so quietly
                clear(server, topic, clear_seq)
                post(server, {"topic": topic, "title": title, "message": msg, "priority": 2,
                              "tags": ["white_check_mark"], **({"click": console + "/" + path} if console else {})})
                continue
            v = verdict_of(ex["text"]) if ex else None
            if v in ("Harmless", "Probably harmless") and harmless_mode == "hide":
                n_hidden += 1  # on the dashboard with Claude's answer, not on the phone
                if ckey:
                    recent[ckey] = now
                continue
            if budget <= 0:
                continue
            if budget == 1 and len(plain) > n_sent + 1:  # the last slot: a summary of what's left
                rest = len(plain) - n_sent
                post(server, {"topic": topic, "title": f"{rest} more things need a look",
                              "message": "; ".join(i[1] for i in plain[n_sent:n_sent + 5]),
                              "priority": 3, "tags": ["warning"], **({"click": console + "/#/overview"} if console else {})})
                n_sent += 1
                budget = 0
                sent.append(now)
                continue
            prio = 4 if sev == "high" else (2 if quiet else 3)
            tags = ["rotating_light" if sev == "high" else "warning"]
            body = msg
            if v:
                body = f"Claude: {v} — {in_short(ex['text'])}\n\n{msg}"
                if v == "Concerning":
                    prio, tags = 4, ["rotating_light"]
                elif v in ("Harmless", "Probably harmless"):
                    tags = ["white_check_mark"]
                    if harmless_mode == "quiet":
                        prio = 2
            payload = {"topic": topic, "title": title, "message": body[:1500], "priority": prio, "tags": tags}
            if console:
                payload["click"] = console + "/" + path
            if seq:
                payload["sequence_id"] = seq
            if akey and buttons:
                payload["actions"] = ack_actions(console, akey, title)
            post(server, payload)
            n_sent += 1
            budget -= 1
            sent.append(now)
            if ckey:
                recent[ckey] = now
        except (urllib.error.URLError, OSError) as e:
            error = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
            break
    if error is None:
        st["cursor"] = now  # on a failure the same items are tried again next run
    hidden = [t for t in st.get("hidden", []) if now - t < 86400] + [now] * n_hidden
    st.update(sent=sent, sent_24h=len(sent), last_run=now, error=error, recent=recent, hidden=hidden,
              hidden_24h=len(hidden))
    if n_sent:
        st["last_sent"] = now
    save_state(st)
    print(f"{len(items)} new item(s), {len(pend)} waiting for Claude, {n_sent} sent"
          + (f", {n_hidden} kept off the phone (harmless)" if n_hidden else "")
          + (f", {len(skipped_blocked)} scan notice(s) from a blocked device retrying" if skipped_blocked else "")
          + (f", {sum(hits.values())} skipped as normal" if hits else "") + (f", error: {error}" if error else ""))


if __name__ == "__main__":
    main()
