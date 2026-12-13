#!/usr/bin/env python3
"""ids-evidence: keep the packets of every detection, so it can be analysed later.

Every 5 minutes (ids-evidence.timer): the detections since the last run that matter, the same kinds that can reach
the phone. These are Suricata alerts ranked high/medium (not muted), threat-intel matches, Zeek's malicious-domain
/ scan / SSH-guessing notices, and the analysis's medium/high findings. Skipped: the sensor's own traffic, "It's
normal" rules, and the address-scan notices of a device your UniFi rule blocks (blocked.json, see ids-analyze).

For each one, the device's packets from the full recording (pcap ring) around it go into one file:
- the flagged connection (the device <-> the other address, and the ports when known): every packet, whole;
- the device's other connections: the first 100 packets of each, cut to 512 bytes (headers, DNS, TLS hellos), so
  it shows everything the device talked to and how, without a big download's bulk (a PC pulling a large file at
  gigabit speed writes tens of GB in minutes; five minutes of that, whole, would fill the store).
Window: 5 minutes either side for what happens live (alerts, intel, notices); for an hourly finding, whose time is
the analysis run rather than the moment, the hour before it (decoy touches and past contacts: their own time).
It waits until the recording file holding the window's end is closed (the ring starts a new file every 10
minutes). When the full recording has already rolled past the window, it uses the connection-start store instead
(first ~1 MB of each connection, ~18 days).

Result: <evidence>/<id>.pcap + <id>.json (what, when, which device, the item key the dashboard's Explain answer
uses, packet counts, notes). Kept 90 days and at most 20 GB (site.json "evidence"; oldest go first), except the ones
pinned on the dashboard (console table evidence_pins, "Keep"). One file per detection key an hour, at most 20 files
an hour.

Options: --dry HOURS (what the last HOURS would save; writes nothing), --status, --backfill HOURS (how far back the
very first run looks; default 48). Test overrides: IDS_EVIDENCE_DIR, IDS_EVIDENCE_STATE (or IDS_SITE).
"""
import argparse, glob, hashlib, ipaddress, json, os, re, shutil, sqlite3, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
EVIDENCE_DIR = os.environ.get("IDS_EVIDENCE_DIR", SITE.path("evidence"))
STATE = os.environ.get("IDS_EVIDENCE_STATE", SITE.path("evidence_state", "state.json"))
CONSOLE_DB = SITE.path("console", "console.db")
ANALYZE_DB = SITE.path("analyze", "state.db")
BLOCKED_STATE = SITE.path("analyze", "blocked.json")
BLOCK_RULES = SITE.path("unifi", "blocks.json")
PCAP_RING = SITE.path("pcap_ring")
PCAP_STARTS = SITE.path("pcap_starts")
SENSOR_IPS = SITE.sensor_ips
HOME_NETS = list(SITE.networks.values())
DECOY_IP = sorted(SITE.sensor_ips)[0] if SITE.sensor_ips else None  # ids-decoy listens on the sensor itself

WINDOW = 300            # live detections: 5 minutes either side
FINDING_BEFORE = 3900   # an hourly finding: the 65 minutes before the run that made it
CTX_PKTS = 100          # the device's other connections: first packets of each
CTX_SNAP = 512          # ... cut to this many bytes
FLAG_MAX = 300e6        # the flagged connection beyond this: cut to CTX_SNAP too (timing stays, bulk doesn't)
CTX_MAX = 200e6         # context beyond this: no more (noted)
KEEP_DAYS = float(SITE.get("evidence.keep_days", 90))
MAX_BYTES = float(SITE.get("evidence.max_gb", 20)) * 1e9
DEDUP_S = 3600          # the same detection key: one file an hour
MAX_PER_HOUR = 20
PENDING_MAX_AGE = 12 * 3600
RUN_BUDGET = 240        # seconds of building per run (the timer fires every 5 minutes)
BACKFILL_H = 48
REALTIME_NOTES = ("DomainIntel::", "Scan::", "SSH::Password_Guessing")
SKIP_KINDS = {"intel", "sensor", "sensor_ok"}


def now():
    return time.time()


def load(path, default):
    try:
        return json.load(open(path))
    except (OSError, ValueError):
        return default


def save_json(path, data, mode=0o644):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def ro(path):
    return sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)


def is_home(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in HOME_NETS)


def is_ip(x):
    try:
        ipaddress.ip_address(x)
        return True
    except (ValueError, TypeError):
        return False


def rule_matches(pattern, key):
    p, k = pattern.split("|"), (key or "").split("|")
    return len(p) == len(k) and all(a == "*" or a == b for a, b in zip(p, k))


def blocked_ips():
    """ids-notify's test: devices whose UniFi internet block the capture confirmed in the last 24 h."""
    rules = load(BLOCK_RULES, {})
    if now() - (rules.get("ts") or 0) > 2 * 3600:
        return {}
    live = {r.get("name") for r in rules.get("rules") or []}
    return {e["ip"]: e["rule"] for e in load(BLOCKED_STATE, {}).values()
            if e.get("ip") and e.get("rule") in live and now() - e.get("ts", 0) < 24 * 3600}


# ---------------------------------------------------------------- what to save

def detections(since, until):
    """[item] for everything worth keeping in (since, until]. An item: source, ts (the moment), t0/t1 (window),
    dev (home IP), peer (other IP or None), ports, severity, title, detail, key (the dashboard's item key, which
    its Claude answer uses), dedup (one file per this an hour)."""
    items = []
    c = ro(CONSOLE_DB)
    muted = {r[0] for r in c.execute("SELECT sig_id FROM muted")}
    try:
        rules = [r[0] for r in c.execute("SELECT pattern FROM normal_rules")]
    except sqlite3.Error:
        rules = []
    for ts, sid, sig, rank, src, sp, dst, dp, proto in c.execute(
            """SELECT ts, sig_id, signature, rank, src_ip, src_port, dest_ip, dest_port, proto FROM alerts
               WHERE ts > ? AND ts <= ? AND rank <= 2 ORDER BY ts""", (since, until)):
        if sid in muted or src in SENSOR_IPS:
            continue
        dev, peer, ports = (src, dst, (sp, dp)) if is_home(src) or not is_home(dst) else (dst, src, (dp, sp))
        items.append({"source": "alert", "ts": ts, "t0": ts - WINDOW, "t1": ts + WINDOW, "dev": dev, "peer": peer,
                      "ports": [p for p in ports if p], "proto": (proto or "").lower(),
                      "severity": "high" if rank == 1 else "medium", "title": sig,
                      "detail": f"{src}:{sp} -> {dst}:{dp} ({proto})", "key": f"alert|{sid}",
                      "dedup": f"alert|{sid}|{src}|{dst}"})
    for ts, orig, resp, ind, srcs in c.execute(
            "SELECT ts, orig_h, resp_h, indicator, sources FROM intel WHERE ts > ? AND ts <= ? ORDER BY ts", (since, until)):
        if orig in SENSOR_IPS:
            continue
        dev, peer = (orig, resp) if is_home(orig) or not is_home(resp) else (resp, orig)
        items.append({"source": "intel", "ts": ts, "t0": ts - WINDOW, "t1": ts + WINDOW, "dev": dev,
                      "peer": peer if is_ip(peer) else None, "ports": [],
                      "severity": "medium" if srcs == "Tor exit list" else "high", "title": "Threat-intel match",
                      "detail": f"{orig} -> {ind} (on {srcs})", "key": f"intel|{orig}|{ind}", "dedup": f"intel|{orig}|{ind}"})
    blocked = blocked_ips()
    for ts, note, msg, src, dst, port in c.execute(
            """SELECT ts, note, msg, src, dst, port FROM notices WHERE ts > ? AND ts <= ?
               AND (note LIKE 'DomainIntel::%' OR note LIKE 'Scan::%' OR note = 'SSH::Password_Guessing') ORDER BY ts""",
            (since, until)):
        if src in SENSOR_IPS or (note == "Scan::Address_Scan" and src in blocked):
            continue
        dev, peer = (src, dst) if is_home(src) or not is_home(dst or "") else (dst, src)
        items.append({"source": "notice", "ts": ts, "t0": ts - WINDOW, "t1": ts + WINDOW, "dev": dev,
                      "peer": peer if is_ip(peer) else None, "ports": [port] if port else [],
                      "severity": "high", "title": {"DomainIntel::Malicious_Domain": "Malicious domain"}.get(note, note),
                      "detail": f"{src}: {msg}", "key": f"notice|{note}|{src}", "dedup": f"notice|{note}|{src}"})
    a = ro(ANALYZE_DB)
    dev_ip = dict(a.execute("SELECT key, ip FROM devices").fetchall())
    for key, sev, kind, dev, detail, last in a.execute(
            """SELECT key, severity, kind, device, detail, last FROM findings WHERE last > ? AND last <= ?
               AND severity IN ('high', 'medium') ORDER BY last""", (since, until)):
        if kind in SKIP_KINDS or (kind == "notice" and any(x in detail for x in REALTIME_NOTES)):
            continue
        ip = dev if is_ip(dev) else dev_ip.get(dev)
        parts = key.split("|")
        peer, ports, t0, t1 = None, [], last - FINDING_BEFORE, last
        if kind == "inbound":
            # inbound|<home ip>|<outside ip>; older versions ended the key with the whole text
            m = re.search(r"answered: ([0-9a-fA-F.:]+?)(?: \(|\s->)", detail)
            peer = parts[2] if len(parts) == 3 and is_ip(parts[2]) else (m[1] if m else None)
            ip = parts[1] if is_ip(parts[1]) else ip
            ports = [int(x) for x in re.findall(r"\):(\d+)", detail)]
        elif kind == "into_lan" and len(parts) == 4:
            peer, ports = parts[2], [int(parts[3])] if parts[3].isdigit() else []
        elif kind in ("beacon_ip", "scan_ports", "upload") and len(parts) >= 3 and is_ip(parts[2]):
            peer = parts[2]
        elif kind == "decoy":
            peer, t0, t1 = DECOY_IP, last - 900, last + 120
        elif kind == "retro_intel":
            m = re.search(r"\(first ([A-Z][a-z]{2} \d{1,2} \d{1,2}:\d{2} [AP]M)\)", detail)
            if m:
                try:
                    lt = time.localtime(last)
                    t = time.mktime(time.strptime(f"{lt.tm_year} {m[1]}", "%Y %b %d %I:%M %p"))
                    if t > last:  # "Dec 31" seen in January
                        t = time.mktime(time.strptime(f"{lt.tm_year - 1} {m[1]}", "%Y %b %d %I:%M %p"))
                    t0, t1 = t - WINDOW, t + WINDOW + 60
                except ValueError:
                    pass
            if len(parts) == 3 and is_ip(parts[2]):
                peer = parts[2]
        if not ip or (ip in SENSOR_IPS and kind != "decoy"):
            continue
        if peer and is_ip(peer) and kind not in ("decoy", "retro_intel"):
            # an hourly or daily finding's time is the analysis run: centre the window on the device's last actual
            # contact with that address instead (the console's connection log; a check-in can stop hours earlier)
            pq = f" AND (orig_p IN ({','.join('?' * len(ports))}) OR resp_p IN ({','.join('?' * len(ports))}))" if ports else ""
            row = c.execute(f"""SELECT MAX(ts + COALESCE(duration, 0)) FROM conn WHERE ts BETWEEN ? AND ?
                                AND ts + COALESCE(duration, 0) <= ? AND ((orig_h = ? AND resp_h = ?) OR
                                (orig_h = ? AND resp_h = ?)){pq}""",
                            (last - 26 * 3600, last, last, ip, peer, peer, ip, *ports, *ports)).fetchone()
            if row and row[0]:
                t0, t1 = row[0] - WINDOW, row[0] + WINDOW
        items.append({"source": "finding", "ts": last, "t0": t0, "t1": t1, "dev": ip, "peer": peer, "ports": ports,
                      "severity": sev, "title": kind.replace("_", " "), "kind": kind, "detail": detail, "key": key,
                      "dedup": f"finding|{key}|{int(last)}"})
    a.close()
    c.close()
    out = []
    for it in items:
        if any(rule_matches(p, it["key"]) for p in rules):
            continue
        out.append(it)
    out.sort(key=lambda i: i["ts"])
    return out


# ---------------------------------------------------------------- the recordings

def ring_files():
    out = []
    for p in glob.glob(os.path.join(PCAP_RING, "mirror-*.pcap")):
        m = re.search(r"mirror-(\d{8}-\d{6})\.pcap$", p)
        if m:
            out.append((time.mktime(time.strptime(m[1], "%Y%m%d-%H%M%S")), p))
    out.sort()
    return out


def starts_files():
    out = []
    for p in glob.glob(os.path.join(PCAP_STARTS, "log.pcap*")):
        m = re.search(r"log\.pcap\.(\d+)$", p)
        try:
            out.append((float(m[1]) if m else os.stat(p).st_mtime, os.stat(p).st_mtime, p))
        except OSError:
            pass
    out.sort()
    return out


def sources_for(t0, t1):
    """("ring" | "starts" | "wait" | "gone", [paths], note). The ring's files: each runs from its start to the next
    one's start; the newest is still being written."""
    ring = ring_files()
    if ring and t0 >= ring[0][0]:
        if not any(s > t1 for s, _ in ring):
            return "wait", [], ""  # the file holding the window's end is still open
        files = [p for i, (s, p) in enumerate(ring)
                 if s <= t1 and (i + 1 == len(ring) or ring[i + 1][0] > t0)]
        return "ring", files, ""
    if ring and t1 >= ring[0][0]:  # partly rolled out
        if not any(s > t1 for s, _ in ring):
            return "wait", [], ""
        files = [p for i, (s, p) in enumerate(ring) if s <= t1 and (i + 1 == len(ring) or ring[i + 1][0] > t0)]
        return "ring", files, "the start of the window had already rolled out of the full recording"
    st = [p for s, e, p in starts_files() if e >= t0 and s <= t1]
    if st:
        return "starts", st, ("the full recording had rolled past this time: packets from the connection-start store "
                              "(the first ~1 MB of each connection)")
    return "gone", [], "no recording covers this time any more"


def flow_of(d, linktype):
    """(proto, src, dst, sport, dport) from one packet's bytes (Ethernet with VLAN tags), or None."""
    if linktype != 1 or len(d) < 14:
        return None
    off, et = 14, int.from_bytes(d[12:14], "big")
    while et in (0x8100, 0x88A8) and len(d) >= off + 4:
        et = int.from_bytes(d[off + 2:off + 4], "big")
        off += 4
    if et == 0x0800 and len(d) >= off + 20:
        ihl = (d[off] & 0x0F) * 4
        proto = d[off + 9]
        src, dst = d[off + 12:off + 16], d[off + 16:off + 20]
        frag = int.from_bytes(d[off + 6:off + 8], "big") & 0x1FFF
        sp = dp = 0
        if proto in (6, 17) and not frag and len(d) >= off + ihl + 4:
            sp, dp = struct.unpack(">HH", d[off + ihl:off + ihl + 4])
        return proto, src, dst, sp, dp
    if et == 0x86DD and len(d) >= off + 40:
        proto = d[off + 6]
        src, dst = d[off + 8:off + 24], d[off + 24:off + 40]
        sp = dp = 0
        if proto in (6, 17) and len(d) >= off + 44:
            sp, dp = struct.unpack(">HH", d[off + 40:off + 44])
        return proto, src, dst, sp, dp
    return None


def build(it, files, out_path):
    """Cut the item's packets from the files into out_path. Returns counts and notes."""
    dev = ipaddress.ip_address(it["dev"]).packed
    peer = ipaddress.ip_address(it["peer"]).packed if it.get("peer") and is_ip(it["peer"]) else None
    ports = set(int(p) for p in it.get("ports") or [] if p)
    hosts = [it["dev"]] + ([it["peer"]] if it.get("peer") and is_ip(it["peer"]) and it.get("peer") != it["dev"] else [])
    filt = "host " + it["dev"] if len(hosts) == 1 or is_home(it["dev"]) else " or ".join(f"host {h}" for h in hosts)
    bpf = f"({filt}) or (vlan and ({filt}))"
    st = {"flagged": 0, "flagged_bytes": 0, "context": 0, "context_bytes": 0, "flows": 0, "cut": 0, "notes": []}
    seen = {}
    out = None
    hdr = None
    t0, t1 = it["t0"], it["t1"]
    for path in files:
        try:
            proc = subprocess.Popen(["tcpdump", "-r", path, "-w", "-", bpf], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=1 << 20)
        except OSError as e:
            st["notes"].append(f"couldn't read {os.path.basename(path)}: {e}")
            continue
        f = proc.stdout
        g = f.read(24)
        if len(g) < 24:
            proc.wait()
            continue
        magic = g[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            end = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            end = ">"
        else:
            st["notes"].append(f"{os.path.basename(path)}: not a pcap file")
            proc.kill()
            continue
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        linktype = struct.unpack(end + "I", g[20:24])[0]
        if hdr is None:
            hdr = g
            out = open(out_path + ".tmp", "wb")
            out.write(g[:16] + struct.pack(end + "I", 262144) + g[20:24])
        elif g[:4] != hdr[:4] or g[20:24] != hdr[20:24]:
            st["notes"].append(f"{os.path.basename(path)}: a different capture format, left out")
            proc.kill()
            continue
        div = 1e9 if nano else 1e6
        rh = struct.Struct(end + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                break
            sec, frac, incl, orig = rh.unpack(h)
            d = f.read(incl)
            if len(d) < incl:
                break
            ts = sec + frac / div
            if ts < t0:
                continue
            if ts > t1:
                proc.kill()  # past the window: the rest of this file is later still
                break
            fl = flow_of(d, linktype)
            is_flag = False
            if fl and peer is not None:
                proto, s, dd, sp, dp = fl
                if {s, dd} == {dev, peer} or (peer == dev and dev in (s, dd)):
                    is_flag = not ports or bool(ports & {sp, dp})
            if is_flag:
                if st["flagged_bytes"] >= FLAG_MAX and len(d) > CTX_SNAP:
                    d = d[:CTX_SNAP]
                    st["cut"] += 1
                st["flagged"] += 1
                st["flagged_bytes"] += len(d)
            else:
                if st["context_bytes"] >= CTX_MAX:
                    continue
                k = (fl[0], frozenset(((fl[1], fl[3]), (fl[2], fl[4])))) if fl else ("other",)
                n = seen.get(k, 0)
                if n >= CTX_PKTS:
                    continue
                if not n:
                    st["flows"] += 1
                seen[k] = n + 1
                d = d[:CTX_SNAP]
                st["context"] += 1
                st["context_bytes"] += len(d)
            out.write(rh.pack(sec, frac, len(d), orig) + d)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
    if st["context_bytes"] >= CTX_MAX:
        st["notes"].append(f"the device's other traffic stopped at {CTX_MAX / 1e6:.0f} MB")
    if st["cut"]:
        st["notes"].append(f"the flagged connection passed {FLAG_MAX / 1e6:.0f} MB: {st['cut']} later packets cut to "
                           f"{CTX_SNAP} bytes")
    if out:
        out.close()
        if st["flagged"] + st["context"]:
            os.replace(out_path + ".tmp", out_path)
            os.chmod(out_path, 0o640)
        else:
            os.remove(out_path + ".tmp")
    return st


# ---------------------------------------------------------------- the store

def ensure_dirs():
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    if not os.path.isdir(EVIDENCE_DIR):
        os.makedirs(EVIDENCE_DIR)
        try:
            shutil.chown(EVIDENCE_DIR, group="ids")  # the console (idsweb, group ids) lists and serves them
            os.chmod(EVIDENCE_DIR, 0o2750)
        except (LookupError, PermissionError):
            pass


def item_id(it):
    slug = re.sub(r"[^a-z0-9]+", "_", (it.get("kind") or it["source"]).lower()).strip("_")[:24] or "item"
    h = hashlib.sha1((it["dedup"] + str(it["ts"])).encode()).hexdigest()[:6]
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(it["ts"])) + f"-{slug}-{h}"


def make(it):
    kind, files, note = sources_for(it["t0"], it["t1"])
    if kind == "wait":
        return None
    iid = item_id(it)
    meta = {k: it.get(k) for k in ("source", "kind", "ts", "t0", "t1", "dev", "peer", "ports", "severity", "title",
                                   "detail", "key")}
    meta.update(id=iid, created=now(), recording=kind, notes=[note] if note else [], files=len(files))
    pcap = os.path.join(EVIDENCE_DIR, iid + ".pcap")
    if files:
        st = build(it, files, pcap)
        meta["notes"] += st.pop("notes")
        meta["packets"] = st
        if st["flagged"] + st["context"]:
            meta["pcap"] = iid + ".pcap"
            meta["bytes"] = os.path.getsize(pcap)
            if it.get("peer") and not st["flagged"]:
                meta["notes"].append(f"no packets between {it['dev']} and {it['peer']} in this window: traffic between "
                                     "two devices on the same network doesn't cross the mirrored link, or the "
                                     "connection was quiet then; the file has the device's other traffic")
        else:
            meta["notes"].append("no packets of this device in the recording for this time (a blind spot: two devices "
                                 "on the same switch talking directly aren't mirrored)")
    save_json(os.path.join(EVIDENCE_DIR, iid + ".json"), meta, 0o640)
    return meta


def pins():
    """The ids pinned on the dashboard, or None when the console's database can't be read (then nothing
    is deleted this run)."""
    try:
        c = ro(CONSOLE_DB)
        try:
            ids = {r[0] for r in c.execute("SELECT id FROM evidence_pins")}
        except sqlite3.OperationalError:  # the console hasn't made the table yet: nothing pinned
            ids = set()
        c.close()
        return ids
    except sqlite3.Error:
        return None


def listing():
    out = []
    for j in glob.glob(os.path.join(EVIDENCE_DIR, "*.json")):
        m = load(j, None)
        if not isinstance(m, dict) or not m.get("id"):
            continue
        p = os.path.join(EVIDENCE_DIR, m["id"] + ".pcap")
        m["_size"] = os.path.getsize(p) if os.path.exists(p) else 0
        out.append(m)
    out.sort(key=lambda m: m.get("created") or 0)
    return out


def prune():
    """90 days, then 20 GB, oldest first; pinned ones stay."""
    pinned = pins()
    items = listing()
    total = sum(m["_size"] for m in items)
    if pinned is None:
        return {"deleted": 0, "total": total, "note": "console database unreadable: nothing deleted"}
    gone = 0
    cut = now() - KEEP_DAYS * 86400
    keep = []
    for m in items:
        if m["id"] not in pinned and (m.get("created") or 0) < cut:
            gone += remove(m)
            total -= m["_size"]
        else:
            keep.append(m)
    for m in keep:
        if total <= MAX_BYTES:
            break
        if m["id"] not in pinned:
            gone += remove(m)
            total -= m["_size"]
    return {"deleted": gone, "total": total, "pinned": len(pinned)}


def remove(m):
    for ext in (".pcap", ".json"):
        try:
            os.remove(os.path.join(EVIDENCE_DIR, m["id"] + ext))
        except OSError:
            pass
    return 1


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", type=float, metavar="HOURS", help="list what the last HOURS would save; write nothing")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--backfill", type=float, default=BACKFILL_H, metavar="HOURS",
                    help="how far back the very first run looks (default 48)")
    a = ap.parse_args()
    if a.status:
        print(json.dumps(load(STATE, {}), indent=1))
        return
    if a.dry:
        for it in detections(now() - a.dry * 3600, now()):
            kind, files, note = sources_for(it["t0"], it["t1"])
            print(f"{time.strftime('%m-%d %H:%M', time.localtime(it['ts']))} {it['severity']:6} {it['title'][:40]:40} "
                  f"{it['dev']} <-> {it.get('peer') or '-'} {it.get('ports') or ''} | {kind}, {len(files)} file(s)"
                  + (f" | {note}" if note else ""))
        return
    ensure_dirs()
    import fcntl  # POSIX only: imported here so the rest of the module (and its tests) works anywhere
    lock = open(STATE + ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("another run is busy")
        return
    st = load(STATE, {})
    t = now()
    since = st.get("cursor") or t - a.backfill * 3600
    pending = st.get("pending", [])
    recent = {k: v for k, v in st.get("recent", {}).items() if t - v < DEDUP_S}
    made = [x for x in st.get("made", []) if t - x < 3600]
    error = None
    try:
        new = detections(since, t)
        st["cursor"] = t
    except sqlite3.Error as e:
        new, error = [], f"database: {e}"
    skipped = 0
    for it in new:
        if it["dedup"] in recent and abs(it["ts"] - recent[it["dedup"]]) < DEDUP_S:
            skipped += 1
            continue
        recent[it["dedup"]] = it["ts"]
        pending.append(it)
    built, waiting, dropped, results = 0, [], 0, []
    t_start = time.time()
    for it in sorted(pending, key=lambda i: i["ts"]):
        if time.time() - t_start > RUN_BUDGET or len(made) >= MAX_PER_HOUR:
            waiting.append(it)
            continue
        try:
            m = make(it)
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            m = None
            error = f"{type(e).__name__}: {e}"
        if m is None:
            it.setdefault("queued", t)
            if t - it["queued"] > PENDING_MAX_AGE:
                dropped += 1
            else:
                waiting.append(it)
            continue
        built += 1
        made.append(t)
        results.append(m)
    pr = prune()
    st.update(pending=waiting, recent=recent, made=made, last_run=t, error=error,
              last_built=(st.get("last_built") if not built else t), total_bytes=pr.get("total"),
              cap_bytes=MAX_BYTES, keep_days=KEEP_DAYS, prune_note=pr.get("note"))
    save_json(STATE, st)
    for m in results:
        pk = m.get("packets") or {}
        print(f"saved {m['id']}: {m['title'][:60]} ({m['recording']}, {pk.get('flagged', 0)} flagged + "
              f"{pk.get('context', 0)} other packets, {(m.get('bytes') or 0) / 1e6:.1f} MB)")
    print(f"{len(new)} new detection(s), {skipped} already saved this hour, {built} saved, {len(waiting)} waiting, "
          f"{dropped} dropped; store {(pr.get('total') or 0) / 1e9:.2f} GB, {pr.get('deleted', 0)} deleted"
          + (f"; {pr['note']}" if pr.get("note") else "") + (f"; error: {error}" if error else ""))


if __name__ == "__main__":
    main()
