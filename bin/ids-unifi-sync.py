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

Key: /etc/ids/unifi.env (UNIFI_URL=https://<gateway address>, UNIFI_API_KEY=...), ideally a View Only admin's key
(UniFi Network: Settings -> Control Plane -> Integrations). Every API read shows up in UniFi's own audit log, hence
15 minutes and few calls. Overrides for a run on another machine: UNIFI_ENV, IDS_NAMES_OUT, IDS_UNIFI_DIR,
--no-findings.
"""
import argparse, json, os, ssl, sys, time, urllib.error, urllib.request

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
    for d in call(base, key, S + "/stat/device").get("data", []):
        mac = (d.get("mac") or "").lower()
        out[mac] = {"name": d.get("name") or d.get("model") or "", "hostname": "", "ip": d.get("ip") or "",
                    "oui": "Ubiquiti", "network": "infrastructure", "unifi_device": True}
    if len(out) < 5:
        raise ValueError("UniFi returned almost no clients; names.json left as it was")
    write_json(NAMES_OUT, out)
    return len(out)


def sync_rules(base, key):
    """Your block/reject policies that name devices, with where they block to (zone name and key)."""
    V2 = "/proxy/network/v2/api/site/default"
    zones = {z.get("_id"): z for z in call(base, key, V2 + "/firewall/zone") or []}
    rules = []
    for p in call(base, key, V2 + "/firewall-policies") or []:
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
    return len(rules)


def sync_events(base, key, st):
    now = int(time.time() * 1000)
    since = max(st.get("cursor", 0), now - KEEP_DAYS * 86400000)
    rows, page = [], 0
    while page < 20:
        js = call(base, key, "/proxy/network/v2/api/site/default/system-log/all",
                  {"timestampFrom": since, "timestampTo": now, "pageSize": 200, "pageNumber": page})
        data = js.get("data", []) if isinstance(js, dict) else []
        rows += data
        if len(data) < 200:
            break
        page += 1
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
    return new


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-findings", action="store_true")
    a = ap.parse_args()
    base, key = conf()
    os.makedirs(DIR, exist_ok=True)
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
    msg = []
    try:
        msg.append(f"{sync_names(base, key)} names")
        new = sync_events(base, key, st)
        msg.append(f"{len(new)} new UniFi block event(s)")
        st["error"] = None
    except (urllib.error.URLError, OSError, ValueError) as e:
        st["error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
        new = []
    try:  # separate: a failure here leaves blocks.json to go stale (then nothing counts as blocked)
        msg.append(f"{sync_rules(base, key)} device block rule(s)")
        st["rules_error"] = None
    except (urllib.error.URLError, OSError, ValueError, AttributeError, TypeError) as e:
        st["rules_error"] = f"{type(e).__name__}: {getattr(e, 'code', '') or getattr(e, 'reason', '') or e}"
    st["last_run"] = time.time()
    write_json(STATE, st)
    threats = [e for e in new if e["event"] == "THREAT_BLOCKED"]
    if threats and not a.no_findings:
        import importlib.util
        spec = importlib.util.spec_from_file_location("ida", os.path.join(HERE, "ids-analyze.py"))
        ida = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ida)
        c, names = ida.db(), ida.Names()
        for e in threats:
            ida.finding(c, "low", "udm_blocked", e.get("dst") or e.get("src") or "",
                        f"The UniFi gateway blocked an intrusion attempt from {names.label(e['src'], e['src'])} to "
                        f"{names.label(e['dst'], e['dst'])}", key=f"udm|{e['id']}", dedupe_h=24 * 365)
        c.commit()
        c.close()
    print("; ".join(msg) + (f"; error: {st['error']}" if st.get("error") else ""))


if __name__ == "__main__":
    main()
