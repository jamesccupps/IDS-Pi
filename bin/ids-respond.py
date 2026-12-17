#!/usr/bin/env python3
"""ids-respond: carries out the blocks you ask for in the console, through UniFi. Optional: UNIFI=yes and
UNIFI_BLOCKING=yes in site.env, and a UniFi key that can change settings (a View Only key can't make firewall rules).

The console runs as idsweb and never holds the UniFi key. It files a request (one small JSON file in REQ_DIR); this
runs as root (ids-respond.path when a request arrives, ids-respond.timer every minute for expiries), checks each
request on its own terms, and creates or removes UniFi zone-based firewall policies:
- block_device: that device's traffic to the internet (its network's zone -> External, matched on its MAC; every home
  zone when its network isn't known).
- block_address: everything at home to one internet address (each home zone -> External, that address).
- unblock: removes a block's policies.
Rules are named "IDS block: ..." (the UniFi watch lists them and doesn't alarm when they go), read back from the UDM to
confirm they took, and recorded in STATE with who asked, why, and when they end. Expired ones are removed.

Never blocked: your gateways and other UniFi gear, this sensor, anything in site.json's respond.protect
(BLOCK_PROTECT in site.env: MACs or IPs), and as an "internet address" anything that isn't one (private, shared
CGNAT, multicast, documentation ranges are refused). At most MAX_ACTIVE blocks at once. Nothing here blocks by itself:
only a request from the console. With blocking turned off, new requests are refused; blocks already in place still
end on time, and Unblock still works.
"""
import ipaddress, json, os, re, ssl, sys, time, urllib.error, urllib.request, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
ENV = os.environ.get("UNIFI_ENV", SITE.get("unifi.env_file"))
REQ_DIR = os.environ.get("IDS_RESPOND_REQ", SITE.path("console", "respond", "requests"))
STATE = os.environ.get("IDS_RESPOND_STATE", SITE.path("respond", "blocks.json"))
NAMES = os.environ.get("IDS_NAMES", SITE.path("etc", "names.json"))
LOCK = os.environ.get("IDS_RESPOND_LOCK", "/run/ids-respond.lock")
ENABLED = SITE.on("unifi") and SITE.on("respond")
# Root's own switch for a live test against a documentation address (never set by the console, which can't).
ALLOW_DOC = os.environ.get("IDS_RESPOND_ALLOW_DOC") == "1"
SENSOR_IPS = set(SITE.sensor_ips)
GATEWAYS = set(SITE.gateways)
HOURS = (1, 24, 168, 0)          # 0 = until you unblock it
MAX_ACTIVE = 20
MAX_REQ_BYTES = 4096
KEEP_DONE_DAYS = 30
PREFIX = "IDS block: "
MAC_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
V2 = "/proxy/network/v2/api/site/default"
S = "/proxy/network/api/s/default"
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE  # the UDM's certificate is self-signed


class Refused(Exception):
    """A request this won't carry out: the reason is shown in the console."""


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


def unifi(method, path, body=None):
    """One UniFi API call; (status, parsed JSON or None). The key never goes into a message."""
    base, key = conf()
    if not (base and key):
        raise Refused(f"no UniFi key on the sensor ({ENV})")
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-API-KEY": key, "Accept": "application/json",
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30, context=CTX) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read() or b"null")
        except ValueError:
            detail = None
        return e.code, detail
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f"UniFi unreachable ({type(e).__name__})") from None


def load_state():
    try:
        s = json.load(open(STATE))
        return s if isinstance(s, dict) else {"blocks": []}
    except (OSError, ValueError):
        return {"blocks": []}


def save_state(st):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    cut = time.time() - KEEP_DONE_DAYS * 86400
    st["blocks"] = [b for b in st.get("blocks", []) if b.get("state") in ("active", "pending") or (b.get("ended") or 0) > cut]
    st["last_run"] = time.time()
    tmp = STATE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
    os.chmod(tmp, 0o644)
    os.replace(tmp, STATE)


def protected():
    """MACs and IPs never to block: UniFi gear, the sensor, the gateways' addresses, and site.json's respond.protect."""
    macs, ips = set(), set(SENSOR_IPS) | set(GATEWAYS)
    try:
        for mac, e in (json.load(open(NAMES)) or {}).items():
            if isinstance(e, dict) and (e.get("unifi_device") or e.get("ip") in ips):
                macs.add(mac.lower())
    except (OSError, ValueError, AttributeError):
        pass
    for x in SITE.get("respond.protect") or []:
        (macs if MAC_RE.fullmatch(str(x).lower()) else ips).add(str(x).lower())
    return macs, ips


def device_name(mac):
    try:
        e = (json.load(open(NAMES)) or {}).get(mac) or {}
        return e.get("name") or e.get("hostname") or mac, e.get("ip") or ""
    except (OSError, ValueError, AttributeError):
        return mac, ""


def check_request(r, st):
    """The request as this will carry it out, or Refused. Untrusted input: only the known fields, checked."""
    if not isinstance(r, dict):
        raise Refused("not a request")
    action = r.get("action")
    if action not in ("block_device", "block_address", "unblock"):
        raise Refused("unknown action")
    out = {"id": str(r.get("id") or uuid.uuid4().hex)[:40], "action": action, "by": str(r.get("by") or "")[:80],
           "reason": str(r.get("reason") or "")[:240], "asked": float(r.get("ts") or time.time())}
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", out["id"]):
        raise Refused("bad request id")
    if action != "unblock" and not ENABLED:
        raise Refused("blocking is off: UNIFI=yes and UNIFI_BLOCKING=yes in site.env turn it on")
    if action == "unblock":
        bid = str(r.get("target") or "")
        if not any(b.get("id") == bid and b.get("state") == "active" for b in st.get("blocks", [])):
            raise Refused("no active block with that id")
        out["target"] = bid
        return out
    hours = r.get("hours")
    if hours not in HOURS:
        raise Refused("pick 1 hour, 1 day, 1 week or until you unblock it")
    out["hours"] = hours
    macs, ips = protected()
    target = str(r.get("target") or "").strip().lower()
    if action == "block_device":
        if not MAC_RE.fullmatch(target) or int(target.split(":")[0], 16) & 1 or not int(target.replace(":", ""), 16):
            raise Refused("not a device's MAC address")
        if target in macs:
            raise Refused("that device is protected (a gateway, the sensor, UniFi gear or BLOCK_PROTECT)")
    else:
        try:
            a = ipaddress.ip_address(target)
        except ValueError:
            raise Refused("not an IP address") from None
        doc = any(a in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
                  if ipaddress.ip_network(n).version == a.version)
        if not (a.is_global or (doc and ALLOW_DOC)):
            raise Refused("only an address on the internet can be blocked this way")
        if str(a) in ips:
            raise Refused("that address is protected")
        target = str(a)
    if any(b.get("state") == "active" and b.get("action") == action and b.get("target") == target
           for b in st.get("blocks", [])):
        raise Refused("already blocked")
    if sum(1 for b in st.get("blocks", []) if b.get("state") == "active") >= MAX_ACTIVE:
        raise Refused(f"already {MAX_ACTIVE} blocks in place: remove one first")
    out["target"] = target
    return out


def home_zones():
    """{zone id: (zone name, [subnets])} for the zones that hold your networks, and the External zone's id."""
    st, zones = unifi("GET", V2 + "/firewall/zone")
    st2, nets = unifi("GET", S + "/rest/networkconf")
    if st != 200 or st2 != 200 or not isinstance(zones, list):
        raise RuntimeError("couldn't read UniFi's zones")
    subnet = {}
    for n in (nets or {}).get("data", []):
        try:
            subnet[n.get("_id")] = ipaddress.ip_network(n.get("ip_subnet") or "", strict=False)
        except ValueError:
            pass
    external, home = None, {}
    for z in zones:
        if z.get("zone_key") == "external":
            external = z.get("_id")
        elif z.get("zone_key") not in ("gateway", "vpn", "hotspot", "dmz") and z.get("network_ids"):
            home[z["_id"]] = (z.get("name") or "", [subnet[i] for i in z["network_ids"] if i in subnet])
    if not external or not home:
        raise RuntimeError("couldn't find the External zone or your home zones")
    return home, external


def policy(name, src_zone, src, dst_zone, dst_ips, desc):
    p = {"action": "BLOCK", "connection_state_type": "ALL", "connection_states": [], "create_allow_respond": False,
         "description": desc[:250], "enabled": True, "icmp_typename": "ANY", "icmp_v6_typename": "ANY",
         "ip_version": "BOTH", "logging": False, "match_ip_sec": False, "match_opposite_protocol": False,
         "name": name[:100], "protocol": "all", "schedule": {"mode": "ALWAYS"},
         "source": dict(src, match_opposite_ports=False, port_matching_type="ANY", zone_id=src_zone),
         "destination": {"match_opposite_ports": False, "port_matching_type": "ANY", "zone_id": dst_zone}}
    if dst_ips:
        p["destination"].update(ips=dst_ips, match_opposite_ips=False, matching_target="IP", matching_target_type="SPECIFIC")
        p["ip_version"] = "IPV6" if ":" in dst_ips[0] else "IPV4"
    else:
        p["destination"]["matching_target"] = "ANY"
    return p


def until_text(b):
    return "until you unblock it" if not b.get("expires") else "until " + time.strftime("%a %H:%M", time.localtime(b["expires"]))


def apply_block(b):
    """Create the policies; read them back. b gets policy_ids; raises on any failure (after removing what took)."""
    home, external = home_zones()
    if b["action"] == "block_device":
        name, ip = device_name(b["target"])
        b["label"] = name
        zones = [z for z, (_, subs) in home.items() if ip and any(ipaddress.ip_address(ip) in s for s in subs
                                                                   if s.version == ipaddress.ip_address(ip).version)]
        zones = zones or list(home)  # its network unknown: every home zone (the MAC match does the rest)
        src = {"matching_target": "CLIENT", "client_macs": [b["target"]]}
        dst = None
        title = f"{PREFIX}{name} to the internet ({until_text(b)})"
    else:
        b["label"] = b["target"]
        zones, src, dst = list(home), {"matching_target": "ANY"}, [b["target"]]
        title = f"{PREFIX}{b['target']} ({until_text(b)})"
    desc = f"ids-respond {b['id']}: asked by {b['by'] or 'you'} in the IDS console. {b['reason']}"
    made = []
    try:
        for z in zones:
            st, js = unifi("POST", V2 + "/firewall-policies", policy(title, z, src, external, dst, desc))
            pid = js.get("_id") if isinstance(js, dict) else None
            if st not in (200, 201) or not pid:
                msg = (js or {}).get("message") if isinstance(js, dict) else None
                raise RuntimeError(f"UniFi refused the rule for {home[z][0]} (HTTP {st}{': ' + str(msg)[:120] if msg else ''})")
            made.append(pid)
        st, pols = unifi("GET", V2 + "/firewall-policies")
        live = {p.get("_id"): p for p in pols or [] if isinstance(p, dict)} if st == 200 else {}
        missing = [p for p in made if not (live.get(p) or {}).get("enabled") or live[p].get("action") != "BLOCK"]
        if missing:
            raise RuntimeError("UniFi didn't keep the rule (read back)")
    except Exception:
        for pid in made:
            unifi("DELETE", V2 + f"/firewall-policies/{pid}")
        raise
    b["policy_ids"] = made
    b["zones"] = [home[z][0] for z in zones]


def remove_block(b):
    """Delete the block's policies; a policy already gone counts as removed."""
    left = []
    for pid in b.get("policy_ids") or []:
        st, _ = unifi("DELETE", V2 + f"/firewall-policies/{pid}")
        if st not in (200, 204, 404):
            left.append(pid)
    if left:
        raise RuntimeError(f"UniFi didn't remove {len(left)} rule(s)")


def take_requests():
    """The request files, oldest first, each read once and deleted (a bad one too, so the path unit doesn't loop)."""
    out = []
    try:
        names = sorted(os.listdir(REQ_DIR))
    except OSError:
        return out
    for n in names:
        p = os.path.join(REQ_DIR, n)
        if not n.endswith(".json"):
            if n.endswith(".tmp") and time.time() - os.lstat(p).st_mtime < 60:
                continue  # the console is still writing it
            os.unlink(p)
            continue
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))  # a link planted here is refused (Linux)
            with os.fdopen(fd, "rb") as f:
                raw = f.read(MAX_REQ_BYTES + 1)
            req = json.loads(raw) if len(raw) <= MAX_REQ_BYTES else None
        except (OSError, ValueError):
            req = None
        try:
            os.unlink(p)
        except OSError:
            pass
        out.append(req)
    return out


def run(now=None):
    now = now or time.time()
    st = load_state()
    msgs = []
    for req in take_requests():
        rid = str((req or {}).get("id") or uuid.uuid4().hex)[:40] if isinstance(req, dict) else uuid.uuid4().hex
        try:
            b = check_request(req, st)
            if b["action"] == "unblock":
                blk = next(x for x in st["blocks"] if x.get("id") == b["target"])
                remove_block(blk)
                blk.update(state="removed", ended=now, ended_by=b["by"] or "you", how="unblocked")
                msgs.append(f"unblocked {blk.get('label') or blk.get('target')}")
                continue
            b.update(state="active", started=now, expires=now + b["hours"] * 3600 if b["hours"] else None)
            apply_block(b)
            st["blocks"].append(b)
            msgs.append(f"blocked {b.get('label')} ({b['action']}, {len(b['policy_ids'])} rule(s))")
        except (Refused, RuntimeError, StopIteration, KeyError, TypeError, ValueError) as e:
            st["blocks"].append({"id": rid, "action": (req or {}).get("action") if isinstance(req, dict) else "?",
                                 "target": str((req or {}).get("target") or "")[:60] if isinstance(req, dict) else "",
                                 "by": str((req or {}).get("by") or "")[:80] if isinstance(req, dict) else "",
                                 "state": "failed", "error": str(e)[:200], "asked": now, "ended": now})
            msgs.append(f"refused/failed: {str(e)[:120]}")
    for b in st["blocks"]:
        if b.get("state") == "active" and b.get("expires") and b["expires"] <= now:
            try:
                remove_block(b)
                b.update(state="removed", ended=now, how="expired")
                msgs.append(f"expired: {b.get('label') or b.get('target')}")
            except RuntimeError as e:
                b["error"] = f"couldn't remove at expiry: {e}"[:200]  # tried again next minute
    save_state(st)
    return msgs


def main():
    import fcntl  # Linux only: the tests load this module on Windows too
    os.makedirs(os.path.dirname(LOCK), exist_ok=True)
    with open(LOCK, "w") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)  # the path unit and the timer can start it at the same moment
        for m in run():
            print(m)


if __name__ == "__main__":
    main()
