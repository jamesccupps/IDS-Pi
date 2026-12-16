#!/usr/bin/env python3
"""ids-watchdog: is the sensor still seeing? Runs every 5 minutes (ids-watchdog.timer).

Checks the capture link, that packets still arrive, the engines and services, Suricata drops, Zeek capture loss,
disk, an NVMe drive's own health log (wear, spare blocks, data errors), temperature and power, and how fresh the
rules, threat intel and analysis are. A new problem becomes a
finding (kind "sensor", like ids-analyze's, so the console and phone alerts see it); when it clears, a "sensor_ok"
finding says so. State between runs: /var/lib/ids-analyze/watchdog.json.

Short spikes don't page: Suricata drops and Zeek capture loss alert only when they last (two checks / two of Zeek's
15-minute intervals in a row); a single bad one becomes an "info" finding naming the biggest transfer at the time
(LAN-speed bursts such as a nightly cloud backup). A service that is reloading counts as running (suricata-update
reloads the rules at 04:20); one that is starting has to still be starting at the next check before it alerts. A
service that is down (failed, inactive) alerts at once.
"""
import array, glob, importlib.util, json, os, re, sqlite3, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
STATE = SITE.path("analyze", "watchdog.json")
CONSOLE_DB = SITE.path("console", "console.db")
IFACE = SITE.iface
EVE = SITE.path("eve")
ZEEK_LOSS = SITE.path("zeek_logs", "current", "capture_loss.log")
RULES = SITE.path("suricata_rules")
INTEL = SITE.path("zeek_intel", "feeds.intel")
# The SSD, when it's an NVMe drive: full packet capture writes tens of GB a day, so its wear is worth watching.
NVME = next(iter(sorted(glob.glob("/dev/nvme[0-9]"))), "/dev/nvme0")
ZEEKCTL = SITE.path("zeek", "bin", "zeekctl")

spec = importlib.util.spec_from_file_location("ids_analyze", os.path.join(HERE, "ids-analyze.py"))
ida = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ida)


def read(path, default=None):
    try:
        return open(path).read().strip()
    except OSError:
        return default


def unit_state(unit):
    """'up' (active, or reloading its config while it keeps running), 'starting' (activating: a restart in
    progress), or 'down'."""
    s = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True).stdout.strip()
    return "up" if s in ("active", "reloading") else ("starting" if s in ("activating", "deactivating") else "down")


def busiest(start, end):
    """The biggest connection active between start and end, from the console's database: what a burst was."""
    try:
        c = sqlite3.connect(f"file:{CONSOLE_DB}?mode=ro", uri=True, timeout=5)
        # bytes inside the window, assuming an even rate: a long quiet connection that merely overlaps doesn't win
        r = c.execute("""SELECT orig_mac, orig_h, COALESCE(host, resp_h), b, b * (MIN(e, :end) - MAX(ts, :start)) / MAX(e - ts, 1) w
            FROM (SELECT orig_mac, orig_h, host, resp_h, ts, ts + COALESCE(duration, 0) e,
                         COALESCE(orig_bytes,0) + COALESCE(resp_bytes,0) b FROM conn
                  WHERE ts < :end AND ts + COALESCE(duration, 0) > :start)
            ORDER BY w DESC LIMIT 1""", {"start": start, "end": end}).fetchone()
        c.close()
    except sqlite3.Error:
        return ""
    if not r or r[4] < 10e6:
        return ""
    return f" The biggest transfer then: {ida.Names().label(r[0] or r[1], r[1])} ↔ {r[2]}, {r[3] / 1e6:,.0f} MB."


def zeek_running():
    """Every Zeek node running (a cluster: logger, manager, proxy and the workers; or one standalone)."""
    out = subprocess.run([ZEEKCTL, "status"], capture_output=True, text=True, timeout=60).stdout
    nodes = [l.split() for l in out.splitlines()
             if len(l.split()) > 3 and l.split()[1] in ("standalone", "logger", "manager", "proxy", "worker")]
    return bool(nodes) and all(n[3] == "running" for n in nodes)


def tail_json_lines(path, needle, max_bytes=2_000_000):
    """Every line containing needle in the end of the file, oldest first."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - max_bytes))
            data = f.read().split(b"\n")
    except OSError:
        return []
    out = []
    for line in data:
        if needle.encode() in line:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def zeek_loss():
    """Zeek's capture loss for its latest 15-minute interval, all workers together: (percent, ts, ts_delta);
    "incomplete" while some worker hasn't written that interval yet; None with no data.
    Each worker logs its own line (peer worker-1-1, worker-1-2...); combined = all gaps / all acks."""
    latest = {}
    for r in tail_json_lines(ZEEK_LOSS, "percent_lost"):
        latest[r.get("peer", "zeek")] = r
    if not latest:
        return None
    tmax = max(r.get("ts", 0) for r in latest.values())
    live = [r for r in latest.values() if tmax - r.get("ts", 0) < 1100]  # reported within about one interval
    if any(tmax - r.get("ts", 0) > 300 for r in live):
        return "incomplete"
    acks, gaps = sum(r.get("acks") or 0 for r in live), sum(r.get("gaps") or 0 for r in live)
    pct = 100 * gaps / acks if acks else max(r.get("percent_lost") or 0 for r in live)
    return pct, tmax, max(r.get("ts_delta") or 900 for r in live)


def last_json_line(path, needle, max_bytes=2_000_000):
    """The last line containing needle, reading only the end of the file."""
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read().split(b"\n")
    except OSError:
        return None
    for line in reversed(data):
        if needle.encode() in line:
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


def nvme_health(dev=NVME):
    """The SSD's own health log (NVMe "SMART / Health Information", log page 2), read straight from the drive with
    the kernel's admin-command ioctl, so no extra package is needed. Reading it changes nothing on the drive.
    {} when there is no NVMe drive (an SD card, a USB drive) or it can't be read."""
    try:
        import fcntl  # Linux only: the tests also load this file on other systems
        buf = array.array("B", bytes(512))
        # struct nvme_admin_cmd (72 bytes): opcode, flags, rsvd, nsid, cdw2, cdw3, metadata, addr, metadata_len,
        # data_len, cdw10..cdw15, timeout_ms, result. Opcode 2 = Get Log Page; cdw10 = (dwords - 1) << 16 | page.
        cmd = bytearray(struct.pack("<BBHIIIQQIIIIIIIIII", 0x02, 0, 0, 0xFFFFFFFF, 0, 0, 0, buf.buffer_info()[0], 0,
                                    512, (127 << 16) | 0x02, 0, 0, 0, 0, 0, 5000, 0))
        fd = os.open(dev, os.O_RDONLY)
        try:
            fcntl.ioctl(fd, 0xC0484E41, cmd)  # NVME_IOCTL_ADMIN_CMD
        finally:
            os.close(fd)
        d = bytes(buf)
    except (ImportError, OSError, ValueError):
        return {}

    def u(off):
        return int.from_bytes(d[off:off + 16], "little")
    return {"warning": d[0], "temp": int.from_bytes(d[1:3], "little") - 273, "spare": d[3], "spare_min": d[4],
            "used": d[5], "written_gb": round(u(48) * 512000 / 1e9), "power_cycles": u(112), "hours": u(128),
            "unsafe_shutdowns": u(144), "media_errors": u(160),
            "model": read(f"/sys/class/nvme/{os.path.basename(dev)}/model", "")}


def ssd_checks(h, prev, now):
    """({check: problem or None}, values to remember) from the SSD's health log."""
    res, mem = {}, {"ssd": dict(h, ts=now)}
    w, used, spare = h.get("warning", 0), h.get("used", 0), h.get("spare", 100)
    said = [t for bit, t in ((0x01, "its spare blocks are nearly used up"), (0x04, "it reports that it's no longer reliable"),
                             (0x08, "it has switched itself to read-only"), (0x10, "its power-loss protection failed"))
            if w & bit]
    if said or spare <= h.get("spare_min", 10):
        res["ssd"] = ("high", "The SSD reports a problem: " + (", ".join(said) or f"only {spare}% of its spare blocks are left")
                      + ". Plan to replace it before it fails.")
    elif used >= 90:
        res["ssd"] = ("high" if used >= 100 else "medium",
                      f"The SSD has used {used}% of the writing it's rated for ({h.get('written_gb', 0):,} GB written). "
                      "It can keep working past 100%, but plan to replace it.")
    elif w & 0x02:
        res["ssd"] = ("medium", f"The SSD says it's running too hot ({h.get('temp', '?')} °C). Check the Pi's fan and that "
                                "air can move around it.")
    else:
        res["ssd"] = None
    errs, was = h.get("media_errors", 0), (prev.get("ssd") or {}).get("media_errors")
    at = prev.get("ssd_err_at", 0)
    if was is not None and errs > was:
        at = now
    mem["ssd_err_at"] = at
    # a data error is said once and stays a problem for a day, then clears if no more come
    res["ssd-errors"] = ("medium", f"The SSD logged data errors it couldn't correct ({errs} in all). One can be a fluke; "
                                   "more mean it's failing.") if at and now - at < 86400 else None
    return res, mem


def checks(prev, now):
    """{check: (severity, message) or None}, {check: info message} for short spikes, plus values to remember."""
    res, brief, mem = {}, {}, {}
    was_pending = set(prev.get("pending", []))
    mem["pending"] = []
    carrier = read(f"/sys/class/net/{IFACE}/carrier") == "1"
    res["link"] = None if carrier else ("high", f"The capture port ({IFACE}) has no link: the cable to the switch's "
                                                "mirror port is out, or the port is down. The IDS sees nothing.")
    rx = int(read(f"/sys/class/net/{IFACE}/statistics/rx_packets", "0") or 0)
    mem["rx"], mem["rx_at"] = rx, now
    if carrier and prev.get("rx") is not None and now - prev.get("rx_at", now) >= 240:
        res["traffic"] = None if rx > prev["rx"] else (
            "high", "No packets on the mirror for 5 minutes although the link is up: port mirroring on the switch "
                    "may be off. The IDS sees nothing.")
    units = [("suricata", "Suricata (signatures)"), ("pcap-ring", "The full packet capture"),
             ("ids-console", "The web console")] + ([("ids-decoy", "The decoy")] if SITE.on("decoy") else [])
    for unit, what in units:
        name, st = "svc-" + unit, unit_state(unit)
        sev = "high" if unit in ("suricata", "pcap-ring") else "medium"
        if st == "starting" and name not in was_pending and name not in prev.get("problems", {}):
            mem["pending"].append(name)  # a restart in progress: alert only if it's still not up next time
            res[name] = None
        else:
            res[name] = None if st == "up" else (sev, f"{what} isn't running ({unit})" +
                                                 (": it has been starting for over 5 minutes." if st == "starting" else "."))
    res["svc-zeek"] = None if zeek_running() else ("high", "Zeek isn't running: no connection logs, threat intel or "
                                                           "behaviour analysis.")
    st = last_json_line(EVE, '"event_type":"stats"')
    cap = ((st or {}).get("stats") or {}).get("capture") or {}
    pk, dr = cap.get("kernel_packets"), cap.get("kernel_drops", 0)
    if pk is not None:
        mem["pk"], mem["dr"] = pk, dr
        if prev.get("pk") is not None and pk >= prev["pk"]:
            dp, dd = pk - prev["pk"], dr - prev.get("dr", 0)
            pct = 100 * dd / (dp + dd) if dp + dd else 0
            bad = pct >= 2 and dp + dd >= 20000
            res["drops"] = None
            if bad and "drops" in was_pending or bad and "drops" in prev.get("problems", {}):
                res["drops"] = ("medium", f"Suricata keeps dropping packets: {pct:.1f}% in the last few minutes "
                                          f"({dd:,} of {dp + dd:,}), for 10 minutes or more. Traffic is heavier than "
                                          "the Pi can inspect.")
            elif bad:
                mem["pending"].append("drops")
                brief["drops"] = (f"Suricata dropped {pct:.1f}% of packets for a few minutes ({dd:,} of {dp + dd:,}) "
                                  "during a burst, then kept up again." + busiest(prev.get("rx_at", now - 300), now))
    loss = zeek_loss()
    if loss:
        pct, lts, span = loss if loss != "incomplete" else (0, prev.get("zl_ts"), 900)
        mem["zl_ts"], mem["zl_bad"] = lts, pct >= 2
        if lts == prev.get("zl_ts"):  # the same 15-minute interval as last time (or not all in yet): nothing new
            mem["zl_bad"] = prev.get("zl_bad", False)
            res["zeek-loss"] = prev.get("problems", {}).get("zeek-loss") and tuple(prev["problems"]["zeek-loss"])
        elif pct >= 2 and prev.get("zl_bad"):
            res["zeek-loss"] = ("medium", f"Zeek keeps missing traffic: {pct:.1f}% capture loss, for 30 minutes or "
                                          "more (gaps in what it saw).")
        else:
            res["zeek-loss"] = None
            if pct >= 2:
                brief["zeek-loss"] = (f"Zeek missed {pct:.1f}% of what it should have seen in one 15-minute stretch, "
                                      "during a burst; the full packet capture and Suricata still had it."
                                      + busiest(lts - span, lts))
    s = os.statvfs("/")
    free = s.f_bavail / s.f_blocks
    res["disk"] = None if free >= 0.10 else (("high" if free < 0.05 else "medium"),
                                              f"Only {free:.0%} of the disk is free ({s.f_bavail * s.f_frsize / 1e9:.0f} GB).")
    ssd = nvme_health()
    if ssd:
        r, m = ssd_checks(ssd, prev, now)
        res.update(r)
        mem.update(m)
    temp = int(read("/sys/class/thermal/thermal_zone0/temp", "0") or 0) / 1000
    res["temp"] = None if temp < 80 else ("medium", f"The Pi is at {temp:.0f} °C (it slows itself down above 80-85 °C).")
    try:
        thr = subprocess.run(["vcgencmd", "get_throttled"], capture_output=True, text=True).stdout
        bits = int(thr.strip().split("=")[1], 16)
        res["power"] = None if not bits & 0x1 else ("medium", "The Pi reports under-voltage right now: check its power "
                                                              "supply (it can crash or corrupt data).")
    except (OSError, ValueError, IndexError):
        pass
    for key, path, hours, what in (("rules", RULES, 96, "Suricata's rules"), ("intel", INTEL, 48, "The threat-intel feeds")):
        try:
            age = (now - os.path.getmtime(path)) / 3600
        except OSError:
            age = 1e9
        res["stale-" + key] = None if age < hours else ("low", f"{what} haven't updated for {age:.0f} hours.")
    try:
        c = ida.db()
        last = c.execute("SELECT MAX(ts) FROM processed").fetchone()[0] or 0
        frun = ida.first_run(c)
        c.close()
        age = (now - max(last, frun)) / 3600
        res["stale-analysis"] = None if age < 3 else ("low", f"The behaviour analysis hasn't run for {age:.0f} hours.")
    except Exception:
        pass
    return res, brief, mem


def ok_text(name):
    fixed = {"link": "the capture port has its link again", "traffic": "packets arrive on the mirror again",
             "drops": "Suricata keeps up with the traffic again", "zeek-loss": "Zeek's capture loss is under 2% again",
             "disk": "there's enough disk space again", "temp": "the Pi has cooled down",
             "power": "the Pi's power supply is steady again", "svc-zeek": "Zeek is running again",
             "ssd": "the SSD reports healthy again", "ssd-errors": "the SSD has logged no new data errors for a day"}
    if name in fixed:
        return fixed[name]
    if name.startswith("svc-"):
        return f"{name[4:]} is running again"
    if name.startswith("stale-"):
        return f"the {name[6:]} updated again"
    return name


def main():
    now = time.time()
    try:
        prev = json.load(open(STATE))
    except (OSError, ValueError):
        prev = {}
    res, brief, mem = checks(prev, now)
    was = set(prev.get("problems", {}))
    problems = {}
    c = ida.db()
    for name, r in res.items():
        if r:
            problems[name] = r
            ida.finding(c, r[0], "sensor", SITE.name, r[1], key=f"sensor|{name}", dedupe_h=12)
        elif name in was:
            ida.finding(c, "low", "sensor_ok", SITE.name, "Back to normal: " + ok_text(name) + ".",
                        key=f"sensor|{name}|ok|{int(now)}", dedupe_h=0)
    for name, msg in brief.items():  # dashboard only: info findings never go to the phone
        ida.finding(c, "info", "sensor", SITE.name, msg, key=f"sensor|{name}|brief|{int(now)}", dedupe_h=0)
    c.commit()
    c.close()
    mem["problems"] = problems
    tmp = STATE + ".tmp"
    json.dump(mem, open(tmp, "w"))
    os.replace(tmp, STATE)
    print(f"{len(problems)} problem(s)" + (": " + ", ".join(problems) if problems else ""))


if __name__ == "__main__":
    main()
