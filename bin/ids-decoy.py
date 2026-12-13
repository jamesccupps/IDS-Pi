#!/usr/bin/env python3
"""ids-decoy: a fake NAS / printer on the sensor's management address. Nothing legitimate connects to it, so any
connection is a scan or something probing the network: a high finding (kind "decoy"), one per device per burst.

Listens on common service ports (not advertised anywhere), answers with a plausible banner, reads at most 1 KB, and
closes. Runs as its own user (ids-decoy.service: CAP_NET_BIND_SERVICE only); writes findings through ids-analyze.
Ignore list: site.json "decoy": {"ignore": ["192.168.1.50", ...]} (e.g. a PC you run your own scans from).
Off with DECOY=no in site.env.
"""
import asyncio, importlib.util, json, os, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()

PORTS = {21: "FTP", 23: "Telnet", 80: "web login", 139: "NetBIOS", 445: "file sharing (SMB)", 554: "camera stream (RTSP)",
         1883: "MQTT", 2323: "Telnet", 3306: "MySQL", 3389: "Remote Desktop", 5900: "VNC", 6379: "Redis",
         8080: "web admin", 9100: "printer"}
SENSOR_IPS = SITE.sensor_ips | {"127.0.0.1", "::1"}
LOG = SITE.path("decoy", "events.jsonl")
FLUSH_AFTER = 20  # seconds: one finding per device per burst, listing every port it touched

LOGIN = (b"<!doctype html><html><head><title>BackupNAS - Sign in</title></head><body style='font-family:sans-serif'>"
         b"<h2>BackupNAS</h2><form method=post action=/login><input name=user placeholder=User><br>"
         b"<input name=pass type=password placeholder=Password><br><button>Sign in</button></form></body></html>")
GREETING = {21: b"220 BackupNAS FTP server ready.\r\n", 23: b"\r\nBackupNAS login: ", 2323: b"\r\nBackupNAS login: ",
            5900: b"RFB 003.008\n",
            3306: b"J\x00\x00\x00\n8.0.36\x00\x08\x00\x00\x00abcdefgh\x00\xff\xf7\x08\x02\x00\xff\x81\x15"
                  b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00ijklmnopqrst\x00mysql_native_password\x00"}
REPLY = {6379: b"-NOAUTH Authentication required.\r\n", 554: b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n",
         1883: b"\x20\x02\x00\x05"}  # MQTT CONNACK: not authorised

spec = importlib.util.spec_from_file_location("ida", os.path.join(HERE, "ids-analyze.py"))
ida = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ida)
pending = {}  # peer -> {"first": ts, "ports": {port: sample}}


def ignored():
    return set(ids_site.load().get("decoy.ignore") or [])  # re-read: a change needs no restart


def printable(b):
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in b.decode("latin-1"))[:160]


async def handle(reader, writer, port):
    peer = (writer.get_extra_info("peername") or ("?",))[0]
    local = (writer.get_extra_info("sockname") or ("?",))[0]
    data = b""
    try:
        if port in GREETING:
            writer.write(GREETING[port])
            await writer.drain()
        data = await asyncio.wait_for(reader.read(1024), timeout=6)
        if port in (80, 8080):
            body = LOGIN
            writer.write(b"HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\nContent-Type: text/html\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
        elif port in REPLY:
            writer.write(REPLY[port])
        await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
    if peer in SENSOR_IPS or peer in ignored():
        return
    ev = {"ts": time.time(), "peer": peer, "port": port, "local": local, "sample": printable(data)}
    try:
        with open(LOG, "a") as f:
            f.write(json.dumps(ev) + "\n")
    except OSError:
        pass
    p = pending.setdefault(peer, {"first": ev["ts"], "ports": {}, "local": local})
    p["ports"].setdefault(port, ev["sample"])


async def flusher():
    while True:
        await asyncio.sleep(5)
        now = time.time()
        for peer in [k for k, v in pending.items() if now - v["first"] >= FLUSH_AFTER]:
            p = pending.pop(peer)
            ports = sorted(p["ports"])
            what = ", ".join(f"{n} ({PORTS[n]})" for n in ports[:6]) + (f" and {len(ports) - 6} more" if len(ports) > 6 else "")
            sample = next((s for s in p["ports"].values() if s.strip(".")), "")
            via = " via Tailscale" if p["local"].startswith("100.") else ""
            try:
                c = ida.db()
                names = ida.Names()
                ida.finding(c, "high", "decoy", peer,
                            f"{names.label(peer, peer)} connected to the decoy{via} on port {what}. Nothing legitimate "
                            f"uses it: a scan or something probing your network"
                            + (f". It sent: “{sample}”" if sample else ""), key=f"decoy|{peer}", dedupe_h=1)
                c.commit()
                c.close()
            except Exception as e:
                print("couldn't record a finding:", e, flush=True)


async def main():
    if not SITE.on("decoy"):
        print("ids-decoy is off (DECOY=no in site.env)", flush=True)
        return
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    servers = []
    for port in PORTS:
        try:
            servers.append(await asyncio.start_server(lambda r, w, p=port: handle(r, w, p), host="0.0.0.0", port=port,
                                                      reuse_address=True))
        except OSError as e:
            print(f"port {port}: {e}", flush=True)
    print(f"ids-decoy listening on {len(servers)} port(s)", flush=True)
    await flusher()


if __name__ == "__main__":
    asyncio.run(main())
