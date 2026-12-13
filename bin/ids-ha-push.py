#!/usr/bin/env python3
"""ids-ha-push: post the sensor's status to a Home Assistant webhook every 5 minutes (ids-ha-push.timer).

Optional: on when site.env sets HOME_ASSISTANT_URL, and the webhook id is in /etc/ids/ha-webhook. Reads the console's
own overview through its loopback listener and posts these numbers as JSON to <url>/api/webhook/<id>:
attention, alerts, unusual, devices, down_gb, up_gb, capture_days, status (text), busiest (text).
docs/home-assistant.md has an automation that puts them into helpers.
"""
import json, os, sys, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
HOOK_FILE = SITE.get("home_assistant.webhook_file")
HA = (SITE.get("home_assistant.url") or "").rstrip("/")
CONSOLE = f"http://127.0.0.1:{SITE.get('console.local_port', 8099)}"
TOKEN_FILE = SITE.path("etc", "local-api-token")


def get(path):
    try:
        token = open(TOKEN_FILE).read().strip()
    except OSError:
        token = ""
    req = urllib.request.Request(CONSOLE + path, headers={"X-IDS-Token": token, "X-IDS-Client": "ids-ha-push"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def main():
    if not SITE.on("home_assistant") or not HA:
        print("off: no HOME_ASSISTANT_URL in site.env")
        return
    try:
        hook = open(HOOK_FILE).read().strip()
    except OSError:
        print("off: no", HOOK_FILE)
        return
    o = get("/api/overview?hours=24")
    devs = get("/api/devices?hours=24")["devices"]
    att = o.get("attention", [])
    ac = o.get("alert_counts", {})
    pc = (o.get("health") or {}).get("pcap") or {}
    titles = []
    for a in att:
        if a["title"] not in titles:
            titles.append(a["title"])
    status = "All clear" if not att else f"{len(att)} need{'s' if len(att) == 1 else ''} a look: " + ", ".join(titles[:3])
    top = (o.get("top_devices") or [{}])[0]
    body = {"attention": len(att), "alerts": sum(int(ac.get(k, 0)) for k in ("1", "2", "3")),
            "unusual": (o.get("model") or {}).get("flagged_24h", 0), "devices": len(devs),
            "down_gb": round((o["internet"]["down"] or 0) / 1e9, 2), "up_gb": round((o["internet"]["up"] or 0) / 1e9, 2),
            "capture_days": round((time.time() - pc["oldest"]) / 86400, 2) if pc.get("oldest") else 0,
            "status": status[:250],
            "busiest": f"{top.get('name') or top.get('ip') or '—'} ({((top.get('up') or 0) + (top.get('down') or 0)) / 1e9:.1f} GB)"}
    req = urllib.request.Request(f"{HA}/api/webhook/{hook}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        print("sent", r.status, body["status"])


if __name__ == "__main__":
    main()
