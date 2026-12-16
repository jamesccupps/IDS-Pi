"""Write docs/examples/*.json: what a monitor key's four pages answer (docs/api.md), from the console's demo mode.

    python3 tools/api-examples.py [folder]      # docs/examples/ unless you name another folder

Starts the demo (made-up data) in a temporary folder, acknowledges one finding and snoozes another the way the
console's buttons do, asks each page over HTTP, and saves the answers with long lists cut to a few items. Every
field is as the sensor sends it; only the number of items in a list is cut.
"""
import atexit, json, os, shutil, sys, tempfile, threading, time, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "docs", "examples")
sys.path[:0] = [os.path.join(ROOT, "console"), os.path.join(ROOT, "lib")]
KEEP = 3  # items kept in each list


def trim(v, keep=KEEP):
    if isinstance(v, dict):
        return {k: trim(x, keep) for k, x in v.items()}
    if isinstance(v, list) and v and isinstance(v[0], (dict, list)):
        return [trim(x, keep) for x in v[:keep]]
    return v


def main():
    import app, demo
    app.DEMO = True
    root = tempfile.mkdtemp(prefix="ids-api-examples-")
    atexit.register(shutil.rmtree, root, ignore_errors=True)
    app.configure(demo.build(root))
    demo.patch(app)
    c = app.db_connect()
    findings = app.q_findings(c, {})["findings"]
    by_mac = [f for f in findings if app.MAC_RE.match(f["device"] or "")]
    if len(by_mac) < 3:
        sys.exit("The demo has fewer than three findings about a device with a MAC: pick others here.")
    acked, snoozed = by_mac[1], by_mac[2]
    c.execute("INSERT OR REPLACE INTO acks(key, ts, note, until) VALUES(?,?,?,?)", (acked["key"], time.time(), "", None))
    c.execute("INSERT OR REPLACE INTO acks(key, ts, note, until) VALUES(?,?,?,?)",
              (snoozed["key"], time.time(), "", time.time() + 8 * 3600))
    c.commit()
    c.close()
    app._cache.clear()

    srv = app.Server(("127.0.0.1", 0), local_only=False, dev=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    os.makedirs(OUT, exist_ok=True)
    for name, path in (("status", "/api/status"), ("findings", "/api/findings"), ("alerts", "/api/alerts"),
                       ("overview", "/api/overview")):
        with urllib.request.urlopen(base + path, timeout=60) as r:
            body = json.loads(r.read())
        if name == "findings":  # the three kinds of row a hub meets first: open, acknowledged, snoozed
            rows = body["findings"]
            keys = [by_mac[0]["key"], acked["key"], snoozed["key"]]
            pick = [next(f for f in rows if f["key"] == k) for k in keys]
            pick += [f for f in rows if not app.MAC_RE.match(f["device"] or "")][:1]  # a device known by its IP
            body["findings"] = pick
            out = dict(body)
        else:
            out = trim(body)
        with open(os.path.join(OUT, name + ".json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump(out, f, indent=1, ensure_ascii=False)
            f.write("\n")
        print(os.path.join(OUT, name + ".json"))
    srv.shutdown()


if __name__ == "__main__":
    main()
