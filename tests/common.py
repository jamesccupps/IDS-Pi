"""Shared helpers for the tests: a throwaway site (every path under a temp folder) and loading the programs by path.

The programs read their settings when they're loaded, so each test module builds its own site first and then loads
its own copy of the program it tests. Nothing here touches the real system: no /etc, /var or /srv, no network.
"""
import atexit, gzip, importlib.util, json, os, shutil, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "lib"), os.path.join(ROOT, "console")]
import ids_site  # noqa: E402

# Example settings: private ranges and names made up for the tests.
SITE = {
    "sensor_name": "ids-test",
    "sensor_ips": ["192.168.1.250"],
    "networks": {"LAN": "192.168.1.0/24", "IoT": "192.168.60.0/24", "Guest": "192.168.50.0/24"},
    "gateways": ["192.168.1.1", "192.168.60.1", "192.168.50.1"],
    "iot_networks": ["IoT"],
    "guest_networks": ["Guest"],
    "allowed_into_lan": [["192.168.60.42", "192.168.1.20"]],
}

PC, PC_MAC = "192.168.1.20", "02:00:00:00:01:20"
TV, TV_MAC = "192.168.60.10", "02:00:00:00:28:10"
CAM, CAM_MAC = "192.168.60.12", "02:00:00:00:28:12"
PLUG, PLUG_MAC = "192.168.60.13", "02:00:00:00:28:13"
OUTSIDE = "198.51.100.7"   # documentation range: never a real host
DOC_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")


def doc_public(ip):
    """Like ipaddress' is_global, but the documentation ranges count as the internet: the tests use them so that no
    real host's address appears anywhere."""
    if str(ip or "").startswith(DOC_NETS):
        return True
    import ipaddress
    try:
        return ipaddress.ip_address(ip).is_global
    except (ValueError, TypeError):
        return False


def make_site(extra=None):
    """A temp root with site.json in it; $IDS_SITE points there. Returns (root, Site)."""
    root = tempfile.mkdtemp(prefix="ids-test-")
    atexit.register(shutil.rmtree, root, ignore_errors=True)
    data = json.loads(json.dumps(SITE))
    for k, v in (extra or {}).items():
        data[k] = v
    d = ids_site.for_root(root, data)
    for key, path in d["paths"].items():
        os.makedirs(path if key not in ("eve", "suricata_rules") else os.path.dirname(path), exist_ok=True)
    path = os.path.join(d["paths"]["etc"], "site.json")
    with open(path, "w") as f:
        json.dump(d, f)
    os.environ["IDS_SITE"] = path
    return root, ids_site.Site(d)


def load(rel, name):
    """Load a program (e.g. "bin/ids-analyze.py") as a fresh module that reads the current $IDS_SITE."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_log(path, records):
    """Zeek-style JSON lines (gzip when the name ends in .gz)."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "wt") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    return path


_n = [0]


def conn(orig, resp, resp_p, *, ts=None, proto="tcp", state="SF", history="ShADadFf", mac=None, orig_p=None,
         up=500, down=1500):
    """One Zeek conn.log record."""
    _n[0] += 1
    return {"ts": ts or time.time() - 1800, "uid": f"Ctest{_n[0]:08d}", "id.orig_h": orig,
            "id.orig_p": orig_p or 40000 + _n[0] % 20000, "id.resp_h": resp, "id.resp_p": resp_p, "proto": proto,
            "conn_state": state, "history": history, "orig_bytes": up, "resp_bytes": down,
            **({"orig_l2_addr": mac} if mac else {})}
