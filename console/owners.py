"""Who runs an internet address, offline: DB-IP's free ASN database (CC BY 4.0, <geoip>/dbip-asn-lite.mmdb,
refreshed monthly by ids-intel-update). Used by the console (every public IP on a page gets its owner), the analysis
and Explain."""
import ipaddress, os, re, sys, threading

try:  # the site's GeoIP folder (the console sets ASN_DB itself; ids-analyze imports this module directly)
    sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"), "/usr/local/lib/ids-pi"]
    import ids_site
    ASN_DB = ids_site.load().path("geoip", "dbip-asn-lite.mmdb")
except Exception:
    ASN_DB = "/var/lib/GeoIP/dbip-asn-lite.mmdb"
_db = {"r": None, "mtime": None}
_cache = {}
_lock = threading.Lock()
RENAME = {"Amazon.com": "Amazon", "Amazon Data Services NoVa": "Amazon", "Facebook": "Meta",
          "Hangzhou Alibaba Advertising": "Alibaba", "Alibaba (US) Technology": "Alibaba",
          "Microsoft Limited": "Microsoft", "Google Cloud": "Google Cloud"}
_SUFFIX = re.compile(r"[,\s]+(inc|llc|l\.l\.c|ltd|limited|corp|corporation|co|company|gmbh|s\.a|sa|b\.v|bv|plc|ag|"
                     r"pte|pty|lp|l\.p|s\.r\.l|srl|oy|ab|as|nv|n\.v|kk|k\.k)\.?$", re.I)


def short(org):
    """'Microsoft Corporation' -> 'Microsoft', 'Amazon.com, Inc.' -> 'Amazon', 'Example Networks Ltd' -> 'Example Networks'."""
    s = (org or "").strip()
    for _ in range(3):
        s2 = _SUFFIX.sub("", s).strip(" ,.")
        if s2 == s:
            break
        s = s2
    return RENAME.get(s, s)


def owner(ip):
    """{"asn": 8075, "org": "Microsoft Corporation", "short": "Microsoft"} for a public address, else None."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
    except (ValueError, TypeError):
        return None
    try:
        mt = os.path.getmtime(ASN_DB)
    except OSError:
        return None
    with _lock:
        if mt != _db["mtime"]:
            import maxminddb
            _db.update(r=maxminddb.open_database(ASN_DB), mtime=mt)
            _cache.clear()
        if ip in _cache:
            return _cache[ip]
        rec = _db["r"].get(ip) or {}
        org = rec.get("autonomous_system_organization")
        out = {"asn": rec.get("autonomous_system_number"), "org": org, "short": short(org)} if org else None
        if len(_cache) > 50000:
            _cache.clear()
        _cache[ip] = out
        return out
