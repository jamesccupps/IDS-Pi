#!/usr/bin/env python3
"""Build Zeek's threat-intel file from free public feeds (run daily by ids-intel-update.timer).

Writes /opt/zeek/share/zeek/site/intel/feeds.intel atomically; Zeek re-reads it on change.
ThreatFox only exports the last 48 h, so its indicators are kept in a local cache for 90 days.
A feed that fails keeps its previous entries (from the last good copy) instead of vanishing.
"""
import csv, io, ipaddress, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "lib"), "/usr/local/lib/ids-pi"]
import ids_site  # noqa: E402

SITE = ids_site.load()
OUT = SITE.path("zeek_intel", "feeds.intel")
STATE = SITE.path("intel")
UA = "ids-pi-intel/1.0"
KEEP_THREATFOX_DAYS = 90


ABUSECH_KEY_FILE = SITE.path("etc", "abusech-auth-key")  # free key from auth.abuse.ch; URLhaus + ThreatFox need it


class Skipped(Exception):
    pass


def abusech_key():
    try:
        return open(ABUSECH_KEY_FILE).read().strip() or None
    except OSError:
        return None


def fetch(url, timeout=60, auth=False):
    headers = {"User-Agent": UA}
    if auth:
        key = abusech_key()
        if not key:
            raise Skipped("needs a free abuse.ch Auth-Key in " + ABUSECH_KEY_FILE)
        headers["Auth-Key"] = key
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


TAILSCALE_RELAYS = os.path.join(STATE, "tailscale-relays.json")


def refresh_tailscale_relays():
    """Tailscale's public relay map (its DERP servers: no login needed). Every device that runs Tailscale checks
    all of them now and then; ids-analyze leaves them out of each device's "new places" so that check isn't an
    alert. A failed download keeps the last copy."""
    j = json.loads(fetch("https://login.tailscale.com/derpmap/default"))
    relays = {}
    for reg in (j.get("Regions") or {}).values():
        for n in reg.get("Nodes") or []:
            for k in ("IPv4", "IPv6"):
                ip = public_ip(n.get(k) or "")
                if ip:
                    relays[ip] = clean(reg.get("RegionName") or reg.get("RegionCode") or "?")
    if len(relays) < 10:
        raise ValueError(f"only {len(relays)} relays in the map")
    tmp = TAILSCALE_RELAYS + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"ts": int(time.time()), "relays": relays}, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, TAILSCALE_RELAYS)
    return f"Tailscale relays: {len(relays)} addresses"


# abuse.ch's exports since mid-2025: the Auth-Key is part of the address (the old /downloads/ and /export/ pages
# answer 410 Gone).
ABUSECH_EXPORT = "https://{api}.abuse.ch/v2/files/exports/{key}/{name}"
THREATFOX_MIN_CONFIDENCE = 50  # as NetSentinel: below it, too many guesses to raise an alert on


def abusech_export(api, name):
    """One abuse.ch v2 export. The address holds the key, so it never goes into a message: errors say only what
    failed (and the exception chain, which could quote the address, is dropped)."""
    key = abusech_key()
    if not key:
        raise Skipped("needs a free abuse.ch Auth-Key in " + ABUSECH_KEY_FILE)
    url = ABUSECH_EXPORT.format(api=api, key=urllib.parse.quote(key, safe=""), name=name)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Auth-Key": key})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{api} export answered HTTP {e.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise RuntimeError(f"{api} export: {type(e).__name__}") from None


def public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def clean(s):
    return " ".join(str(s).replace("\t", " ").split())[:200] or "-"


def feodo():
    out = []
    for line in fetch("https://feodotracker.abuse.ch/downloads/ipblocklist.txt").splitlines():
        ip = public_ip(line.strip()) if line and not line.startswith("#") else None
        if ip:
            out.append((ip, "Intel::ADDR", "abuse.ch Feodo", "botnet command-and-control server", "T"))
    return out


def sslbl():
    out = []
    for row in csv.reader(l for l in fetch("https://sslbl.abuse.ch/blacklist/sslblacklist.csv").splitlines()
                          if l and not l.startswith("#")):
        if len(row) >= 3 and len(row[1]) == 40:
            out.append((row[1].lower(), "Intel::CERT_HASH", "abuse.ch SSLBL", clean(row[2]), "T"))
    return out


def urlhaus():
    """URLs serving malware now (the CSV export: id, dateadded, url, url_status, ...; online ones only). The host is
    listed too, except the big shared platforms where one bad file doesn't make the site bad (the URL still is)."""
    out, hosts = [], set()
    text = abusech_export("urlhaus-api", "recent.csv")
    for row in csv.reader(l for l in text.splitlines() if l and not l.startswith("#")):
        if len(row) < 4 or row[3].strip().lower() != "online":
            continue
        url = row[2].strip()
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if host and host not in hosts and not shared_host(host):
            hosts.add(host)
            if public_ip(host):
                out.append((host, "Intel::ADDR", "abuse.ch URLhaus", "malware distribution host", "T"))
            elif "." in host and not re.fullmatch(r"[0-9.]+", host):
                out.append((host, "Intel::DOMAIN", "abuse.ch URLhaus", "malware distribution host", "T"))
        if url.startswith("http://"):  # Zeek only sees full URLs in cleartext HTTP
            out.append((url[len("http://"):], "Intel::URL", "abuse.ch URLhaus", "online malware URL", "T"))
    return out


def threatfox():
    cache_path = os.path.join(STATE, "threatfox.json")
    try:
        cache = json.load(open(cache_path))
    except (OSError, ValueError):
        cache = {}
    now = time.time()
    doc = json.loads(abusech_export("threatfox-api", "recent.json"))  # {id: [record]} or a list of records
    groups = doc.values() if isinstance(doc, dict) else doc if isinstance(doc, list) else []
    records = [r for g in groups for r in (g if isinstance(g, list) else [g]) if isinstance(r, dict)]
    for rec in records:
        try:
            if int(rec.get("confidence_level") or 0) < THREATFOX_MIN_CONFIDENCE:
                continue
        except (TypeError, ValueError):
            continue
        value, kind = str(rec.get("ioc_value") or "").strip(), str(rec.get("ioc_type") or "").strip()
        threat, malware = str(rec.get("threat_type") or "").strip(), str(rec.get("malware_printable") or "").strip()
        if kind == "ip:port":
            ip = public_ip(value.rsplit(":", 1)[0].strip("[]"))
            if ip:
                cache[ip] = ["Intel::ADDR", f"{malware} ({threat})", now]
        elif kind == "domain":
            cache[value.lower()] = ["Intel::DOMAIN", f"{malware} ({threat})", now]
        elif kind == "url" and value.startswith("http://"):
            cache[value[len("http://"):]] = ["Intel::URL", f"{malware} ({threat})", now]
        elif kind in ("sha256_hash", "md5_hash"):
            cache[value.lower()] = ["Intel::FILE_HASH", f"{malware} ({threat})", now]
    cache = {k: v for k, v in cache.items() if now - v[2] < KEEP_THREATFOX_DAYS * 86400}
    tmp = cache_path + ".tmp"
    json.dump(cache, open(tmp, "w"))
    os.replace(tmp, cache_path)
    return [(k, v[0], "abuse.ch ThreatFox", clean(v[1]), "T") for k, v in cache.items()]


def spamhaus_drop():
    out = []
    for line in fetch("https://www.spamhaus.org/drop/drop_v4.json").splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if "cidr" in d:
            out.append((d["cidr"], "Intel::SUBNET", "Spamhaus DROP", "hijacked or criminal network", "T"))
    return out


def tor_exits():
    out = []
    for line in fetch("https://check.torproject.org/torbulkexitlist").splitlines():
        ip = public_ip(line.strip())
        if ip:
            out.append((ip, "Intel::ADDR", "Tor exit list", "Tor exit node", "F"))
    return out


def et_compromised():
    out = []
    for line in fetch("https://rules.emergingthreats.net/blockrules/compromised-ips.txt").splitlines():
        ip = public_ip(line.strip())
        if ip:
            out.append((ip, "Intel::ADDR", "ET compromised hosts", "known compromised host", "T"))
    return out


def openphish():
    out, hosts = [], set()
    for line in fetch("https://openphish.com/feed.txt").splitlines():
        line = line.strip()
        m = re.match(r"^https?://([^/:?#]+)", line)
        if not m:
            continue
        host = m[1].lower()
        if line.startswith("http://"):
            out.append((line[len("http://"):], "Intel::URL", "OpenPhish", "phishing page", "T"))
        if host not in hosts and not public_ip(host) and host.count(".") >= 1 and host not in SHARED_HOSTS:
            hosts.add(host)
            out.append((host, "Intel::DOMAIN", "OpenPhish", "phishing site", "T"))
    return out


# Phishing pages often live on big shared hosts: the URL is listed, never the whole host.
SHARED_HOSTS = {"docs.google.com", "sites.google.com", "drive.google.com", "forms.gle", "storage.googleapis.com",
                "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms", "dropbox.com", "www.dropbox.com",
                "github.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "blogspot.com",
                "weebly.com", "wixsite.com", "webflow.io", "netlify.app", "vercel.app", "glitch.me", "ipfs.io",
                "bit.ly", "t.co", "tinyurl.com", "linktr.ee", "notion.site", "canva.site", "s3.amazonaws.com"}

# URLhaus lists files on these too: the URL is listed, never the whole host.
URLHAUS_SHARED = {"github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gist.github.com",
                  "gist.githubusercontent.com", "gitlab.com", "bitbucket.org", "cdn.discordapp.com",
                  "media.discordapp.net", "discord.com", "dl.dropboxusercontent.com", "drive.usercontent.google.com",
                  "mega.nz", "archive.org", "pastebin.com", "paste.ee", "transfer.sh", "files.catbox.moe",
                  "anonfiles.com", "sourceforge.net", "downloads.sourceforge.net", "codeload.github.com"}
# ... and on public code/file CDNs, matched with every subdomain: URLhaus lists cdn.jsdelivr.net, which ordinary web
# pages load from, so listing the host would turn everyday browsing into "threat contact" alerts.
URLHAUS_SHARED_DOMAINS = ("jsdelivr.net", "unpkg.com", "githack.com", "statically.io", "cdnjs.cloudflare.com",
                          "googleusercontent.com", "githubusercontent.com", "sharepoint.com", "dropboxusercontent.com",
                          "discordapp.com", "discordapp.net", "1drv.com", "box.com", "wetransfer.com")


def shared_host(host):
    return (host in SHARED_HOSTS or host in URLHAUS_SHARED
            or any(host == d or host.endswith("." + d) for d in URLHAUS_SHARED_DOMAINS))

BAD_DOMAINS = SITE.path("zeek_intel", "bad-domains.txt")


def hagezi_tif():
    """hagezi's Threat Intelligence Feed (mini), a wildcard list: each domain covers its subdomains, so it goes to
    its own file that domain-intel.zeek matches by suffix (Zeek's intel framework matches exact names only)."""
    doms = set()
    for line in fetch("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
                      timeout=120).splitlines():
        d = line.strip().lower().lstrip("*.").rstrip(".")
        if d and not d.startswith("#") and "." in d and re.fullmatch(r"[a-z0-9._-]+", d):
            doms.add(d)
    if len(doms) < 1000:
        raise ValueError(f"only {len(doms)} domains")
    tmp = BAD_DOMAINS + ".tmp"
    with open(tmp, "w") as f:
        f.write("#fields\tdomain\n")
        f.writelines(d + "\n" for d in sorted(doms))
    os.chmod(tmp, 0o644)
    os.replace(tmp, BAD_DOMAINS)
    return []  # nothing for feeds.intel; the count is reported below


FEEDS = {"feodo": feodo, "sslbl": sslbl, "urlhaus": urlhaus, "threatfox": threatfox,
         "spamhaus_drop": spamhaus_drop, "tor_exits": tor_exits, "et_compromised": et_compromised,
         "openphish": openphish}


def main():
    os.makedirs(STATE, exist_ok=True)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    rows, report = {}, []
    for name, fn in FEEDS.items():
        last_good = os.path.join(STATE, f"{name}.last.json")
        try:
            items = fn()
            if not items:
                raise ValueError("feed returned nothing")
            json.dump(items, open(last_good, "w"))
            report.append(f"{name}={len(items)}")
        except Skipped as e:
            items = []
            report.append(f"{name}=off ({e})")
        except Exception as e:  # keep the previous copy of a failed feed
            try:
                items = [tuple(x) for x in json.load(open(last_good))]
                report.append(f"{name}=FAILED({type(e).__name__}: {str(e)[:60]}), kept {len(items)} old")
            except (OSError, ValueError):
                items = []
                report.append(f"{name}=FAILED({type(e).__name__}: {str(e)[:60]}), none kept")
        for ind, typ, src, desc, notice in items:
            key = (ind, typ)
            if key in rows:  # first source wins, others noted
                rows[key] = (rows[key][0] if src in rows[key][0] else rows[key][0] + "+" + src,) + rows[key][1:]
            else:
                rows[key] = (src, desc, notice)
    tmp = OUT + ".tmp"
    with open(tmp, "w") as f:
        f.write("#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.do_notice\n")
        for (ind, typ), (src, desc, notice) in sorted(rows.items()):
            f.write(f"{ind}\t{typ}\t{src}\t{desc}\t{notice}\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, OUT)
    print(f"{len(rows)} indicators written: " + ", ".join(report))
    try:
        hagezi_tif()
        print(f"malicious-domain list: {sum(1 for _ in open(BAD_DOMAINS)) - 1} domains")
    except Exception as e:  # the old file stays in place
        report.append(f"hagezi=FAILED({type(e).__name__}: {str(e)[:60]})")
        print("malicious-domain list: FAILED, kept the old one:", e)
    for step in (refresh_nrd, refresh_tailscale_relays, lambda: retro_hunt(rows), refresh_vulns):
        try:
            print(step())
        except Exception as e:
            print("FAILED:", type(e).__name__, e)
    print(refresh_geo())
    return 0 if all("FAILED" not in r for r in report) else 1


# ---------------------------------------------------------------- known exploited vulnerabilities
# CISA's Known Exploited Vulnerabilities catalog (KEV: the CVEs attackers are known to use) and, for each, NVD's affected
# products and version ranges. Both whole, once a day; ids-analyze matches them on the sensor against the software
# devices name (web/SSH server banners in software.log, UPnP announcements in lan.log). From NetSentinel's src/vulns.py (same
# author, MIT). "This product uses the NVD API but is not endorsed or certified by the NVD."
VULN_DIR = os.path.join(STATE, "vulns")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?hasKev&resultsPerPage={per_page}&startIndex={start}"
NVD_PAGE, NVD_MAX_RESULTS, NVD_GAP_S = 2000, 20000, 6.5  # without an NVD key: 5 requests in 30 seconds
VULN_REFRESH_S = 23 * 3600
MAX_KEV_BYTES, MAX_NVD_BYTES = 32 << 20, 256 << 20
KEV_FIELDS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
              "requiredAction", "dueDate", "knownRansomwareCampaignUse")


def get_capped(url, limit):
    """A download over HTTPS only, at most `limit` bytes, inflated if gzipped (capped too)."""
    import zlib
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
    with urllib.request.urlopen(req, timeout=180) as r:
        if not r.geturl().lower().startswith("https://"):
            raise ValueError("redirected off HTTPS")
        data = r.read(limit + 1)
        gz = r.headers.get("Content-Encoding", "") == "gzip"
    if len(data) > limit:
        raise ValueError("download larger than expected")
    if gz:
        d = zlib.decompressobj(wbits=31)
        data = d.decompress(data, limit + 1)
        if len(data) > limit or d.unconsumed_tail:
            raise ValueError("download inflates past its limit")
    return data


def cpe_rules(nvd_items):
    """{'vendor:product': [(cve, exact version, start incl, start excl, end incl, end excl)]}, vulnerable entries."""
    rules = {}
    for item in nvd_items:
        cve = item.get("cve") or item
        cve_id = cve.get("id")
        if not cve_id:
            continue
        for config in cve.get("configurations") or ():
            for node in config.get("nodes") or ():
                if node.get("negate"):
                    continue
                for m in node.get("cpeMatch") or ():
                    if not m.get("vulnerable"):
                        continue
                    parts = str(m.get("criteria", "")).split(":")
                    if len(parts) < 6 or parts[2] not in ("a", "o", "h"):
                        continue
                    rules.setdefault(f"{parts[3]}:{parts[4]}", []).append((
                        cve_id, parts[5], m.get("versionStartIncluding", ""), m.get("versionStartExcluding", ""),
                        m.get("versionEndIncluding", ""), m.get("versionEndExcluding", "")))
    return rules


def write_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def refresh_vulns():
    os.makedirs(VULN_DIR, exist_ok=True)
    kev_p, nvd_p = os.path.join(VULN_DIR, "kev.json"), os.path.join(VULN_DIR, "nvd_kev_rules.json")
    age = lambda p: time.time() - os.path.getmtime(p) if os.path.exists(p) else float("inf")
    out = []
    if age(kev_p) > VULN_REFRESH_S:
        kev = json.loads(get_capped(KEV_URL, MAX_KEV_BYTES))
        if not isinstance(kev.get("vulnerabilities"), list):
            raise ValueError("KEV: no vulnerabilities list")
        vulns = [{k: str(v.get(k, ""))[:300] for k in KEV_FIELDS} for v in kev["vulnerabilities"] if v.get("cveID")]
        write_atomic(kev_p, {"catalogVersion": str(kev.get("catalogVersion", "")), "vulnerabilities": vulns})
        out.append(f"KEV {len(vulns)}")
    else:
        out.append("KEV current")
    if age(nvd_p) > VULN_REFRESH_S:
        items, start, total = [], 0, None
        while total is None or start < total:
            if start:
                time.sleep(NVD_GAP_S)
            page = json.loads(get_capped(NVD_URL.format(per_page=NVD_PAGE, start=start), MAX_NVD_BYTES))
            batch = page.get("vulnerabilities") or []
            total = int(page.get("totalResults", len(batch)))
            if total > NVD_MAX_RESULTS:
                raise ValueError(f"NVD reports {total} results, more than {NVD_MAX_RESULTS}")
            items.extend(batch)
            if not batch:
                break
            start += len(batch)
        rules = cpe_rules(items)
        write_atomic(nvd_p, {"fetched": time.time(), "cves": len(items), "rules": rules})
        out.append(f"NVD {len(items)} CVEs, {sum(len(r) for r in rules.values())} version rules")
    else:
        out.append("NVD current")
    return "known exploited vulnerabilities: " + ", ".join(out)


NRD_DIR = os.path.join(STATE, "nrd")
NRD_DB = os.path.join(STATE, "nrd.db")
NRD_DAYS = 14


def refresh_nrd():
    """WhoisDS's free daily list of newly registered domains (one zip a day); the last 14 days in nrd.db."""
    import base64, datetime, io as _io, sqlite3, zipfile
    os.makedirs(NRD_DIR, exist_ok=True)
    today = datetime.date.today()
    got = 0
    for back in range(1, NRD_DAYS + 1):
        day = today - datetime.timedelta(days=back)
        path = os.path.join(NRD_DIR, f"{day}.txt")
        if os.path.exists(path):
            continue
        url = ("https://www.whoisds.com//whois-database/newly-registered-domains/"
               + base64.b64encode(f"{day}.zip".encode()).decode() + "/nrd")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as r:
                z = zipfile.ZipFile(_io.BytesIO(r.read()))
            text = z.read(z.namelist()[0]).decode("utf-8", "replace")
            if text.count("\n") < 1000:
                continue
            open(path + ".tmp", "w").write(text)
            os.replace(path + ".tmp", path)
            got += 1
        except Exception:
            continue  # WhoisDS keeps only recent days; the rest builds up run by run
    oldest = str(today - datetime.timedelta(days=NRD_DAYS))
    files = sorted(f for f in os.listdir(NRD_DIR) if f.endswith(".txt"))
    for f in files:
        if f[:-4] < oldest:
            os.remove(os.path.join(NRD_DIR, f))
    files = [f for f in files if f[:-4] >= oldest]
    if got or not os.path.exists(NRD_DB):
        tmp = NRD_DB + ".tmp"
        if os.path.exists(tmp):
            os.remove(tmp)
        db = sqlite3.connect(tmp)
        db.execute("CREATE TABLE nrd(domain TEXT PRIMARY KEY, day TEXT)")
        for f in files:
            with open(os.path.join(NRD_DIR, f)) as fh:
                db.executemany("INSERT OR IGNORE INTO nrd VALUES(?, ?)",
                               ((d.strip().lower(), f[:-4]) for d in fh if d.strip()))
        db.commit()
        db.close()
        os.chmod(tmp, 0o644)
        os.replace(tmp, NRD_DB)
    import sqlite3 as _s
    n = _s.connect(NRD_DB).execute("SELECT COUNT(*) FROM nrd").fetchone()[0] if os.path.exists(NRD_DB) else 0
    return f"newly registered domains: {n:,} over {len(files)} day(s) (+{got} new)"


CONSOLE_DB = SITE.path("console", "console.db")
SENSOR_IPS = SITE.sensor_ips


def retro_hunt(rows):
    """Indicators new since the last run (all of them the first time) against the last 14 days the console keeps.
    A contact that was already flagged when it happened (intel / domain notices) isn't reported again."""
    import bisect, importlib.util, sqlite3
    prev_path = os.path.join(STATE, "retro-prev.json")
    try:
        prev = set(json.load(open(prev_path)))
    except (OSError, ValueError):
        prev = None
    cur = {f"{typ}|{ind}" for (ind, typ), (src, desc, notice) in rows.items() if src != "Tor exit list"}
    try:
        cur |= {"BAD|" + d for d in open(BAD_DOMAINS).read().split()[2:]}  # skip "#fields domain"
    except OSError:
        pass
    new = cur if prev is None else cur - prev
    meta = {f"{typ}|{ind}": (src, desc) for (ind, typ), (src, desc, notice) in rows.items()}
    hits = []  # (device, ip, indicator, what, n, first, last, source, desc)
    if new and os.path.exists(CONSOLE_DB):
        c = sqlite3.connect(f"file:{CONSOLE_DB}?mode=ro", uri=True, timeout=30)
        seen_intel = {(r[0], r[1]) for r in c.execute("SELECT orig_h, indicator FROM intel")}
        seen_dom = set()
        for src_ip, msg in c.execute("SELECT src, msg FROM notices WHERE note = 'DomainIntel::Malicious_Domain'"):
            m = re.search(r"(?:lookup of|connection to) ([^,\s]+)", msg or "")
            if m:
                seen_dom.add((src_ip, m[1].lower()))
        addrs = [k.split("|", 1)[1] for k in new if k.startswith("Intel::ADDR|")]
        for i in range(0, len(addrs), 500):
            part = addrs[i:i + 500]
            for mac, ip, resp, n, t0, t1 in c.execute(
                    f"""SELECT orig_mac, orig_h, resp_h, COUNT(*), MIN(ts), MAX(ts) FROM conn WHERE resp_h IN
                        ({','.join('?' * len(part))}) AND local_orig = 1 GROUP BY orig_mac, orig_h, resp_h""", part):
                if (ip, resp) not in seen_intel:
                    hits.append((mac or ip, ip, resp, "contacted", n, t0, t1) + meta.get(f"Intel::ADDR|{resp}", ("", "")))
        nets = sorted((int(n.network_address), int(n.broadcast_address), str(n)) for n in
                      (ipaddress.ip_network(k.split("|", 1)[1], strict=False) for k in new if k.startswith("Intel::SUBNET|"))
                      if n.version == 4)
        if nets:
            starts = [n[0] for n in nets]
            for mac, ip, resp, n, t0, t1 in c.execute("""SELECT orig_mac, orig_h, resp_h, COUNT(*), MIN(ts), MAX(ts) FROM conn
                    WHERE local_orig = 1 AND local_resp = 0 AND resp_h NOT LIKE '%:%' GROUP BY orig_mac, orig_h, resp_h"""):
                v = int(ipaddress.ip_address(resp))
                j = bisect.bisect_right(starts, v) - 1
                if j >= 0 and nets[j][0] <= v <= nets[j][1]:
                    hits.append((mac or ip, ip, f"{resp} (in {nets[j][2]})", "contacted", n, t0, t1)
                                + meta.get(f"Intel::SUBNET|{nets[j][2]}", ("Spamhaus DROP", "")))
        doms = {k.split("|", 1)[1] for k in new if k.startswith("Intel::DOMAIN|")}
        bad = {k.split("|", 1)[1] for k in new if k.startswith("BAD|")}

        def listed(name):
            parts = name.split(".")
            for i in range(len(parts) - 1):
                s = ".".join(parts[i:])
                if s in doms:
                    return s, meta.get(f"Intel::DOMAIN|{s}", ("", ""))
                if s in bad:
                    return s, ("hagezi threat feed", "malicious domain")
            return None, None
        names = list(c.execute("""SELECT orig_mac, orig_h, host, COUNT(*), MIN(ts), MAX(ts) FROM conn
                                  WHERE host IS NOT NULL AND local_orig = 1 GROUP BY orig_mac, orig_h, host"""))
        names += [(None,) + tuple(r) for r in c.execute(
            "SELECT orig_h, query, COUNT(*), MIN(ts), MAX(ts) FROM dns WHERE query != '' GROUP BY orig_h, query")]
        for mac, ip, name, n, t0, t1 in names:
            name = (name or "").lower().rstrip(".")
            hit, info = listed(name)
            if hit and (ip, name) not in seen_dom:
                hits.append((mac or ip, ip, name, "looked up" if mac is None else "connected to", n, t0, t1) + tuple(info))
        c.close()
    tmp = prev_path + ".tmp"
    json.dump(sorted(cur), open(tmp, "w"))
    os.replace(tmp, prev_path)
    hits = [h for h in hits if h[1] not in SENSOR_IPS]
    if hits:
        spec = importlib.util.spec_from_file_location("ida", os.path.join(HERE, "ids-analyze.py"))
        ida = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ida)
        db, names_db = ida.db(), ida.Names()
        for dev, ip, ind, what, n, t0, t1, src, desc in hits:
            lt = time.localtime(t0)  # "Dec 1 3:05 PM" (ids-evidence reads it back)
            when = f"{time.strftime('%b', lt)} {lt.tm_mday} {int(time.strftime('%I', lt))}:{time.strftime('%M %p', lt)}"
            ida.finding(db, "high", "retro_intel", dev,
                        f"{names_db.label(dev, ip)} {what} {ind} {n}x (first {when}) and it is now listed: "
                        f"{src}{', ' + desc if desc else ''}", key=f"retro|{dev}|{ind}", dedupe_h=24 * 365)
        db.commit()
        db.close()
    return f"retro-hunt: {len(new):,} new indicator(s) checked against 14 days, {len(hits)} past contact(s)"


GEO = SITE.path("geoip", "dbip-country-lite.mmdb")
ASN = SITE.path("geoip", "dbip-asn-lite.mmdb")


def refresh_geo():
    """DB-IP's free country and network-owner (ASN) databases (CC BY 4.0), each refreshed when older than 25 days.
    The owner one names who runs an address ("Microsoft Corporation"), for the console, the analysis and Explain."""
    import gzip
    out = []
    for kind, path in (("country", GEO), ("asn", ASN)):
        try:
            if time.time() - os.path.getmtime(path) < 25 * 86400:
                out.append(f"{kind} current")
                continue
        except OSError:
            pass
        os.makedirs(os.path.dirname(path), exist_ok=True)
        t = time.gmtime()
        last = "no download tried"
        for y, m in ((t.tm_year, t.tm_mon), (t.tm_year - (t.tm_mon == 1), (t.tm_mon - 2) % 12 + 1)):
            url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{y}-{m:02d}.mmdb.gz"
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=180) as r:
                    data = gzip.decompress(r.read())
                tmp = path + ".tmp"
                open(tmp, "wb").write(data)
                os.chmod(tmp, 0o644)
                os.replace(tmp, path)
                last = None
                out.append(f"{kind} updated from {y}-{m:02d} ({len(data) // 1048576} MB)")
                break
            except Exception as e:
                last = f"{type(e).__name__}: {e}"
        if last:
            out.append(f"{kind} FAILED ({last})")
    return "geo: " + ", ".join(out)


if __name__ == "__main__":
    sys.exit(main())
