"""ids_setup: what `ids-pi setup` and `ids-pi doctor` know about the Pi, its ports and your networks.

- facts(): the Pi (model, memory, OS, disk, internet) and its network ports (which one you manage it through, which
  one is free for the mirror).
- Observer + listen(): listen on the capture port for a minute (nothing is ever sent) and work out which networks
  cross the mirror, their gateways and VLANs, and whether the mirror carries both directions.
- render_env(): write site.env from the answers, keeping site.env.example's comments.

Standard library only: this runs before anything is installed. Everything that reads the system takes its inputs
as arguments or through small helpers, so the tests can feed it made-up frames and files.
"""
import collections, ipaddress, json, os, platform, re, shlex, shutil, socket, struct, subprocess, time

# ------------------------------------------------------------------ the Pi

SUPPORTED = {"bookworm": "Debian 12", "trixie": "Debian 13"}


def read(path, default=""):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError:
        return default


def os_release():
    out = {}
    for line in read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v.strip().strip('"')
    return out


def default_route():
    """(interface, gateway) of the default IPv4 route, from /proc/net/route; (None, None) without one."""
    for line in read("/proc/net/route").splitlines()[1:]:
        p = line.split()
        if len(p) >= 3 and p[1] == "00000000":
            gw = socket.inet_ntoa(struct.pack("<I", int(p[2], 16)))
            return p[0], gw
    return None, None


def addresses():
    """{interface: [ "192.168.1.250/24", ... ]} from `ip -j addr` (iproute2)."""
    try:
        data = json.loads(subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=10).stdout or "[]")
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    return {i["ifname"]: [f"{a['local']}/{a['prefixlen']}" for a in i.get("addr_info", []) if a.get("family") == "inet"]
            for i in data}


def ports():
    """[{name, wired, carrier, speed, mac}] for every network port except loopback and virtual ones."""
    out = []
    base = "/sys/class/net"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for n in names:
        if n == "lo" or n.startswith(("tailscale", "docker", "veth", "br-", "virbr", "zt", "wg")):
            continue
        wireless = os.path.isdir(os.path.join(base, n, "wireless"))
        out.append({"name": n, "wired": not wireless, "carrier": read(f"{base}/{n}/carrier").strip() == "1",
                    "speed": int(read(f"{base}/{n}/speed", "0").strip() or 0) if not wireless else 0,
                    "mac": read(f"{base}/{n}/address").strip()})
    return out


def internet(host="deb.debian.org", port=443, timeout=5):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def root_device():
    try:
        return subprocess.run(["findmnt", "-no", "SOURCE", "/"], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def facts():
    """Everything setup and doctor need to know about the machine, gathered once."""
    osr = os_release()
    mem = re.search(r"MemTotal:\s+(\d+)", read("/proc/meminfo"))
    du = shutil.disk_usage("/")
    mgmt, gw = default_route()
    return {"model": read("/proc/device-tree/model").strip("\x00\n ") or platform.node(),
            "memory": int(mem[1]) * 1024 if mem else 0, "arch": platform.machine(),
            "os": osr.get("PRETTY_NAME", ""), "codename": osr.get("VERSION_CODENAME", ""),
            "disk_total": du.total, "disk_free": du.free, "root_device": root_device(),
            "mgmt": mgmt, "gateway": gw, "addresses": addresses(), "ports": ports(), "internet": internet()}


def pick_capture(f):
    """The wired port that isn't the one you manage the Pi through: the mirror goes there."""
    for p in f["ports"]:
        if p["wired"] and p["name"] != f["mgmt"]:
            return p["name"]
    return None


def check_machine(f):
    """[(level, title, detail)] with level ok / warn / fail: can this machine run the sensor?"""
    out = []
    pi5 = "Raspberry Pi 5" in f["model"]
    out.append(("ok" if pi5 else "warn", "Hardware", f["model"] or "unknown" if pi5 else
                f"{f['model'] or 'unknown'}: built and tested on a Raspberry Pi 5; others may be too slow"))
    gb = f["memory"] / 2**30
    out.append(("ok" if gb >= 7 else "warn" if gb >= 3.5 else "fail", "Memory",
                f"{gb:.1f} GB" + ("" if gb >= 7 else ": 8 GB recommended; use ZEEK_WORKERS=1 with 4 GB" if gb >= 3.5
                                  else ": at least 4 GB needed (Suricata alone uses about 2.4 GB)")))
    out.append(("ok" if f["arch"] in ("aarch64", "arm64") else "fail", "64-bit system",
                f["arch"] if f["arch"] in ("aarch64", "arm64") else f"{f['arch']}: flash Raspberry Pi OS Lite (64-bit)"))
    out.append(("ok" if f["codename"] in SUPPORTED else "fail", "Operating system",
                f"{f['os']}" if f["codename"] in SUPPORTED else
                f"{f['os'] or 'unknown'}: needs Raspberry Pi OS (64-bit) based on Debian 12 or 13"))
    free = f["disk_free"] / 1e9
    nvme = "nvme" in f["root_device"]
    out.append(("ok" if free >= 100 else "warn" if free >= 12 else "fail", "Disk",
                f"{free:.0f} GB free{' on NVMe' if nvme else ''}" + ("" if free >= 100 else
                ": the full packet capture will only hold hours" if free >= 12 else
                ": at least 12 GB free needed (the install takes about 4 GB)")))
    out.append(("ok" if f["internet"] else "fail", "Internet",
                "reachable" if f["internet"] else "can't reach the internet: the install downloads packages and rules"))
    if not f["mgmt"]:
        out.append(("fail", "Management port", "no default route: connect the Pi's Wi-Fi to your network first"))
    cap = pick_capture(f)
    if not cap:
        wired = [p["name"] for p in f["ports"] if p["wired"]]
        out.append(("fail", "Capture port", f"the only wired port ({', '.join(wired) or 'none'}) is the one you're connected "
                    "through. Connect the Pi to your network over Wi-Fi first (sudo raspi-config, or Raspberry Pi Imager's "
                    "settings), then plug the Ethernet port into the mirror port."))
    return out


def recommend_budget(disk_total, disk_free):
    """(PCAP_MAX_GB, PCAP_MIN_FREE_GB, EVIDENCE_MAX_GB, STARTS_MAX_GB) that fit this disk: the full capture gets most
    of what's free after the connection-start store (80 GB when there's room), the evidence and a floor."""
    total = disk_total / 1e9
    free = disk_free / 1e9 - 4  # what the install itself takes: packages, rules, logs
    floor = max(4, round(total * 0.12))
    starts = 80 if free > 250 else max(2, round(free * 0.25))
    evidence = 20 if free > 150 else max(1, round(free * 0.08))
    ring = max(3, int(free - floor - starts - evidence - 3))
    return ring, floor, evidence, starts


# ------------------------------------------------------------------ listening on the mirror

ETH_P_ALL = 0x0003
DOC = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"), ipaddress.ip_network("203.0.113.0/24"))


def is_local(ip):
    """An address that belongs to a home network: private, not link-local, loopback, multicast or broadcast."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version != 4 or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return False
    if any(a in n for n in DOC):  # documentation ranges stand in for the internet in the tests
        return False
    return a.is_private and not str(a).endswith(".255")


def is_internet(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and (a.is_global or any(a in n for n in DOC))


def parse_frame(d):
    """One Ethernet frame -> {vlan, src_mac, dst_mac, kind, ...} (kind: ip, arp, other), or None."""
    if len(d) < 14:
        return None
    out = {"dst_mac": d[0:6].hex(":"), "src_mac": d[6:12].hex(":"), "vlan": None}
    et, off = int.from_bytes(d[12:14], "big"), 14
    while et in (0x8100, 0x88A8) and len(d) >= off + 4:
        if out["vlan"] is None:
            out["vlan"] = int.from_bytes(d[off:off + 2], "big") & 0x0FFF
        et = int.from_bytes(d[off + 2:off + 4], "big")
        off += 4
    if et == 0x0806 and len(d) >= off + 28:
        a = d[off:off + 28]
        out.update(kind="arp", op=int.from_bytes(a[6:8], "big"), sender_mac=a[8:14].hex(":"),
                   sender_ip=socket.inet_ntoa(a[14:18]), target_ip=socket.inet_ntoa(a[24:28]))
        return out
    if et == 0x0800 and len(d) >= off + 20:
        ihl = (d[off] & 0x0F) * 4
        proto = d[off + 9]
        out.update(kind="ip", proto=proto, src_ip=socket.inet_ntoa(d[off + 12:off + 16]),
                   dst_ip=socket.inet_ntoa(d[off + 16:off + 20]), sport=None, dport=None)
        if proto in (6, 17) and len(d) >= off + ihl + 4:
            out["sport"], out["dport"] = struct.unpack(">HH", d[off + ihl:off + ihl + 4])
        if proto == 17 and out["sport"] in (67, 68) and out["dport"] in (67, 68):
            out["dhcp"] = parse_dhcp(d[off + ihl + 8:])
        return out
    out["kind"] = "other"
    return out


def parse_dhcp(b):
    """The router (option 3) and subnet mask (option 1) from a DHCP offer or ack, if present."""
    if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63":
        return None
    res, i = {"yiaddr": socket.inet_ntoa(b[16:20])}, 240
    while i < len(b) and b[i] != 255:
        code = b[i]
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        n = b[i + 1]
        v = b[i + 2:i + 2 + n]
        if code == 1 and n == 4:
            res["mask"] = socket.inet_ntoa(v)
        elif code == 3 and n >= 4:
            res["router"] = socket.inet_ntoa(v[:4])
        elif code == 53 and n == 1:
            res["type"] = v[0]
        i += 2 + n
    return res


class Observer:
    """Collects what a minute on the mirror shows, then says which networks are there."""

    def __init__(self):
        self.frames = 0
        self.unicast = 0
        self.up = 0            # local -> internet
        self.down = 0          # internet -> local
        self.sources = collections.defaultdict(lambda: collections.Counter())  # (vlan, ip) seen as a source: macs
        self.seen_vlan = collections.Counter()
        self.router_votes = collections.Counter()   # MACs that internet traffic goes to / comes from
        # (vlan, local ip) -> {mac: count}, three kinds: ARP from it, DNS/DHCP answers from it, anything else from it.
        # A router answers ARP and serves DNS/DHCP from its own address; its routed copies of other devices' packets
        # carry its MAC too, but only ever count as "other".
        self.arp_from = collections.defaultdict(collections.Counter)
        self.svc_from = collections.defaultdict(collections.Counter)
        self.other_from = collections.defaultdict(collections.Counter)
        self.dhcp = []         # (vlan, router, mask, yiaddr)

    def add(self, f):
        if not f:
            return
        self.frames += 1
        if f["vlan"] is not None:
            self.seen_vlan[f["vlan"]] += 1
        dst = f["dst_mac"]
        if not (int(dst.split(":")[0], 16) & 1):
            self.unicast += 1
        v = f["vlan"]
        if f["kind"] == "arp":
            if is_local(f["sender_ip"]):
                self.sources[(v, f["sender_ip"])][f["sender_mac"]] += 1
                self.arp_from[(v, f["sender_ip"])][f["sender_mac"]] += 1
            return
        if f["kind"] != "ip":
            return
        s, d = f["src_ip"], f["dst_ip"]
        if is_local(s):
            self.sources[(v, s)][f["src_mac"]] += 1
            kind = self.svc_from if f.get("sport") in (53, 67) else self.other_from
            kind[(v, s)][f["src_mac"]] += 1
        if is_local(s) and is_internet(d):
            self.up += 1
            self.router_votes[f["dst_mac"]] += 1
        elif is_internet(s) and is_local(d):
            self.down += 1
            self.router_votes[f["src_mac"]] += 1
        if f.get("dhcp") and f["dhcp"].get("router"):
            self.dhcp.append((v, f["dhcp"]["router"], f["dhcp"].get("mask"), f["dhcp"].get("yiaddr")))

    def router_macs(self):
        """The MAC(s) internet traffic goes through: the router's own interfaces on the mirrored link."""
        if not self.router_votes:
            return set()
        top = self.router_votes.most_common(1)[0][1]
        return {m for m, n in self.router_votes.items() if n >= top * 0.2}

    def networks(self, min_hosts=2):
        """[{cidr, vlan, hosts, gateway, gateway_how}] for the networks seen, biggest first."""
        routers = self.router_macs()
        buckets = collections.defaultdict(set)  # (vlan, /24) -> source IPs that aren't the router's routed copies
        answering = self._answering(routers)
        for (v, ip), macs in self.sources.items():
            own = [m for m in macs if m not in routers]
            if own or (v, ip) in answering:
                buckets[(v, ipaddress.ip_network(ip + "/24", strict=False))].add(ip)
        by_vlan = collections.defaultdict(list)
        for (v, net), ips in buckets.items():
            by_vlan[v].append((net, ips))
        out = []
        for v, items in by_vlan.items():
            nets = list(ipaddress.collapse_addresses([n for n, _ in items]))
            for net in nets:
                ips = set().union(*(ips for n, ips in items if n.subnet_of(net)))
                gw, how = self._gateway(v, net, routers)
                for _, router, mask, _ in self.dhcp:  # a DHCP answer says it outright
                    try:
                        if router and ipaddress.ip_address(router) in net:
                            gw, how = router, "DHCP"
                            if mask:
                                wide = ipaddress.ip_network(f"{router}/{mask}", strict=False)
                                if wide.prefixlen >= 16 and net.subnet_of(wide):
                                    net = wide
                    except ValueError:
                        pass
                hosts = len([i for i in ips if i != gw])
                if hosts + (1 if gw else 0) < min_hosts:
                    continue
                out.append({"cidr": str(net), "vlan": v, "hosts": hosts, "gateway": gw, "gateway_how": how})
        merged = {}
        for n in sorted(out, key=lambda n: ipaddress.ip_network(n["cidr"]).prefixlen):
            net = ipaddress.ip_network(n["cidr"])
            wider = next((m for c, m in merged.items() if net.subnet_of(ipaddress.ip_network(c))), None)
            if wider:  # inside a network a DHCP answer already widened: count its hosts there
                wider["hosts"] += n["hosts"]
            else:
                merged[n["cidr"]] = n
        return sorted(merged.values(), key=lambda n: -n["hosts"])

    def _answering(self, routers):
        """(vlan, ip) pairs that answer ARP or DNS/DHCP from a router MAC: the router's own addresses."""
        return {k for d in (self.arp_from, self.svc_from) for k, macs in d.items() if any(m in routers for m in macs)}

    def _gateway(self, vlan, net, routers):
        """The router's address on this network: the local address that answers from the router's MAC on the same
        VLAN. ARP answers count first, then DNS/DHCP answers, then anything else; .1 breaks a tie."""
        rm = lambda d, k: sum(n for m, n in d.get(k, {}).items() if m in routers)
        best, score = None, (0, 0, 0, False)
        keys = {k for d in (self.arp_from, self.svc_from, self.other_from) for k in d}
        for (v, ip) in keys:
            if v != vlan or ipaddress.ip_address(ip) not in net:
                continue
            s = (rm(self.arp_from, (v, ip)), rm(self.svc_from, (v, ip)), rm(self.other_from, (v, ip)), ip.endswith(".1"))
            if s[:3] != (0, 0, 0) and s > score:
                best, score = ip, s
        if best and (score[0] or score[1] or score[3]):
            return best, "seen"
        guess = str(net.network_address + 1)
        if any(ip == guess for (v, ip) in self.sources if v == vlan):
            return guess, "guess"
        return None, None

    def verdict(self):
        """[(level, text)] about the mirror itself."""
        out = []
        if self.frames == 0:
            return [("fail", "No packets at all. The cable isn't in the mirror port, or mirroring isn't on yet.")]
        if self.unicast < self.frames * 0.05:
            out.append(("fail", f"Only broadcast traffic ({self.frames} packets): this is an ordinary switch port. "
                                "Turn on mirroring of the router's uplink to this port."))
        if self.up and not self.down or self.down and not self.up:
            out.append(("warn", "Traffic in one direction only: set the mirror to copy both directions "
                                "(ingress and egress, or 'both')."))
        if self.up + self.down == 0 and self.unicast >= self.frames * 0.05:
            out.append(("warn", "No internet traffic in the sample: is the mirrored port the router's uplink?"))
        if not out:
            out.append(("ok", f"{self.frames:,} packets: the mirror carries internet traffic in both directions."))
        return out


def listen(iface, seconds=60, progress=None, max_frames=2_000_000):
    """Listen on a port (Linux, root). Nothing is sent: the port is set to promiscuous, no ARP, no IPv6 first."""
    for cmd in (["ip", "link", "set", "dev", iface, "up", "promisc", "on", "arp", "off"],
                ["sysctl", "-q", "-w", f"net.ipv6.conf.{iface}.disable_ipv6=1"],
                ["ethtool", "-K", iface, "rxvlan", "off"]):  # keep VLAN tags in the frames
        try:
            subprocess.run(cmd, capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            pass
    obs = Observer()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        s.bind((iface, 0))
        s.settimeout(0.5)
        end, tick = time.time() + seconds, time.time()
        while time.time() < end and obs.frames < max_frames:
            try:
                d = s.recv(65535)
            except socket.timeout:
                d = None
            if d:
                obs.add(parse_frame(d))
            if progress and time.time() - tick >= 1:
                tick = time.time()
                progress(obs, max(0, end - tick))
    finally:
        s.close()
    return obs


# ------------------------------------------------------------------ site.env

def env_value(v):
    if isinstance(v, bool):
        return "yes" if v else "no"
    v = str(v)
    return v if re.fullmatch(r"[A-Za-z0-9_./:@,+-]*", v) and v else shlex.quote(v) if v else ""


def render_env(template, values):
    """site.env.example's text with KEY=value lines replaced from `values` (comments kept); unknown keys appended."""
    done, out = set(), []
    for line in template.splitlines():
        m = re.match(r"^([A-Z_]+)=", line)
        if m and m[1] in values:
            out.append(f"{m[1]}={env_value(values[m[1]])}")
            done.add(m[1])
        else:
            out.append(line)
    extra = [k for k in values if k not in done]
    if extra:
        out += ["", "# ---- more"] + [f"{k}={env_value(values[k])}" for k in extra]
    return "\n".join(out) + "\n"


def env_name(name):
    """A network name for site.env: spaces become _ (ids_site turns them back)."""
    return re.sub(r"[^A-Za-z0-9_-]+", "_", name.strip()).strip("_") or "Net"
