# Design notes

Why ids-pi is built the way it is, and what real traffic taught it. The README covers using it.

## One link, seen twice

The sensor watches the router's uplink to the main switch. Traffic between two of your VLANs crosses that link
twice (into the router, back out), so the capture holds two copies with different VLAN tags. Zeek
(`vlan_fivetuple`) and Suricata keep them apart as separate flows. The totals leave out the router's routed copy:
a MAC that sends for more than four internal addresses in an hour, or that sends from a gateway address, is the
router, not a device.

## Two engines, one store of record

Suricata does signatures. Zeek does everything else: connections, DNS, TLS, HTTP, DHCP, software versions,
intel matches, notices. Suricata's EVE log is cut to alerts, anomalies and stats (`tune-suricata.py`); its other
event types repeat Zeek's logs and cost ~450 MB a day. The console follows both engines' logs into one SQLite
database (14 days), and pages read only that, which keeps them fast on a Pi.

Alerts are ranked by Emerging Threats' own `signature_severity` metadata (Critical / Major / Minor /
Informational). Suricata's classtype priority rates every "policy violation" as severity 1, which is too loud to
alert on.

## Three packet stores

- **Every packet** (tcpdump, 10-minute files): a few days on a 256 GB SSD. One large download can cut this to
  hours.
- **The start of every connection** (Suricata pcap-log, `conditional: all`, stream depth 1 MB, TLS bypassed after
  the handshake, `midstream: true` so connections already open are cut too, pass rules for Tailscale WireGuard and
  QUIC video): about 4–5 GB a day, so a few weeks in 80 GB.
- **Evidence**: each detection's packets, cut and kept on their own for 90 days (README).

A "Packets" download tries them in that order and uses the first one with packets for that time.

## Behaviour checks (hourly)

Each completed hour of Zeek logs is checked for:

- **new devices** (after the first 24 hours);
- **IoT or guest devices connecting into your other networks**. The IoT and guest roles, and the pairs your
  firewall allows on purpose, come from `site.env`;
- **inbound connections from the internet that were answered**. Behind NAT with no port forwards this shouldn't
  happen, so it's rated high. Zeek must have seen it start with the outside's SYN. When Zeek joins a long
  connection mid-stream (after a restart, say), it can't tell which end started it, and replies from call-relay
  (STUN/TURN) ports are answers to your own devices' calls. Both used to look like inbound connections;
- **internal scanning** (failed attempts to 25+ hosts, or 60+ ports on one host). Tailscale's path probes to its
  peers' advertised LAN addresses don't count, and neither do name lookups and discovery (DNS, NetBIOS, mDNS,
  LLMNR, SSDP, WS-Discovery: a visiting laptop asking its own company's name servers is not scanning);
- **one device uploading 500+ MB to one place in an hour**, except known uploads listed in `expected_uploads`.
  Bytes count in the hour they were sent: Zeek writes a connection's totals when it ends, so a connection open
  for days (Tailscale, a VPN) would otherwise put its whole lifetime into one hour when it closes, as every open
  connection does when Zeek restarts. Long connections are counted from their hourly running totals
  (`conn_long.log`), and one still open counts as it goes. An upload on Tailscale's port to an address one of
  your Tailscale devices uses is a note naming them (your own devices' link); to any other address it stays
  medium and says so;
- **made-up domain names**: 5+ registered domains in an hour whose names read as random letters
  (`rlbxz0bb9g4vyxm.com`), as malware that generates its server's name looks up; high when 5+ don't exist. Only
  the label someone registered is judged (random labels under a CDN's domain are the CDN's naming), by how
  English its letter pairs are, with the scorer from [NetSentinel](https://jamesccupps.github.io/NetSentinel/).
  A week of one home's 1.27 million lookups had at most 2 in any device-hour (ad servers, now left out);
- **NXDOMAIN storms** (malware generating domain names) and **long encoded DNS names** (tunnelling). Zones
  where "no such name" is the normal answer, such as Team Cymru's malware-hash lookups, which Zeek itself makes,
  are left out;
- **IoT devices getting answers from new places or countries** (after 72 hours). Only answered connections
  count: a device a firewall rule blocks only tried;
- **newly registered domains** (WhoisDS, last 14 days) that a device actually connected to;
- **new TLS software** on a device (a JA4 fingerprint it never used, after 3 days of history): medium on IoT, a
  note elsewhere. The same software asking for another protocol (the ALPN letters at the end of the first part)
  or connecting without a server name isn't new: only the TLS version and the cipher and extension hashes count;
- threat-intel hits and Zeek notices.

Daily, **check-ins on a steady timer** to uncommon destinations are listed. A bare IP checked by only one device
with a regularity of 0.95 or more becomes a finding. Before calling a destination bare, it's named: its own
TLS/HTTP name, NTP, a Tailscale relay, a Tailscale peer, or what that same device looked up for the address in
the last 24 hours ("looked up as X", or "X or Y"). Never a name another device used for the address: on a shared
address that names one device's traffic after another's, and a borrowed big-service name would hide it from this
check.

## What things are called

Every finding names things, and a wrong name is a wrong fact. The rules:

- **A connection** is named by what it asked for itself: its TLS server name or HTTP Host (without a port),
  including when that record is in an earlier hour's log than the connection's own (Zeek writes a connection when
  it ends; names are kept 72 hours). When it carries no name, its own device's DNS lookup names it, only if that
  lookup was the one site the device looked up at that address in the hour: one company's sites often share
  addresses, and taking the last lookup named the wrong one about 5% of the time. Such names are said as such:
  "an address it looked up as X", and "(looked up)" in lists.
- **Remote-control and tunnel sightings** never come from a lookup on a CDN front end (Google, Cloudflare,
  Akamai, Fastly, Meta, Edgecast, CDN77, Bunny) or on an address two sites were seen at that hour: Google's front
  ends serve a Chrome update check and Chrome Remote Desktop from the same addresses. A few short connections
  (3 or fewer, under 100 KB) read "contacted the servers of X", not "started using X", and a session after that
  is its own finding. Three or more such services one program contacted within two minutes are called a test or
  a scanner.
- **A device** is named by UniFi's record of its MAC. By address only when there is no MAC, and then whoever
  UniFi sees connected now wins over an old client's last address. A device UniFi doesn't know never wears the
  name UniFi lists at its address: that is what a device pretending to be another would want.

**Accuracy checks, every day** with the report (and `sudo ids-pi accuracy` any time): each puts something the sensor reports beside a second source over the last 24 hours and counts where
they disagree. Lookup names against the connections' own names; remote-control and tunnel sightings from lookups
against the same device's other connections there; UniFi's address for each device against the address the
capture saw; the device name in each UniFi block event against that device's own record; UniFi's blocks against
the capture (was any of it answered?); and scan findings. The results are on the Status page, in the daily report
and in `/api/status` (`accuracy`). Not checked: remote-control findings against the programs installed on each PC,
which needs an inventory from an endpoint agent.

## Remote control, tunnels and drop services (every 5 minutes)

A scam caller talks someone into installing AnyDesk. An intruder leaves a tunnel so they can come back. A password
stealer posts what it found to a Telegram bot. All three use ordinary, legitimate services, so threat lists say
nothing and Suricata's own rules for them are rated informational. What gives them away at home is that the
device **never used that service before**.

`ids-analyze` carries a table of 137 services (the `WATCHED` block), drawn from the
[LOLRMM](https://lolrmm.io) project's list, Emerging Threats' REMOTE_ACCESS rules and the vendors' own firewall
pages:

| Kind | Examples | A first use is |
|---|---|---|
| Remote-control tools (48) | AnyDesk, TeamViewer, ScreenConnect, Quick Assist, Chrome Remote Desktop, RustDesk | medium |
| Tunnels (17) | ngrok, Cloudflare Tunnel, playit.gg, VS Code dev tunnels, ZeroTier | medium |
| Addresses served through a tunnel (11) | `*.trycloudflare.com`, `*.ngrok-free.app`, `*.loca.lt` | medium |
| Services only programs talk to (6) | Telegram's bot address, webhook.site | medium; high when it was sent more than it sent back (8 KB or more) |
| Attack-test callbacks (4) | Interactsh (`oast.*`), Burp Collaborator | medium |
| Chat, paste and file-drop sites (30) | Discord's API, Pastebin, transfer.sh, MEGA | a note; medium when data was sent and the real app wasn't running |

Another 21 "what is my IP" services are remembered but never reported by themselves (see below).

The details that keep it quiet enough to trust:

- **The maker's website isn't the tool.** `anydesk.com`, `www.` and `support.` don't count; the relay servers the
  program itself connects to do.
- **The name comes from the connection** (TLS server name or HTTP host). The name a device looked up just before is
  used only where the tool has no name in its own traffic. A lookup alone counts only for the callback services,
  where the lookup is the signal.
- **A session that is still open counts.** Zeek writes a connection's record when it ends, and a remote-control
  session lasts hours, so the TLS record (written at the start) and the "open 10+ minutes" record are read too.
- **Suricata's protocol rules feed the same check**: a self-hosted ScreenConnect, NetSupport or SimpleHelp server
  has no vendor name to look for, but its traffic is recognisable. Rules that only saw a name are left out (the
  table does names, without counting a visit to the website).
- **One step louder** on an IoT network, and for a bot, paste or file-drop service when the device also asked a
  "what is my IP" service for the first time within the hour (what a password stealer does first). **A guest's
  device is always a note.**
- **A different program.** On a device that already uses Discord or a paste site, a program with TLS software the
  device never used for that service is reported: medium if it sent data, else a note.
- **Once per device and service.** Unused for 30 days and then used again, it is reported again.

The hourly run reads an hour after Zeek closes it, which would put a remote-control session on your phone an hour
or two after it began. So `ids-services.timer` runs the same check on the hour in progress every 5 minutes: about
7 minutes from the first packet to the phone. The hourly run then adds the totals.

In a new sensor's first 3 days everything is new, so what it finds is listed as low notes ("was already using
..."). A sensor that gets this check in an update reads its last 30 days of logs once, the same way: notes for
what is already in use, nothing on the phone.

It goes by names and known protocols. A tool on a private server with no name in the table and no Suricata rule
gets past it, and so does a stealer that posts to Discord with the same TLS software as the Discord app on that PC.

## The local network itself (every 5 minutes)

The mirror carries every broadcast and multicast on the link from all your networks (ARP requests, gratuitous
ARP, DHCP, IPv6 router adverts) and unicast to and from the router. `zeek/lan-watch.zeek` writes those to
`lan.log` (at most 120 records a minute per sender MAC on each worker, so a flood can't fill the disk), and
`ids-analyze` checks them with the services every 5 minutes and again hourly. The rules and numbers come from
[NetSentinel](https://jamesccupps.github.io/NetSentinel/)'s LAN checks, where each was tuned against real false
alarms:

| Finding | When | Rated |
|---|---|---|
| `arp_sweep` | one device asks who has 24+ addresses in a minute, 12+ of them unused (nothing heard from them in 7 days: no ARP, no connection), as `nmap -sn` and arp-scan do | medium; high from an IoT or guest network |
| `gateway_claim` | another MAC claims your router's address (from `GATEWAYS`, or the IPv6 router's from its adverts), twice within 2 minutes | high |
| `gateway_changed` | the router's MAC unheard for a day while another answers: a replaced router | medium |
| `arp_spoof` | a device takes another's address, twice within 2 minutes, while the owner was heard in the last 10 | high; medium when both MACs are private ones phones pick |
| `arp_many_ips` | one MAC (not the router) claims more than 5 addresses in 10 minutes | high |
| `rogue_dhcp`, `rogue_ra`, `rogue_dhcp6` | a DHCP server, IPv6 router or DHCPv6 server (an answer from port 547 to 546) that isn't the router and wasn't seen in the first day | high |

What keeps it quiet:

- **The router's MAC is pinned from its own traffic** from its addresses, so a spoofer can't take the pin by
  answering first. VRRP, HSRP and GLBP MACs move between routers by design.
- **A claim counts when made twice within 2 minutes.** A spoofer repeats itself every few seconds to keep caches
  poisoned; a device rejoining Wi-Fi announces an address it once had, once.
- **The first day is learned.** DHCP servers, IPv6 routers and DHCPv6 servers seen then, and a device answering
  for many addresses (a Wi-Fi extender in MAC-translation mode), are this network's own: listed as
  `lan_learned` notes, never reported. No sweep is judged in the first hour, while every device is still
  unheard; the device list's addresses count as heard from the start.
- **The sensor's own address and the router are left out.**

It sees a device mapping the network or spoofing an address even inside one switch, because those are
broadcasts or go to the router; the connections that follow inside the switch stay out of sight. A spoofer that
poisons only one other device, with unicast that never reaches the router, gets past it.

## Your provider's shared range (CGNAT)

Many home connections sit behind the provider's carrier-grade NAT: the router's internet address is in
100.64.0.0/10 (RFC 6598), shared space that is neither private nor on the internet, so `is_global` is False for
it and checks written as "internet = global" skip it. Tailscale numbers its devices from the same range, but its
traffic travels inside the tunnel. So on the mirror a 100.64.x.x address is one of two things: the router's own
internet address (traffic the router loops back to itself) or the provider's network, where its other customers
are. A device sending there is either leaking traffic meant for Tailscale or talking to someone else's network.

| Finding | What | Severity |
|---|---|---|
| `tailscale_leak` | Lookups to 100.100.100.100 (Tailscale's DNS address) or connections to one of your own Tailscale addresses (from the netmap) through the home network | medium; low where your router drops the range (weekly); high if something answered |
| `isp_neighbor` | Anything else in the range | answered: high (medium while the router's own address is unknown); only tries: medium, low where your router drops the range |
| `unifi_wan` | The router's internet address went from CGNAT to a public one | high with port forwards or UPnP on, else medium |

- The router's own address and "drops the range" come from `ids-unifi-sync` (`<unifi>/wan.json`, every 15
  minutes): each WAN that is up, and the home subnets that an enabled block rule, for any device and port, stops
  from reaching all of 100.64.0.0/10 in the External zone. Without UniFi, answered traffic to a 100.64.x.x address
  is medium, since it may be the router itself.
- Windows can send its proxy auto-detection lookup (`wpad.<tailnet>.ts.net`) to 100.100.100.100 out the wired
  adapter instead of through Tailscale, every 10 minutes; ordinary Tailscale-name lookups stay in the tunnel.
  Turning off "Automatically detect settings" (and WinHTTP's `DisableWpad`) stops it at the source.
- A gateway rule blocking 100.64.0.0/10 going out to the internet is safe: Tailscale never needs that path, and
  traffic to the router's own address stays inside the gateway.

## Traffic that is neither yours nor the internet

The checks above ask "is this one of your networks?" and "is this the internet?". Traffic that is neither would
never reach a check, so a week of connections was sorted by what kind of address each side is. Four classes came
out, each now handled:

| Class | How it's handled | Finding |
|---|---|---|
| A device's IPv6 | a global (2000::/3) or unique-local address sent from a known device's MAC is that device's, kept a week (`v6home`) and read by every check | the usual ones |
| Tunnels Zeek unwraps (Teredo, ...) | inner records carry no MAC, only their outer connection's id; tunnel.log ties it to the device, whose MAC the inner records get | `ip_tunnel` for a device's first tunnel of a kind |
| Private networks that aren't yours | answered connections only | `foreign_private`, high at 5 MB+ |
| Devices on addresses outside your networks | conn.log and lan.log's ARP, by MAC | `stray_address`, low if known, medium if not |

Zeek's protocol detection labels QUIC on UDP 443 as "ayiya" (a tunnel protocol) without unwrapping anything, so only
tunnel.log counts as a tunnel. Python's `is_global` calls unassigned IPv6 space public, so a device's IPv6 address
must be in 2000::/3 or fc00::/7.

## Known-vulnerable devices

`ids-intel-update` downloads CISA's Known Exploited Vulnerabilities catalog and, for each of its CVEs, NVD's affected
products and version ranges, once a day (`<intel>/vulns/`, about 3 MB). `ids-analyze` matches them each hour
against what your devices name in the clear: server banners in Zeek's `software.log` (HTTP `Server` and
`X-Powered-By`, SSH, FTP, mail) and the `SERVER` line of UPnP announcements, which `lan-watch.zeek` logs once an hour
per device and banner. The patterns and version order come from
[NetSentinel](https://jamesccupps.github.io/NetSentinel/)'s matcher. Most traffic is encrypted, so this sees what
devices announce, which is what the old web servers and UPnP stacks inside cameras and routers do. A match is a
reason to check, not proof: a banner can hide its version, and distributions patch old version numbers in place
(the finding says which).

## Connection health

For "the video keeps stopping", afterwards. Two records side by side, per 5 minutes:

- **The connections** (the console's own 14 days of Zeek's `conn.log`): a connection that brought 1 MB or more
  is a download. It counts as cut off only when a reset came before either side closed it: many video servers
  answer a device's close with a reset (history `...Fr`), which is tidying up, not a failure; a real cut-off looks
  like `ShADadtR`. Server resends come from Zeek's history letters (`t`; Zeek repeats a letter at 10, 100 and 1000
  times, so k letters mean at least 10^(k-1)).
- **The Wi-Fi record** (with UniFi on): `ids-unifi-sync --wifi` (`ids-wifi.timer`, 20 s past every 5-minute mark)
  stores every wireless client's access point, band, channel, signal, link rates and UniFi's retry, send and byte
  counters in `<unifi>/wifi.db` (14 days), plus each radio's channel use; the 15-minute run adds connects,
  disconnects and moves from the system log. The difference of two samples' counters is the share of the access
  point's sends to the device that had to be resent. UniFi keeps none of this per device itself.

A 5-minute stretch is flagged **downloads struggling** when 3+ downloads were cut off, or when the servers resent
20+ times and 200+ times per GB in a stretch that brought 50 MB or more (clean links stay under 50 per GB; video
that kept stopping ran 700 to 12,000). **Wi-Fi** is flagged at 15%+ resent, counted only when the access point sent
the device at least 1 MB in those 5 minutes (an idle device's few sends can show 40% on a fine link), or at -75 dBm
or weaker. The device's speed is all its downloads' bytes over their seconds, leaving out connections held open
(under 100 kbit/s) and ones under 2 s; "much slower than usual" is under half of the same measure over the 14
days before. No fixed speed: video players differ, so a device is only compared with itself.

## Blocking through UniFi

Optional (`UNIFI_BLOCKING=yes`). The console runs as its own unprivileged user and never holds the UniFi key, so it
can only file a request: a small JSON file in `<console>/respond/requests/`. `ids-respond` runs as root when one
arrives (a systemd path unit) and every minute (a timer, for blocks whose time is up). It checks each request
again on its own terms, then:

| Request | Gateway rule |
|---|---|
| A device | its network's zone to External, matched on its MAC (every home zone when its network isn't known) |
| An address | one rule per home zone to External, that address |
| Unblock | the block's rules deleted |

Rules are named `IDS block: ...`, read back from the gateway to confirm they took (a refusal halfway removes what
was made), and recorded in `<respond>/blocks.json` with who asked, why and when they end. It never blocks your
gateways, UniFi gear, the sensor or `BLOCK_PROTECT`, never a private, CGNAT or documentation address as an
"internet address", and keeps at most 20 blocks. Nothing blocks by itself. Blocking one address of a big cloud or CDN
blocks the other sites on it too; the confirmation says so.

## The learning model

Each device gets an hourly profile of 11 numbers: upload, download, connections, internet destinations,
ports, countries, local devices reached, failed attempts, DNS lookups, NXDOMAINs, and new destinations.

Two views per device:

- a robust baseline: median and MAD of log values, per 4-hour part of the day once there are 6 such hours;
- a scikit-learn Isolation Forest trained on the device's earlier hours plus time of day.

An hour is flagged when a number has z ≥ 4, is above an absolute floor (e.g. 20 MB uploaded), and is at least 3×
its usual value, **and** the forest agrees the hour is rarer than 99% of the device's history (or two numbers
are off). Baselines start after 36 active hours, the forest after 72; 28 days are kept. Without scikit-learn the
baseline works alone. `tests/test_analyze.py` checks it on synthetic hours.

The time of day isn't everything. A number isn't unusual when the device reaches it in at least one hour in ten at
any time of day (its own range), and a volume that isn't risky in itself (downloads, connections, destinations,
lookups) isn't unusual below what the device has done in an hour before: a TV's films, a PC's game downloads.
Uploads, failed attempts, new places and countries keep the time-of-day view, so a 3 AM upload still stands out.
Every alert says the device's most in an hour before.

**Devices that follow events, not the clock.** Motion cameras and doorbells (Blink, Ring, Arlo, Wyze, Eufy,
SimpliSafe, or "doorbell" / "camera" in UniFi's name, hostname or maker) upload a clip when something moves, which
is not at the same time every day, and their hubs (a sync module, HomeBase or base station: a "camera hub", not a
camera) relay those clips. They are judged against all their hours, without the
time of day (in the forest too), and only above 1.5× their own 95th percentile; the alert says so ("It's a motion
camera: ..."). On a test network this, and the own-range rule, took 28 days of alerts from 31 to 20 without adding
one.

**"It's normal" on an Unusual-behaviour alert** means "this much is normal for this device": the model reads those
rules from the console and keeps quiet up to twice as much; more still alerts.

## Alerts you can trust

The first weeks on a real network were mostly about false alarms. What changed:

- **Spikes don't page.** Suricata drops and Zeek capture loss alert only when they last for two checks in a row.
  A single bad interval becomes a note that names the biggest transfer at the time. A service that is reloading
  counts as running.
- **A device a firewall rule blocks keeps retrying**, and Zeek's scan detector reads that as an address scan.
  With UniFi on, the analysis checks each device-blocking rule against the capture every hour. When nothing is
  answered, the device's address-scan notices become notes and stay off the phone for 24 hours. A blocked device
  that does get answers is reported as a leaking rule.
- **"It's normal"** rules (an item key, with `*` for "any device" when the item names a destination) take an item
  off the list and the phone for good, while still recording it.
- **Everything UniFi says is checked against the capture**: each block the gateway logs (did anything get through
  first?), each device's address and network, and devices on the wire that UniFi doesn't know.
- **Claude triage** (optional): each phone alert can wait up to a couple of minutes for an explanation. Harmless
  verdicts can then arrive silently or not at all.
- **Tailscale's relays aren't "new places"**: every device that runs Tailscale checks all of Tailscale's relay
  servers now and then (about 90 addresses in over 20 countries). The behaviour model leaves them out of each
  device's destinations, ports, countries and new places (their traffic still counts), using Tailscale's public
  relay map, which the daily intel update saves, plus the sensor's own Tailscale when that's on.

## Small hardware, careful defaults

- Suricata: `tpacket-v3`, the `ac-ks` pattern matcher, and the trimmed EVE log took it from about 3.0 to 2.4 GB
  of memory; a 40,000-slot ring per thread, because LAN-speed bursts across VLANs overflow the default.
- Suricata stops inspecting a connection after its first 1 MB, and TLS once the handshake is done: about nine
  packets in ten at home. **Kernel bypass** (`KERNEL_BYPASS=yes`) then drops the rest of those connections in the
  kernel with an eBPF filter, so Suricata no longer copies and skips each packet. In a 50-second test at 800-850 Mb/s
  Suricata read about 6,000 packets instead of 2.8 million. Debian's packaged filter can't load with libbpf 1.x, so
  the installer builds a fixed copy: see [ebpf/README.md](../ebpf/README.md). Zeek and the packet store still see
  every packet. Suricata's drop rate then counts only the packets it actually reads.
- Zeek: two workers through AF_PACKET fanout (flow hash) with a logger, manager and proxy, about 1 GB in all. One
  standalone process dropped data during bulk transfers.
- Long-running connections are logged at 10 minutes, 30 minutes, then hourly (`zeek-long-connections`), so totals
  include connections that are still open.
- Jobs run at low CPU and I/O priority; the full capture runs at a higher one.
- The hourly analysis, the 5-minute services check and the watchdog all write to the analysis database. Each
  takes the write lock at the start of a transaction and waits up to a minute for it; a 5-minute check that still
  can't get it skips that round.

## Security notes

- **Root where it has to be**: capture (tcpdump, Suricata, Zeek), the analysis, the alerts and the evidence store
  run as root. The console runs as its own user `idsweb`, with read-only access to the logs and captures (group
  `ids`) and systemd hardening (`ProtectSystem=strict`, `NoNewPrivileges`, a private `/tmp`). The decoy runs as
  `idsdecoy` with only the right to bind low ports.
- **The console's login**: a password (scrypt hash) on HTTPS with a self-signed certificate; sessions are HttpOnly,
  Secure, SameSite=Strict cookies; POSTs must come from the console's own origin; responses carry a strict
  Content-Security-Policy and no-framing headers. Don't expose it to the internet: use it on your network or
  through Tailscale or another VPN.
- **The loopback port** (127.0.0.1:8099) lets in the sensor's own tools with a random token in
  `/etc/ids/local-api-token` (root and the console's group can read it). With Tailscale on, it also lets in
  requests that carry Tailscale Serve's identity header, which any program on the Pi could forge, so don't give
  untrusted people an account on the sensor.
- **Secrets** (the ntfy topic and token, the UniFi key, the Home Assistant webhook id, the abuse.ch key) are root-only
  files in `/etc/ids`; the Claude key is in the console's own folder (mode 600) and never sent back to a browser.
- **Downloads**: rules and threat lists over HTTPS from their publishers; `get.sh` and `ids-pi update` fetch
  releases from GitHub over HTTPS.
- **What it holds**: every packet for days and every connection for weeks, including other people's traffic on
  your network. Protect the Pi and its backups, and tell the people who use your network.
