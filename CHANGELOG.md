# Changelog

All notable changes to IDS-Pi. Versions follow [semantic versioning](https://semver.org).

## [Unreleased]

## [0.9.5] — 2026-12-18

### Added
- **Connection health** for "the video keeps stopping": a device page's new tab, and `sudo ids-pi health DEVICE
  [--at HH:MM]` on the Pi. A device's downloads every 5 minutes for any time in the last 14 days (how many, cut off
  by which side, server resends, speed against its own usual) beside its Wi-Fi, with the bad stretches in words.
  A bad Wi-Fi link shows as servers resending together with a high Wi-Fi resent share; with clean Wi-Fi the trouble
  is further out. See [design](docs/design.md#connection-health).
- **A Wi-Fi record** (with UniFi on): `ids-unifi-sync --wifi` every 5 minutes (`ids-wifi.timer`, 2 API reads)
  stores every wireless client's access point, signal, link rates and UniFi's retry and byte counters, and each
  radio's channel use, for 14 days (`<unifi>/wifi.db`); the 15-minute run adds Wi-Fi connects, disconnects and
  moves from UniFi's system log (the first run copies the 14 days UniFi still has).
- The demo has a tablet whose video kept stopping on a far access point, and notes on two devices. New
  screenshots: the Status page and a device's Connection health.
- **How alerts turned out** (Status page, `/api/status` `outcomes`): for each kind of alert over 30 days, how many
  were false alarms ("It's normal", or Explain's Harmless / Probably harmless), real (a block, or Explain's Worth a
  look / Concerning), acknowledged or untouched, and its false-alarm rate. A type is marked noisy at half or more
  of 3+ judged; alerts for your information (a new device, a sign-in, new software or places) never are.
- **Notes on each device**: a Notes box on a device's page for what's worth knowing about it ("motion camera, only
  uploads when it sees motion", "offline on purpose"). Shown beside that device's alerts and findings and as a chip
  in Devices, given to Explain and the phone-alert check as context, and listed by `sudo ids-pi notes`.
- **Accuracy checks, every day**: what the sensor reports, put beside a second source (a connection's own name,
  the capture, UniFi's own records), with how many disagree. On the Status page, in the daily report, in
  `/api/status` (`accuracy`), and `sudo ids-pi accuracy` any time.
  See [what things are called](docs/design.md#what-things-are-called).

### Fixed
- **Names.** A connection without a TLS/HTTP name of its own took the name of the last lookup its device made for
  that address, even when the device had looked up two sites there (one company's sites often share addresses:
  the wrong one about 5% of the time). It now takes a lookup's name only when the device looked up one site there,
  and findings say "an address it looked up as X". Check-ins took the most common name ANY device used for an
  address, and then skipped the connection when that borrowed name was a big service: now only the device's own
  lookups name them. HTTP Host ports no longer make a second site (`example.com:80`).
- **Names from the hour before.** A connection whose TLS record was in the previous hour's log lost its name, so a
  long nightly backup could be reported as a big upload to a bare address instead of the expected backup.
- **Remote-control sightings** never come from a lookup on a CDN front end, where one address serves thousands of
  sites (Google's serve Chrome's update check and Chrome Remote Desktop alike). A few short connections read
  "contacted the servers of X", not "started using X", with one more finding if a session follows; three or more
  services contacted by one program within two minutes are called a test or a scanner.
- **Uploads over Tailscale** to your own devices are a note that names them, not a medium "upload to <address>".
- **IoT "reached"** only what answered: a device your firewall blocks no longer "reaches" new domains.
- **Device names.** A device UniFi doesn't know no longer takes the name UniFi lists at its address; by address,
  the client UniFi sees connected now wins over an old one's last address. Same in the console.
- **Scans** leave out name lookups and discovery (DNS, NetBIOS, mDNS, LLMNR, SSDP, WS-Discovery).
- **Unusual behaviour** knows its devices better. Motion cameras, doorbells and their hubs (they upload when
  something moves, not on a schedule) are judged against their own past clips, not the time of day, and the alert
  says so. A number the device reaches in one hour in ten at any time, or a download smaller than one it made
  before, is no longer unusual; every alert gives the device's most in an hour before. "It's normal" on one of these alerts now works:
  it used to save a rule for that one hour, which never comes again; now up to twice as much stays quiet.
- **Console:** connections are named the same way (it also used any device's latest lookup); a UniFi block's
  outside address is named by the blocked device's own lookup, matched exactly (1.2.3.4 no longer matches
  11.2.3.45), and so is the lookup search by address. ARP sweeps say "silent for the past 7 days", not "unused".

### Updating
- `sudo ids-pi update` installs and starts `ids-wifi.timer` when UniFi is on. The Wi-Fi side of the report starts
  from then; the connection side works back 14 days at once.
- The analysis database gains two tables on the first run (`uidnames`, `reached`; the second starts from what
  each device already knew, so nothing is "new" again). The first accuracy checks come with the next daily report.

## [0.9.4] — 2026-12-17

### Added
- **The local network itself.** A new Zeek script (`zeek/lan-watch.zeek`, `lan.log`) records ARP, DHCP server
  answers and IPv6 router adverts from the broadcasts the mirror carries, and `ids-analyze` checks them every 5
  minutes: a device mapping the network (`arp_sweep`), a device claiming to be your router (`gateway_claim`) or
  taking over another's address (`arp_spoof`), one device answering for many (`arp_many_ips`), and a DHCP
  server, IPv6 router or DHCPv6 server that isn't your router (`rogue_dhcp`, `rogue_ra`, `rogue_dhcp6`: how
  mitm6 works). The router is pinned from its own traffic; what the first day shows is learned. These see some
  of what happens inside one switch, which the other checks can't. Rules and numbers from
  [NetSentinel](https://jamesccupps.github.io/NetSentinel/). See [design](docs/design.md).
- **Made-up domain names** (`dns_dga`): 5+ domains in an hour whose registered names read as random letters, as
  malware that generates its server's name looks up. High when 5+ of them don't exist. Scored by how English a
  name's letter pairs are (NetSentinel's scorer), which catches random names far shorter than the old
  150-failed-lookups check (still there) needed.
- **Your provider's shared range (CGNAT, 100.64.0.0/10).** Python counts it as neither private nor internet, so
  the upload, new-place and check-in checks skipped it. Tailscale numbers its devices from the same range, but
  its traffic travels inside the tunnel, so on the mirror a 100.64.x.x address is your router's own internet
  address or your provider's network, where its other customers are. Now: lookups to Tailscale's DNS address
  (100.100.100.100) or connections to your own Tailscale addresses that go out the home network instead of the
  tunnel (`tailscale_leak`; Windows can do this with its proxy lookups), and traffic with the provider's other
  customers (`isp_neighbor`). High when something answered; low where your router drops the range.
- **The router's internet address** (with UniFi on): `ids-unifi-sync` writes it to `wan.json` with the home
  subnets your block rules stop from reaching 100.64.0.0/10, so traffic the router loops back to itself is told
  apart, and a TCP connection from it isn't "from the internet". Leaving CGNAT for a public address is a finding
  (`unifi_wan`; high when port forwards or UPnP are on, since the internet can reach them now).
- **Traffic that was neither "yours" nor "the internet".** Sorting a week of connections by address class showed
  what no check looked at:
  - **IPv6 by device**: your networks are IPv4, so a device's IPv6 traffic skipped every check. A global or
    unique-local IPv6 address sent from a known device's MAC is now that device's, in its network.
  - **Tunnels Zeek unwraps** (Teredo, as game consoles use): the inner connections carry no MAC, so they're tied to
    the device that opened the tunnel (tunnel.log) and checked as its traffic. A device's first tunnel of a kind is
    `ip_tunnel` (learned in the check's first day and from the last week's tunnel.log; medium after). Only tunnel.log
    counts: Zeek's service label calls QUIC on UDP 443 "ayiya".
  - **Private networks that aren't yours** (`foreign_private`): an answered connection to 10/8, 172.16/12 or
    192.168/16 outside your networks (a device with another network's fixed address, the provider's modem, a route
    someone set up). Tries nothing answers (Tailscale probing peers, Windows update peers) stay quiet.
  - **Devices without one of your addresses** (`stray_address`): sending from 169.254.x.x or another non-home
    address, from conn.log and ARP. Low for a known device, medium for one never seen.

- **Known-vulnerable devices** (`vuln_device`): CISA's catalog of vulnerabilities attackers are known to use (KEV)
  and NVD's affected versions for each, downloaded daily, matched against what your devices name in the clear: server
  banners in Zeek's software.log and the software in their UPnP announcements (`lan.log` kind `ssdp`, new). Medium,
  high when KEV notes ransomware use and the banner isn't a distribution's build. A banner can mislead, and the
  finding says so. "This product uses the NVD API but is not endorsed or certified by the NVD."
- **One-click blocking through UniFi** (`UNIFI_BLOCKING=yes`, with `UNIFI=yes` and a key that can change settings):
  a **Block…** menu on Needs attention items and findings cuts a device off the internet, or blocks one internet
  address for every device, for an hour, a day, a week or until you unblock it. A confirmation first; the Overview
  lists blocks in place with an Unblock button. The console only files the request; `ids-respond` (root) checks it
  again, makes the gateway's rule ("IDS block: ..."), reads it back, and removes it when its time is up. Never your
  gateways, UniFi gear, the sensor or anything in `BLOCK_PROTECT`; never a private address as an "internet
  address"; at most 20 at once. Monitor keys can't use it.
- Findings and Needs attention items carry `device_mac` even when they name the device by its address.

### Fixed
- **A big upload that wasn't.** A connection open for days (Tailscale, a VPN) put its whole lifetime's bytes
  into the hour it ended, and restarting Zeek ends every open connection at once: one restart turned 4.5 days of
  Tailscale into an "831 MB in one hour" upload. Bytes now count in the hour they were sent, from Zeek's hourly
  running totals of each long connection, so an upload over a connection that stays open is also reported in the
  hour it happens, not when the connection ends.
- **New software that wasn't.** A device's own TLS asking for another protocol (an air quality monitor
  reaching its cloud over MQTT instead of HTTP) changed its JA4 fingerprint and read as new software. The check
  now compares only the TLS version and the cipher and extension hashes.
- **URLhaus and ThreatFox with an abuse.ch key.** Their old download pages answer 410 Gone, so with a key the
  update failed. They now use abuse.ch's v2 exports (the key is part of the address there; it never appears in
  a message). URLhaus lists only online URLs, and never a shared platform or public code CDN as a whole host
  (`cdn.jsdelivr.net` would have made ordinary browsing a threat contact); ThreatFox needs 50% confidence.

### Updating
`sudo ids-pi update` installs it and restarts Zeek, which then writes `lan.log`. For its first day the new
check learns your network's DHCP servers, IPv6 routers and Wi-Fi extenders (the console lists them as notes);
after that, a new one is reported. If your internet comes through CGNAT, a gateway rule that blocks 100.64.0.0/10
going out to the internet (any device, any port) turns the shared-range findings into low notes: see
[design](docs/design.md#your-providers-shared-range-cgnat). For one-click blocking, run `sudo ids-pi setup` again
(or set `UNIFI_BLOCKING=yes` in site.env) with a UniFi key that can change settings, then `sudo ids-pi update`.

## [0.9.3] — 2026-12-16

### Added
- **Read-only monitor keys** for another program, such as a monitoring hub or a dashboard. `sudo ids-pi
  monitor-key NAME` prints a key once and keeps only its hash; `--list` shows when and from where each was last
  used, and `--revoke` stops it at once. Sent as `Authorization: Bearer <key>` to the console's HTTPS port, it
  can GET `/api/status`, `/api/findings`, `/api/alerts` and `/api/overview` and nothing else: every other page
  and every POST is refused, even with a signed-in browser's cookie alongside. The command prints the
  certificate's fingerprint for pinning. See [reading the sensor from another program](docs/api.md).
- **`since` on Findings and Alerts** (`?since=<Unix seconds>`): only what changed after that time. Both answers
  now carry `now` (the sensor's clock); findings also carry `device_mac` and `device_ip`, and `/api/status`
  carries `sensor`, `version` and `latest`. Whole example answers are in `docs/examples/`
  (`tools/api-examples.py` writes them from the demo; a test keeps their fields in step with the pages).

### Updating
`sudo ids-pi update` installs it. Nothing changes until you make a monitor key: without one, the console works
exactly as before.

## [0.9.2] — 2026-12-16

### Added
- **Remote control, tunnels and drop services.** A device's first use of a remote-control tool (AnyDesk,
  TeamViewer, ScreenConnect, Quick Assist and 44 more), a tunnel (ngrok, Cloudflare Tunnel, playit.gg ...), an
  address served through one, Telegram's bot address, a paste or file-drop site, or an attack-test callback
  service is now a finding: 137 services in all. None of them is malware, so threat lists and Suricata's ratings
  stay quiet about them; this is what a scam caller, an intruder's way back in or a password stealer looks like
  on the wire. Medium by default, high on an IoT network, a note for a guest's device. Discord and paste sites
  alert only when data was sent without the real app running (high when the device also made its first-ever
  "what is my IP" check that hour), or when a different program than usual sends data to them. Suricata's
  remote-access protocol rules feed the same check, so a self-hosted ScreenConnect or NetSupport server counts
  too. See [the design notes](docs/design.md#remote-control-tunnels-and-drop-services-every-5-minutes).
- **A 5-minute check** (`ids-services.timer`) reads the hour in progress for the above, so the alert arrives about
  7 minutes after the first packet instead of an hour or two.
- **Insights lists which device has used what**: "Remote control, tunnels and drop services", with first and last
  use. Help says what to do when "Remote-control program in use" arrives during a phone call.
- **SSD health in the watchdog.** Full packet capture writes tens of GB a day, so on a sensor with an NVMe drive the
  watchdog now reads the drive's own health log every 5 minutes (straight from the drive: no extra package, nothing
  written). You get a sensor alert at 90% of the drive's rated wear, when its spare blocks run low, when it flags
  itself unreliable, read-only or too hot, and when it logs data errors it couldn't correct. The Disk tile shows the
  wear ("92 GB free of 256 GB · SSD 3% worn"). Sensors on an SD card or a USB drive are unchanged.
- **Sortable tables.** Click a column heading on Devices, a device's Destinations and DNS lookups, Search results
  and the services table on Insights. The order stays while you filter or the page refreshes.
- **Findings has a filter and a count**: type a device, a kind or any word.
- **Safe tests on the Help page**: four things to run from a computer on your network (the decoy, a known attack
  pattern, a lookup under a domain that is on the bad-domain list that day, one request to Telegram's bot
  address), each with what should appear.
- The browser tab's title names the page or the device and how many items are waiting: "(2) Findings · ids-pi".

### Changed
- **After this update the sensor reads its last 30 days of logs once** (a few minutes, at low priority) to learn
  which of these services your devices already use. What it finds is listed as low notes on Findings ("was
  already using ..."); nothing is sent to your phone. Mark the ones you know as normal.
- The jobs that write to the analysis database (the hourly analysis, the new 5-minute check, the watchdog) now
  wait their turn for up to a minute instead of failing when two write in the same seconds.
- **The Overview on a phone** shows the sensor's health as one line ("Sensor: everything is working") instead of
  a dozen tiles above everything else. A part that needs a look stays visible; tap the line for the rest. On a
  wide screen the tiles are as before, and each one now opens the page behind it.
- **Findings are cards instead of a table**: on a phone the text was cut off at the screen's edge, and on a wide
  screen the four buttons stacked on top of each other.
- **Zeek's notices have plain titles**, in the console and in phone alerts: "Lookup of a known-bad domain",
  "Possible scan: one port on many addresses", "Certificate that doesn't check out" and so on, instead of
  "Zeek notice" followed by Zeek's own name for it. A notice without a title of its own keeps Zeek's name.
- **Insights opens at once.** It read the whole DNS table twice on every visit (seconds for a day, longer for a
  week). It now reads it once and keeps the answer: a visit shows the last answer immediately and says how old it
  is while the next one is worked out, at most every 5 minutes.

### Fixed
- A button that couldn't save (Acknowledge, Snooze, It's normal, Mute, Keep) said nothing: the page redrew as if
  the click had counted. It now says that the sensor didn't answer and that nothing was changed.
- The console's open pages now keep up with the badge. The Overview badge was updated every minute, but each page
  kept what it drew when it opened, so the badge could show a new item while Needs attention still said "Nothing
  needs attention" until a reload. The Overview now updates its tiles, totals and Needs attention in place; Alerts
  and Findings redraw when something new needs a look (keeping open groups and the scroll), but not while you're
  typing, selecting text or in the middle of a choice. A tab you come back to checks at once.

### Updating
`sudo ids-pi update` installs it, along with the new 5-minute check. Within five minutes the sensor reads its last
30 days of logs once, at low priority, to learn which of the watched services your devices already use: those
appear as low notes on Findings and nothing goes to your phone. From then on, a device's first use of one is a
finding. Nothing in your settings needs to change.

## [0.9.1] — 2026-12-14

### Added
- **Kernel bypass for Suricata** (`KERNEL_BYPASS=yes`, on by default): once Suricata is done with a connection, an
  eBPF filter drops the rest of its packets in the kernel instead of copying each one into Suricata's capture ring.
  In a 50-second test at 800-850 Mb/s on a Pi 5, Suricata read about 6,000 packets instead of 2.8 million. Debian's
  packaged filter can't load with libbpf 1.x, so the installer builds a fixed copy (clang for a minute, removed
  again) and checks it with the kernel's verifier first. `ids-pi doctor` shows whether it's on. Suricata's drop rate
  now counts only the packets it actually reads. See [ebpf/README.md](ebpf/README.md).

### Fixed
- Tailscale's relay servers no longer count as "new places": every device that runs Tailscale checks all of them
  now and then (about 90 addresses), which read as "reached 47 places it never used before" in one hour. The relay
  list comes from Tailscale's public map, saved by the daily intel update, so this works whether or not the sensor
  itself runs Tailscale. The console's Explain names them too.
- The one-line installer left its download (about 1 MB) in `/opt/ids-pi/download.*` each time it ran.
- The one-line installer stopped at once when run without a terminal (for example `ssh pi 'curl ... | sudo bash -s -- --yes'`).

### Updating
`sudo ids-pi update` installs it. The update builds the kernel-bypass filter, which takes a minute or two: clang is
downloaded for the build and removed again. The capture services restart once at the end, so there are a few
seconds without capture. `sudo ids-pi doctor` then shows **Kernel bypass: on**.

## [0.9.0] — 2026-12-13, first public release

The first public version.

### Added
- **Guided setup**: one line on the Pi (`curl ... get.sh | sudo bash`) or `sudo ids-pi setup`. It checks the Pi,
  finds your networks, routers and VLANs by listening on the mirror port for a minute, sizes the packet stores to
  the disk, asks about the optional parts, installs, and sets the console password.
- **`ids-pi` command**: `setup`, `doctor` (every check, with the fix), `status`, `update`, `passwd`, `alerts`,
  `uninstall`.
- **One settings file**, `/etc/ids/site.json`, written from `site.env`, which every program reads.
- **Phone alerts through ntfy** (ntfy.sh, self-hosted, or any server that accepts ntfy's JSON format), with quiet
  hours, sequence-id clearing and optional action buttons.
- **Console**: a Help page, a getting-started checklist on new sensors, the version and a new-release note, and a
  **demo mode** with made-up data (`python3 console/app.py demo`).
- **Debian 13 (trixie)** support alongside Debian 12 (bookworm).
- **Tests**: synthetic Zeek, Suricata, UniFi and mirror-port data through the real code; CI on Linux and Windows.
- Docs: getting started, the mirror port per switch brand, every setting, the console page by page, phone alerts,
  troubleshooting and FAQ, updating and uninstalling, design notes.

### Detection (from the private version)
- Suricata (ET Open, abuse.ch, Stamus) and Zeek (JA4, scans, long connections, threat intel, malicious domains).
- Hourly behaviour checks and a per-device learning model (robust baseline + Isolation Forest).
- Three packet stores: every packet, the start of every connection, and each detection's evidence for 90 days.
- A decoy service, a watchdog for the sensor itself, retro-hunting of new indicators, newly registered domains.
- Optional: UniFi (names, blocks checked against the capture, block rules), Home Assistant, Tailscale, Explain with
  Claude or a local model.

### Tested
- The one-line installer, end to end, on a Raspberry Pi 5 (8 GB) with Raspberry Pi OS based on Debian 13 (an
  already-used card): every service up, 65,000+ rules, Zeek with two workers, the console and its pages.
- Not yet: Debian 12, and a long run against a real mirror port with this version (the detection code itself has).

### Fixed before release
- The console's Search page could be made to run script through a crafted link (found by CodeQL), and the device
  page looked up its tab by any name from the link.
- Setup accepted only disks with 20 GB free; 12 GB is enough. apt now retries downloads on slow links.
