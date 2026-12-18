# IDS-Pi

[![Tests](https://github.com/jamesccupps/IDS-Pi/actions/workflows/tests.yml/badge.svg)](https://github.com/jamesccupps/IDS-Pi/actions/workflows/tests.yml)
[![Latest release](https://img.shields.io/github/v/release/jamesccupps/IDS-Pi?label=release)](https://github.com/jamesccupps/IDS-Pi/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A home-network intrusion detection system on one Raspberry Pi 5. Plug it into a switch port that mirrors your
router's uplink, and it watches every connection, keeps the packets, learns what each device normally does, and
tells you in plain words what needs a look: in a web console and, if you like, on your phone.

```sh
curl -fsSL https://raw.githubusercontent.com/jamesccupps/IDS-Pi/main/get.sh | sudo bash
```

**[Getting started](docs/getting-started.md)** · [Website](https://jamesccupps.github.io/IDS-Pi/) ·
[All docs](#documentation) · [Releases](https://github.com/jamesccupps/IDS-Pi/releases)

![The console's overview: sensor health, live traffic, what needs attention, busiest devices and destinations](docs/screenshots/overview.png)

| Alerts, with the rule and the packet behind each | One device's whole story |
| --- | --- |
| ![Alerts grouped by rule and rated by severity](docs/screenshots/alerts.png) | ![A device's page: traffic, destinations, apps and the learning model's view](docs/screenshots/device.png) |

*The pictures come from the console's demo mode: made-up devices and documentation-range addresses.*

> **Status:** the detection code has run on a real home network since the start. This public version adds the
> guided setup and one settings file; its one-line installer has run end to end on a Raspberry Pi 5 with Raspberry Pi
> OS based on Debian 13. Debian 12 and other setups are less tried, so please
> [report anything that trips you up](https://github.com/jamesccupps/IDS-Pi/issues).

## What it does

- **Signatures**: Suricata with about 65,000 rules (Emerging Threats Open, abuse.ch, Stamus), rated by how much
  each one matters, with the rule text and the packet behind every alert.
- **Every connection logged**: Zeek records every connection, DNS lookup, TLS handshake (with JA4 fingerprints)
  and HTTP request, checked against threat lists and a malicious-domain list as they happen.
- **Behaviour checks** that signatures miss: new devices, IoT gadgets reaching into your LAN, scans, big
  uploads, check-ins on a steady timer, DNS tunnelling, made-up domain names, newly registered domains, new
  software on a device,
  connections from the internet that got in, and a decoy that catches anything probing your network.
- **Remote control, tunnels and drop services**: a device's first use of AnyDesk, TeamViewer, ScreenConnect or
  45 other remote-control tools, of a tunnel (ngrok, Cloudflare Tunnel and the like), or of the places stolen data
  leaves through (Telegram's bot address, paste and file-drop sites, Discord from a program that isn't Discord).
  None of it is malware, so no threat list flags it. Checked every 5 minutes, so the alert reaches your phone
  while the scam call is still going.
- **The local network itself**: a device mapping your network (asking who has address after address), a device
  claiming to be your router or taking over another device's address (ARP spoofing), and a DHCP server, IPv6
  router or DHCPv6 server that isn't your router (mitm6). Read from broadcasts the mirror carries from every
  network, so it sees some of what happens inside one switch, too. Every 5 minutes.
- **Traffic no other check sees**: a device's IPv6, tunnels like Teredo, answers from private networks that
  aren't yours, and devices on addresses outside your networks.
- **Your provider's shared range (CGNAT)**: Tailscale lookups or connections leaking out the home network instead
  of through the tunnel, and traffic with your internet provider's other customers. With UniFi, also your
  router's internet address leaving CGNAT for a public one.
- **A learning model per device**: each device's hourly behaviour against its own normal for that time of day.
  It flags "uploaded 1.8 GB (usually ~20 MB around this time)".
- **"Why does the video keep stopping?"**: a device's Connection health, every 5 minutes for the last 14 days: its
  downloads (cut off, servers resending, speed against its own usual) beside its Wi-Fi with UniFi on (which access
  point, the signal, and how much of what the access point sent it had to be sent again). It tells a bad Wi-Fi link
  from a bad route or server, after the fact.
- **The packets, kept**: every packet for a few days, the start of every connection for a few weeks, and each
  detection's own packets for 90 days, ready for Wireshark.
- **A console for people, not analysts**: what needs attention first, every device's story, and Acknowledge,
  Snooze or "It's normal" on every item, so the same harmless thing never bothers you twice.
- **Phone alerts through ntfy**, quiet at night for anything but the serious ones.
- **Devices with known exploited flaws**: what they announce in the clear (web and SSH servers, UPnP) against CISA's
  list of vulnerabilities attackers use, daily.
- **Optional extras**: Explain (Claude or a local model looks up the addresses and gives a verdict), UniFi (device
  names, your block rules checked against the capture, and a Wi-Fi record of every wireless client), one-click blocking through UniFi (cut a device off the
  internet or block an address from any alert, removed when its time is up), Home Assistant, Tailscale, and
  read-only keys for another program such as a monitoring hub.
- **It looks after itself**: a watchdog for the capture, the engines, disk, SSD wear, heat and power; automatic
  security updates; nightly rule and threat-list updates; a nightly settings backup.
- **It checks its own facts**: a connection is named only by what it asked for (or, said as such, what its own
  device looked up), never after another device's traffic or a shared CDN address; and every day it puts what it
  reports beside a second source (the capture, UniFi's own records) and shows how many disagree, on the Status page.

Big security platforms (Security Onion, Malcolm) want 16–24 GB of RAM and an x86 server. IDS-Pi is the other end:
one small box, about 3 GB of RAM in use, made for one household.

## What you need

- A **Raspberry Pi 5 with 8 GB**, its 27 W power supply and the active cooler.
- An **NVMe SSD** (256 GB or more) on an M.2 HAT. A microSD card works for trying it out, with hours of full
  capture instead of days.
- A **switch that can mirror a port** (managed, "smart" or "Plus"), plugged into your router.
- **Wi-Fi** for the Pi itself: its Ethernet port only listens.

## Install

1. Flash **Raspberry Pi OS Lite (64-bit)** with Raspberry Pi Imager, with your Wi-Fi and SSH turned on.
2. SSH in and run:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/jamesccupps/IDS-Pi/main/get.sh | sudo bash
   ```

   The guided setup checks the Pi, **finds your networks by listening on the mirror port**, asks about the optional
   parts, installs (20–30 minutes) and sets the console password.
3. Mirror your router's uplink port to the Pi's port ([how, per switch brand](docs/mirror-port.md)).
4. Open `https://<the Pi's address>:8443`.

[Getting started](docs/getting-started.md) walks through every step with what you'll see. Prefer to read the code
first? Clone the repository and run `sudo python3 bin/ids-pi setup`, or [install by hand](docs/configuration.md#installing-by-hand).

## What it sees, and what it can't

The Pi watches a copy of the link between your router and your main switch, and never sends anything on that port.

- **It sees** every device's internet traffic (with the device's own address, before NAT) and traffic between your
  networks (VLANs).
- **It can't see** two devices on the same network and the same switch talking to each other (that never reaches
  the uplink), the router's own traffic, or inside encrypted connections: it sees who talked to whom, when, how much
  and the names they asked for.

## On the Pi

| Command | What it does |
|---|---|
| `sudo ids-pi doctor` | Checks everything (the mirror, services, disk, heat, power, updates, alerts) and says how to fix what isn't right |
| `ids-pi status` | A short summary |
| `sudo ids-pi setup` | Change any setting: it starts from your current answers |
| `sudo ids-pi update` | Install the latest release; settings and data stay |
| `sudo ids-pi passwd` | The console password |
| `sudo ids-pi alerts` | Phone alerts through ntfy |
| `sudo ids-pi monitor-key NAME` | A read-only key for another program, such as a monitoring hub ([what it reads](docs/api.md)) |
| `sudo ids-pi health DEVICE` | A device's downloads beside its Wi-Fi, every 5 minutes (`--at 20:30` for another time) |
| `sudo ids-pi notes` | The notes you wrote on device pages in the console |
| `sudo ids-pi accuracy` | The accuracy checks: what the sensor reports, against other sources, over the last 24 hours |
| `sudo ids-pi uninstall` | Remove it (data stays unless `--purge`) |

## Your data, and security

- Everything stays on the Pi: captures, logs, findings. It downloads rules and threat lists, and asks GitHub once a
  day for the newest release number (`UPDATE_CHECK=no` turns that off). Phone alerts go to the ntfy server you
  choose. Explain, when you turn it on, sends the item to Anthropic or your own local model.
- The console has a password (or Tailscale identity), HTTPS and hardened cookies. Don't expose it to the internet.
- Keys and tokens are stored on the Pi, readable only by root or the console. A monitor key for another program
  is kept only as a hash, can read four pages and change nothing, and stops working when you revoke it.
- It records everyone's traffic on your network: protect the Pi and its backups, and tell the people who use your
  network.

[SECURITY.md](SECURITY.md) explains how to report a vulnerability privately.

## Try it without a Pi

```sh
git clone https://github.com/jamesccupps/IDS-Pi && cd IDS-Pi
python3 console/app.py demo        # http://127.0.0.1:8100, made-up data, no login
```

Any computer with Python 3.11 or newer runs it, with nothing to install. The pictures above come from the demo.

## Documentation

- [Getting started](docs/getting-started.md): from a new Pi to a working sensor
- [Setting up the mirror port](docs/mirror-port.md): UniFi, TP-Link, Netgear and others
- [The console, page by page](docs/console.md)
- [Phone alerts](docs/alerts.md): ntfy, quiet hours, buttons, Claude's verdict
- [Every setting](docs/configuration.md), and installing by hand
- [Troubleshooting and FAQ](docs/troubleshooting.md)
- [Updating, backups and uninstalling](docs/updating.md)
- [Home Assistant](docs/home-assistant.md)
- [Reading the sensor from another program](docs/api.md): read-only monitor keys and the JSON they get
- [Design notes](docs/design.md): how it works and why

## Limits

- It **detects and tells you**; blocking stays with your router.
- The **blind spot**: same-network, same-switch traffic. The local-network checks see a device mapping the
  network or spoofing addresses there (from broadcasts), not the connections that follow.
- The learning model **learns whatever is normal at first**: a device already misbehaving in its first day or two
  looks normal to it. Signatures and threat lists still apply.
- **False alarms happen**, mostly in the first days; "It's normal" and muting take care of them.
- The remote-control and drop-service check goes by **names and known protocols**: a tool on its own private
  server with no name in the list and no Suricata rule gets past it, and so does a password stealer that posts to
  Discord with the same software as the Discord app on that PC.
- A Pi 5 keeps up with home traffic and gigabit bursts, not a saturated gigabit link for hours.

## Development

```sh
python3 -m pytest tests     # synthetic Zeek, Suricata, UniFi and mirror data through the real code
```

The tests run on Linux, macOS and Windows. [CONTRIBUTING.md](CONTRIBUTING.md) has the ground rules, and
[CHANGELOG.md](CHANGELOG.md) what changed.

## Credits and data sources

Built on [Suricata](https://suricata.io) (GPL-2.0) and [Zeek](https://zeek.org) (BSD), with the Zeek packages
[ja4-zeek-scripts](https://github.com/FoxIO-LLC/ja4) (JA4 TLS fingerprints, BSD-3-Clause; the other JA4+ methods
have their own FoxIO license), [bro-simple-scan](https://github.com/ncsa/bro-simple-scan) and
[zeek-long-connections](https://github.com/corelight/zeek-long-connections), on Debian and Raspberry Pi OS. The
kernel-bypass filter in [ebpf/](ebpf/) is Suricata's own, with its table declarations updated, and stays under
Suricata's GPL-2.0.

Rules and data: [Emerging Threats Open](https://rules.emergingthreats.net) rules and compromised-hosts list;
[abuse.ch](https://abuse.ch) (Feodo Tracker, SSLBL, URLhaus, ThreatFox); [Spamhaus DROP](https://www.spamhaus.org/drop/);
the [Tor Project](https://www.torproject.org)'s exit list; [OpenPhish](https://openphish.com);
[hagezi's Threat Intelligence Feed](https://github.com/hagezi/dns-blocklists); [WhoisDS](https://www.whoisds.com)
newly registered domains; Tailscale's public relay map (so its relays don't count as new places); and IP
geolocation and network-owner data by [DB-IP](https://db-ip.com) (CC BY 4.0). Each
source has its own terms. Most are free for personal and non-commercial use; check them before using this anywhere
else.

## License

[MIT](LICENSE) © James Cupps, except `ebpf/bypass_filter.c` and `ebpf/bpf_helpers.h`, which come from Suricata and
are under the GPL-2.0 (see [ebpf/README.md](ebpf/README.md)).
