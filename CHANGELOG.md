# Changelog

All notable changes to IDS-Pi. Versions follow [semantic versioning](https://semver.org).

## [Unreleased]

### Fixed
- The one-line installer left its download (about 1 MB) in `/opt/ids-pi/download.*` each time it ran.
- The one-line installer stopped at once when run without a terminal (for example `ssh pi 'curl ... | sudo bash -s -- --yes'`).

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
