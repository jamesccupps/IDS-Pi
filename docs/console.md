# The console, page by page

Open `https://<the Pi's address>:8443` and sign in. With Tailscale on, `https://<name>.<tailnet>.ts.net` needs
no password. Every page has a time range (1 hour to 14 days) where it makes sense, and the console has its own
**Help** page.

An open page keeps itself current: once a minute (and as soon as you come back to the tab) the console checks what
needs attention. The Overview updates its tiles, totals and Needs attention in place; Alerts and Findings redraw
when something new needs a look, keeping open groups and your scroll position. They wait while you're typing in a
filter, selecting text, reading a "Why?" row or choosing *this device* / *any device*.

The browser tab's title names the page (or the device) and, in front, how many items are waiting: the same number
as the badge on Overview in the menu. Tables with a small arrow in their headings sort by that column when you
click it, and keep the order while you filter. If a button can't save (the sensor is restarting, the connection
dropped), a message at the bottom says so and nothing is changed.

![The overview](screenshots/overview.png)

## Overview

- **Health tiles**: the capture port, Suricata, Zeek, the packet capture, threat intel, the behaviour analysis,
  the learning model, phone alerts, UniFi (when on), the backup, the disk (with an NVMe drive: how much of its
  rated life is used), and the Pi's temperature and memory. A red tile has the fix in its text, and a tile opens
  the page behind it. On a phone the tiles fold into one line, "Sensor: everything is working"; a part that needs a
  look stays visible under it, and a tap shows them all.
- **Live traffic** on the mirror, every 5 seconds.
- **Needs attention**: alerts rated high or medium, threat-list matches, malicious-domain and scan notices,
  and the analysis's findings. Each item has:
  - **Acknowledge**: hidden until it happens again.
  - **Snooze 1 h** / **1 day**: hidden for that long, even if it repeats.
  - **It's normal**: never again. For an item that names a destination, choose *this device* or *any device*.
    Rules are listed, and can be removed, under Settings.
  - **Explain** (when on): Claude looks into it and gives a verdict.
- **Traffic by hour**, **busiest devices**, **apps and services** (~70 services recognised by name),
  **top destinations**, **connections still open**, **countries**.
- **Blocked by UniFi** (when on): the gateway's own blocks, each checked against what the capture saw.
- **Getting started**: a checklist on a new sensor, until traffic has arrived, the first analysis has run and
  the learning model knows your devices.

## Alerts

![Alerts](screenshots/alerts.png)

Suricata's signature matches, grouped by rule and rated by Emerging Threats' own severity. **All**, **Hide info**
and **Important** filter by rating, and the page says how many the filter hides. Click a group to see each event:

- **Why?** shows the rule's text, the printable part of the packet, and the URL for web traffic.
- **Packets** downloads that connection's packets for Wireshark.
- **Mute rule** keeps a noisy rule out of Needs attention and off your phone; it's still recorded (undo under Status).

## Findings

What the behaviour analysis and the learning model noticed: new devices, scans, big uploads, check-ins on a
steady timer, IoT devices reaching into your LAN or new countries, newly registered domains, new TLS software,
a first use of a remote-control tool, tunnel or drop service, the decoy, connections from the internet, unusual
hours. **Include notes** adds the informational ones, and
**Show ones marked fine** the ones you acknowledged.

![Findings](screenshots/findings.png)

Each finding is a card with the same buttons as Needs attention, and a link to the device when it names one. The
box above the list filters by device, kind or any word, and the line under it counts what's shown by rating.
Zeek's own notices appear under plain titles ("Lookup of a known-bad domain", "Possible scan: one port on many
addresses"); one that has no plain title yet keeps Zeek's name for it.

## Devices and a device's page

![A device's page](screenshots/device.png)

Every device that talked through the link, by MAC, with its name (from UniFi or `names.json`, else its DHCP
name), traffic, destinations, alerts and the learning model's score. Click a heading to sort by it (once more to
turn the order round). A device you wrote a note on shows a **note** chip (hover for the note). Click a device for:

- **Notes**: anything worth knowing about it (what it is, whose it is, what's normal for it: "motion camera, only
  uploads when it sees motion", "offline on purpose"). Saved on the sensor, shown beside that device's alerts and
  findings, given to Explain and the phone-alert check as your context, and listed by `sudo ids-pi notes`;
- traffic by hour, its apps and destinations, connections still open;
- **Behaviour**: the learning model's score for every hour and the device's usual values at each time of day;
- **Connection health**: for "the video keeps stopping". Its internet downloads every 5 minutes (how many, how many
  were cut off and by which side, how much the servers had to resend, the speed) beside its Wi-Fi with UniFi on
  (the access point, band, channel, signal, link speed, and the share of the access point's sends to it that went
  again). "What stands out" puts the bad stretches in words, with the Wi-Fi at the time, moves between access
  points, failed DNS lookups and the gateway's blocks; "Downloads by server" compares each server with the
  device's own usual speed. A bad Wi-Fi link shows as servers resending *and* a high Wi-Fi resent share; with
  clean Wi-Fi the trouble is further out (the internet line, the route or the server). The same report on the
  Pi: `sudo ids-pi health "Living room TV" --at 20:30` (a name or part of one, an IP or a MAC; `--hours`,
  `--span`);

  ![A tablet's connection health: a bad half hour on a far access point](screenshots/health.png)

- local peers, connections from outside, DNS lookups, countries;
- its alerts and findings;
- TLS fingerprints (JA4) and user agents: the software it runs;
- **Last 10 min of packets** for Wireshark.

## Insights

The most looked-up names and the names that don't exist; devices using **DNS servers outside your network** or
**DNS over HTTPS** (lookups your router and this sensor can't see); the **remote-control tools, tunnels and drop
services** each device has used, with first and last use; services devices offer each other; software
versions seen in unencrypted traffic; certificate problems; long-running connections; and, with UniFi, every block
the gateway logged. The page is worked out at most every 5 minutes: it shows the last answer at once and says so
when a newer one is on its way.

## Search and Live

**Search** finds connections and DNS lookups from the last 14 days by IP, MAC, port, name or Community ID.
**Live** shows connections as Zeek finishes them.

## Reports

The daily report, written at 6:30 AM: the day's findings, an alert summary, devices that check in on a steady
timer to uncommon places, and the busiest devices.

## Evidence

![Evidence](screenshots/evidence.png)

Every detection that could reach your phone gets its packets saved apart from the rolling recordings: the flagged
connection in full, plus the first packets of the device's other connections around it. Kept 90 days and up to
20 GB, oldest first; **Keep** holds one forever. Each row shows the verdict from Explain if there is one, and
**Download** gives you the pcap.

## Capture

The packet stores: every packet (a few days), connection starts (a few weeks) and evidence. Shows how far back
each reaches and lists the files, each downloadable.

## Status

![Status: the sensor's parts, the accuracy checks and how alerts turned out](screenshots/status.png)

The sensor itself: services, scheduled jobs (last and next run), the daily **accuracy checks** (what the sensor
reports, put beside a second source, with how many disagree and what to expect; see
[what things are called](design.md#what-things-are-called)), **how alerts turned out** over the last 30 days (per
alert type: how many were false alarms, by your "It's normal" or Explain's Harmless / Probably harmless, how many
were real, by a block or Explain's Worth a look / Concerning, and how many are still untouched; a type where half or
more of 3+ judged alerts were false alarms is marked *noisy*, and alerts that report an event for your information,
such as a new device, never are), the watchdog's sensor events from the last 7 days, row
counts and database sizes, Zeek notices, threat-intel matches, and muted signatures.

Another program, such as a monitoring hub, can read this page, Findings, Alerts and the Overview with a read-only
key (`sudo ids-pi monitor-key NAME`). See [reading the sensor from another program](api.md).

## Settings

![Settings](screenshots/settings.png)

Explain's Claude key (stored on the Pi and never shown again), the model, effort and web lookups, a daily limit,
whether phone alerts wait for Claude's verdict, and what *harmless* verdicts do (arrive quietly, stay off the
phone, or arrive as usual). Below: everything you marked **It's normal**, with how many times each kept an alert
off your phone.
