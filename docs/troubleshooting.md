# Troubleshooting and FAQ

**Start here:** `sudo ids-pi doctor`. It checks the settings, the capture port, the mirror (it listens for a few
seconds), every service, Zeek, Suricata's kernel bypass, the watchdog's findings, disk, heat, power, the clock, rule
and intel updates, the console, phone alerts and the backup drive. Each problem comes with the fix.

```text
IDS-Pi doctor 0.9.5 (listening 8 s on the mirror)
  ✓ Settings: /etc/ids/site.json
  ✓ Capture port eth0: link at 1000 Mb/s
  ✗ Mirror: Traffic in one direction only: set the mirror to copy both directions (ingress and egress, or 'both').
      → Set the switch to copy (mirror) the port your router's uplink is plugged into, both directions ...
  ✓ Suricata: active
  ...
  ✓ Kernel bypass: on: the kernel drops flows Suricata is done with (3 capture thread(s))
  ...
  15 fine, 1 problem
```

`ids-pi status` gives a one-screen summary without changing anything.

## Setup

| Symptom | What to do |
|---|---|
| *needs Raspberry Pi OS (64-bit) based on Debian 12 or 13* | Flash **Raspberry Pi OS Lite (64-bit)** with Raspberry Pi Imager. 32-bit and older releases aren't supported. |
| *the only wired port is the one you're connected through* | Connect the Pi to your network over Wi-Fi (Imager's settings, or `sudo raspi-config` → System → Wireless LAN), SSH in over Wi-Fi, and run the setup again. |
| *No packets at all* / *Only broadcast traffic* during setup | The mirror isn't set up yet: [Setting up the mirror port](mirror-port.md). Choose **r** to listen again, or **m** to type your networks in. |
| A network is missing from the list | It had no traffic in that minute, or it's on another switch. Answer **n** at *Use these networks?* and type them all in, or run the setup again later. |
| The router address says *(guess)* | It didn't see the router answer during the minute. Check it: it's usually the network's `.1`. |
| The install stopped with an error | Read the last lines; most are a download that failed (internet, a mirror server). Run `sudo ids-pi setup` again: every step is safe to repeat. |
| The install crawls, or downloads time out | Usually weak Wi-Fi (check the signal in your router; under about -70 dBm is slow). Move the Pi closer to an access point, or plug its Ethernet into an ordinary switch port just for the install: the installer turns that port into the capture port later and carries on over Wi-Fi. |
| `curl ... | sudo bash` does nothing | Make sure the Pi has internet (`ping deb.debian.org`). Or download and run it in two steps: `curl -fsSLO https://raw.githubusercontent.com/jamesccupps/IDS-Pi/main/get.sh && sudo bash get.sh`. |

## The console

| Symptom | What to do |
|---|---|
| The page doesn't load | It's **https**, port **8443**: `https://<the Pi's address>:8443`. Check `systemctl status ids-console` and `journalctl -u ids-console -n 50`. |
| The browser warns about the certificate | Expected: it's self-signed. Continue to the site. With Tailscale, the Tailscale address has a real certificate. |
| *No password set yet* | `sudo ids-pi passwd` |
| Forgot the password | `sudo ids-pi passwd` sets a new one and signs every browser out. |
| Pages are empty | Nothing has arrived yet: the Overview's *Getting started* card says which step is missing. |
| Only some devices appear | The mirrored port isn't the router's uplink, or those devices talk only to each other on one switch (the blind spot). |
| Device names are MAC addresses | Names come from UniFi (`UNIFI=yes`), from DHCP, or from `/etc/ids/names.json`. |

## Alerts and findings

| Symptom | What to do |
|---|---|
| Lots of alerts on day one | Normal while it learns. Look at each once, press **It's normal** for what's normal at your home, and **Mute rule** for a noisy signature. |
| Alerts about the Pi itself | Its own rule and feed downloads. Make sure `SENSOR_IP` is the Pi's management address (`sudo ids-pi setup`). |
| A device keeps "scanning" | Often a device retrying something a firewall blocks. With UniFi on, the block rule is recognised and the retries stay off your phone; otherwise mark it normal. |
| A known nightly upload is a "Big upload" | Add it to `expected_uploads` ([Every setting](configuration.md#only-in-sitejson)). |
| No phone alerts | `sudo ids-notify.py --test` and `sudo ids-notify.py --status`. Is the app subscribed to the same topic on the same server? [Phone alerts](alerts.md) |
| Alert buttons do nothing | They need `CONSOLE_URL` reachable from the phone with a trusted certificate: [Phone alerts](alerts.md#buttons-on-the-alert). |
| Explain says it's off | `CLAUDE=yes` (or `OLLAMA_URL`) with `sudo ids-pi setup`, then paste the key on the Settings page. |

## The sensor

| Symptom | What to do |
|---|---|
| Suricata drops packets | Sustained heavy traffic, or heat. Check the temperature, and that `sudo ids-pi doctor` shows **Kernel bypass: on** (it keeps full-speed downloads out of Suricata's ring). `ZEEK_WORKERS=1` frees a CPU core. Short bursts only make a note. |
| Kernel bypass is off | `sudo ids-pi doctor` gives the reason. Rebuild with `sudo bash /opt/ids-pi/src/install-sensor.sh --env /etc/ids/site.env --update`; the build's output says why it stopped. Without it, everything still works; Suricata just reads and skips the packets of connections it's done with. See [ebpf/README.md](../ebpf/README.md). |
| *Zeek isn't running* | `sudo systemctl restart zeek`; if that fails, `sudo /opt/zeek/bin/zeekctl diag`. |
| The disk fills up | Lower `PCAP_MAX_GB` or `STARTS_MAX_GB` (`sudo ids-pi setup`, step 4). |
| *The SSD has used 90% of the writing it's rated for* | Recording every packet writes tens of GB a day. The drive usually keeps working past 100%, but plan to replace it. The Disk tile shows the figure (NVMe drives only). |
| *The SSD reports a problem* / *logged data errors* | The drive's own health log says it is failing (spare blocks used up, read-only, uncorrectable errors). Copy off what you want to keep (`/etc/ids`, the nightly backup) and replace it. |
| *Backup drive isn't mounted* | Optional. Mount a second drive at `/mnt/sdbackup` (e.g. the SD card, when the Pi boots from NVMe) through `/etc/fstab`. |
| UniFi sync fails | `sudo ids-unifi-sync.py` prints the error. The URL is the gateway's address with `https://`; the key belongs to a View Only admin. |
| Logs of a service | `journalctl -u <service> -n 50`, e.g. `ids-console`, `suricata`, `ids-notify`. |

## FAQ

**Will it slow my network down?**
No. It only receives a copy of the traffic and never sends on that port. If the Pi is unplugged, your network
doesn't notice.

**Can it block anything?**
No: it detects and tells you, and blocking stays with your router. With UniFi, it checks that your block rules
work.

**Does it work without a managed switch?**
It needs a copy of the traffic, and an unmanaged switch can't make one. A small managed switch between your
router and the rest of the network works.

**Does it send my data anywhere?**
Only what you turn on. It downloads rules and threat lists, and asks GitHub once a day whether a newer release
exists (`UPDATE_CHECK=no` turns that off). Phone alerts go to your ntfy server. Explain sends the item to
Anthropic or to your local model. The packets stay on the Pi.

**How much can it keep?**
On a 256 GB SSD: every packet for two to three days, the start of every connection for about two weeks, each
detection's packets for 90 days, and Zeek's connection logs for 120 days.

**Can I run it on a Pi 4 or a mini PC?**
It's built and tested on a Pi 5 with 8 GB. A Pi 4 is likely too slow for Suricata at full speed. Any 64-bit
Debian 12 or 13 machine should work in principle, but the installer is only tried on Raspberry Pi OS.

**What about Wi-Fi traffic?**
Wi-Fi devices' traffic crosses the uplink like any other once it leaves the access point, so it's seen. Two Wi-Fi
devices on the same network talking directly is the blind spot.

**A device's video keeps stopping. Is it the Wi-Fi?**
Open the device's page, **Connection health**, or run `sudo ids-pi health "<its name>" --at 20:30` on the Pi for
the time it happened (up to 14 days back). Servers resending a lot while the Wi-Fi column shows a high resent share
(red) is the Wi-Fi link: the device on a far access point, say. Servers resending or downloads much slower than
its usual while the Wi-Fi is clean is further out: your internet line, the route to that server, or the server
(video sites send from different caches on different nights; "Downloads by server" shows which). The Wi-Fi column
needs UniFi on; without it the report still shows the downloads.

**Is it safe to expose the console to the internet?**
No. Use it on your network, or through Tailscale or another VPN.

**Where do I report a problem?**
[Open an issue](https://github.com/jamesccupps/IDS-Pi/issues) with the output of `sudo ids-pi doctor`. Report
security problems privately: [SECURITY.md](../SECURITY.md).
