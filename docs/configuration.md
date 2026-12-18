# Every setting

The easy way to change anything is to run the setup again: `sudo ids-pi setup`. It starts from your current
answers, so you only change what you want and press Enter through the rest.

The answers live in **`/etc/ids/site.env`**. The installer turns that file into **`/etc/ids/site.json`**, which
every program reads (through `lib/ids_site.py`). To edit by hand, change `site.env` and re-run the installer
(`sudo bash /opt/ids-pi/src/install-sensor.sh`). Or edit `site.json` and restart the console
(`sudo systemctl restart ids-console`; the timers pick changes up on their next run). Check a hand-edited file
with:

```sh
python3 /usr/local/lib/ids-pi/ids_site.py check
```

## The sensor

| Setting | Default | What it's for |
|---|---|---|
| `SENSOR_NAME` | `ids-pi` | Host name, shown in the console and alerts. Lower-case letters, digits and dashes. |
| `SENSOR_IP` | (detected) | The Pi's management address. Its own traffic (rule and feed downloads) is never alerted on. Space-separate several. |
| `CAPTURE_IFACE` | `eth0` | The port on the mirror. It gets no address and never sends. |
| `ZEEK_WORKERS` | `2` (8 GB) / `1` | Zeek processes sharing the capture port. Two keep up with LAN-speed bursts; one uses ~600 MB less. |
| `KERNEL_BYPASS` | `yes` | A small filter in the kernel drops the rest of each connection Suricata is done with, so full-speed downloads don't overflow its capture ring. The installer builds the filter (clang for a minute, removed again). `no` = Suricata reads and skips those packets itself. See [ebpf/README.md](../ebpf/README.md). |

## Your networks

| Setting | Example | What it's for |
|---|---|---|
| `NETWORKS` | `LAN=192.168.1.0/24 IoT=192.168.60.0/24` | Your networks as `name=address/size`. Everything else counts as the internet. Use `_` for a space in a name. |
| `GATEWAYS` | `192.168.1.1 192.168.60.1` | The router's address on each network. |
| `IOT_NETS` | `IoT` | Networks of smart-home devices: they get stricter checks (new domains, new countries, reaching into your LAN, new TLS software). |
| `GUEST_NETS` | `Guest` | Guest networks: any connection into your other networks is a finding. |
| `ALLOWED_INTO_LAN` | `192.168.60.42>192.168.1.20` | IoT→LAN connections your firewall allows on purpose (a smart speaker that plays music from a NAS, say). |
| `HOME_COUNTRY` | `US` | The console highlights connections to other countries. Empty: no highlight. |
| `NETWORK_NOTES` | `The ISP uses CGNAT.` | A sentence about your network for Explain. |

## Storage

| Setting | Default | What it's for |
|---|---|---|
| `PCAP_MAX_GB` | from the disk | Every packet: the folder may use this much. |
| `PCAP_MIN_FREE_GB` | from the disk | …and always leaves this much of the disk free (the oldest files go first). |
| `STARTS_MAX_GB` | `80` | The first ~1 MB of every connection (Suricata's pcap-log, 500 MB files). |
| `EVIDENCE_KEEP_DAYS`, `EVIDENCE_MAX_GB` | `90`, `20` | Each detection's own packets. Files you **Keep** on the Evidence page stay. |
| `BACKUP_DIR` | `/mnt/sdbackup` | Nightly backup of settings and the learned model to a mounted second drive. |

Rough sizes on a busy home network: every packet is 1–3 GB an hour, connection starts are 4–5 GB a day, and
evidence is a few MB per detection.

## The console

| Setting | Default | What it's for |
|---|---|---|
| `CONSOLE_URL` | `https://<SENSOR_IP>:8443` | Where links in phone alerts point. |
| `UPDATE_CHECK` | `yes` | The console asks GitHub once a day for the newest release's number (nothing about your network is sent) and shows a note. `no`: it never asks. |

The ports (8443 for the console, 8099 on loopback for the sensor's own tools and Tailscale Serve) are in
`site.json` under `console`.

## Optional parts

| Setting | Default | What it adds |
|---|---|---|
| `NOTIFY`, `NTFY_URL`, `QUIET_HOURS`, `NTFY_ACTIONS` | off | [Phone alerts](alerts.md) |
| `TAILSCALE` | off | The console through `tailscale serve`, with no password (Tailscale identifies you), and labels for your Tailscale devices' traffic |
| `UNIFI` | off | Device names, the gateway's own blocks, your device block rules and a Wi-Fi record of every wireless client (for a device's Connection health), from a View Only API key in `/etc/ids/unifi.env`. 7 API reads every 15 minutes and 2 every 5 |
| `UNIFI_BLOCKING` | off | One-click blocking from the console (a device's internet, or one internet address). Needs `UNIFI=yes` and a key that can change settings |
| `BLOCK_PROTECT` | empty | MACs or IPs never to block, besides your gateways, UniFi gear and the sensor |
| `HOME_ASSISTANT_URL` | empty | The sensor's status on a webhook every 5 minutes ([Home Assistant](home-assistant.md)) |
| `CLAUDE` | off | Explain with Claude: paste an API key on the console's Settings page |
| `OLLAMA_URL`, `OLLAMA_MODEL` | empty | Explain with a local model through Ollama instead |
| `DECOY`, `DECOY_IGNORE` | on | The decoy on the Pi's address, and addresses it ignores (your own scanner) |
| `ICS` | off | Zeek's BACnet analyzer, for building-automation networks |

## Only in site.json

**Known big uploads**: a nightly cloud backup, say. Listed by server name, they become a note instead of an
alert, and they're left out of the learning model's upload figure:

```json
"expected_uploads": [{"pattern": "^backup-[0-9a-f]+\\.example-cloud\\.com$", "why": "the NAS's nightly backup"}]
```

**Phone alert limits** under `notify`: `max_per_run` (6), `max_per_hour` (20), `cooldown_min` (30).

## Files on the Pi

| Path | What |
|---|---|
| `/etc/ids/site.env`, `/etc/ids/site.json` | Your settings |
| `/etc/ids/names.json` | Device names (from UniFi, or by hand: `{"aa:bb:..": {"name": "Office PC", "ip": "192.168.1.20"}}`) |
| `/etc/ids/notify-topic`, `notify-token`, `unifi.env`, `ha-webhook`, `abusech-auth-key` | Secrets, root only |
| `/etc/ids/local-api-token` | How the sensor's own tools reach the console's loopback port |
| `/var/lib/ids-console` | The console's database (14 days), password hash, Claude key |
| `/var/lib/ids-analyze` | Findings, the learning model, reports, alert state |
| `/var/lib/ids-unifi` | What UniFi said: the gateway's blocks, your block rules, the router's internet address, the Wi-Fi record (`wifi.db`, 14 days) |
| `/srv/pcap`, `/var/log/suricata/pcap`, `/srv/evidence` | The three packet stores |
| `/opt/zeek/logs` | Zeek's logs (120 days) |
| `/opt/ids-pi/src` | The release you installed from |

## Installing by hand

Skip the questions: write the settings yourself and run the installer.

```sh
git clone https://github.com/jamesccupps/IDS-Pi && cd IDS-Pi
cp site.env.example site.env && nano site.env
sudo bash install-sensor.sh
sudo ids-pi passwd
```
