# Reading the sensor from another program (monitor keys)

A **monitor key** lets another program, such as a monitoring hub, a dashboard or a script, read the sensor's
health, findings and alerts. It can't change anything: no acknowledging, muting, settings, captures or Explain.
It works on the console's HTTPS port only (8443 unless you changed `console.lan_port`).

Your phone alerts don't change. If the other program also shows IDS-Pi's items, let it show them and leave the
alerting to IDS-Pi, so nothing reaches you twice.

## Make, list and revoke keys

On the sensor:

```bash
sudo ids-pi monitor-key hub        # make a key called "hub" (prints it once)
sudo ids-pi monitor-key --list     # names, when each was made, when and from where it was last used
sudo ids-pi monitor-key hub --revoke
```

- The key is printed once. The sensor keeps only its SHA-256 hash, in `/var/lib/ids-console/console.json`.
- Making a key with a name that already exists replaces it, and the old key stops working at once.
- Revoking a key takes effect on the next request. Neither needs a restart.
- Give each program its own name, so you can revoke one without the others.

The command also prints the console certificate's SHA-256 fingerprint. The certificate is self-signed, so a program
should pin it rather than turn certificate checks off. To save the certificate itself (for `curl --cacert`, for
example):

```bash
openssl s_client -connect ids-pi:8443 </dev/null 2>/dev/null | openssl x509 > ids-pi.crt
```

The certificate names the sensor (`SENSOR_NAME`), `<name>.local` and the sensor's addresses. Reach it by one of those
names, or check the fingerprint yourself.

## Making a request

Send the key in an `Authorization` header with a GET request:

```bash
curl --cacert ids-pi.crt -H "Authorization: Bearer $KEY" https://ids-pi:8443/api/status
```

| Answer | When |
|---|---|
| 200 | the page as JSON |
| 400 | a parameter isn't a number (`{"error": "..."}`) |
| 401 | the key is unknown or revoked (`WWW-Authenticate: Bearer`) |
| 403 | any other page, and every POST, even with a valid key |

A key never gets more than these four pages, even when the request also carries a signed-in browser's cookie.

| Page | What it holds | Parameters |
|---|---|---|
| `/api/status` | the sensor's own health: services, capture drops, disk, SSD, updates, version | none |
| `/api/findings` | what the hourly analysis and the other checks found | `hours` (168), `since`, `all=1` |
| `/api/alerts` | Suricata's alerts, grouped by rule, and the latest 300 events | `hours` (24), `since`, `sev`, `q`, `sig` |
| `/api/overview` | the console's Overview: health, **Needs a look**, top devices and traffic | `hours` (24) |

All times are Unix seconds (with a fraction), from the sensor's clock. Byte counts are bytes.

**Whole example answers** are in [examples/](examples/): [status](examples/status.json),
[findings](examples/findings.json), [alerts](examples/alerts.json) and [overview](examples/overview.json). They
come from the demo's made-up data, with one finding acknowledged and one snoozed, and with long lists cut to a few
items; every field is as the sensor sends it. The findings example has a device known by its MAC, one known only
by its IP, an open finding, an acknowledged one and a snoozed one. `python3 tools/api-examples.py` writes them
again, and a test checks that they still have exactly the fields the pages send. The shorter samples below leave
fields out.

## Reading only what's new: `since`

`/api/findings` and `/api/alerts` take `since=<Unix seconds>`. With it, the list holds only findings whose `last`
is later, and only alerts after that time. `hours` still sets the oldest time the list can reach.

Each answer carries `now`, the sensor's clock. For the next request, use the previous `now` **minus 15 minutes**,
and drop anything you already have, by `key` and `last` for findings and by `flow_id`, `sig_id` and `ts` for alert
events. The overlap is needed for two reasons. The analysis stamps a finding when it records it, but saves the whole
run at the end, a few minutes later. Alerts reach the console's database a few seconds after they happen.

Acknowledging, snoozing or marking something as normal doesn't change its `last`. To keep those states current, read
the list without `since` from time to time (every 15 minutes is plenty), or read `attention` and `attention_acked`
from `/api/overview`, which are short.

## Item keys and states

Every item has a stable `key`. The console uses the same key for acknowledging, snoozing and "It's normal" rules.

| Key | Item |
|---|---|
| `alert\|<rule id>` | a Suricata rule's alerts |
| `intel\|<device ip>\|<indicator>` | a threat-intel match |
| `notice\|<Zeek notice>\|<ip>` | a Zeek notice (scans, malicious-domain lookups, SSH guessing) |
| anything else | a finding: a short word for what it is, then usually the device and what it was about (`decoy\|192.168.1.21`, `nrd\|02:00:00:00:28:12\|example.test`) |

| Field | Meaning |
|---|---|
| `acked` | `true` when it's out of **Needs a look**: acknowledged with nothing new since, snoozed, covered by an "It's normal" rule, or retries against your own UniFi block |
| `snoozed_until` | when a snooze ends, or `null` |
| `normal` | the id of the "It's normal" rule that covers it, or `null` |
| `severity` | findings: `high`, `medium`, `low` or `info` (`info` only with `all=1`) |
| `rank` | alerts: 1 high, 2 medium, 3 low, 4 info |

## `/api/status`

```json
{
  "sensor": "ids-pi", "version": "0.9.4", "latest": null, "now": 1797454606.9,
  "services": {"suricata": "active", "zeek": "active", "pcap-ring": "active", "capture-nic": "active",
               "ids-console": "active", "ids-decoy": "active"},
  "link": {"carrier": true, "speed": 1000},
  "suricata": {"ts": 1797454576.9, "uptime": 518400, "kernel_packets": 81400000, "kernel_drops": 1210, "rules": 64812},
  "zeek_loss": 0.02, "zeek_workers": 2,
  "disk": {"total": 256000000000, "free": 92000000000},
  "ssd": {"model": "Example NVMe 256GB", "used": 3, "spare": 100, "spare_min": 10, "warning": 0, "media_errors": 0,
          "temp": 41, "written_gb": 4120, "hours": 9120, "power_cycles": 41, "unsafe_shutdowns": 3,
          "ts": 1797454486.9},
  "pcap": {"files": 330, "bytes": 118000000000, "oldest": 1797247246.9, "newest": 1797454546.9, "budget": 120000000000,
           "starts_bytes": 31000000000, "starts_oldest": 1796849806.9, "starts_budget": 80000000000,
           "evidence": 2, "evidence_bytes": 2048},
  "intel": {"indicators": 141066, "updated": 1797443806.9},
  "timers": {"suricata-update.timer": {"last": 1797452806.9, "next": 1797456406.9}, "ids-intel-update.timer": {},
             "ids-analyze.timer": {}, "ids-report.timer": {}, "pcap-prune.timer": {}, "ids-evidence.timer": {}},
  "analyzer": {"last": 1797453106.9, "since": 1796677006.9},
  "model": {"devices": 12, "ready": 12, "forest": 12, "flagged_24h": 0, "need": 36, "need_forest": 72},
  "notify": {"configured": true, "sent_24h": 3, "last_sent": 1797451000.8, "last_run": 1797454540.8, "error": null},
  "unifi": {"configured": true, "last_run": 1797454206.9, "error": null},
  "backup": {"last": 1797436606.9, "size": "412K"},
  "load": [0.8, 0.9, 1.0], "mem": {"total": 8000000000, "avail": 3900000000}, "temp": 54.0,
  "sensor_events": [{"first": 1797422200.8, "last": 1797422200.8, "n": 1, "severity": "info", "kind": "sensor",
                     "detail": "Suricata dropped 2.3% of packets for a few minutes ..."}],
  "counts": {"conn": 26516, "dns": 8825, "alerts": 185, "notices": 3, "intel": 1},
  "notices": [], "intel_hits": [], "muted": [], "db_oldest": 1797281806.9, "sizes": {"Console database": 16146432},
  "accuracy": {"ts": 1797430000.1, "since": 1797343600.1, "checks": [
    {"id": "conn_names", "title": "Connection names from lookups", "what": "...", "checked": 43008, "differ": 53,
     "expect": "a few %", "detail": "...", "examples": ["lookup example.com, connection example.net (30)"]},
    {"id": "blocks_held", "title": "UniFi blocks vs the capture", "what": "...", "checked": 34, "differ": 0,
     "expect": "none", "examples": []}],
   "not_checked": ["Remote-control and tunnel findings against the programs installed on each device: ..."]}
}
```

- **Running:** every value in `services` should be `active`. `link.carrier` is the mirror cable.
- **Keeping up:** `suricata.kernel_drops` / `kernel_packets` are Suricata's drops since it started. `zeek_loss` is
  Zeek's loss in percent from its latest report (every 15 minutes), or `null` before the first.
- **Storage:** `disk` is the root file system. `ssd` is filled in only for an NVMe drive (`{}` otherwise). `used` is
  the drive's own wear estimate in percent, and `spare` its spare blocks left in percent (`spare_min` is where the
  drive starts warning). `warning` is the drive's critical-warning flags: anything but 0 is a problem.
- **Updates:** `timers["suricata-update.timer"].last` is the last rule update. `intel.updated` is when the threat
  lists last changed. `latest` is a newer IDS-Pi release, or `null`.
- `outcomes` is how each kind of alert turned out over the last 30 days: `types` (per alert type: `n`, `false`,
  `real`, `acked`, `open`, `rate` = false / (false + real), `noisy`, `awareness`, `by` = what decided them) and
  `total` (its `rate` leaves the awareness types out).
- `accuracy` is the daily accuracy checks (`null` before the first daily report): for each check, how many
  things were `checked`, how many `differ` from the second source, and what to `expect`. A check whose `expect`
  starts with "none" and has `differ` above 0 is worth a look. Ids: `conn_names`, `service_lookups`,
  `device_addresses`, `block_names`, `blocks_held`, `scans`.
- `sensor_events` are the watchdog's own findings from the last 7 days (`kind` `sensor` is a problem, `sensor_ok` a
  recovery). A timer the system doesn't list comes back as `{}`. Parts that are switched off (`unifi`, `notify`,
  `backup`) say `"configured": false` or are `{}`.

## `/api/findings`

```json
{
  "now": 1797454606.9,
  "findings": [
    {"key": "decoy|192.168.1.21", "kind": "decoy", "severity": "high",
     "title": "Something touched the decoy",
     "detail": "Laptop (192.168.1.21) connected to the decoy on port 445 (file sharing (SMB)) ...",
     "first": 1797450280.8, "last": 1797450280.8, "n": 1,
     "device": "192.168.1.21", "device_name": "Laptop", "device_mac": null, "device_ip": "192.168.1.21",
     "acked": false, "snoozed_until": null, "normal": null, "any_device": false}
  ]
}
```

- Newest `last` first, at most 1,000.
- `device` is the device's key: its MAC, or its IP when it has no MAC. The sensor's own findings (`sensor`,
  `sensor_ok`) carry the sensor's name instead, with `device_mac` and `device_ip` `null`.
- `device_mac` is the device's MAC, also when `device` is its address and the sensor knows which device that is.
- `device_ip` is the device's latest address. `device_name` comes from your UniFi names (`""` when it has none).
- `first` is when it was first seen, and `last` is when it was last recorded. `n` counts sightings. A finding seen
  again soon after (within a day for most kinds) raises `n` but keeps `last`.
- `title` is plain words, and `kind` is the machine name for it. The kinds include `decoy`, `new_device`,
  `into_lan`, `upload`, `beacon_ip`, `scan_hosts`, `scan_ports`, `dns_tunnel`, `dns_nxdomain`, `inbound`,
  `iot_new_domains`, `iot_new_country`, `new_software`, `retro_intel`, `remote_tool`, `tunnel`, `drop_site`,
  `callback`, `dns_bypass`, `odd_port`, `notice`, `anomaly` and `sensor`. More may be added: show `title` for one
  you don't know.

## `/api/alerts`

```json
{
  "now": 1797454606.9,
  "groups": [
    {"key": "alert|9000001", "sig_id": 9000001, "signature": "ET MALWARE Possible Botnet Check-in ...",
     "category": "A Network Trojan was detected", "rank": 1, "sig_sev": "Critical",
     "n": 3, "first": 1797380411.6, "last": 1797438162.0, "srcs": 1, "dsts": 1,
     "muted": false, "acked": false, "normal": null, "any_device": false}
  ],
  "events": [
    {"ts": 1797452104.1, "flow_id": 184866844796, "sig_id": 9000005, "signature": "ET POLICY curl User-Agent Outbound",
     "category": "Attempted Information Leak", "severity": 3, "sig_sev": "Informational", "rank": 4,
     "src_ip": "192.168.1.20", "src_port": 51441, "src_name": "Office PC",
     "dest_ip": "198.51.100.40", "dest_port": 80, "dest_name": "",
     "proto": "TCP", "app_proto": "http", "host": null, "http_url": "198.51.100.40/api/v1/status",
     "payload": "GET /api/v1/status HTTP/1.1..Host: ...", "community_id": null, "vlan": null, "udm_blocked": false}
  ],
  "hidden": null
}
```

- `groups` covers every alert in the window, one per rule, by `rank` and then count. `events` are the newest 300
  single alerts. With `since`, a group counts only the alerts after `since`.
- `sev=2` keeps ranks 1–2. `hidden` then says what that leaves out: `{"n": alerts, "kinds": rules}`.
- `udm_blocked`: the UniFi gateway's own intrusion prevention stopped the same pair within 3 minutes.
- `muted` rules are still recorded but never alert. Most hubs will skip rank 4 and muted rules.

## `/api/overview`

The console's Overview page. It's cached for 20 seconds, and an open console asks for it every minute, so reading
it every few minutes adds nothing noticeable. It holds `health` (the first part of `/api/status`), `hours`,
`top_devices`, `top_dests`, `apps`, `internet`, `hourly`, `countries`, `dns_count`, `alert_counts` (by rank),
`long_running`, `udm`, `model`, `notify`, and the two lists below.

```json
{
  "attention": [
    {"type": "finding", "key": "decoy|192.168.1.21", "severity": "high", "title": "Something touched the decoy",
     "detail": "Laptop (192.168.1.21) connected to the decoy ...", "n": 1, "ts": 1797450280.8,
     "device": "192.168.1.21", "acked": false, "snoozed_until": null, "normal": null, "any_device": false}
  ],
  "attention_acked": [
    {"type": "notice", "key": "notice|Scan::Address_Scan|192.168.60.10", "severity": "low",
     "title": "Possible scan: one port on many addresses", "detail": "Living room TV: ...", "n": 1,
     "ts": 1797443799.9, "blocked": "TV: no internet", "acked": true, "snoozed_until": null, "normal": null,
     "any_device": false}
  ]
}
```

- `attention` is exactly the console's **Needs a look**: high and medium items from the window (`hours`), not
  acknowledged, by severity and then newest first, at most 30.
- `type` is `alert` (with `sig_id`), `finding` (with `device`), `intel` or `notice`. `ts` is the item's latest time.
  Findings and notices also carry `device_mac` when the device is known (its MAC, also when the item names it by
  address), else `null`.
- `attention_acked` holds up to 20 items that are out of the list (acknowledged, snoozed, normal, or retries against
  your own block). Use it to clear an item that someone handled in the console.

## Blocking (not for monitor keys)

The console's **Block…** menu uses `POST /api/block` (`{"action": "block_device" | "block_address" | "unblock",
"target": MAC, address or block id, "hours": 1 | 24 | 168 | 0, "reason": text}`) and `GET /api/blocks`. Both need a
signed-in person: a monitor key gets 403, since a key that could block would be a remote switch for your network.

## Trying it without a sensor

`python3 console/app.py demo` serves made-up data on `http://127.0.0.1:8100` without a login (see
[Try it without a Pi](../README.md#try-it-without-a-pi)). The same pages answer there with the same shapes. Demo mode
takes no keys: leave the header out.
