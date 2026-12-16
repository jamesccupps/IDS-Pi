# Phone alerts

IDS-Pi sends what needs a look to your phone through **[ntfy](https://ntfy.sh)**, a free, open-source
notification app. It works with the public ntfy.sh server, with a self-hosted ntfy server, or with any server
that accepts ntfy's JSON publishing format.

## Set it up

1. Install **ntfy** on your phone ([Android](https://play.google.com/store/apps/details?id=io.heckel.ntfy),
   [iPhone](https://apps.apple.com/app/ntfy/id1625396347)).
2. Turn alerts on: `sudo ids-pi setup` and answer yes to *Phone alerts*. (By hand: `NOTIFY=yes` in
   `/etc/ids/site.env`, then re-run the installer.)
3. Run `sudo ids-pi alerts`. It suggests a long random **topic** name, takes an **access token** if your server
   uses them, saves both where only root can read them, and sends a test alert.
4. In the ntfy app, **subscribe** to that topic on that server. The test alert arrives.

On the public ntfy.sh server, anyone who knows a topic's name can read it, so keep the long random one.

## What arrives

| Arrives | Priority |
|---|---|
| Suricata alerts rated **high** | high (sound) |
| Threat-list matches, malicious domains, scans, password guessing, the decoy | high |
| Suricata alerts rated **medium**; the analysis's medium findings (new devices, unusual behaviour, IoT into the LAN, big uploads, newly registered domains, a first use of a remote-control tool or tunnel, ...) | normal; **silent** in the quiet hours |
| Sensor problems (no link, a service down, lasting drops, disk nearly full, a worn or failing SSD) | as rated; cleared when fixed, with a quiet "back to normal" |
| The morning summary after the 6:30 report | quiet |

Never sent: anything rated low or informational, the sensor's own traffic, muted rules, anything you marked **It's
normal**, and address scans from a device your UniFi rule blocks (it's retrying, not scanning). Everything is in the
console anyway.

**Limits:** the same kind of thing from the same device at most once every 30 minutes; at most 6 alerts a run
(every 2 minutes) and 20 an hour. When more are waiting, the last one says how many.

**Quiet hours** (`QUIET_HOURS`, default `22 7`): medium alerts arrive without a sound between 22:00 and 07:00.
High ones always make a sound.

## With Claude (optional)

With `CLAUDE=yes` and a key saved on the Settings page, each medium or high alert first gets an explanation.
The alert waits up to about two minutes for it, then starts with the verdict and a one-line summary:

> **Claude: Probably harmless** — A smart TV checking its maker's update server on a fixed timer.

What a **Harmless** verdict does is up to you (Settings): arrive quietly (the default), stay off the phone
(dashboard only), or arrive as usual. A **Concerning** verdict always makes a sound.

## Buttons on the alert

**Acknowledge**, **Snooze 1h** and **It's normal** can appear on each alert (`NTFY_ACTIONS=yes`). The ntfy app
sends them from your phone straight to the console. So the console's address (`CONSOLE_URL`) has to be reachable
from your phone, with a certificate the phone trusts, and has to let the request in. In practice that means the
console behind **Tailscale Serve**: `TAILSCALE=yes` and `CONSOLE_URL=https://<name>.<tailnet>.ts.net`. Without
that, leave the buttons off and use the console's own.

## Check it

```sh
sudo ids-notify.py --test      # one test alert
sudo ids-notify.py --status    # what it sent, and any error
sudo ids-notify.py --dry 24    # what the last 24 hours would have sent (sends nothing)
```

The console's **Status** page shows the last send and any error.
