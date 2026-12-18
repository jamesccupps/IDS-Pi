# Getting started

From a new Raspberry Pi to a working sensor in about an hour, most of it waiting for downloads.

1. [What you need](#1-what-you-need)
2. [Prepare the SD card or SSD](#2-prepare-the-sd-card-or-ssd)
3. [Install IDS-Pi](#3-install-ids-pi)
4. [Answer the setup's questions](#4-answer-the-setups-questions)
5. [Plug in the mirror port](#5-plug-in-the-mirror-port)
6. [Open the console](#6-open-the-console)
7. [The first day](#7-the-first-day)

## 1. What you need

- **A Raspberry Pi 5 with 8 GB**, its official 27 W power supply and the active cooler.
- **Storage:** an NVMe SSD of 256 GB or more on an M.2 HAT is best (it keeps days of full packet capture). A good
  microSD card of 64 GB or more works for trying it out; the packet store is then measured in hours.
- **A switch that can mirror a port** (managed, "smart" or "Plus" switches can; unmanaged ones can't), with a
  free port next to the one your router plugs into. [Setting up the mirror port](mirror-port.md) covers UniFi,
  TP-Link and Netgear.
- **Your Wi-Fi**: the Pi talks to you over Wi-Fi, because its Ethernet port only listens to the mirror.
- About an hour, and a computer to SSH from.

## 2. Prepare the SD card or SSD

1. Install [Raspberry Pi Imager](https://www.raspberrypi.com/software/) on your computer.
2. Choose **Raspberry Pi 5**, then **Raspberry Pi OS (other) → Raspberry Pi OS Lite (64-bit)**, then your card
   or SSD.
3. When it asks about **OS customisation**, choose **Edit settings**:
   - a host name, e.g. `ids-pi`;
   - a user name and password;
   - your **Wi-Fi** network and password, and your country;
   - on the **Services** tab, **Enable SSH** (password authentication is fine to start with).
4. Write it, put it in the Pi (or boot the Pi from the SSD), and power it on **without** the Ethernet cable. Give
   it two minutes.
5. Find it: `ping ids-pi.local` from your computer, or look for `ids-pi` in your router's client list. While
   you're in the router, **reserve that address** for the Pi so it never changes.

## 3. Install IDS-Pi

SSH in and run the one-line installer:

```sh
ssh <your user>@ids-pi.local
curl -fsSL https://raw.githubusercontent.com/jamesccupps/IDS-Pi/main/get.sh | sudo bash
```

It downloads the latest release to `/opt/ids-pi/src` and starts the guided setup. Nothing is changed on the Pi
until you've answered the questions and said yes.

> **Prefer to look first?** `git clone https://github.com/jamesccupps/IDS-Pi && cd IDS-Pi && sudo python3 bin/ids-pi setup`
> does the same from a checkout, and [Install by hand](configuration.md#installing-by-hand) skips the questions.

## 4. Answer the setup's questions

Press **Enter** to take the answer in brackets. A run looks like this:

```text
IDS-Pi setup 0.9.4  (Enter takes the answer in [brackets]; Ctrl+C stops)

1. This Pi
  ✓ Hardware: Raspberry Pi 5 Model B Rev 1.1
  ✓ Memory: 7.9 GB
  ✓ 64-bit system: aarch64
  ✓ Operating system: Debian GNU/Linux 13 (trixie)
  ✓ Disk: 233 GB free on NVMe
  ✓ Internet: reachable

2. Ports
  ✓ Management: wlan0: 192.168.1.250 (you reach the Pi and its console through this)
  Capture port (plugged into the mirror port) [eth0]:
  ✓ Capture: eth0: link at 1000 Mb/s

3. Your networks
Finding your networks: listening on eth0 for 60 s (it never sends anything)
  ✓ 48,210 packets: the mirror carries internet traffic in both directions.

  Network              Devices  Router           VLAN
  192.168.1.0/24            14  192.168.1.1      -
  192.168.60.0/24            9  192.168.60.1     60
  Use these networks? [Y/n]:
  Name for 192.168.1.0/24 [LAN]:
    Kind: normal, iot (smart-home gadgets: stricter checks) or guest [normal]:
  Name for 192.168.60.0/24 [VLAN 60]: IoT
    Kind: normal, iot (smart-home gadgets: stricter checks) or guest [normal]: iot
...
```

What each step does:

1. **This Pi**: checks the model, memory, 64-bit OS, disk and internet. A red ✗ stops the setup and says what
   to do.
2. **Ports**: the port you're connected through (Wi-Fi) is for management; the Ethernet port becomes the capture
   port. If you're connected over Ethernet, connect the Wi-Fi first: the setup can't capture on the port it's
   talking to you through.
3. **Your networks**: if the Ethernet port is already in the mirror port, it listens for a minute and lists the
   networks it saw, with their routers and VLANs. You give each a name and a kind:
   - **normal** for your computers and phones;
   - **iot** for smart-home gadgets: they get stricter checks (new domains, new countries, reaching into your
     other networks);
   - **guest** for a guest network: any connection from it into your other networks is a finding.

   If the mirror isn't set up yet, it says so and shows how ([Setting up the mirror port](mirror-port.md)), or
   lets you type the networks in. You can also run the setup again later to listen again.
4. **Storage**: suggests how much of the disk each packet store may use. On a 256 GB SSD that's about 120 GB of
   full capture (two to three days on a busy home network) and about 60 GB of connection starts (about two weeks).
5. **Extras**: phone alerts, Explain with Claude, UniFi, Home Assistant, Tailscale, and the decoy. All are
   optional and can be turned on later by running the setup again.
6. **Ready**: a summary. Say yes to install. It takes 20–30 minutes.
7. **The console password**: you choose it here.
8. **Phone alerts**, if you chose them: a topic name to subscribe to in the ntfy app, and a test alert.

At the end it runs `ids-pi doctor` and prints the console's address.

## 5. Plug in the mirror port

If you haven't yet: plug the Pi's Ethernet into the port that gets the mirror, and set the switch to copy your
router's uplink port to it, both directions. [Setting up the mirror port](mirror-port.md) has the steps per
brand. Then check:

```sh
sudo ids-pi doctor
```

It listens on the mirror for a few seconds and says whether traffic arrives in both directions.

## 6. Open the console

Open `https://<the Pi's address>:8443` in a browser on your network (for example `https://192.168.1.250:8443`).
The browser warns once about the certificate, because it's self-signed: continue to the site. Sign in with the
password from step 4.

The **Overview** shows a *Getting started* card until everything has happened once: traffic arriving, the
first analysis, the learning model. Then it goes away on its own. [The console, page by page](console.md)
explains everything else, and so does its own **Help** page.

## 7. The first day

- **Within minutes:** the live graph moves, connections and DNS lookups appear under **Search**, and Suricata's
  alerts start under **Alerts**.
- **Within the hour:** the first behaviour analysis.
- **After 24 hours:** new-device alerts start. They wait so the devices already on your network don't each raise
  one.
- **After 3 days:** a device's first use of a remote-control tool, a tunnel or a drop service alerts. Until then
  the ones already in use are listed as notes on **Findings**; mark the ones you know as normal.
- **After a day or two:** the learning model knows each device's normal and starts flagging hours that don't
  fit.

Expect more alerts than usual at first. Look at each one once. If it's normal for your home (a smart TV talking
to its maker, a game console's odd ports), press **It's normal** and it won't alert again. After a few days,
what's left is worth a look.

**Next:** [Phone alerts](alerts.md) · [Every setting](configuration.md) · [Troubleshooting](troubleshooting.md)
