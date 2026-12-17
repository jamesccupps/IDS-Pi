# Setting up the mirror port

IDS-Pi sees what your switch copies to it. Copy (mirror) the port your **router's uplink** is plugged into, in
**both directions**, to the port the Pi's Ethernet is plugged into.

```
 Internet ── Router ══ uplink ══ [port 1] Main switch [port 2..] ── your devices
                                         [port 8] ── Pi eth0   (port 8 = mirror of port 1)
```

Pick the switch the router plugs into directly: every device's internet traffic, and traffic between your
networks (VLANs), crosses that uplink.

## UniFi

1. In **UniFi Network**, open **UniFi Devices** and click the switch.
2. Open **Port Manager** and click the port the **Pi** is plugged into.
3. Set its operation (or profile) to **Mirroring**, and choose the port the **router's uplink** is on as the
   source.
4. Apply. The port stops working as a normal port: anything else plugged into it loses its connection.

Some versions show it as **Port Mirroring** in the port's settings, or under **Operation → Mirroring**. UniFi
mirrors both directions.

## TP-Link (Omada and Easy Smart)

- **Easy Smart** (TL-SG105E, TL-SG108E, ...): in the switch's web page or Easy Smart Configuration Utility, open
  **Monitoring → Port Mirror**. Turn it on, set the **mirroring port** to the Pi's port, then select the uplink
  port as a **mirrored port** with **ingress** and **egress** both on. Apply.
- **Omada** (controller-managed): **Devices** → the switch → **Ports** → the Pi's port → edit, profile/operation
  **Mirroring**, with the uplink port as the mirrored port, both directions. On a standalone Omada switch:
  **L2 Features → Mirroring**.

## Netgear (Smart and Plus switches)

Open the switch's web page (or the ProSAFE Plus Utility): **System → Monitoring → Mirroring** (on some models
**Monitoring → Port Mirroring**). Turn mirroring on, set the **destination port** to the Pi's port, tick the
uplink as a **source port**, and apply.

## Other switches

Look for **Port Mirroring**, **SPAN** or **Monitor session** in the manual. You want the router's uplink as the
source (both directions, or "ingress and egress", or "both") and the Pi's port as the destination.

## Check that it works

```sh
sudo ids-pi doctor
```

The **Mirror** line should say *the mirror carries internet traffic in both directions*. It can also tell you:

| It says | Meaning | Fix |
|---|---|---|
| No packets at all | The cable is in the wrong port, or mirroring is off | Check the port number and that mirroring is applied |
| Only broadcast traffic | The Pi's port is an ordinary port | Mirroring isn't on yet, or it's set on the wrong port |
| Traffic in one direction only | The mirror copies ingress or egress only | Set it to both directions |
| No internet traffic in the sample | The mirrored port isn't the router's uplink | Mirror the port the router plugs into |
| Traffic from a network that isn't in your settings | A network the setup didn't know about | `sudo ids-pi setup` and add it |

You can also watch it directly: `sudo tcpdump -ni eth0 -c 20` should print packets between your devices and the
internet straight away.

## Good to know

- **Bandwidth:** the mirror port carries both directions of the uplink. If the uplink runs near a gigabit both
  ways at once, a gigabit mirror port drops the excess. Home traffic rarely does.
- **VLAN tags:** most switches keep them on mirrored traffic. Zeek and Suricata handle them, and the capture keeps
  them.
- **Traffic between VLANs** crosses the uplink twice (into the router and back out), so it appears twice. IDS-Pi
  keeps the copies apart and counts them once.
- **What it can't see:** two devices on the same network and the same switch talking to each other never reach
  the uplink. For a device that matters, you could mirror that device's own port to a second (USB) network
  adapter; that isn't set up automatically. Broadcasts still reach the uplink, so a device mapping the network
  or spoofing addresses shows even there (the local-network checks).
