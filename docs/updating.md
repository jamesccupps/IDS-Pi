# Updating, backups and uninstalling

## Updating IDS-Pi

```sh
sudo ids-pi update            # install the latest release
sudo ids-pi update --check    # only say whether there is one
```

It downloads the latest release from GitHub to `/opt/ids-pi/src` (the previous one is kept as `src.old`), then
re-runs the installer with your settings. Your settings, the learned model, findings and captures stay. Every
installer step is safe to repeat. If you installed from a git clone, it runs `git pull` instead.

The console shows a note when a newer release is out (once a day it asks GitHub for the newest release number;
`UPDATE_CHECK=no` turns that off). Updating is always your choice.

## Updating the system and the engines

- **Debian, Raspberry Pi OS and Suricata** update themselves (unattended upgrades), with a reboot at 04:30 when
  one is needed.
- **Suricata's rules** update every night at about 04:20, and the **threat lists** every 6 hours.
- **Zeek** is updated by hand, because a new Zeek can break its add-on packages:
  `sudo apt update && sudo apt install zeek-lts && sudo systemctl restart zeek`, then `sudo ids-pi doctor`.

## Backups

Every night at 03:15, the settings, the code and the analysis database (what the learning model knows) are saved
to `<BACKUP_DIR>/ids-backup` (default `/mnt/sdbackup`). That has to be a mounted second drive: the SD card when the
Pi boots from NVMe, or a USB stick. 14 nights are kept. The captures and the Claude key aren't included (paste the
key again after a rebuild).

**Restoring** after a dead SSD:

1. Install from scratch: [Getting started](getting-started.md).
2. `sudo tar -xzf <BACKUP_DIR>/ids-backup/ids-pi-<date>.tar.gz -C /` restores the configs.
3. `sudo cp analyze-state.db /var/lib/ids-analyze/state.db` (from inside the backup) brings back what the model
   learned.
4. `sudo reboot`, then `sudo ids-pi doctor`.

## Changing settings

`sudo ids-pi setup` again: it starts from your current answers. See [Every setting](configuration.md).

## Uninstalling

```sh
sudo ids-pi uninstall           # programs and services go; your data and settings stay
sudo ids-pi uninstall --purge   # also deletes captures, evidence, findings and settings
```

It stops and removes IDS-Pi's services, timers and programs. It leaves these for you to decide:

- the Suricata and Zeek packages: `sudo apt purge suricata suricata-update 'zeek-lts*'`, then
  `sudo rm -rf /opt/zeek`;
- the capture port, which has no address: `sudo nmcli con mod <its connection> ipv4.method auto ipv6.method auto`
  (`nmcli con show` lists the connections);
- the host name: `sudo hostnamectl set-hostname <name>`.
