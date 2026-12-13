#!/bin/bash
# ids-pi nightly backup to a second drive (e.g. the SD card when the Pi boots from NVMe): settings, code and the
# learned model, not the captures. Keeps site.json backup.keep nights (14) in <backup.dir>/ids-backup.
# The drive must be mounted at backup.dir (site.env BACKUP_DIR, default /mnt/sdbackup), e.g. through /etc/fstab.
# Restore: the README's "Recovery" section.
set -euo pipefail
site() { python3 /usr/local/lib/ids-pi/ids_site.py get "$1"; }
MNT=$(site backup.dir)
KEEP=$(site backup.keep)
NAME=$(site sensor_name)
DEST=$MNT/ids-backup
mountpoint -q "$MNT" || mount "$MNT" 2>/dev/null || { logger -t ids-backup "$MNT is not mounted: no backup"; exit 1; }
mkdir -p "$DEST"
stamp=$(date +%F)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Databases through SQLite's own backup (a consistent copy while they're in use); the console's big connection
# tables are rebuilt from Zeek's logs, so only its own settings are kept (acknowledgements, mutes, sessions, password).
sqlite3 /var/lib/ids-analyze/state.db ".backup '$work/analyze-state.db'"
sqlite3 /var/lib/ids-console/console.db ".dump acks" ".dump muted" ".dump meta" > "$work/console-settings.sql"
cp -a /var/lib/ids-console/console.json /var/lib/ids-console/tls.crt /var/lib/ids-console/tls.key "$work/" 2>/dev/null || true
tar -czf "$DEST/$NAME-$stamp.tar.gz.part" \
  -C / etc/suricata etc/ids opt/zeek/etc opt/zeek/share/zeek/site/local.zeek opt/zeek/share/zeek/site/domain-intel.zeek \
  opt/ids-console usr/local/sbin usr/local/lib/ids-pi etc/systemd/system/ids-* etc/systemd/system/pcap-* etc/systemd/system/capture-nic.service \
  etc/systemd/system/zeek.service etc/systemd/system/suricata-update.service etc/systemd/system/suricata-update.timer \
  etc/systemd/system/pcap-prune.service.d etc/cron.d/zeek etc/logrotate.d/suricata etc/avahi/avahi-daemon.conf \
  etc/apt/apt.conf.d/50unattended-upgrades-ids \
  -C "$work" . 2>/dev/null || true
mv "$DEST/$NAME-$stamp.tar.gz.part" "$DEST/$NAME-$stamp.tar.gz"
ls -1t "$DEST"/"$NAME"-*.tar.gz | tail -n +$((KEEP + 1)) | xargs -r rm -f
size=$(du -h "$DEST/$NAME-$stamp.tar.gz" | cut -f1)
logger -t ids-backup "backup $stamp done ($size, $(ls -1 "$DEST"/"$NAME"-*.tar.gz | wc -l) kept)"
echo "{\"last\": $(date +%s), \"file\": \"$NAME-$stamp.tar.gz\", \"size\": \"$size\"}" > /var/lib/ids-analyze/backup.json
