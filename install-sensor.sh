#!/bin/bash
# IDS-Pi: build a complete sensor on Raspberry Pi OS Lite (64-bit; Debian 12 "bookworm" or 13 "trixie").
#
# The easy way is `sudo ids-pi setup` (or the one-line get.sh), which asks the questions, writes the settings and
# runs this. By hand:
#   cp site.env.example site.env && nano site.env && sudo bash install-sensor.sh
#   sudo bash install-sensor.sh --env /etc/ids/site.env      # settings from somewhere else
#
#   NOT YET RUN END TO END ON A FRESH PI. It was assembled from the steps that built the original sensor. Try it on
#   a spare SD card first and expect to fix small things. Reports welcome.
#
# Every step is safe to re-run (to change settings: run `sudo ids-pi setup` again). Takes 20-30 minutes (updates,
# packages, the first rule download). Needs internet access through the management interface.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
ENV_FILE=""
UPDATE=no
while [ $# -gt 0 ]; do
  case "$1" in
    --env) ENV_FILE=$2; shift 2 ;;
    --update) UPDATE=yes; shift ;;   # from `ids-pi update`: skip the full system upgrade
    *) echo "unknown option $1 (use --env FILE, --update)"; exit 1 ;;
  esac
done
if [ -z "$ENV_FILE" ]; then
  if [ -f site.env ]; then ENV_FILE=site.env; elif [ -f /etc/ids/site.env ]; then ENV_FILE=/etc/ids/site.env; fi
fi
[ -n "$ENV_FILE" ] && [ -f "$ENV_FILE" ] || { echo "No settings yet: run sudo ids-pi setup (python3 bin/ids-pi setup here), or copy site.env.example to site.env and edit it"; exit 1; }
CODENAME=$(. /etc/os-release; echo "${VERSION_CODENAME:-}")
case "$CODENAME" in
  bookworm) ZEEK_REPO=Debian_12 ;;
  trixie) ZEEK_REPO=Debian_13 ;;
  *) echo "This needs Raspberry Pi OS (64-bit) based on Debian 12 (bookworm) or 13 (trixie); this is '${CODENAME:-unknown}'."; exit 1 ;;
esac
[ "$(dpkg --print-architecture)" = arm64 ] || echo "Warning: not a 64-bit Arm system; only Raspberry Pi OS (64-bit) is tested."
export DEBIAN_FRONTEND=noninteractive
APT=(-y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o Acquire::Retries=5)  # retries: slow Wi-Fi drops downloads
step() { echo; echo "== $*"; }
LIB=/usr/local/lib/ids-pi

step "0/9 settings: $ENV_FILE -> /etc/ids/site.json"
install -d -m 755 /etc/ids $LIB
install -m 644 lib/ids_site.py lib/ids_setup.py $LIB/
python3 $LIB/ids_site.py from-env "$ENV_FILE" > /etc/ids/site.json.new || { rm -f /etc/ids/site.json.new; exit 1; }
[ "$(realpath "$ENV_FILE")" = /etc/ids/site.env ] || install -m 644 "$ENV_FILE" /etc/ids/site.env  # kept for updates
pwd > /etc/ids/source                                                                               # where these files are
mv /etc/ids/site.json.new /etc/ids/site.json
chmod 644 /etc/ids/site.json
S() { python3 $LIB/ids_site.py get "$1"; }
on() { [ "$(S "$1.enabled")" = true ]; }
SENSOR_NAME=$(S sensor_name)
CAPTURE_IFACE=$(S capture_iface)
ZEEK_WORKERS=$(S zeek_workers)
NETS_JSON=$(python3 -c 'import json; print(json.dumps(json.load(open("/etc/ids/site.json"))["networks"]))')
echo "sensor $SENSOR_NAME, capture port $CAPTURE_IFACE, networks $NETS_JSON"

step "1/9 system: name, headless, updates, repositories"
hostnamectl set-hostname "$SENSOR_NAME"
sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t$SENSOR_NAME/" /etc/hosts
SURICATA_FROM=()
if [ "$CODENAME" = bookworm ]; then  # Debian 12's own Suricata is 6.x: take 7.x from backports (13 has 7.x)
  grep -qs bookworm-backports /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources || \
    echo "deb http://deb.debian.org/debian bookworm-backports main contrib non-free non-free-firmware" > /etc/apt/sources.list.d/backports.list
  SURICATA_FROM=(-t bookworm-backports)
fi
curl -fsSL "https://download.opensuse.org/repositories/security:zeek/$ZEEK_REPO/Release.key" | gpg --dearmor --yes -o /etc/apt/trusted.gpg.d/security_zeek.gpg
echo "deb http://download.opensuse.org/repositories/security:/zeek/$ZEEK_REPO/ /" > /etc/apt/sources.list.d/zeek.list
apt-get update -q -o Acquire::Retries=5
[ "$UPDATE" = yes ] || apt-get "${APT[@]}" full-upgrade
apt-get "${APT[@]}" "${SURICATA_FROM[@]}" install suricata suricata-update
apt-get "${APT[@]}" --no-install-recommends install zeek-lts
apt-get "${APT[@]}" install ethtool tcpdump jq sqlite3 acl git openssl python3-maxminddb python3-sklearn python3-numpy \
  unattended-upgrades apt-listchanges python3-websockets python3-venv  # websockets: zeekctl netstats/print in Zeek 9
systemctl set-default multi-user.target
# A sensor needs no printing or modem services.
systemctl disable --now cups.service cups-browsed.service ModemManager.service 2>/dev/null || true

step "2/9 capture port: receive only"
for i in $CAPTURE_IFACE; do
  c=$(nmcli -t -f NAME,DEVICE con show | awk -F: -v d="$i" '$2==d{print $1; exit}')
  [ -n "$c" ] && nmcli con mod "$c" ipv4.dns "" ipv4.method disabled ipv4.addresses "" ipv4.gateway "" ipv6.method disabled || true
done
sed "s/eth0/$CAPTURE_IFACE/g" systemd/capture-nic.service > /etc/systemd/system/capture-nic.service
# mDNS (avahi) must not answer on the capture port
if [ -f /etc/avahi/avahi-daemon.conf ]; then
  sed -i "s/^#\?deny-interfaces=.*/deny-interfaces=$CAPTURE_IFACE/" /etc/avahi/avahi-daemon.conf
fi

step "3/9 Suricata"
Y=/etc/suricata/suricata.yaml
[ -f $Y.orig ] || cp -a $Y $Y.orig
sed -i '0,/^      community-id: false/s//      community-id: true/' $Y
grep -q '^    threads: 3' $Y || sed -i "/^af-packet:/,/^[a-z]/ s/^  - interface: eth0$/  - interface: $CAPTURE_IFACE\n    threads: 3/" $Y
sed -i '/^stats:/,/^[a-z]/ s/^  interval: 8$/  interval: 60/' $Y
sed -i '/^  - pcap-log:/,/^  - alert-debug:/ { s/^      enabled: no/      enabled: yes/; s/^      #dir: \/nsm_data\//      dir: \/var\/log\/suricata\/pcap\// }' $Y
mkdir -p /var/log/suricata/pcap
nets=$(python3 -c 'import json; print(",".join(json.load(open("/etc/ids/site.json"))["networks"].values()))')
sed -i "s|^    HOME_NET: \".*\"|    HOME_NET: \"[$nets]\"|" $Y
install -m 644 suricata/ids-pi-pass.rules /etc/suricata/rules/ids-pi-pass.rules
install -m 644 suricata/disable.conf /etc/suricata/disable.conf
install -m 644 suricata/modify.conf /etc/suricata/modify.conf
install -m 755 bin/tune-suricata.py /usr/local/sbin/tune-suricata.py
# Kernel bypass (ebpf/README.md): the kernel drops the rest of a flow Suricata is done with, instead of copying every
# packet into Suricata's ring. Built here because Debian's packaged filter can't load with libbpf 1.x. Optional:
# if it can't be built, Suricata still skips those flows, after reading them.
if [ "$(S kernel_bypass)" = true ]; then
  bash ebpf/build.sh --install || {
    [ $? = 2 ] || echo "Kernel bypass left off: the filter didn't build (above). Suricata still skips those flows."
    rm -f /usr/local/lib/suricata/ebpf/bypass_filter.bpf /usr/local/lib/suricata/ebpf/bypass_filter.stamp; }
else
  rm -f /usr/local/lib/suricata/ebpf/bypass_filter.bpf /usr/local/lib/suricata/ebpf/bypass_filter.stamp
fi
STARTS_MAX_GB=$(S pcap.starts_gb) /usr/local/sbin/tune-suricata.py
suricata-update update-sources -q || true  # the current list of rule sources (otherwise the bundled, older one)
for s in abuse.ch/feodotracker abuse.ch/sslbl-blacklist stamus/lateral; do suricata-update enable-source "$s" -q || true; done
suricata-update -q
suricata -T -c $Y >/dev/null

step "4/9 Zeek"
Z=/opt/zeek
export PATH=$Z/bin:$PATH
if [ "$ZEEK_WORKERS" -gt 1 ]; then  # a small cluster (logger, manager, proxy, N workers): see zeek/node.cfg
  sed -e "s/^interface=.*/interface=$CAPTURE_IFACE/" -e "s/^lb_procs=.*/lb_procs=$ZEEK_WORKERS/" zeek/node.cfg > $Z/etc/node.cfg
else
  sed -i "s/^interface=.*/interface=af_packet::$CAPTURE_IFACE/" $Z/etc/node.cfg  # the package's standalone layout
fi
python3 -c 'import json
for name, cidr in json.load(open("/etc/ids/site.json"))["networks"].items():
    print(f"{cidr:<20} {name}")' > $Z/etc/networks.cfg
sed -i -e 's/^MailTo = .*/MailTo =/' -e 's/^MailConnectionSummary = .*/MailConnectionSummary = 0/' \
       -e 's/^MailHostUpDown = .*/MailHostUpDown = 0/' -e 's/^LogExpireInterval = .*/LogExpireInterval = 120 day/' \
       -e 's/^StatsLogExpireInterval = .*/StatsLogExpireInterval = 30/' -e 's/^CrashExpireInterval = .*/CrashExpireInterval = 30/' \
       $Z/etc/zeekctl.cfg
grep -q '^SendMail' $Z/etc/zeekctl.cfg || echo 'SendMail =' >> $Z/etc/zeekctl.cfg
zkg autoconfig --force >/dev/null; zkg refresh >/dev/null
zkg install --force --skiptests foxio/ja4-zeek-scripts ncsa/bro-simple-scan corelight/zeek-long-connections >/dev/null
[ "$(S ics)" = true ] && zkg install --force --skiptests cisagov/icsnpp-bacnet || true
install -m 644 zeek/domain-intel.zeek $Z/share/zeek/site/domain-intel.zeek
install -m 644 zeek/lan-watch.zeek $Z/share/zeek/site/lan-watch.zeek
mkdir -p $Z/share/zeek/site/intel
L=$Z/share/zeek/site/local.zeek
grep -q 'ids-pi additions' $L || cat >> $L <<'EOF'

# --- ids-pi additions ---
@load policy/tuning/json-logs
@load policy/protocols/conn/community-id-logging
@load policy/protocols/conn/mac-logging
@load policy/protocols/conn/vlan-logging
@load policy/frameworks/conn_key/vlan_fivetuple
@load frameworks/intel/seen
@load frameworks/intel/do_notice
redef Intel::read_files += { "/opt/zeek/share/zeek/site/intel/feeds.intel" };
@load packages
@load ./domain-intel
redef LongConnection::default_durations = LongConnection::Durations(10min, 30min, 1hr);
redef LongConnection::repeat_last_duration = T;
redef LongConnection::do_notice = F;
EOF
# The local network's ARP, DHCP and IPv6 router traffic (lan.log) for the LAN checks. Its own line, so an
# update adds it to a local.zeek written before it existed.
grep -q 'lan-watch' $L || printf '@load ./lan-watch\n' >> $L
install -m 644 systemd/zeek.service /etc/systemd/system/zeek.service
echo '*/5 * * * * root /opt/zeek/bin/zeekctl cron >/dev/null 2>&1' > /etc/cron.d/zeek

step "5/9 programs"
install -m 755 bin/ids-analyze.py bin/ids-notify.py bin/ids-evidence.py bin/ids-decoy.py bin/ids-watchdog.py \
  bin/ids-unifi-sync.py bin/ids-respond.py bin/ids-intel-update.py bin/ids-ha-push.py bin/ids-backup.sh bin/pcap-prune.sh \
  bin/ids-notify-setup bin/ids-pi /usr/local/sbin/
# The console's loopback port lets the sensor's own tools in with this token (root and the console can read it).
groupadd -f ids
[ -s /etc/ids/local-api-token ] || (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/ids/local-api-token)
chown root:ids /etc/ids/local-api-token && chmod 640 /etc/ids/local-api-token

step "6/9 users, folders, console"
id idsweb >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /var/lib/ids-console -G ids idsweb
id idsdecoy >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d /var/lib/ids-decoy idsdecoy
install -d -o idsweb -g idsweb -m 750 /var/lib/ids-console
# blocking through UniFi: the console files requests here; ids-respond (root) carries them out
install -d -o idsweb -g idsweb -m 750 /var/lib/ids-console/respond /var/lib/ids-console/respond/requests
install -d -m 755 "$(S paths.respond)"
install -d -o idsdecoy -g idsdecoy -m 750 /var/lib/ids-decoy
install -d -m 755 /var/lib/ids-analyze /var/lib/ids-intel /var/lib/ids-unifi /var/lib/ids-evidence /var/lib/GeoIP /srv/pcap
install -d -g ids -m 2750 /srv/evidence
for d in /opt/zeek/logs /opt/zeek/spool /var/log/suricata /var/lib/ids-analyze /srv/pcap /var/lib/suricata/rules /var/lib/ids-unifi /var/lib/ids-decoy /var/lib/ids-evidence; do
  setfacl -R -m g:ids:rX "$d"; find "$d" -type d -exec setfacl -d -m g:ids:rX {} +
done
setfacl -m g:ids:rx /opt/zeek /opt/zeek/logs
setfacl -R -m u:idsdecoy:rwX /var/lib/ids-analyze && setfacl -d -m u:idsdecoy:rwX /var/lib/ids-analyze
install -d -m 755 /opt/ids-console/static
install -m 755 console/app.py /opt/ids-console/app.py
install -m 644 console/investigate.py console/owners.py console/demo.py /opt/ids-console/
install -m 644 console/static/* /opt/ids-console/static/
[ -x /opt/ids-console/venv/bin/python ] || python3 -m venv --system-site-packages /opt/ids-console/venv
if on claude; then /opt/ids-console/venv/bin/pip install -q --disable-pip-version-check "anthropic>=1.14,<2"; fi
install -m 755 console/ids-console /usr/local/bin/ids-console
ln -sf /usr/local/sbin/ids-pi /usr/local/bin/ids-pi  # `ids-pi status` without sudo

step "7/9 services and timers"
install -m 644 console/ids-console.service /etc/systemd/system/
for u in pcap-ring.service pcap-prune.service pcap-prune.timer ids-intel-update.service ids-intel-update.timer \
  ids-analyze.service ids-analyze.timer ids-services.service ids-services.timer ids-report.service ids-report.timer \
  ids-watchdog.service ids-watchdog.timer \
  ids-evidence.service ids-evidence.timer ids-notify.service ids-notify.timer ids-decoy.service \
  ids-unifi-sync.service ids-unifi-sync.timer ids-wifi.service ids-wifi.timer ids-ha-push.service ids-ha-push.timer ids-backup.service ids-backup.timer \
  ids-respond.path ids-respond.service ids-respond.timer; do
  install -m 644 "systemd/$u" /etc/systemd/system/
done
sed -i -e "s/eth0/$CAPTURE_IFACE/g" -e "s|/srv/pcap|$(S paths.pcap_ring)|g" /etc/systemd/system/pcap-ring.service
rm -f /etc/systemd/system/pcap-prune.service.d/budget.conf  # older installs: the budget is in site.json now
cat > /etc/logrotate.d/suricata <<'EOF'
/var/log/suricata/*.log
/var/log/suricata/*.json
{
	daily
	rotate 30
	maxsize 2G
	missingok
	compress
	delaycompress
	copytruncate
	sharedscripts
	postrotate
		/bin/kill -HUP $(cat /run/suricata.pid 2>/dev/null) 2>/dev/null || true
	endscript
}
EOF
cat > /etc/systemd/system/suricata-update.service <<'EOF'
[Unit]
Description=Refresh Suricata rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart=/usr/bin/suricata-update -q
ExecStartPost=-/bin/systemctl reload-or-restart suricata.service
EOF
printf "[Unit]\nDescription=Refresh Suricata rules daily\n\n[Timer]\nOnCalendar=*-*-* 04:20\nRandomizedDelaySec=20m\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n" > /etc/systemd/system/suricata-update.timer
install -m 644 etc/50unattended-upgrades-ids /etc/apt/apt.conf.d/50unattended-upgrades-ids
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::AutocleanInterval "7";\n' > /etc/apt/apt.conf.d/20auto-upgrades
systemctl daemon-reload
SERVICES="capture-nic.service suricata.service zeek.service pcap-ring.service ids-console.service"
TIMERS="suricata-update.timer pcap-prune.timer ids-intel-update.timer ids-analyze.timer ids-services.timer ids-report.timer ids-watchdog.timer ids-evidence.timer ids-backup.timer"
OFF=""
if on decoy; then SERVICES="$SERVICES ids-decoy.service"; else OFF="$OFF ids-decoy.service"; fi
if on notify; then TIMERS="$TIMERS ids-notify.timer"; else OFF="$OFF ids-notify.timer"; fi
# with UniFi: names and blocks every 15 minutes, and the Wi-Fi record (a sample of every wireless client) every 5
if on unifi; then TIMERS="$TIMERS ids-unifi-sync.timer ids-wifi.timer"; else OFF="$OFF ids-unifi-sync.timer ids-wifi.timer"; fi
if on home_assistant; then TIMERS="$TIMERS ids-ha-push.timer"; else OFF="$OFF ids-ha-push.timer"; fi
# blocking: the path unit starts ids-respond when the console files a request; the timer ends blocks on time
if on unifi && on respond; then TIMERS="$TIMERS ids-respond.path ids-respond.timer"; else OFF="$OFF ids-respond.path"; fi
# shellcheck disable=SC2086
systemctl enable $SERVICES $TIMERS
# shellcheck disable=SC2086
[ -z "$OFF" ] || systemctl disable --now $OFF 2>/dev/null || true

step "8/9 first intel + start"
/usr/local/sbin/ids-intel-update.py || true
systemctl start capture-nic.service
zeekctl check && systemctl restart zeek.service
# shellcheck disable=SC2046  # an empty answer must add no argument
systemctl restart suricata.service pcap-ring.service ids-console.service $(on decoy && echo ids-decoy.service)
# shellcheck disable=SC2086
systemctl start $TIMERS

step "9/9 left for you"
echo "IDS-Pi $(python3 $LIB/ids_site.py get sensor_name) is installed. Check it any time with: sudo ids-pi doctor"
echo "- Console password:  sudo ids-pi passwd   then open https://$(S 'sensor_ips' | cut -d' ' -f1):$(S console.lan_port)"
echo "- The switch:        mirror your router's uplink port to the port this sensor's $CAPTURE_IFACE is plugged into"
echo "- Backups:           mount a second drive (e.g. the SD card when booting from NVMe) at $(S backup.dir)"
on notify && echo "- Phone alerts:      install the ntfy app, then: sudo ids-pi alerts"
on tailscale && echo "- Tailscale:         sudo tailscale up --hostname=$SENSOR_NAME && sudo tailscale serve --bg --https=443 http://127.0.0.1:$(S console.local_port)"
on unifi && echo "- UniFi:             a View Only admin's API key in /etc/ids/unifi.env (UNIFI_URL=https://<gateway>, UNIFI_API_KEY=...; chmod 600)"
on home_assistant && echo "- Home Assistant:    the webhook id in /etc/ids/ha-webhook (docs/home-assistant.md)"
on claude && echo "- Explain:           paste a Claude API key on the console's Settings page"
echo "- Optional:          a free abuse.ch Auth-Key in /etc/ids/abusech-auth-key turns on the URLhaus and ThreatFox feeds"
exit 0
