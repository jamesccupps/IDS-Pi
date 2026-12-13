#!/bin/bash
# Keep the full packet capture (/srv/pcap) under its budget: delete the oldest capture files while the folder is
# over MAX_GB or the disk has less than MIN_FREE_GB free. The file being written is never touched.
# The budget comes from site.json (site.env PCAP_MAX_GB / PCAP_MIN_FREE_GB); MAX_GB / MIN_FREE_GB in the
# environment override it.
site() { python3 /usr/local/lib/ids-pi/ids_site.py get "$1" 2>/dev/null; }
MAX_GB=${MAX_GB:-$(site pcap.max_gb)}
MIN_FREE_GB=${MIN_FREE_GB:-$(site pcap.min_free_gb)}
MAX_GB=${MAX_GB%.*}; MIN_FREE_GB=${MIN_FREE_GB%.*}  # whole GB for the shell's arithmetic
MAX_GB=${MAX_GB:-100}
MIN_FREE_GB=${MIN_FREE_GB:-25}
DIR=${PCAP_DIR:-/srv/pcap}
cd "$DIR" || exit 0
newest=$(ls -1t mirror-*.pcap 2>/dev/null | head -1)
deleted=0
while :; do
  used_kb=$(du -sk "$DIR" | cut -f1)
  free_kb=$(df -Pk "$DIR" | awk 'NR==2{print $4}')
  if [ "$used_kb" -le $((MAX_GB*1024*1024)) ] && [ "$free_kb" -ge $((MIN_FREE_GB*1024*1024)) ]; then break; fi
  oldest=$(ls -1tr mirror-*.pcap 2>/dev/null | head -1)
  [ -z "$oldest" ] || [ "$oldest" = "$newest" ] && break
  rm -f -- "$oldest"; deleted=$((deleted+1))
done
[ "$deleted" -gt 0 ] && logger -t pcap-prune "deleted $deleted oldest capture files ($(du -sh "$DIR" | cut -f1) kept, $(df -Ph "$DIR" | awk 'NR==2{print $4}') free)"
exit 0
