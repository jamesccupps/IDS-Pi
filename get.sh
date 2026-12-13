#!/bin/bash
# IDS-Pi: download the latest release and start the guided setup.
#
#   curl -fsSL https://raw.githubusercontent.com/jamesccupps/IDS-Pi/main/get.sh | sudo bash
#
# It puts the files in /opt/ids-pi/src and runs `ids-pi setup`, which asks a few questions before it changes
# anything. Read it first if you like: it only downloads and unpacks. IDS_PI_REF=<tag or branch> picks another one.
set -euo pipefail
REPO=jamesccupps/IDS-Pi
DEST=/opt/ids-pi
[ "$(id -u)" = 0 ] || { echo "Run it with sudo:  curl -fsSL https://raw.githubusercontent.com/$REPO/main/get.sh | sudo bash"; exit 1; }
command -v python3 >/dev/null || { echo "python3 is missing: this needs Raspberry Pi OS (64-bit)"; exit 1; }

ref=${IDS_PI_REF:-}
if [ -z "$ref" ]; then
  ref=$(curl -fsSL -H "Accept: application/vnd.github+json" "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["tag_name"])' 2>/dev/null) || ref=""
fi
if [ -n "$ref" ]; then url="https://codeload.github.com/$REPO/tar.gz/$ref"; else url="https://codeload.github.com/$REPO/tar.gz/refs/heads/main"; ref=main; fi
echo "Downloading IDS-Pi ($ref) ..."
mkdir -p "$DEST"
tmp=$(mktemp -d "$DEST/download.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$url" -o "$tmp/ids-pi.tar.gz"
mkdir "$tmp/src"
tar -xzf "$tmp/ids-pi.tar.gz" -C "$tmp/src" --strip-components=1
[ -f "$tmp/src/install-sensor.sh" ] || { echo "The download doesn't look like IDS-Pi. Nothing changed."; exit 1; }
rm -rf "$DEST/src.old"
[ -d "$DEST/src" ] && mv "$DEST/src" "$DEST/src.old"
mv "$tmp/src" "$DEST/src"
rm -rf "$tmp"; trap - EXIT  # exec below replaces this shell, so the EXIT trap would never run
echo "Files in $DEST/src. Starting the setup ..."
echo
# The setup asks questions: give it the terminal even when this script came through a pipe.
# (-r isn't enough: without a terminal /dev/tty exists but can't be opened, so try opening it.)
if (exec </dev/tty) 2>/dev/null; then exec python3 "$DEST/src/bin/ids-pi" setup "$@" </dev/tty; fi
exec python3 "$DEST/src/bin/ids-pi" setup "$@"
