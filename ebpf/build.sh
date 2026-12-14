#!/bin/bash
# Kernel bypass for Suricata: builds bypass_filter.bpf (Suricata's AF_PACKET bypass filter with BTF maps, which
# libbpf 1.x accepts), checks that this kernel's verifier accepts it, and with --install puts it where
# tune-suricata.py looks for it. Run as root:
#
#   sudo ./build.sh            build and check only
#   sudo ./build.sh --install  also install to /usr/local/lib/suricata/ebpf/
#
# clang is needed only for the build. If it isn't installed, it is installed for the build and then removed again,
# together with exactly the packages that came with it. Exit codes: 0 = done, 2 = not possible here (kernel bypass
# stays off, Suricata keeps skipping those flows after reading them), anything else = the build or check failed.
set -euo pipefail
cd "$(dirname "$0")"
DEST=/usr/local/lib/suricata/ebpf
OUT=bypass_filter.bpf
[ "$(id -u)" = 0 ] || { echo "Run it as root (sudo)."; exit 1; }

ver=$(suricata -V 2>/dev/null | grep -o '[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*' | head -1 || true)
case "$ver" in
  7.0.*) ;;
  *) echo "kernel bypass: Suricata ${ver:-not found}, but this filter's flow keys match Suricata 7.0.x only: left off."
     exit 2 ;;
esac
if ! grep -qiE '^ *eBPF support: *yes' < <(suricata --build-info 2>/dev/null); then
  echo "kernel bypass: this Suricata was built without eBPF support: left off."
  exit 2
fi
if ! grep -q 'libbpf\.so\.1 ' < <(ldconfig -p); then
  echo "kernel bypass: libbpf 1.x isn't installed: left off."
  exit 2
fi

# Rebuild only when the source or Suricata changed; an installed filter is still checked against this kernel.
stamp="$(cat bypass_filter.c bpf_helpers.h | sha256sum | cut -c1-16) suricata-$ver"
if [ "${1:-}" = --install ] && [ -f "$DEST/$OUT" ] && [ "$(cat "$DEST/bypass_filter.stamp" 2>/dev/null)" = "$stamp" ] \
   && python3 check-bpf.py "$DEST/$OUT" >/dev/null 2>&1; then
  echo "kernel bypass: $DEST/$OUT is up to date and the kernel accepts it"
  exit 0
fi

tmp=$(mktemp -d)
added=()
cleanup() {
  rm -rf "$tmp"
  if [ ${#added[@]} -gt 0 ]; then
    echo "removing the build tools again: ${added[*]}"
    apt-get purge -y -q "${added[@]}" >/dev/null || echo "couldn't remove them: apt-get purge ${added[*]}"
  fi
}
trap cleanup EXIT

CLANG=$(command -v clang || ls /usr/bin/clang-[0-9]* 2>/dev/null | sort -V | tail -1 || true)
need=()
[ -n "$CLANG" ] || need+=(clang)
[ -f "/usr/include/$(uname -m)-linux-gnu/asm/types.h" ] || [ -f /usr/include/asm/types.h ] || need+=(linux-libc-dev)
if [ ${#need[@]} -gt 0 ]; then
  echo "installing for the build: ${need[*]}"
  before=$(dpkg-query -W -f='${Package}\n' | sort)
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends -o Acquire::Retries=5 "${need[@]}" >/dev/null
  mapfile -t added < <(comm -13 <(echo "$before") <(dpkg-query -W -f='${Package}\n' | sort))
  # linux-libc-dev stays: libc6-dev needs it, and it's tiny. Only the compiler and what it pulled in go again.
  for i in "${!added[@]}"; do [ "${added[$i]}" = linux-libc-dev ] && unset 'added[i]'; done
  added=("${added[@]}")
  CLANG=$(command -v clang || ls /usr/bin/clang-[0-9]* 2>/dev/null | sort -V | tail -1)
fi

"$CLANG" -Wall -O2 -g -target bpf -D__KERNEL__ -D__ASM_SYSREG_H \
  -I"/usr/include/$(uname -m)-linux-gnu/" -c bypass_filter.c -o "$tmp/$OUT"
echo "built $OUT ($(stat -c %s "$tmp/$OUT") bytes) with $("$CLANG" --version | head -1)"
python3 check-bpf.py "$tmp/$OUT"
if [ "${1:-}" = --install ]; then
  install -D -m 0644 -o root -g root "$tmp/$OUT" "$DEST/$OUT"
  echo "$stamp" > "$DEST/bypass_filter.stamp"
  echo "installed $DEST/$OUT"
fi
