# Kernel bypass for Suricata (eBPF)

Suricata stops inspecting most connections early. After the first 1 MB of a connection (`stream.bypass`), and once a
TLS handshake is done (`encryption-handling: bypass`), there's nothing more it can usefully look at. On a home network
that is about nine packets in ten. Without kernel bypass, Suricata still has to pull every one of those packets out of
the capture ring, look up its flow, and only then skip it. During a big download at full speed (a game update, a
backup) that work can fill the ring, and the packets that don't fit are dropped before anything sees them.

Kernel bypass hands the decision to a small filter in the kernel. When Suricata bypasses a connection, it adds it to
the filter's table, and the kernel drops the rest of that connection's packets before they reach Suricata at all.
Measured on a Raspberry Pi 5 with four downloads at 800–850 Mb/s for 50 seconds (about 4 million packets):

| | Packets Suricata read in that minute | Dropped |
|---|---|---|
| Without kernel bypass | 2.83 million (almost all skipped after reading) | 0 |
| With kernel bypass | about 6,000 (4.06 million dropped in the kernel instead) | 0 |

Zeek and the packet store (tcpdump) still see every packet: the filter sits on Suricata's own capture sockets only.

## Why it's built here

Suricata ships this filter, and Debian packages it as `/usr/lib/suricata/ebpf/bypass_filter.bpf`. But that file
declares its tables the old way (a `maps` section), and libbpf 1.0 and later refuse it ("legacy map definitions in
'maps' section are not supported by libbpf v1.0+"). Debian 12 has libbpf 1.1 and Debian 13 has 1.5, so the packaged
filter can't load on either. `bypass_filter.c` is Suricata 7.0.10's file with only the two table declarations
rewritten the current way (BTF, `SEC(".maps")`). The flow keys, table sizes and filter code are unchanged.

## What the installer does

With `KERNEL_BYPASS=yes` (the default), the installer runs `build.sh --install`, which:

1. checks that Suricata is 7.0.x and built with eBPF support, and that libbpf 1.x is installed;
2. installs clang if it isn't there (only for the build);
3. compiles `bypass_filter.c`;
4. runs `check-bpf.py`, which opens the result with the system's libbpf the same way Suricata does and loads it into
   the kernel so the kernel's verifier checks it (it attaches to nothing and is unloaded straight away);
5. installs it as `/usr/local/lib/suricata/ebpf/bypass_filter.bpf`;
6. removes clang again, with exactly the packages that came with it.

`tune-suricata.py` turns kernel bypass on (`bypass: yes` and `ebpf-filter-file` on the capture port) only if that file
exists, and turns it off again if it doesn't. If anything fails, the install carries on without kernel bypass: Suricata
still skips those connections, just after reading them. Updates rebuild the filter only when this folder or the
Suricata version changed.

## Checking it

After Suricata starts, `/var/log/suricata/suricata.log` shows `Successfully loaded eBPF file` and, once per capture
thread, `Activated eBPF filter on socket`. `sudo ids-pi doctor` reports it too. If the kernel refuses the filter,
Suricata only logs a warning and runs without it.

One side effect: Suricata's drop rate (on the console's Status page and in the watchdog) now counts only the packets
Suricata actually reads. Packets the filter drops on purpose never reach Suricata's socket, so they don't count as
dropped.

To build and check by hand: `sudo ./build.sh` (add `--install` to install it), then `sudo systemctl restart suricata`.
If a newer Suricata (8.x) is installed, `build.sh` leaves kernel bypass off: compare its `src/util-ebpf.h` with the
key structs in `bypass_filter.c` before using this file with it.

## License

`bypass_filter.c` and `bpf_helpers.h` come from [Suricata](https://github.com/OISF/suricata) (Copyright (C) 2018 Open
Information Security Foundation) and are under the **GNU General Public License, version 2**, as their headers say.
They are compiled into a separate program that runs in the kernel and is not part of IDS-Pi's MIT-licensed code.
`build.sh` and `check-bpf.py` are IDS-Pi's own, under the MIT license like the rest of the repository.
