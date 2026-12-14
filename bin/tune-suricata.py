#!/usr/bin/env python3
"""ids-pi: trim Suricata's EVE log to what only Suricata provides, and tune capture + matcher memory.

- EVE keeps alert (+ printable payload and HTTP body, for "why did this fire?"), anomaly and stats. Every other
  event type (flow, dns, tls, http, fileinfo, quic, ...) duplicates Zeek's logs: commented out, not deleted.
- af-packet: tpacket-v3 (block-based ring, made for IDS capture).
- mpm-algo: ac-ks (Aho-Corasick, Ken Steele variant: much less memory than plain ac on ARM, no Hyperscan here).
Idempotent; keeps suricata.yaml.before-tune. Usage: sudo tune-suricata.py [path]
"""
import os, re, shutil, sys

PATH = sys.argv[1] if len(sys.argv) > 1 else "/etc/suricata/suricata.yaml"
# The connection-start store: 500 MB files, as many as STARTS_MAX_GB allows (site.env; the installer passes it).
STARTS_FILES = max(4, int(float(os.environ.get("STARTS_MAX_GB", "80")) * 2))
KEEP = {"alert", "anomaly", "stats"}
ALERT_OPTS = ("payload-printable", "payload-buffer-size", "http-body-printable")

lines = open(PATH).read().split("\n")
shutil.copy2(PATH, PATH + ".before-tune")
indent = lambda s: len(s) - len(s.lstrip(" "))

# 1. EVE types (first eve-log output only)
eve = next(i for i, l in enumerate(lines) if l.rstrip() == "  - eve-log:")
types = next(i for i in range(eve, len(lines)) if lines[i].strip() == "types:")
t_ind = indent(lines[types])
i = types + 1
item_ind = None
changed = []
while i < len(lines):
    l = lines[i]
    if l.strip() and not l.lstrip().startswith("#") and indent(l) <= t_ind:
        break  # end of the types list
    m = re.match(r"^( +)- ([a-z0-9-]+):?\s*(#.*)?$", l)
    if m and (item_ind is None or len(m[1]) == item_ind):
        item_ind = len(m[1])
        name = m[2]
        j = i + 1  # the item's own lines: blank, or indented deeper than the "- name" line
        while j < len(lines) and (not lines[j].strip() or indent(lines[j]) > item_ind):
            j += 1
        if name not in KEEP:
            for k in range(i, j):
                if lines[k].strip() and not lines[k].lstrip().startswith("#"):
                    lines[k] = " " * indent(lines[k]) + "# [ids-pi: in Zeek] " + lines[k].lstrip()
            changed.append(name)
        elif name == "alert":
            for k in range(i + 1, j):
                for opt in ALERT_OPTS:
                    mm = re.match(r"^( +)# (" + opt + r": [^ ]+)", lines[k])
                    if mm:
                        lines[k] = mm[1] + mm[2] + "  # [ids-pi]"
        i = j
        continue
    i += 1
print("EVE types commented out:", ", ".join(changed) or "none (already done)")

# 2. tpacket-v3 for the first af-packet interface (eth0)
af = next(i for i, l in enumerate(lines) if l.rstrip() == "af-packet:")
nxt = next(i for i in range(af + 2, len(lines)) if re.match(r"^  - interface:", lines[i]))
for k in range(af, nxt):
    if re.match(r"^ +#tpacket-v3: yes", lines[k]):
        lines[k] = re.sub(r"#tpacket-v3: yes", "tpacket-v3: yes  # [ids-pi]", lines[k])
        print("af-packet: tpacket-v3 on")
# 2b. a deeper ring per thread (about 2 KB of memory per slot: 40000 = ~80 MB a thread, ~240 MB for 3), so a
# second or so of LAN-speed traffic fits while a thread is busy. The default (~2048) overflows when one device pulls
# a few tens of MB across VLANs in a few seconds (the mirror then carries every packet twice).
nxt = next(i for i in range(af + 2, len(lines)) if re.match(r"^  - interface:", lines[i]))
if not any(re.match(r"^ +ring-size: \d+ +# \[ids-pi\]", lines[k]) for k in range(af, nxt)):
    tp = next(k for k in range(af, nxt) if "tpacket-v3: yes" in lines[k])
    ind = re.match(r"^( +)", lines[tp]).group(1)
    lines.insert(tp + 1, f"{ind}ring-size: 40000  # [ids-pi]")
    print("af-packet: ring-size 40000")
# 2c. kernel bypass: once Suricata is done with a flow (the 1 MB depth, a finished TLS handshake, a pass rule), an
# eBPF filter drops the rest of its packets in the kernel instead of copying each one into the ring for Suricata to
# look up and skip (about nine packets in ten at home). Debian's packaged filter can't load with libbpf 1.x; the
# installer builds ours from ebpf/ (see ebpf/README.md). On only while that file exists, off again when it's gone.
EBPF = "/usr/local/lib/suricata/ebpf/bypass_filter.bpf"
nxt = next(i for i in range(af + 2, len(lines)) if re.match(r"^  - interface:", lines[i]))
ours = [k for k in range(af, nxt) if re.match(r"^ +(bypass: yes|ebpf-filter-file: \S+)  # \[ids-pi\]", lines[k])]
if os.path.exists(EBPF):
    if not ours:
        rs = next(k for k in range(af, nxt) if re.match(r"^ +ring-size: \d+ +# \[ids-pi\]", lines[k]))
        ind = re.match(r"^( +)", lines[rs]).group(1)
        lines.insert(rs + 1, f"{ind}bypass: yes  # [ids-pi] flows Suricata is done with are dropped in the kernel (eBPF)")
        lines.insert(rs + 2, f"{ind}ebpf-filter-file: {EBPF}  # [ids-pi]")
        print("af-packet: kernel bypass on (eBPF)")
elif ours:
    for k in reversed(ours):
        del lines[k]
    print("af-packet: kernel bypass off (no filter in", EBPF + ")")
else:
    print("af-packet: kernel bypass off (no filter in", EBPF + ")")

# 3. matcher
for k, l in enumerate(lines):
    if l.startswith("mpm-algo: auto"):
        lines[k] = "mpm-algo: ac-ks  # [ids-pi] was auto (= ac on ARM): far less memory"
        print("mpm-algo: ac-ks")

# 4. stop inspecting a flow once its first 1 MB is reassembled, and TLS once the handshake is done:
#    encrypted data can't be inspected anyway; saves CPU at full speed.
st = next(i for i, l in enumerate(lines) if l.rstrip() == "stream:")
if not any(lines[k].strip().startswith("bypass: yes") for k in range(st, st + 8)):
    ins = next(k for k in range(st, st + 8) if lines[k].strip().startswith("inline:"))
    lines.insert(ins + 1, "  bypass: yes                   # [ids-pi] skip the rest of a flow after reassembly depth")
    print("stream: bypass after depth")
# Pick up connections already open (long-lived ones: websockets, Tailscale...): without it they are never
# reassembled, so neither the depth cut-off nor TLS bypass applies and they'd be stored in full.
if not any(lines[k].strip().startswith("midstream:") for k in range(st, st + 10)):
    ins = next(k for k in range(st, st + 10) if lines[k].strip().startswith("bypass: yes"))
    lines.insert(ins + 1, "  midstream: true               # [ids-pi] track connections that were open before Suricata saw them")
    print("stream: midstream pick-up")
tls = next(i for i, l in enumerate(lines) if l.rstrip() == "    tls:")
for k in range(tls, tls + 30):
    if lines[k].strip() == "#encryption-handling: default":
        lines[k] = "      encryption-handling: bypass  # [ids-pi] nothing to inspect after the handshake"
        print("tls: bypass after the handshake")
        break

# 5. the long-term packet store: the start of every connection (until the stream depth / TLS handshake),
#    not only alerting ones; pass rules (ids-pi-pass.rules) keep heavy encrypted UDP (Tailscale, QUIC video) out.
pl = next(i for i, l in enumerate(lines) if l.rstrip() == "  - pcap-log:")
end = next(i for i in range(pl + 1, len(lines)) if re.match(r"^  - [a-z]", lines[i]))
for k in range(pl, end):
    mf = re.match(r"^      max-files: \d+", lines[k])
    if mf and lines[k] != f"      max-files: {STARTS_FILES}  # [ids-pi]":
        lines[k] = f"      max-files: {STARTS_FILES}  # [ids-pi]"
        print("pcap-log: max-files", STARTS_FILES)
    for old, new in (("      limit: 100mb", "      limit: 500mb"),
                     ("      use-stream-depth: no", "      use-stream-depth: yes"),
                     ("      honor-pass-rules: no", "      honor-pass-rules: yes"),
                     ("      conditional: alerts", "      conditional: all")):
        if lines[k].startswith(old):
            lines[k] = new + lines[k][len(old):] + ("" if "[ids-pi]" in lines[k] else "  # [ids-pi]")
            print("pcap-log:", new.strip())
rf = next(i for i, l in enumerate(lines) if l.rstrip() == "rule-files:")
if not any("ids-pi-pass.rules" in lines[k] for k in range(rf, rf + 6)):
    lines.insert(rf + 2, "  - /etc/suricata/rules/ids-pi-pass.rules  # [ids-pi] heavy encrypted UDP: not stored")
    print("rule-files: + ids-pi-pass.rules")

open(PATH, "w").write("\n".join(lines))
