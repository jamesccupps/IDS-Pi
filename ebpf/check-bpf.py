#!/usr/bin/env python3
"""Opens a Suricata bypass filter with the system libbpf the way Suricata 7 does (program in section "filter",
type socket filter), loads it into the kernel to run the verifier, prints the maps, then unloads it. Nothing is
attached to any interface. Needs root for the load. Usage: check-bpf.py bypass_filter.bpf"""
import ctypes
import os
import sys

BPF_PROG_TYPE_SOCKET_FILTER = 1
lib = ctypes.CDLL("libbpf.so.1", use_errno=True)
P = ctypes.c_void_p
for name, res, args in [
        ("bpf_object__open_file", P, [ctypes.c_char_p, P]), ("bpf_object__load", ctypes.c_int, [P]),
        ("bpf_object__close", None, [P]), ("bpf_object__next_program", P, [P, P]),
        ("bpf_program__section_name", ctypes.c_char_p, [P]), ("bpf_program__set_type", ctypes.c_int, [P, ctypes.c_int]),
        ("bpf_program__fd", ctypes.c_int, [P]), ("bpf_object__next_map", P, [P, P]),
        ("bpf_map__name", ctypes.c_char_p, [P]), ("bpf_map__type", ctypes.c_int, [P]),
        ("bpf_map__key_size", ctypes.c_uint32, [P]), ("bpf_map__value_size", ctypes.c_uint32, [P]),
        ("bpf_map__max_entries", ctypes.c_uint32, [P])]:
    f = getattr(lib, name)
    f.restype, f.argtypes = res, args

path = sys.argv[1].encode()
obj = lib.bpf_object__open_file(path, None)
if not obj:
    e = ctypes.get_errno()
    sys.exit(f"open failed: errno {e} {os.strerror(e)}")
prog, found = None, False
while True:
    prog = lib.bpf_object__next_program(obj, prog)
    if not prog:
        break
    sec = lib.bpf_program__section_name(prog).decode()
    print("program in section", repr(sec))
    if sec == "filter":
        found = True
        lib.bpf_program__set_type(prog, BPF_PROG_TYPE_SOCKET_FILTER)
if not found:
    sys.exit("no 'filter' section: Suricata would not find the program")
m = None
while True:
    m = lib.bpf_object__next_map(obj, m)
    if not m:
        break
    print("map", lib.bpf_map__name(m).decode(), "type", lib.bpf_map__type(m), "key", lib.bpf_map__key_size(m),
          "value", lib.bpf_map__value_size(m), "entries", lib.bpf_map__max_entries(m))
err = lib.bpf_object__load(obj)
if err:
    lib.bpf_object__close(obj)
    sys.exit(f"kernel load failed: {err} {os.strerror(-err) if err < 0 else ''}")
print("kernel verifier accepted it; unloading (nothing was attached)")
lib.bpf_object__close(obj)
