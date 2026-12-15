#!/usr/bin/env python3
"""Key security descriptors of a registry hive: prints <path>\t<sha1-12 of the SD> per key (#13).
usage: hive-keysd.py <hive> > out.tsv"""
import sys, struct, hashlib
d = memoryview(open(sys.argv[1], "rb").read())
def cell(off):
    return d[0x1000 + off + 4:]
def subkeys(off):
    c = cell(off); sig = bytes(c[:2]); n = struct.unpack_from("<H", c, 2)[0]
    if sig in (b"lf", b"lh"):
        return [struct.unpack_from("<I", c, 4 + 8 * i)[0] for i in range(n)]
    if sig == b"li":
        return [struct.unpack_from("<I", c, 4 + 4 * i)[0] for i in range(n)]
    if sig == b"ri":
        out = []
        for i in range(n):
            out += subkeys(struct.unpack_from("<I", c, 4 + 4 * i)[0])
        return out
    return []
root = struct.unpack_from("<I", d, 0x24)[0]
out = sys.stdout
stack = [(root, "")]
while stack:
    off, path = stack.pop()
    nk = cell(off)
    if bytes(nk[:2]) != b"nk":
        continue
    flags = struct.unpack_from("<H", nk, 2)[0]
    nsub = struct.unpack_from("<I", nk, 0x14)[0]
    subl = struct.unpack_from("<I", nk, 0x1C)[0]
    sk = struct.unpack_from("<I", nk, 0x2C)[0]
    nlen = struct.unpack_from("<H", nk, 0x48)[0]
    raw = bytes(nk[0x4C:0x4C + nlen])
    name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16le", "replace")
    p = path + "\\" + name if path else name
    s = cell(sk)
    sd = b""
    if bytes(s[:2]) == b"sk":
        size = struct.unpack_from("<I", s, 0x10)[0]
        sd = s[0x14:0x14 + size]
    sd = bytes(sd)
    out.write(f"{p}\t{hashlib.sha1(sd).hexdigest()[:12]}\t{sd.hex()}\n")
    if nsub and subl != 0xFFFFFFFF:
        for c in subkeys(subl):
            stack.append((c, p))
