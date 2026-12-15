#!/usr/bin/env python3
"""Checks the security cells of a hive: stored refcount vs keys that reference them (#13)."""
import sys, struct, collections
d = memoryview(open(sys.argv[1], "rb").read())
cell = lambda off: d[0x1000 + off + 4:]
def subkeys(off):
    c = cell(off); sig = bytes(c[:2]); n = struct.unpack_from("<H", c, 2)[0]
    if sig in (b"lf", b"lh"): return [struct.unpack_from("<I", c, 4 + 8 * i)[0] for i in range(n)]
    if sig == b"li": return [struct.unpack_from("<I", c, 4 + 4 * i)[0] for i in range(n)]
    if sig == b"ri":
        o = []
        for i in range(n): o += subkeys(struct.unpack_from("<I", c, 4 + 4 * i)[0])
        return o
    return []
refs = collections.Counter(); stack = [struct.unpack_from("<I", d, 0x24)[0]]
while stack:
    off = stack.pop(); nk = cell(off)
    refs[struct.unpack_from("<I", nk, 0x2C)[0]] += 1
    n, l = struct.unpack_from("<I", nk, 0x14)[0], struct.unpack_from("<I", nk, 0x1C)[0]
    if n and l != 0xFFFFFFFF: stack += subkeys(l)
bad = [(sk, struct.unpack_from("<I", cell(sk), 12)[0], n) for sk, n in refs.items() if struct.unpack_from("<I", cell(sk), 12)[0] != n]
freed = [sk for sk in refs if struct.unpack_from("<i", d, 0x1000 + sk)[0] > 0]
notsk = [sk for sk in refs if bytes(cell(sk)[:2]) != b"sk"]
print(f"{len(refs)} security cells used, {len(bad)} refcount mismatches, {len(freed)} used but free, {len(notsk)} not sk")
for b in bad[:8]: print("  sk %#x stored %d actual %d" % b)
