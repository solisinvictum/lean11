#!/usr/bin/env python3
"""Self-relative security descriptor (hex) -> short readable form (#13)."""
import struct, sys
def sid(b, o):
    rev, n = b[o], b[o + 1]; auth = int.from_bytes(b[o + 2:o + 8], "big")
    subs = struct.unpack_from("<" + "I" * n, b, o + 8)
    return "S-%d-%d-" % (rev, auth) + "-".join(map(str, subs)), 8 + 4 * n
ALIAS = {"S-1-5-18": "SY", "S-1-5-32-544": "BA", "S-1-5-32-545": "BU", "S-1-1-0": "WD", "S-1-3-0": "CO", "S-1-15-2-1": "AC", "S-1-15-2-2": "RAC",
         "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": "TI", "S-1-5-19": "LS", "S-1-5-20": "NS", "S-1-5-11": "AU", "S-1-5-32-547": "PU", "S-1-5-12": "RC"}
def acl(b, o):
    if not o: return "-"
    _, _, size, cnt = struct.unpack_from("<BBHH", b, o); p = o + 8; out = []
    for _ in range(cnt):
        t, fl, sz = struct.unpack_from("<BBH", b, p)
        if t in (0, 1, 2, 0x11, 9, 10, 11, 12, 0x12, 0x13):
            mask = struct.unpack_from("<I", b, p + 4)[0]; s, _ = sid(b, p + 8)
            out.append(f"({t};{fl:02x};{mask:x};{ALIAS.get(s, s)})")
        else:
            out.append(f"(type{t})")
        p += sz
    return "".join(out)
def dump(h):
    b = bytes.fromhex(h)
    _, _, ctl, oo, og, osacl, odacl = struct.unpack_from("<BBHIIII", b, 0)
    o = ALIAS.get(sid(b, oo)[0], sid(b, oo)[0]) if oo else "-"; g = ALIAS.get(sid(b, og)[0], sid(b, og)[0]) if og else "-"
    return f"ctl={ctl:04x} O:{o} G:{g} D:{acl(b, odacl) if ctl & 4 else '-'} S:{acl(b, osacl) if ctl & 0x10 else '-'}"
if __name__ == "__main__":
    for a in sys.argv[1:]: print(dump(a))
