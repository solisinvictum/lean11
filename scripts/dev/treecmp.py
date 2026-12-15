#!/usr/bin/env python3
"""Compare an extracted image directory with a DISM reference tree listing (#13 M6).

usage: treecmp.py IMAGE_DIR REF_TREE.tsv [BASE_TREE.tsv] [OUT.txt]
tree tsv columns: path, attributes, sd hash, sha1 (0x..), size, link group
Reports: files equal/differ/extra/missing, directories extra/missing, path case mismatches,
hard link groups (ref groups split or merged in the image).
"""
import os, sys, hashlib, collections
from concurrent.futures import ProcessPoolExecutor

img, reff = sys.argv[1], sys.argv[2]
basef = sys.argv[3] if len(sys.argv) > 3 else None
outf = sys.argv[4] if len(sys.argv) > 4 else "/dev/shm/treecmp.txt"


def load(fn):
    d = {}
    for l in open(fn, errors="replace"):
        f = l.rstrip("\n").split("\t")
        if len(f) < 6:
            continue
        d[f[0].lower()] = (f[0], int(f[1], 16), f[3][2:], int(f[4] or 0), f[5])
    return d


def sha1(p):
    h = hashlib.sha1()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


ref = load(reff)
base = load(basef) if basef else {}
files, dirs = {}, {}
for dp, dns, fs in os.walk(img):
    for n in dns:
        p = os.path.join(dp, n)
        rel = "/" + os.path.relpath(p, img)
        if os.path.islink(p):
            files[rel.lower()] = (rel, p)
        else:
            dirs[rel.lower()] = rel
    for n in fs:
        p = os.path.join(dp, n)
        rel = "/" + os.path.relpath(p, img)
        files[rel.lower()] = (rel, p)

c = collections.Counter()
out = open(outf, "w")
todo = []
for k, (rel, p) in files.items():
    r = ref.get(k)
    if r is not None and os.path.islink(p) and r[1] & 0x400:
        c["reparse point"] += 1
        continue
    if r is None or r[1] & 0x10:
        c["file extra" + (" (in base)" if k in base else "")] += 1
        out.write("extra %s\n" % rel)
        continue
    if r[0] != rel:
        c["case"] += 1
        out.write("case %s ref %s\n" % (rel, r[0]))
    todo.append(k)
with ProcessPoolExecutor(32) as ex:
    hashes = dict(zip(todo, ex.map(sha1, [files[k][1] for k in todo], chunksize=64)))
for k in todo:
    r = ref[k]
    # (an empty file has the zero hash in a WIM)
    if hashes[k] == r[2] or (r[3] == 0 and set(r[2]) <= {"0"} and os.path.getsize(files[k][1]) == 0):
        c["file equal"] += 1
    else:
        tag = "differ" + (" (new)" if k not in base else (" (unchanged in ref)" if base[k][2] == r[2] else " (changed)"))
        c["file " + tag] += 1
        out.write("%s %s\n" % (tag.replace(" ", "_"), files[k][0]))
for k, r in ref.items():
    if r[1] & 0x10:
        if k != "/" and k not in dirs and not (r[1] & 0x400 and k in files):
            c["dir missing"] += 1
            out.write("dir_missing %s\n" % r[0])
        elif k in dirs and dirs[k] != r[0]:
            c["case"] += 1
            out.write("case %s ref %s\n" % (dirs[k], r[0]))
    elif k not in files:
        c["file missing" + (" (in base)" if k in base else "")] += 1
        out.write("missing %s\n" % r[0])
for k, rel in dirs.items():
    if k not in ref:
        c["dir extra"] += 1
        out.write("dir_extra %s\n" % rel)

# hard links
groups = collections.defaultdict(list)
for k, r in ref.items():
    if not r[1] & 0x10 and r[4] and int(r[4], 16) != 0 and k in files:
        groups[r[4]].append(k)
ino = {}
for k in todo:
    st = os.lstat(files[k][1])
    ino[k] = (st.st_dev, st.st_ino)
grp_of_ino = collections.defaultdict(set)
for g, ks in groups.items():
    if len(ks) < 2:
        continue
    s = {ino[k] for k in ks if k in ino}
    if len(s) == 1:
        c["link group ok"] += 1
    else:
        c["link group split"] += 1
        out.write("link_split %s\n" % " | ".join(files[k][0] for k in ks))
ref_group = {k: r[4] for k, r in ref.items()}
by_ino = collections.defaultdict(list)
for k, i in ino.items():
    by_ino[i].append(k)
for i, ks in by_ino.items():
    if len(ks) > 1 and len({ref_group.get(k) for k in ks}) > 1:
        c["link merged (not in ref)"] += 1
        out.write("link_merged %s\n" % " | ".join(files[k][0] for k in ks))

for k in sorted(c):
    out.write("%s: %d\n" % (k, c[k]))
out.close()
for k in sorted(c):
    print("%s: %d" % (k, c[k]))
