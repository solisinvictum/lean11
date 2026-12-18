#!/bin/bash
# Builds the seed corpora for the cargo-fuzz targets (fuzz/) from a folder of driver test data.
# Usage: fuzz-seed.sh <src-dir> <drv-data-dir> <corpus-dir>
# The corpus lives outside the source tree (rsync --delete would remove it).
set -eu  # no pipefail: find | head ends with SIGPIPE
SRC=$1; D=$2; C=$3
mkdir -p $C/{inf,sign,archive,iso9660,cab}
# INF: distinct small files
find $D -iname '*.inf' -size -200k | head -300 | while read -r f; do cp "$f" $C/inf/$(sha1sum "$f" | cut -c1-16); done
# signatures: catalogs, certificates, small signed PE files
find $D -iname '*.cat' -size -300k | shuf -n 150 --random-source=/dev/zero | while read -r f; do cp "$f" $C/sign/$(sha1sum "$f" | cut -c1-16); done
find $D \( -iname '*.sys' -o -iname '*.dll' \) -size -200k | head -60 | while read -r f; do cp "$f" $C/sign/$(sha1sum "$f" | cut -c1-16); done
find $SRC/crates/lean11-sign/roots -type f | while read -r f; do cp "$f" $C/sign/$(sha1sum "$f" | cut -c1-16); done
# archives: first byte selects the extension (0 zip, 1 cab, 2 7z, 3 exe)
seed() { { printf "\\x$1"; cat "$2"; } > $C/archive/$(sha1sum "$2" | cut -c1-12)-$1; }
for f in $D/arch/*.zip; do seed 00 "$f"; done
for f in $D/arch/*.cab; do seed 01 "$f"; done
for f in $D/arch/*.7z $D/7z-extra.7z; do seed 02 "$f"; done
T=$(mktemp -d /dev/shm/fuzzseed.XXXX)
mkdir -p $T/p && cp $(find $D -iname '*.inf' | head -1) $T/p/a.inf && echo cat > $T/p/a.cat
(cd $T/p && 7z a -bd -mx1 ../s.7z . >/dev/null && zip -qr ../s.zip . && gcab -c ../s.cab a.inf a.cat)
for f in $T/s.7z $T/s.zip; do [ -f $f ] && seed 02 $f; done
[ -f $T/s.zip ] && seed 00 $T/s.zip; [ -f $T/s.cab ] && seed 01 $T/s.cab
# 7z SFX (PE with an appended archive)
for f in $D/arch/*.exe; do seed 03 "$f"; done
# cab target
for f in $D/arch/*.cab; do cp "$f" $C/cab/; done
[ -f $T/s.cab ] && cp $T/s.cab $C/cab/
# ISO 9660 + Joliet, small
mkdir -p $T/iso/amd64/w11 && cp $T/p/* $T/iso/amd64/w11/
genisoimage -quiet -J -r -V VIRTIO -o $C/iso9660/small.iso $T/iso
genisoimage -quiet -V PLAIN -o $C/iso9660/plain.iso $T/iso
rm -rf $T
for t in inf sign archive iso9660 cab; do echo "$t: $(ls $C/$t | wc -l)"; done
