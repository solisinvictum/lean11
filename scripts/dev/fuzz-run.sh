#!/bin/bash
# Runs all cargo-fuzz targets in parallel (release gate of #18). e.g.:
#   systemd-run --unit lean11-fuzz bash fuzz-run.sh <src> <work> 3600 6
# <src> <work> <seconds per target> <forks per target>; findings land in <work>/artifacts/<target>/.
set -u
SRC=$1; W=$2; SECS=${3:-3600}; FORKS=${4:-6}
export PATH=${HOME:-/root}/.cargo/bin:$PATH CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$W/target}
cd $SRC
cargo +nightly fuzz build -O || exit 1
for t in inf sign archive iso9660 cab; do
  mkdir -p $W/corpus/$t $W/artifacts/$t $W/logs
  cargo +nightly fuzz run -O $t $W/corpus/$t -- -fork=$FORKS -ignore_crashes=1 -max_total_time=$SECS \
    -timeout=20 -rss_limit_mb=3072 -max_len=1048576 -artifact_prefix=$W/artifacts/$t/ >$W/logs/$t.log 2>&1 &
done
wait
for t in inf sign archive iso9660 cab; do
  echo "$t: $(grep -o 'cov: [0-9]*' $W/logs/$t.log | tail -1) corpus=$(ls $W/corpus/$t | wc -l) findings=$(ls $W/artifacts/$t | wc -l)"
done | tee $W/logs/summary.txt
echo "fuzz done"
