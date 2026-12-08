#!/usr/bin/env bash
set -u
BASE="$HOME/rmasscan-fuzz-24h"
BIN="$BASE/target/release/rmasscan-lab"
GOLDEN="$BASE/src/rmasscan/tests/golden"
REP="$BASE/reports"
LOG="$BASE/worker2.log"
exec > >(tee -a "$LOG") 2>&1

echo "[w2] start $(date -u +%FT%TZ)"
for fam in ssh vnc telnet rdp memcached minecraft framework stack; do
  echo "[w2] === tcp:$fam (90m) ==="
  "$BIN" fuzz tcp --family "$fam" --seed 20261125 --duration 90m \
    --corpus "$GOLDEN/tcp-banners" "$GOLDEN/tls-records" "$GOLDEN/x509" \
    --out "$REP/tcp-$fam.json"
  echo "[w2] tcp:$fam rc=$? at $(date -u +%FT%TZ)"
done
echo "[w2] ALL DONE $(date -u +%FT%TZ)"
