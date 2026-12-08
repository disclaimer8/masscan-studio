#!/usr/bin/env bash
set -u
BASE="$HOME/rmasscan-fuzz-24h"
BIN="$BASE/target/release/rmasscan-lab"
GOLDEN="$BASE/src/rmasscan/tests/golden"
REP="$BASE/reports"
LOG="$BASE/worker1.log"
exec > >(tee -a "$LOG") 2>&1

echo "[w1] start $(date -u +%FT%TZ)"
echo "[w1] === udp (2h) ==="
"$BIN" fuzz udp --seed 20261125 --duration 2h --corpus "$GOLDEN/udp-banners" --out "$REP/udp.json"
echo "[w1] udp rc=$? at $(date -u +%FT%TZ)"

for fam in smb tls x509 http ftp smtp pop3 imap4; do
  echo "[w1] === tcp:$fam (90m) ==="
  "$BIN" fuzz tcp --family "$fam" --seed 20261125 --duration 90m \
    --corpus "$GOLDEN/tcp-banners" "$GOLDEN/tls-records" "$GOLDEN/x509" \
    --out "$REP/tcp-$fam.json"
  echo "[w1] tcp:$fam rc=$? at $(date -u +%FT%TZ)"
done
echo "[w1] ALL DONE $(date -u +%FT%TZ)"
