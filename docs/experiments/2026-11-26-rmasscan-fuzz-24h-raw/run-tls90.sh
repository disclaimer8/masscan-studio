#!/usr/bin/env bash
set -u
BASE="$HOME/rmasscan-fuzz-tls90-88dfc3e0"
BIN="$BASE/target/release/rmasscan-lab"
GOLDEN="$BASE/src/rmasscan/tests/golden"
REP="$BASE/reports"
LOG="$BASE/worker.log"
mkdir -p "$REP"
exec > >(tee -a "$LOG") 2>&1
echo "[tls90] start $(date -u +%FT%TZ)"
echo "[tls90] commit 88dfc3e0d6da05be48d6117c416241f11352e9e0"
sha256sum "$BIN"
"$BIN" fuzz tcp --family tls --seed 20261125 --duration 90m \
  --corpus "$GOLDEN/tcp-banners" "$GOLDEN/tls-records" "$GOLDEN/x509" \
  --out "$REP/tcp-tls.json"
rc=$?
echo "[tls90] tcp:tls rc=$rc at $(date -u +%FT%TZ)"
echo "[tls90] ALL DONE $(date -u +%FT%TZ)"
exit $rc
