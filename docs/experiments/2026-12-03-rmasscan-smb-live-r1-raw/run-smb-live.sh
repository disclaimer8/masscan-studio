#!/usr/bin/env bash
set -u
BASE="$HOME/rm-smb-live-r4"
export RMASSCAN_LAB_BIN="$BASE/target/release/rmasscan-lab"
mkdir -p "$BASE/logs"
exec > >(tee -a "$BASE/logs/banners-smb-r4.log") 2>&1
echo "[smb-live] start $(date -u +%FT%TZ)"
echo "[smb-live] commit 57e84a022f4b32ebd6d4135650583066aa6ba951"
sha256sum "$BASE/target/release/rmasscan-lab" "$BASE/target/release/rmasscan"
"$BASE/source/rmasscan/scripts/wire-lab.sh" \
  --oracle "$HOME/rmasscan-oracle/masscan/bin/masscan" \
  --out "$BASE/out-banners-smb-r4" \
  --suite banners \
  --rmasscan "$BASE/target/release/rmasscan"
rc=$?
echo "[smb-live] wire-lab rc=$rc at $(date -u +%FT%TZ)"
if [ -d "$BASE/out-banners-smb-r4" ]; then
  "$BASE/target/release/rmasscan-lab" banners-verify \
    --dir "$BASE/out-banners-smb-r4" \
    --out "$BASE/out-banners-smb-r4/verdict.json"
  echo "[smb-live] verify rc=$? at $(date -u +%FT%TZ)"
fi
echo "[smb-live] ALL DONE $(date -u +%FT%TZ)"
exit $rc
