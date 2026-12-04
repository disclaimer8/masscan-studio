#!/usr/bin/env bash
# Live 802.1Q experiment: sealed netns pair, peer IP only on a VLAN subinterface.
# C oracle and rmasscan each scan it with --vlan 42 from the untagged parent;
# a no-vlan control run of rmasscan must find nothing. Root via sudo -n re-exec.
set -u
export LC_ALL=C
BASE="${1:?base dir}"
RUST_BIN="${2:?rmasscan bin}"
ORACLE="${3:?oracle bin}"
OUT="$BASE/out-vlan-r1"
NS_A=vlan-scan-$$
NS_B=vlan-peer-$$
MAC_A=02:aa:00:00:10:01
MAC_B=02:aa:00:00:10:02
SRC=198.18.10.1
DST=198.18.10.2
VID=42
mkdir -p "$BASE/logs" "$OUT"
exec > >(tee -a "$BASE/logs/vlan-r1.log") 2>&1
echo "[vlan-live] start $(date -u +%FT%TZ)"
sha256sum "$RUST_BIN" "$ORACLE"
if [ "$(id -u)" != 0 ]; then
  exec sudo -n bash "$0" "$BASE" "$RUST_BIN" "$ORACLE"
fi
cleanup() {
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
}
trap cleanup EXIT
cleanup
ip netns add "$NS_A"
ip netns add "$NS_B"
ip -n "$NS_A" link add vs0 type veth peer name vp0 netns "$NS_B"
ip -n "$NS_A" link set vs0 address "$MAC_A" up
ip -n "$NS_A" addr add 203.0.113.1/24 dev vs0
ip -n "$NS_A" route add 198.18.10.0/24 dev vs0
ip -n "$NS_B" link set vp0 address "$MAC_B" up
ip -n "$NS_B" link add link vp0 name "vp0.$VID" type vlan id "$VID"
ip -n "$NS_B" link set "vp0.$VID" up
ip -n "$NS_B" addr add "$DST/24" dev "vp0.$VID"
ip -n "$NS_B" neigh add "$SRC" lladdr "$MAC_A" dev "vp0.$VID" nud permanent
for ns in "$NS_A" "$NS_B"; do
  ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$ns" ip link set lo up
done
# veth tx-checksum offload delivers frames with an unfinished TCP checksum, which a
# verifying receiver (the Rust engine, unlike C) must reject (wire-lab.sh does the same).
ip netns exec "$NS_A" ethtool -K vs0 tx off >/dev/null
ip netns exec "$NS_B" ethtool -K vp0 tx off >/dev/null

listener() {
  ip netns exec "$NS_B" python3 - "$DST" >"$OUT/listener.log" 2>&1 <<'PY' &
import socket, sys
host = sys.argv[1]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, 80))
srv.listen(4)
srv.settimeout(120)
try:
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(10)
            conn.recv(4096)
            conn.sendall(b"HTTP/1.0 200 OK\r\nServer: vlan-lab\r\nContent-Type: text/html\r\n\r\n<html><title>vlan</title></html>")
        except OSError:
            pass
        finally:
            conn.close()
except OSError:
    pass
PY
  LP=$!
}

run_scan() {
  local who="$1" bin="$2" vlanflag="$3" sport="$4"
  local lp dp
  listener
  lp=$LP
  sleep 1
  ip netns exec "$NS_B" tcpdump -i vp0 -U -w "$OUT/$who.pcap" >/dev/null 2>"$OUT/$who.tcpdump.err" &
  dp=$!
  sleep 1
  ip netns exec "$NS_A" "$bin" \
    --adapter vs0 --adapter-ip "$SRC" --adapter-mac "$MAC_A" --router-mac "$MAC_B" \
    $vlanflag -p80 "$DST" --banners --rate 10 --wait 5 --source-port "$sport" \
    --seed 1 --retries 0 -oL "$OUT/$who.txt" >"$OUT/$who.stdout" 2>"$OUT/$who.stderr"
  echo "[vlan-live] $who rc=$?"
  kill "$dp" 2>/dev/null || true
  kill "$lp" 2>/dev/null || true
  ip netns exec "$NS_B" pkill -f "python3 - $DST" 2>/dev/null || true
  wait "$dp" 2>/dev/null || true
  wait "$lp" 2>/dev/null || true
  sleep 1
}

run_scan rust "$RUST_BIN" "--vlan $VID" 40000
run_scan oracle "$ORACLE" "--vlan $VID" 40001
run_scan control "$RUST_BIN" "" 40002

for who in rust oracle control; do
  tcpdump -nr "$OUT/$who.pcap" -e > "$OUT/$who.frames.txt" 2>/dev/null || true
done
python3 - "$OUT" <<'PY'
import pathlib, re, sys
out = pathlib.Path(sys.argv[1])
def lines(name):
    p = out / name
    return p.read_text(errors="replace") if p.exists() else ""
ok = True
notes = []
for who in ("rust", "oracle"):
    txt = lines(f"{who}.txt") + lines(f"{who}.stdout")
    found = "80/open" in txt or re.search(r"open\s+tcp\s+80", txt) is not None
    banner = "vlan-lab" in txt or "HTTP" in txt
    frames = lines(f"{who}.frames.txt")
    tagged = "vlan 42" in frames
    notes.append(f"{who}: open={found} banner={banner} vlan42_in_pcap={tagged}")
    # The C oracle sends no banner hello in this harness even untagged (its SYN
    # scan record is the reference); the banner dialogue is required of rmasscan only.
    ok = ok and found and tagged and (banner or who == "oracle")
control = lines("control.txt") + lines("control.stdout")
control_found = "80/open" in control or re.search(r"open\s+tcp\s+80", control) is not None
notes.append(f"control(no --vlan): open={control_found} (want False)")
ok = ok and not control_found
notes.append(f"verdict: {'PASS' if ok else 'FAIL'}")
(out / "verdict.txt").write_text("\n".join(notes) + "\n")
print("\n".join(notes))
sys.exit(0 if ok else 1)
PY
rc=$?
echo "[vlan-live] verdict rc=$rc at $(date -u +%FT%TZ)"
echo "[vlan-live] ALL DONE $(date -u +%FT%TZ)"
exit $rc
