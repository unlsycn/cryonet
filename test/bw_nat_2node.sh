#!/usr/bin/env bash
# Two-node TUN data plane behind NAT with a local STUN server.
# Run as root: sudo test/run-netns.sh test/bw_nat_2node.sh
# The client filters its private host candidate but still needs that socket
# to discover and use the STUN mapping. The server has no private subnet route.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
IPERF3=${IPERF3:-$(command -v iperf3 2>/dev/null || ls -d /nix/store/*-iperf-3*/bin/iperf3 2>/dev/null | head -1)}
OUT=${OUT:-$ROOT/test/results/bw-nat-2node-$(date +%Y%m%d-%H%M%S)}
DURATION=${DURATION:-5}
STUN_PORT=${STUN_PORT:-3478}
STUN_HOST=10.10.0.2
TA=10.100.0.1
TB=10.100.0.2
NS_SRV=srv-$$
NS_RTR=rtr-$$
NS_CLI=cli-$$
V_SRV=nvs-$$
V_RTR1=nvr1-$$
V_CLI=nvc-$$
V_RTR2=nvr2-$$

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -n "$IPERF3" ] || { echo "missing iperf3" >&2; exit 1; }
mkdir -p "$OUT"
source "$ROOT/test/cert-netns-lib.sh"
init_test_pair

log() { echo "[$(date +%H:%M:%S)] $*"; }
cryonet_iface() { # ns
    ip -n "$1" -o link show 2>/dev/null \
        | awk -F': ' '$2 ~ /^cn/ { sub(/@.*/, "", $2); print $2; exit }'
}
cleanup() {
    for ns in "$NS_SRV" "$NS_RTR" "$NS_CLI"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
    done
    for ns in "$NS_SRV" "$NS_RTR" "$NS_CLI"; do
        ip netns del "$ns" 2>/dev/null
    done
    ip link del "$V_SRV" 2>/dev/null
    ip link del "$V_CLI" 2>/dev/null
}
trap cleanup EXIT INT TERM

cleanup
ip netns add "$NS_SRV"
ip netns add "$NS_RTR"
ip netns add "$NS_CLI"
ip link add "$V_SRV" type veth peer name "$V_RTR1"
ip link add "$V_CLI" type veth peer name "$V_RTR2"
ip link set "$V_SRV" netns "$NS_SRV"
ip link set "$V_RTR1" netns "$NS_RTR"
ip link set "$V_CLI" netns "$NS_CLI"
ip link set "$V_RTR2" netns "$NS_RTR"
for ns in "$NS_SRV" "$NS_RTR" "$NS_CLI"; do
    ip -n "$ns" link set lo up
done
ip -n "$NS_SRV" addr add "$STUN_HOST/24" dev "$V_SRV"
ip -n "$NS_SRV" link set "$V_SRV" up
ip -n "$NS_RTR" addr add 10.10.0.1/24 dev "$V_RTR1"
ip -n "$NS_RTR" link set "$V_RTR1" up
ip -n "$NS_CLI" addr add 10.20.0.2/24 dev "$V_CLI"
ip -n "$NS_CLI" link set "$V_CLI" up
ip -n "$NS_RTR" addr add 10.20.0.1/24 dev "$V_RTR2"
ip -n "$NS_RTR" link set "$V_RTR2" up
ip -n "$NS_CLI" route add default via 10.20.0.1
ip netns exec "$NS_RTR" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward'
ip netns exec "$NS_RTR" nft -f - <<EOF || exit 1
table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "$V_RTR1" ip saddr 10.20.0.0/24 masquerade
    }
}
EOF

STUN_URL="stun:$STUN_HOST:$STUN_PORT"

log "start cryonet nodes"
RUST_LOG=warn ip netns exec "$NS_SRV" "$BIN" \
    "${NODE1_ARGS[@]}" --listen 0.0.0.0:2333 --ctl-path "$OUT/a.ctl" \
    --stun-listen "$STUN_HOST:$STUN_PORT" >"$OUT/node1.log" 2>&1 &
RUST_LOG=warn ip netns exec "$NS_CLI" "$BIN" \
    "${NODE2_ARGS[@]}" --servers "node1@ws://$STUN_HOST:2333" \
    --listen 0.0.0.0:2333 --ctl-path "$OUT/b.ctl" \
    --stun-servers "$STUN_URL" --candidate-filter-prefixes 10.20.0.0/24 >"$OUT/node2.log" 2>&1 &

IF_SRV="" IF_CLI=""
for _ in $(seq 1 180); do
    IF_SRV=$(cryonet_iface "$NS_SRV")
    IF_CLI=$(cryonet_iface "$NS_CLI")
    [ -n "$IF_SRV" ] && [ -n "$IF_CLI" ] && break
    sleep 0.5
done
log "tun devices up=$([ -n "$IF_SRV" ] && [ -n "$IF_CLI" ] && echo 1 || echo 0) ($IF_SRV $IF_CLI)"
if [ -z "$IF_SRV" ] || [ -z "$IF_CLI" ]; then
    tail -40 "$OUT/node1.log" "$OUT/node2.log"
    exit 1
fi
ip -n "$NS_SRV" addr add "$TA/24" dev "$IF_SRV"
ip -n "$NS_SRV" link set "$IF_SRV" up mtu 1280
ip -n "$NS_CLI" addr add "$TB/24" dev "$IF_CLI"
ip -n "$NS_CLI" link set "$IF_CLI" up mtu 1280

ok=0
for _ in $(seq 1 60); do
    if ip netns exec "$NS_SRV" ping -c1 -W1 -q "$TB" >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.5
done
log "data path up=$ok"
if [ "$ok" != 1 ]; then
    tail -40 "$OUT/node1.log" "$OUT/node2.log"
    exit 1
fi

run_iperf() {
    local tag=$1
    shift
    ip netns exec "$NS_CLI" "$IPERF3" -s -1 >"$OUT/server-$tag.log" 2>&1 &
    local server_pid=$!
    for _ in $(seq 1 30); do
        kill -0 "$server_pid" 2>/dev/null || break
        ip netns exec "$NS_CLI" ss -ltn 2>/dev/null | grep -q ':5201' && break
        sleep 0.1
    done
    ip netns exec "$NS_SRV" "$IPERF3" -c "$TB" -t "$DURATION" -O 1 -i 0 "$@" \
        >"$OUT/iperf-$tag.log" 2>&1
    local rc=$?
    kill "$server_pid" 2>/dev/null
    wait "$server_pid" 2>/dev/null
    log "iperf $tag rc=$rc"
    [ "$rc" = 0 ] || exit "$rc"
    grep -E 'sender|receiver' "$OUT/iperf-$tag.log" | tail -2
}

run_iperf fwd
run_iperf rev -R
log "out=$OUT"
