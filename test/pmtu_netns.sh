#!/usr/bin/env bash
# Two-node PMTU smoke test on a veth with a configurable MTU.
# Run as root: sudo UNDERLAY_MTU=1400 test/pmtu_netns.sh
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
UNDERLAY_MTU=${UNDERLAY_MTU:-1400}
SHRINK_MTU=${SHRINK_MTU:-}
PMTU_FLOOR=${PMTU_FLOOR:-}
NETEM_DELAY=${NETEM_DELAY:-}
NETEM_LOSS=${NETEM_LOSS:-}
NETEM_DELAY_AFTER=${NETEM_DELAY_AFTER:-}
WAIT=${WAIT:-60}
OUT=${OUT:-$ROOT/test/results/pmtu-${UNDERLAY_MTU}-$(date +%Y%m%d-%H%M%S)}
NS1="pm1-$$"
NS2="pm2-$$"
V1="vp1-$$"
V2="vp2-$$"

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -x "$CRYOC" ] || { echo "missing $CRYOC" >&2; exit 1; }
mkdir -p "$OUT"
source "$ROOT/test/cert-netns-lib.sh"
init_test_pair

log() { echo "[$(date +%H:%M:%S)] $*"; }
cleanup() {
    ip netns pids "$NS1" 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns pids "$NS2" 2>/dev/null | xargs -r kill -9 2>/dev/null
    ip netns del "$NS1" 2>/dev/null
    ip netns del "$NS2" 2>/dev/null
    ip link del "$V1" 2>/dev/null
}
trap cleanup EXIT INT TERM
cleanup

ip netns add "$NS1"
ip netns add "$NS2"
ip link add "$V1" type veth peer name "$V2"
ip link set "$V1" netns "$NS1"
ip link set "$V2" netns "$NS2"
ip -n "$NS1" addr add 10.90.0.1/24 dev "$V1"
ip -n "$NS2" addr add 10.90.0.2/24 dev "$V2"
ip -n "$NS1" link set "$V1" up mtu "$UNDERLAY_MTU"
ip -n "$NS2" link set "$V2" up mtu "$UNDERLAY_MTU"
ip -n "$NS1" link set lo up
ip -n "$NS2" link set lo up

netem_args=()
[ -n "$NETEM_DELAY" ] && netem_args+=(delay "$NETEM_DELAY")
[ -n "$NETEM_LOSS" ] && netem_args+=(loss "$NETEM_LOSS")
if [ ${#netem_args[@]} -gt 0 ]; then
    ip netns exec "$NS1" tc qdisc add dev "$V1" root netem "${netem_args[@]}"
    ip netns exec "$NS2" tc qdisc add dev "$V2" root netem "${netem_args[@]}"
fi

extra=()
if [ -n "$PMTU_FLOOR" ]; then
    extra+=(--pmtu-floor "$PMTU_FLOOR")
fi

RUST_LOG=warn ip netns exec "$NS1" "$BIN" \
    "${NODE1_ARGS[@]}" --listen 10.90.0.1:2333 \
    --ctl-path "$OUT/n1.ctl" "${extra[@]}" >"$OUT/n1.log" 2>&1 &
RUST_LOG=warn ip netns exec "$NS2" "$BIN" \
    "${NODE2_ARGS[@]}" --servers node1@ws://10.90.0.1:2333 \
    --listen 10.90.0.2:2333 --ctl-path "$OUT/n2.ctl" "${extra[@]}" \
    >"$OUT/n2.log" 2>&1 &

# IPv4 + UDP + authenticated frame.
expected=$((UNDERLAY_MTU - 20 - 8 - 29))
log "underlay=$UNDERLAY_MTU expected path_mtu=$expected"

iface1=cn-node2
iface2=cn-node1
wait_for_mtu() {
    local expected=$1
    for _ in $(seq 1 $((WAIT * 2))); do
        if [[ $(uapi n1 peer node2 pmtu pmtu_verified) == "$expected True" ]] \
            && [[ $(uapi n2 peer node1 pmtu pmtu_verified) == "$expected True" ]] \
            && ip -n "$NS1" link show "$iface1" 2>/dev/null | grep -q "mtu $expected " \
            && ip -n "$NS2" link show "$iface2" 2>/dev/null | grep -q "mtu $expected "; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

if ! wait_for_mtu "$expected"; then
    log "PMTU did not converge to $expected"
    cat "$OUT/n1.log" "$OUT/n2.log"
    "$CRYOC" -c "$OUT/n1.ctl" full-mesh-peers 2>&1 || true
    exit 1
fi
"$CRYOC" -c "$OUT/n1.ctl" full-mesh-peers >"$OUT/peers.txt" 2>&1

# No application traffic or link MTU changes. Discard large outer datagrams
# at the receiver so the sender gets neither ICMP nor EMSGSIZE. Both TUNs
# must shrink before the first periodic recheck (6 x --large-ms = 6 s).
if [[ -z "$SHRINK_MTU$NETEM_DELAY$NETEM_LOSS" ]] && (( expected - 8 >= ${PMTU_FLOOR:-1280} )); then
    expected=$((expected - 8))
    for ns in "$NS1" "$NS2"; do
        ip netns exec "$ns" nft -f - <<EOF || exit 1
table ip pmtu {
    chain input {
        type filter hook input priority filter;
        ip protocol udp ip length > $((UNDERLAY_MTU - 8)) drop
    }
}
EOF
    done
    if ! WAIT=4 wait_for_mtu "$expected" || [[ $(uapi n1 peer node2 tx_loss_ppm) -lt 468750 ]]; then
        log "silent shrink failed to preserve the burst penalty and confirm $expected early"
        "$CRYOC" -c "$OUT/n1.ctl" full-mesh-peers
        exit 1
    fi
    log "silent shrink confirmed at $expected before periodic recheck"
fi

ip -n "$NS1" addr add 10.100.0.1/24 dev "$iface1"
ip -n "$NS1" link set "$iface1" up
ip -n "$NS2" addr add 10.100.0.2/24 dev "$iface2"
ip -n "$NS2" link set "$iface2" up


ping_ok() {
    ip netns exec "$NS1" ping -c 3 -W 2 -M "do" -s "$1" 10.100.0.2 >"$OUT/ping-$1.txt" 2>&1
}
if ! ping_ok $((expected - 28)); then
    log "ping at path_mtu failed"
    cat "$OUT/ping-$((expected - 28)).txt"
    exit 1
fi

if ping_ok $((expected - 27)); then
    log "oversized ping unexpectedly succeeded"
    exit 1
fi
if ! grep -qiE 'frag needed|message too long|packet too big' "$OUT/ping-$((expected - 27)).txt"; then
    log "oversized ping did not report a PMTU error"
    cat "$OUT/ping-$((expected - 27)).txt"
    exit 1
fi

if [ -n "$SHRINK_MTU" ]; then
    log "shrinking underlay to $SHRINK_MTU and waiting for black-hole detection"
    ip netns exec "$NS1" ping -i 0.2 -W 1 -M "do" -s $((expected - 28)) 10.100.0.2 \
        >"$OUT/ping-shrink-before.txt" 2>&1 &
    shrink_ping=$!
    sleep 2
    if [ -n "$NETEM_DELAY_AFTER" ]; then
        log "adding post-connect delay $NETEM_DELAY_AFTER"
        ip netns exec "$NS1" tc qdisc add dev "$V1" root netem delay "$NETEM_DELAY_AFTER"
        ip netns exec "$NS2" tc qdisc add dev "$V2" root netem delay "$NETEM_DELAY_AFTER"
    fi
    ip -n "$NS1" link set "$V1" mtu "$SHRINK_MTU"
    ip -n "$NS2" link set "$V2" mtu "$SHRINK_MTU"

    new_expected=$((SHRINK_MTU - 20 - 8 - 29))
    converged=0
    wait_for_mtu "$new_expected" && converged=1
    kill "$shrink_ping" 2>/dev/null
    wait "$shrink_ping" 2>/dev/null
    if [ "$converged" -ne 1 ]; then
        log "black-hole re-probe did not converge to $new_expected"
        cat "$OUT/n1.log" "$OUT/n2.log"
        "$CRYOC" -c "$OUT/n1.ctl" full-mesh-peers 2>&1 || true
        exit 1
    fi
    "$CRYOC" -c "$OUT/n1.ctl" full-mesh-peers >"$OUT/peers-shrunk.txt" 2>&1
    ip netns exec "$NS1" ip route flush cache
    ip netns exec "$NS2" ip route flush cache
    if ! ping_ok $((new_expected - 28)); then
        log "ping at shrunk path_mtu failed"
        cat "$OUT/ping-$((new_expected - 28)).txt"
        exit 1
    fi
    if ping_ok $((new_expected - 27)); then
        log "oversized ping at shrunk path_mtu unexpectedly succeeded"
        exit 1
    fi
    log "black-hole detection and re-probe OK"
fi

log "PMTU convergence, kernel feedback, and data path OK"
cat "$OUT/peers.txt"
