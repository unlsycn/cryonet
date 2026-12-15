#!/usr/bin/env bash
# Verify lossless handoff with a healthy old address, then remove the old path.
# Run as root: sudo test/run-netns.sh test/ip_change_netns.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
OLD_IP=10.90.0.2
NEW_IP=10.90.0.12
WAIT=${WAIT:-180}
OUT=${OUT:-$ROOT/test/results/ip-change-$(date +%Y%m%d-%H%M%S)}
NS_A=ipc-a-$$
NS_B=ipc-b-$$
V_A=ipc-va-$$
V_B=ipc-vb-$$

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -x "$CRYOC" ] || { echo "missing $CRYOC" >&2; exit 1; }
mkdir -p "$OUT"
source "$ROOT/test/cert-netns-lib.sh"
# Keep selection open for one second so the second debounced event overlaps probing.
HANDSHAKE_MS=5000 init_test_pair

log() { echo "[$(date +%H:%M:%S)] $*"; }
cleanup() {
    for ns in "$NS_A" "$NS_B"; do
        ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del "$V_A" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
cleanup

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$V_A" type veth peer name "$V_B"
ip link set "$V_A" netns "$NS_A"
ip link set "$V_B" netns "$NS_B"
for ns in "$NS_A" "$NS_B"; do
    ip -n "$ns" link set lo up
done
ip -n "$NS_A" addr add 10.90.0.1/24 dev "$V_A"
ip -n "$NS_A" link set "$V_A" up
ip -n "$NS_B" addr add "$OLD_IP/24" dev "$V_B"
ip -n "$NS_B" link set "$V_B" up
ip -n "$NS_A" addr add 10.100.0.1/32 dev lo
ip -n "$NS_B" addr add 10.100.0.2/32 dev lo
# Keep several ping requests in flight during handoff.
ip netns exec "$NS_A" tc qdisc add dev "$V_A" root netem delay 15ms
ip netns exec "$NS_B" tc qdisc add dev "$V_B" root netem delay 15ms

RUST_LOG=warn ip netns exec "$NS_A" "$BIN" \
    "${NODE1_ARGS[@]}" --listen 10.90.0.1:2333 \
    --ctl-path "$OUT/a.ctl" >"$OUT/a.log" 2>&1 &
pid_a=$!
RUST_LOG=warn ip netns exec "$NS_B" "$BIN" \
    "${NODE2_ARGS[@]}" --servers node1@ws://10.90.0.1:2333 \
    --listen 0.0.0.0:2333 --ctl-path "$OUT/b.ctl" >"$OUT/b.log" 2>&1 &
pid_b=$!

wait_connected() {
    local candidate=${1:-} address
    for _ in $(seq 1 "$WAIT"); do
        if address=$(uapi a peer node2 selected_ip) && [[ -z $candidate || $address == "$candidate" ]] \
            && [[ $(uapi b connected) == 1 ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

if ! wait_connected; then
    log "initial mesh did not converge"
    tail -n 40 "$OUT/a.log" "$OUT/b.log"
    exit 1
fi
log "initial mesh connected"

ip -n "$NS_A" route add 10.100.0.2/32 dev cn-node2 src 10.100.0.1
ip -n "$NS_B" route add 10.100.0.1/32 dev cn-node1 src 10.100.0.2

ifindices() {
    ip -n "$NS_A" -o link show cn-node2 | cut -d: -f1
    ip -n "$NS_B" -o link show cn-node1 | cut -d: -f1
}
indices=$(ifindices)
handoff() {
    local name=$1 ns=$2 dev=$3 addr=$4 event=${5:-single}
    local file="$OUT/$name.log" count=300 steps=1 stream a b
    [[ $event == single ]] || count=500
    a=$(uapi a peer node2 local_path_gen)
    b=$(uapi b peer node1 local_path_gen)
    [[ $a -gt 0 && $b -gt 0 ]] || { log "missing path generation"; exit 1; }
    log "$name on $ns with traffic in flight on paths $a/$b"
    LC_ALL=C ip netns exec "$NS_A" stdbuf -oL ping -n -i .01 -W 1 -c "$count" 10.100.0.2 >"$file" &
    stream=$!
    until grep -q 'icmp_seq=1 ' "$file" 2>/dev/null; do
        kill -0 "$stream" || { log "initial data path failed"; exit 1; }
        sleep .05
    done
    ip -n "$ns" addr add "10.90.0.$addr/32" dev "$dev"
    case "$event" in
        double)
            # Exceed the 500ms debounce and require both handoffs to commit.
            sleep .75
            ip -n "$ns" addr add "10.90.0.$((addr + 1))/32" dev "$dev"
            steps=2 ;;
        renew)
            sleep 1
            kill -HUP "$initiator_pid" ;;
    esac
    until [[ $(uapi a peer node2 local_path_gen) -ge $((a + steps)) &&
             $(uapi b peer node1 local_path_gen) -ge $((b + steps)) ]]; do
        kill -0 "$stream" || { log "$name did not commit $steps handoff(s) during ping"; exit 1; }
        sleep .1
    done
    wait "$stream" || { tail "$file"; exit 1; }
    grep "$count packets transmitted, $count received" "$file"
    [ "$(ifindices)" = "$indices" ] || { log "$name replaced a TUN"; exit 1; }
}

handoff handoff "$NS_B" "$V_B" 3

log "changing $NS_B underlay $OLD_IP -> $NEW_IP"
# Deleting the last address that owns the subnet route drops the route with it,
# so put it back explicitly after the swap.
ip -n "$NS_B" addr del 10.90.0.3/32 dev "$V_B"
ip -n "$NS_B" addr del "$OLD_IP/24" dev "$V_B"
ip -n "$NS_B" addr add "$NEW_IP/24" dev "$V_B"
ip -n "$NS_B" route replace 10.90.0.0/24 dev "$V_B" src "$NEW_IP"

if ! wait_connected "$NEW_IP"; then
    log "mesh did not reconnect with $NEW_IP"
    "$CRYOC" -c "$OUT/a.ctl" full-mesh-peers 2>&1 || true
    tail -n 60 "$OUT/a.log" "$OUT/b.log"
    exit 1
fi
log "mesh reconnected with new candidate $NEW_IP"

[ "$(ifindices)" = "$indices" ] || { log "address change replaced a TUN"; exit 1; }
ip netns exec "$NS_A" ping -q -c3 -w5 10.100.0.2
log "data path recovered after IP change"
"$CRYOC" -c "$OUT/a.ctl" full-mesh-peers

# Both roles must handle two distinct notifications while the old route stays usable.
handoff double-a "$NS_A" "$V_A" 20 double
handoff double-b "$NS_B" "$V_B" 30 double

# Stage a shorter-lived replacement, keeping the old cert trusted during probing.
initiator=$(uapi a peer node2 initiator)
if [[ $initiator == True ]]; then
    node=1 initiator_pid=$pid_a observer=b ns=$NS_A dev=$V_A
else
    node=2 initiator_pid=$pid_b observer=a ns=$NS_B dev=$V_B
fi
"$CRYOC" cert sign --ca-crt "$CERT_DIR/ca.crt" --ca-key "$CERT_DIR/ca.key" \
    --name "node$node" --ip "10.100.0.$node" --duration 1h \
    --out-crt "$OUT/new.crt" --out-key "$OUT/new.key"
expires=$(cert_field "$OUT/new.crt" not_after)
mv "$OUT/new.key" "$CERT_DIR/node$node.key"
mv "$OUT/new.crt" "$CERT_DIR/node$node.crt"
handoff renewal "$ns" "$dev" 40 renew
[[ -n $expires && $(uapi "$observer" peer "node$node" cert_not_after_unix_secs) == "$expires" ]] ||
    { log "peer did not observe the renewed certificate"; exit 1; }
log "out=$OUT"
