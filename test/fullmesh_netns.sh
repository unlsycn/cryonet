#!/usr/bin/env bash
# N-node full mesh data-plane smoke test on a shared LAN.
# Run as root: sudo test/run-netns.sh test/fullmesh_netns.sh
# Env:
#   N=4            number of nodes (2..10)
#   CHURN=0        restart node N this many times and check RSS/reconvergence
#   HOLD=0         keep the mesh running this many seconds after the checks
#   REKEY=1        rotate node N's certificate and verify an in-place fullmesh rekey
#   Each run creates a private CA and node certificates under OUT/certs.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
N=${N:-4}
CHURN=${CHURN:-0}
HOLD=${HOLD:-0}
REKEY=${REKEY:-1}
WAIT_MESH=${WAIT_MESH:-120}
OUT=${OUT:-$ROOT/test/results/fullmesh-${N}node-$(date +%Y%m%d-%H%M%S)}
BR=br-fm-$$
TA=10.100.0.1
TB=10.100.0.2
declare -a PIDS
source "$ROOT/test/cert-netns-lib.sh"
CERT_DIR="$OUT/certs"

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -x "$CRYOC" ] || { echo "missing $CRYOC" >&2; exit 1; }
[ "$N" -ge 2 ] || { echo "N must be at least 2" >&2; exit 1; }
[ "$N" -le 10 ] || { echo "N must be at most 10" >&2; exit 1; }
mkdir -p "$OUT"

log() { echo "[$(date +%H:%M:%S)] $*"; }
rss_kb() { awk '/VmRSS/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0; }
cleanup() {
    for i in $(seq 1 "$N"); do
        ip netns pids "fm$i-$$" 2>/dev/null | xargs -r kill -9 2>/dev/null
    done
    for i in $(seq 1 "$N"); do
        ip netns del "fm$i-$$" 2>/dev/null
        ip link del "v$i-$$" 2>/dev/null
    done
    ip link del "$BR" 2>/dev/null
}
trap cleanup EXIT INT TERM

start_node() {
    local i=$1 ns="fm$1-$$"
    local extra=()
    if [ "$i" -ne 1 ]; then
        extra=(--servers node1@ws://10.0.0.1:2333)
    fi
    node_identity_args "node$i"
    RUST_LOG=warn ip netns exec "$ns" "$BIN" \
        "${IDENTITY_ARGS[@]}" \
        --listen "10.0.0.$i:2333" --ctl-path "$OUT/node$i.ctl" \
        "${extra[@]}" >"$OUT/node$i.log" 2>&1 &
    PIDS[$i]=$!
}

cleanup
init_test_ca "$CERT_DIR" || exit 1
ip link add "$BR" type bridge
ip addr add 10.0.0.254/24 dev "$BR"
ip link set "$BR" up

log "N=$N certificate-authenticated full mesh"
for i in $(seq 1 "$N"); do
    ns="fm$i-$$"
    ip netns add "$ns"
    ip link add "v$i-$$" type veth peer name "e$i-$$"
    ip link set "e$i-$$" netns "$ns"
    ip link set "v$i-$$" master "$BR"
    ip link set "v$i-$$" up
    ip -n "$ns" link set lo up
    ip -n "$ns" addr add "10.0.0.$i/24" dev "e$i-$$"
    ip -n "$ns" link set "e$i-$$" up
    ip -n "$ns" route add default via 10.0.0.254
    issue_test_node "$CERT_DIR" "node$i" "10.100.0.$i" || exit 1
    start_node "$i"
done

wait_for_mesh() {
    for _ in $(seq 1 "$WAIT_MESH"); do
        ok=1
        for i in $(seq 1 "$N"); do
            if [[ $(uapi "node$i" connected) != "$((N - 1))" ]]; then
                ok=0
                break
            fi
        done
        [ "$ok" = 1 ] && return 0
        sleep 1
    done
    return 1
}

if ! wait_for_mesh; then
    log "full mesh did not converge"
    for i in $(seq 1 "$N"); do
        echo "--- node$i ---"
        timeout 5 "$CRYOC" -c "$OUT/node$i.ctl" full-mesh-peers 2>&1 || true
    done
    exit 1
fi
log "full mesh converged: $(($N * (N - 1))) directed peers Connected"

# Exercise the data path on node 1 <-> node 2 using their mutual TUN devices.
IFACE_12=$(cert_field "$CERT_DIR/node2.crt" interface_name)
IFACE_21=$(cert_field "$CERT_DIR/node1.crt" interface_name)
ip -n "fm1-$$" addr add "$TA/24" dev "$IFACE_12"
ip -n "fm1-$$" link set "$IFACE_12" up mtu 1280
ip -n "fm2-$$" addr add "$TB/24" dev "$IFACE_21"
ip -n "fm2-$$" link set "$IFACE_21" up mtu 1280
ok=0
for _ in $(seq 1 30); do
    if ip netns exec "fm1-$$" ping -c1 -W1 -q "$TB" >/dev/null 2>&1; then
        ok=1
        break
    fi
    sleep 0.5
done
log "node1 -> node2 data path up=$ok"
[ "$ok" = 1 ] || { tail -40 "$OUT"/node*.log; exit 1; }

if [ "$REKEY" = 1 ]; then
    generations() {
        uapi node1 peer "node$N" key_epoch conn_gen local_path_gen
    }
    read -r before connection path <<<"$(generations)"
    [[ -n $before && -n $connection && $path -gt 0 ]] || { echo "could not read node$N generations"; exit 1; }
    rotate="$CERT_DIR/rotate"
    mkdir -p "$rotate"
    "$CRYOC" cert sign --ca-crt "$CERT_DIR/ca.crt" --ca-key "$CERT_DIR/ca.key" \
        --name "node$N" --ip "10.100.0.$N" --out-key "$rotate/node$N.key" \
        --out-crt "$rotate/node$N.crt" || exit 1
    mv "$rotate/node$N.key" "$CERT_DIR/node$N.key"
    mv "$rotate/node$N.crt" "$CERT_DIR/node$N.crt"
    kill -HUP "${PIDS[$N]}"
    changed=0
    for _ in $(seq 1 "$WAIT_MESH"); do
        read -r after new_connection new_path <<<"$(generations)"
        if [[ -n $after ]]; then
            [[ $new_connection == "$connection" && $new_path == "$path" ]] \
                || { echo "certificate reload replaced the connection or path"; exit 1; }
            if [[ $after -gt $before ]]; then changed=1; break; fi
        fi
        sleep 1
    done
    [ "$changed" = 1 ] || { echo "fullmesh key epoch did not advance after certificate reload"; exit 1; }
    ip netns exec "fm1-$$" ping -c 1 -W 3 -q "$TB" >/dev/null \
        || { echo "data path failed after certificate rekey"; exit 1; }
    log "certificate rotation advanced node$N fullmesh epoch $before -> $after with data path up"
fi

log "node1 rss before churn: $(rss_kb "${PIDS[1]}") kB"
for round in $(seq 1 "$CHURN"); do
    victim=${PIDS[${N}]:-}
    [ -n "$victim" ] && kill "$victim" 2>/dev/null
    wait "$victim" 2>/dev/null || true
    sleep 1
    start_node "$N"
    if ! wait_for_mesh; then
        log "mesh did not reconverge after churn round $round"
        exit 1
    fi
    log "churn round $round: node$N restarted, node1 rss $(rss_kb "${PIDS[1]}") kB"
done
if [ "$HOLD" -gt 0 ]; then
    sleep "$HOLD"
    log "after hold: node1 rss $(rss_kb "${PIDS[1]}") kB"
fi

for i in $(seq 1 "$N"); do
    timeout 5 "$CRYOC" -c "$OUT/node$i.ctl" full-mesh-peers >"$OUT/peers$i.txt" 2>&1 || true
done
log "out=$OUT"
