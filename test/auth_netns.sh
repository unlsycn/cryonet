#!/usr/bin/env bash
# Control-plane identity acceptance and rejection using certificate trust roots.
# Run as root: sudo test/run-netns.sh test/auth_netns.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
OUT=${OUT:-$ROOT/test/results/auth-$(date +%Y%m%d-%H%M%S)}
WAIT=${WAIT:-30}
CERT_DIR="$OUT/certs"
source "$ROOT/test/cert-netns-lib.sh"

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN (build with cargo build --release)" >&2; exit 1; }
[ -x "$CRYOC" ] || { echo "missing $CRYOC (build with cargo build --release)" >&2; exit 1; }
mkdir -p "$OUT"
exec > >(tee -a "$OUT/run.log") 2>&1

PIDS=()
cleanup() {
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT INT TERM

fail() { echo "FAIL: $*"; exit 1; }
log() { echo "[$(date +%H:%M:%S)] $*"; }

start_node() {
    local name=$1 port=$2 CERT_DIR=$3
    shift 3
    node_identity_args "$name"
    "$BIN" "${IDENTITY_ARGS[@]}" --listen "127.0.0.1:$port" \
        --candidate-filter-prefixes 0.0.0.0/0,::/0 --ctl-path "$OUT/$name.ctl" "$@" \
        >"$OUT/$name.log" 2>&1 &
    PIDS+=("$!")
    log "started $name (pid $!) on port $port"
}

wait_ctl() {
    local name=$1
    for _ in $(seq 1 100); do
        [ -S "$OUT/$name.ctl" ] && return 0
        sleep 0.1
    done
    return 1
}

wait_links() {
    local name=$1 want=$2 count
    for _ in $(seq 1 $((WAIT * 10))); do
        count=$(uapi "$name" links || true)
        [ "${count:-0}" -ge "$want" ] && return 0
        sleep 0.1
    done
    return 1
}

ip link set lo up
log "out=$OUT"
init_test_ca "$CERT_DIR"
issue_test_node "$CERT_DIR" alice 10.100.0.1
issue_test_node "$CERT_DIR" bob 10.100.0.2
issue_test_node "$CERT_DIR" charlie 10.100.0.4
mkdir -p "$OUT/untrusted"
"$CRYOC" cert ca --name untrusted-root --out-crt "$OUT/untrusted/ca.crt" \
    --out-key "$OUT/untrusted/ca.key"
issue_test_node "$OUT/untrusted" outsider 10.100.0.3

start_node alice 23331 "$CERT_DIR"
wait_ctl alice || fail "alice did not create its control socket"
start_node bob 23332 "$CERT_DIR" --servers alice@ws://127.0.0.1:23331
wait_ctl bob || fail "bob did not create its control socket"
wait_links alice 1 && wait_links bob 1 || fail "trusted certificates did not form a link"
log "PASS: certificates signed by the trusted CA form a link"

start_node outsider 23333 "$OUT/untrusted" --servers alice@ws://127.0.0.1:23331
wait_ctl outsider || fail "outsider did not create its control socket"
start_node charlie 23334 "$CERT_DIR" --servers wrong-name@ws://127.0.0.1:23331
wait_ctl charlie || fail "charlie did not create its control socket"
sleep 2
[ "$(uapi charlie links)" = 0 ] || fail "wrong expected name formed a link"
[ "$(uapi outsider links)" = 0 ] || fail "untrusted certificate formed a link"
wait_links alice 1 || fail "the trusted link was lost after an untrusted connection"
log "PASS: untrusted issuers and incorrect expected server names are rejected"
