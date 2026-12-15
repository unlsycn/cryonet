#!/usr/bin/env bash
# Verify transactional identity reload, certificate revocation, and live link teardown.
# Run as root: sudo test/run-netns.sh test/identity_reload_netns.sh
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/cryonet}
CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
OUT=${OUT:-$ROOT/test/results/identity-reload-$(date +%Y%m%d-%H%M%S)}
WAIT=${WAIT:-30}
CERT_DIR="$OUT/certs"
source "$ROOT/test/cert-netns-lib.sh"

[ "$(id -u)" = 0 ] || { echo "must run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "missing $BIN" >&2; exit 1; }
[ -x "$CRYOC" ] || { echo "missing $CRYOC" >&2; exit 1; }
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

start_node() {
    local name=$1 port=$2
    shift 2
    node_identity_args "$name"
    "$BIN" "${IDENTITY_ARGS[@]}" --blocklist-file "$OUT/$name.blocklist" \
        --listen "127.0.0.1:$port" --candidate-filter-prefixes 0.0.0.0/0,::/0 \
        --ctl-path "$OUT/$name.ctl" "$@" >"$OUT/$name.log" 2>&1 &
    PIDS+=("$!")
}

wait_count() {
    local name=$1 want=$2 count
    for _ in $(seq 1 $((WAIT * 10))); do
        count=$(uapi "$name" links || true)
        [ "$count" = "$want" ] && return 0
        sleep 0.1
    done
    return 1
}

ip link set lo up
init_test_ca "$CERT_DIR"
issue_test_node "$CERT_DIR" alice 10.100.0.1
issue_test_node "$CERT_DIR" bob 10.100.0.2
: >"$OUT/alice.blocklist"
: >"$OUT/bob.blocklist"
start_node alice 23341
start_node bob 23342 --servers alice@ws://127.0.0.1:23341
for name in alice bob; do
    for _ in $(seq 1 100); do [ -S "$OUT/$name.ctl" ] && break; sleep 0.1; done
    [ -S "$OUT/$name.ctl" ] || fail "$name did not create its control socket"
done
wait_count alice 1 && wait_count bob 1 || fail "trusted certificates did not connect"

# An invalid replacement file must leave the active identity and link intact.
echo invalid >"$OUT/alice.blocklist"
kill -HUP "${PIDS[0]}"
sleep 1
wait_count alice 1 || fail "failed reload disrupted the established link"

alice_fp=$(cert_field "$CERT_DIR/bob.crt" fingerprint)
bob_fp=$(cert_field "$CERT_DIR/alice.crt" fingerprint)
printf '%s\n' "$alice_fp" >"$OUT/alice.blocklist"
printf '%s\n' "$bob_fp" >"$OUT/bob.blocklist"
kill -HUP "${PIDS[0]}" "${PIDS[1]}"
wait_count alice 0 && wait_count bob 0 || fail "revoked peers remained connected after SIGHUP"
echo PASS: invalid reload preserved the active link and blocklist reload disconnected revoked peers
