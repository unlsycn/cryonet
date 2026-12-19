#!/usr/bin/env bash
# A client only needs access to the daemon's socket, even across namespaces.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ ${CRYONET_NETNS_WRAPPED:-0} == 1 ]] || exec "$ROOT/test/run-netns.sh" "$0"

# run-netns.sh provides a private /run. Keep the executables accessible
# when the checkout or its parent directory is private to the build user.
OUT=$(mktemp -d /run/uapi-XXXXXX)
chmod 711 "$OUT"
install -m755 "${BIN:-$ROOT/target/release/cryonet}" "$OUT/cryonet"
install -m755 "${CRYOC:-$ROOT/target/release/cryoc}" "$OUT/cryoc"
CRYOC="$OUT/cryoc"
source "$ROOT/test/cert-netns-lib.sh"
init_test_ca "$CERT_DIR"
issue_test_node "$CERT_DIR" node1 10.100.0.1
chown -R 65534:65534 "$CERT_DIR"
install -d -o 65534 -g 65534 -m 0710 "$OUT/runtime/cryonet"
socket="$OUT/runtime/cryonet/cryonet.ctl"

unshare -nm bash -eu -c '
    mount -t tmpfs tmpfs /tmp
    ip link set lo up
    umask 0007
    exec setpriv --reuid=65534 --regid=65534 --clear-groups "$@"
' _ "$OUT/cryonet" --ca "$CERT_DIR/ca.crt" --cert "$CERT_DIR/node1.crt" \
    --key "$CERT_DIR/node1.key" --network-cidr 10.100.0.0/16 \
    --echo-ms 100 --ctl-path "$socket" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true' EXIT
for _ in {1..100}; do [[ -S $socket ]] && break; sleep .05; done
[[ -S $socket ]]

umask 0077
unset TMPDIR CTL_PATH XDG_RUNTIME_DIR
ln -s "$OUT/runtime/cryonet" /run/cryonet
setpriv --reuid=65533 --regid=65533 --groups=65534 "$CRYOC" links
if error=$(setpriv --reuid=65533 --regid=65533 --clear-groups "$CRYOC" info 2>&1); then
    echo "unauthorized client could access UAPI" >&2
    exit 1
fi
[[ $error == *"/run/cryonet/cryonet.ctl"* && $error == *"Permission denied"* ]]

# A private system directory must not hide an accessible user socket.
unlink /run/cryonet
mkdir -m 0700 /run/cryonet
XDG_RUNTIME_DIR="$OUT/runtime" setpriv --reuid=65533 --regid=65534 --clear-groups "$CRYOC" info

setpriv --reuid=65533 --regid=65534 --clear-groups python3 - "$socket" "$CRYOC" <<'PY'
import json
import socket
import subprocess
import sys

path, cli = sys.argv[1:]

def send(data):
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.settimeout(5)
    conn.connect(path)
    conn.sendall(data)
    return conn

def reply(conn):
    with conn.makefile("rb") as reader:
        line = reader.readline()
        assert line.endswith(b"\n")
        return json.loads(line)

ping = b'{"Ping":"0000000000000001"}\n'
with send(b'"Get') as partial, send(ping) as waiting:
    waiting.shutdown(socket.SHUT_WR)
    send(ping).close()
    for command in ("info", "nodes"):
        subprocess.run([cli, "-c", path, command], check=True, timeout=2)
    partial.sendall(b'Info"\n')
    assert reply(partial)["GetInfoResponse"]["uapi_version"] == 2
    assert reply(waiting) == {"Error": "ping timed out"}

for invalid in (b'bad json\n', b'"GetInfo"', b' ' * 1024 + b'"GetInfo"\n'):
    with send(invalid) as conn:
        conn.shutdown(socket.SHUT_WR)
        assert "Error" in reply(conn)
PY
