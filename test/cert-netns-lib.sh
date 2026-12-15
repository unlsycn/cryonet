#!/usr/bin/env bash

CRYOC=${CRYOC:-$ROOT/target/release/cryoc}
CERT_DIR=${CERT_DIR:-$OUT/certs}

init_test_ca() {
    local dir=$1
    mkdir -p "$dir"
    "$CRYOC" cert ca --name test-root --subnets 10.100.0.0/16 \
        --out-crt "$dir/ca.crt" --out-key "$dir/ca.key"
}

issue_test_node() {
    local dir=$1 name=$2 ip=$3
    shift 3
    "$CRYOC" cert sign --ca-crt "$dir/ca.crt" --ca-key "$dir/ca.key" \
        --name "$name" --ip "$ip" "$@" --out-key "$dir/$name.key" \
        --out-crt "$dir/$name.crt"
}

node_identity_args() {
    local name=$1
    IDENTITY_ARGS=(--ca "$CERT_DIR/ca.crt" --cert "$CERT_DIR/$name.crt" \
        --key "$CERT_DIR/$name.key" --network-cidr 10.100.0.0/16 \
        --ws-hello-ms 500 --echo-ms 400 --large-ms 1000 --handshake-ms "${HANDSHAKE_MS:-1500}")
}

init_test_pair() {
    init_test_ca "$CERT_DIR" || exit 1
    issue_test_node "$CERT_DIR" node1 10.100.0.1 || exit 1
    issue_test_node "$CERT_DIR" node2 10.100.0.2 || exit 1
    node_identity_args node1
    NODE1_ARGS=("${IDENTITY_ARGS[@]}")
    node_identity_args node2
    NODE2_ARGS=("${IDENTITY_ARGS[@]}")
}

uapi() {
    python3 "$ROOT/test/netns_uapi.py" "$OUT/$1.ctl" "${@:2}"
}

cert_field() {
    "$CRYOC" cert inspect "$1" --json \
        | python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"
}
