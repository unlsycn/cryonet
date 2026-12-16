#!/usr/bin/env bash
# IPv6-only leaf -- dual-stack relay -- dual-stack leaf with delegated prefixes.
set -euo pipefail
export LC_ALL=C
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[[ ${CRYONET_NETNS_WRAPPED:-0} == 1 ]] || exec "$ROOT/test/run-netns.sh" "$0" "$@"
BIN=${BIN:-$ROOT/target/release/cryonet}
OUT=${OUT:-$ROOT/test/results/dual-stack-$(date +%Y%m%d-%H%M%S)}
source "$ROOT/test/cert-netns-lib.sh"
mkdir -p "$CERT_DIR"
exec > >(tee "$OUT/run.log") 2>&1

declare -A pids
cleanup() {
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    for ns in left relay right; do ip netns del "$ns" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

"$CRYOC" cert ca --name root --subnets fd42::/48,10.100.0.0/16 \
    --out-crt "$CERT_DIR/ca.crt" --out-key "$CERT_DIR/ca.key"
left=$(printf 'v%062d' 1)
routes=()
for i in {2..255}; do
    printf -v addr "fd42:0:0:1::%x" "$i"
    routes+=(--ip "$addr")
done
issue_test_node "$CERT_DIR" "$left" fd42:0:0:1::1 "${routes[@]}"
issue_test_node "$CERT_DIR" relay fd42::1 --ip 10.100.2.1 --caps relay
issue_test_node "$CERT_DIR" right fd42:0:0:3::/64 --ip 10.100.3.0/24
left_tun=$(cert_field "$CERT_DIR/$left.crt" interface_name)

for ns in left relay right; do
    ip netns add "$ns"
    ip -n "$ns" link set lo up
done
ip netns exec relay sysctl -qw net.ipv6.conf.all.forwarding=1
underlay() {
    local leaf=$1 subnet=$2 mtu=$3
    ip -n relay link add "$leaf" type veth peer name eth0 netns "$leaf"
    ip -n relay addr add "10.90.$subnet.1/30" dev "$leaf"
    ip -n relay link set "$leaf" mtu "$mtu" up
    ip -n "$leaf" addr add "10.90.$subnet.2/30" dev eth0
    ip -n "$leaf" link set eth0 mtu "$mtu" up
}
underlay left 1 1500
underlay right 2 1337 # 1280 inner bytes plus IPv4, UDP and Cryonet headers

start() {
    local ns=$1 name=$2
    shift 2
    ip netns exec "$ns" "$BIN" --ca "$CERT_DIR/ca.crt" --cert "$CERT_DIR/$name.crt" \
        --key "$CERT_DIR/$name.key" --ctl-path "$OUT/$ns.ctl" --network-cidr fd42::/48 \
        --ws-hello-ms 500 --echo-ms 400 --large-ms 1000 --handshake-ms 1500 "$@" \
        >"$OUT/$ns.log" 2>&1 &
    pids[$ns]=$!
}
start relay relay --network-cidr 10.100.0.0/16 --listen 0.0.0.0:2333
start left "$left" --servers relay@ws://10.90.1.1:2333
start right right --network-cidr 10.100.0.0/16 --servers relay@ws://10.90.2.1:2333

ready() {
    [[ $(uapi relay peer right pmtu pmtu_verified) == "1280 True" ]] &&
    [[ $(uapi right peer relay pmtu pmtu_verified) == "1280 True" ]] &&
    [[ $(uapi left peer relay pmtu pmtu_verified) == "1443 True" ]] &&
    ip -n relay link show cn-right | grep -q 'mtu 1280 '
}
for _ in {1..120}; do ready && break; sleep 0.5; done
ready || { tail -n 30 "$OUT"/*.log; exit 1; }

# Only the relay can forward between these disjoint underlays. Give its
# return route a certified source for kernel-generated ICMPv6 errors.
ip -n left addr add fd42:0:0:1::ff/128 dev lo nodad
ip -n left -6 route add fd42::/48 dev cn-relay src fd42:0:0:1::ff
ip -n relay addr add fd42::1/128 dev "$left_tun" nodad
ip -n relay -6 route add fd42:0:0:1::/64 dev "$left_tun" src fd42::1
ip -n relay -6 route add fd42:0:0:3::/64 dev cn-right
ip -n right addr add fd42:0:0:3::42/128 dev lo nodad
ip -n right -6 route add fd42::/48 dev cn-relay src fd42:0:0:3::42

ping6() {
    ip netns exec left ping -6 -n -c1 -W2 -M "do" -s "$1" fd42:0:0:3::42
}
ping6 1232
if ping6 1233 >"$OUT/ptb.txt" 2>&1; then echo "oversized IPv6 ping succeeded"; exit 1; fi
cat "$OUT/ptb.txt"
grep -Ei 'From fd42::1 .*packet too big.*1280' "$OUT/ptb.txt"

ip -n relay addr add 10.100.2.1/32 dev lo
ip -n relay route add 10.100.0.0/16 dev cn-right
ip -n right addr add 10.100.3.7/32 dev lo
ip -n right addr add 10.100.1.7/32 dev lo
ip -n right route add 10.100.2.1/32 dev cn-relay
ping4() {
    ip netns exec right ping -4 -n -c1 -W1 -I "$1" 10.100.2.1
}
ping4 10.100.3.7
if ping4 10.100.1.7; then echo "uncertified IPv4 source passed"; exit 1; fi

# Each end promotes its new key independently on the existing connection.
wait_rekey() {
    local gen epoch
    for _ in {1..50}; do
        if read -r gen epoch < <(uapi "$1" peer "$2" conn_gen key_epoch); then
            [[ $gen == "$old_gen" ]] || { echo "$1 replaced connection $old_gen with $gen"; return 1; }
            if (( epoch > old_epoch )); then
                echo "$1 kept connection $gen, key epoch $old_epoch -> $epoch"
                return 0
            fi
        fi
        sleep 0.2
    done
    echo "$1 did not rekey connection $old_gen"
    return 1
}

# Switch to a numerically smaller IPv4 prefix without interrupting IPv6.
mkdir "$CERT_DIR/next"
"$CRYOC" cert sign --ca-crt "$CERT_DIR/ca.crt" --ca-key "$CERT_DIR/ca.key" \
    --name right --ip 10.100.1.0/24 --ip fd42:0:0:3::/64 \
    --out-key "$CERT_DIR/next/right.key" --out-crt "$CERT_DIR/next/right.crt"
read -r old_gen old_epoch < <(uapi right peer relay conn_gen key_epoch)
[[ $(uapi relay peer right conn_gen key_epoch) == "$old_gen $old_epoch" ]]
mv "$CERT_DIR/next"/right.* "$CERT_DIR/"
kill -HUP "${pids[right]}"
wait_rekey right relay
wait_rekey relay right
ping4 10.100.1.7
if ping4 10.100.3.7; then echo "withdrawn IPv4 source passed"; exit 1; fi
ping6 1232
echo "PASS: IPv6-only leaf, dual-stack prefixes, relay forwarding, kernel PTB and reload"
