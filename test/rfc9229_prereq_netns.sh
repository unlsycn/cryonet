#!/usr/bin/env bash
# Left -- relay -- right, with a userspace wire between each pair of TUNs.
set -euo pipefail
BIRD=${BIRD:-bird}
BIRDC=${BIRDC:-birdc}
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
nodes=(left relay right)
ns() { echo "rfc9229-$$-$1"; }
cleanup() {
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    wait || true
    for node in "${nodes[@]}"; do ip netns del "$(ns "$node")" 2>/dev/null || true; done
}
trap cleanup EXIT
trap 'exit 1' INT TERM

for i in "${!nodes[@]}"; do
    node=${nodes[i]}
    net=$(ns "$node")
    addr=10.122.133.$((i+1))
    ip netns add "$net"
    ip -n "$net" link set lo up
    ip -n "$net" link add mesh0 type dummy
    ip -n "$net" addr add "$addr/32" dev mesh0
    ip -n "$net" link set mesh0 up
    ip netns exec "$net" sysctl -qw net.ipv4.ip_forward=$((i==1)) net.ipv6.conf.all.forwarding=0
    cat >"$OUT/$node.conf" <<EOF
router id $addr;
log stderr all;
protocol device {}
protocol direct mesh_local { interface "mesh0"; ipv4; }
protocol kernel kernel4 {
  ipv4 {
    import none;
    export filter {
      if source != RTS_BABEL then reject;
      krt_prefsrc = $addr;
      accept;
    };
  };
}
protocol babel mesh_babel {
  interface "cn*" {
    type wired;
    hello interval 1 s;
    update interval 4 s;
    extended next hop on;
  };
  ipv4 { import all; export all; };
}
EOF
    "$BIRD" -p -c "$OUT/$node.conf"
done

python3 - "$(ns left)" "$(ns relay)" "$(ns right)" <<'PY' &
import ctypes, fcntl, os, selectors, struct, sys

libc = ctypes.CDLL(None, use_errno=True)
def tun(namespace, peer):
    with open('/run/netns/' + namespace, 'rb') as ns:
        if libc.setns(ns.fileno(), 0x40000000):
            raise OSError(ctypes.get_errno(), 'setns')
    fd = os.open('/dev/net/tun', os.O_RDWR)
    # TUNSETIFF, IFF_TUN | IFF_NO_PI
    fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH22x', b'cn-' + peer, 0x1001))
    return fd

left, relay, right = sys.argv[1:]
wire = selectors.DefaultSelector()
for name, ns in [(b'left', left), (b'right', right)]:
    a, b = tun(ns, b'relay'), tun(relay, name)
    wire.register(a, selectors.EVENT_READ, b)
    wire.register(b, selectors.EVENT_READ, a)
while True:
    for key, _ in wire.select():
        os.write(key.data, os.read(key.fd, 65535))
PY
wire=$!
for _ in {1..50}; do
    ip -n "$(ns relay)" link show cn-right &>/dev/null && break
    kill -0 "$wire"
    sleep .1
done

for pair in "left relay 1" "relay left 2" "relay right 2" "right relay 3"; do
    read -r node peer id <<<"$pair"
    net=$(ns "$node")
    ip -n "$net" link set "cn-$peer" addrgenmode none
    ip -n "$net" addr add "fe80::$id/64" dev "cn-$peer" nodad
    ip -n "$net" link set "cn-$peer" mtu 1280 multicast on up
    [[ -z $(ip -n "$net" -4 -o addr show dev "cn-$peer") ]]
done
for node in "${nodes[@]}"; do
    ip netns exec "$(ns "$node")" "$BIRD" -f -c "$OUT/$node.conf" \
        -s "$OUT/$node.ctl" -P "$OUT/$node.pid" >"$OUT/$node.log" 2>&1 &
done

learned() {
    local route
    route=$(ip -n "$(ns "$1")" -4 route show exact "10.122.133.$3/32")
    [[ $route == *"via inet6 fe80::2 dev cn-relay"* && $route == *"src 10.122.133.$2"* ]]
}
for _ in {1..80}; do
    if learned left 1 3 && learned right 3 1; then
        ip netns exec "$(ns left)" ping -c 2 -W 2 10.122.133.3
        echo "PASS RFC 9229 forwarding with krt_prefsrc and IPv6 forwarding off"
        exit 0
    fi
    sleep .5
done
for node in "${nodes[@]}"; do
    cat "$OUT/$node.log"
    "$BIRDC" -s "$OUT/$node.ctl" show babel neighbors || true
    "$BIRDC" -s "$OUT/$node.ctl" show route all || true
    ip -n "$(ns "$node")" route
done
exit 1
