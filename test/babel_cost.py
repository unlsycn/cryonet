"""SPEC §7.3. Run in a private network + mount namespace via babel_cost_netns.sh."""

import json
import os
import re
import shlex
import signal
import socket
import subprocess as sp
import sys
import tempfile
from contextlib import contextmanager, suppress
from ipaddress import IPv6Address
from pathlib import Path
from time import monotonic, monotonic_ns, sleep

import netns_uapi

RELEASE = Path(__file__).resolve().parents[1] / "target/release"
BIN = os.getenv("BIN", RELEASE / "cryonet")
CRYOC = os.getenv("CRYOC", RELEASE / "cryoc")
COSTD = os.getenv("COSTD", RELEASE / "cryonet-costd")
BIRD = os.getenv("BIRD", "bird")
BIRDC = os.getenv("BIRDC", "birdc")
OUT = Path(os.environ["OUT"]).resolve()
HOSTS = {"cmcc": 71, "ct": 72, "r1": 35, "r2": 36, "lonicera": 33}
RELAYS = {"r1": 20, "r2": 60}
NET = "10.122.133.0/24"
DIRECT = ("cmcc", "lonicera")
LIFECYCLE = "cryonet::lifecycle"
# Babel gets eight Hellos (2 s) before Cryonet lowers carrier (5 Echo periods).
ECHO, LARGE, HANDSHAKE, REKEY, HELLO, WS_HELLO = 500, 1000, 900, 5000, 250, 400
FLOOR, OVERHEAD = 1280, 20 + 8 + 29
# §5.3 defaults. An isolated loss can leave a published cost inside this band.
DEADBAND = (1000 / 31 + 2000 / 30) / 2
processes = {}
ids = {}
start = monotonic()


def log(message):
    print(f"[{monotonic() - start:6.2f}s] {message}")


def run(*cmd, data=None):
    return sp.run(cmd, input=data, stdout=sp.PIPE, text=True, check=True, timeout=8).stdout


def in_ns(n, *args):
    return ("ip", "netns", "exec", f"ns-{n}", *args)


def ns(n, *args, **kwargs):
    return run(*in_ns(n, *args), **kwargs)


def launch(n, service, *args):
    with (OUT / n / f"{service}.log").open("a") as output:
        processes[n, service] = sp.Popen(
            in_ns(n, *args), stdout=output, stderr=sp.STDOUT
        )


@contextmanager
def worker(n, code, *args):
    p = sp.Popen(in_ns(n, sys.executable, "-c", code, *args))
    processes[n, "transfer"] = p
    try:
        yield p
    finally:
        del processes[n, "transfer"]
        if p.poll() is None:
            p.kill()
            p.wait()


def stop(n, service, sig=signal.SIGTERM):
    p = processes[n, service]
    p.send_signal(sig)
    p.wait(timeout=4)
    del processes[n, service]


def until(label, check, seconds=20):
    end = monotonic() + seconds
    while True:
        for name, proc in processes.items():
            if proc.poll() is not None:
                raise RuntimeError(f"{name} exited with {proc.returncode}")
        if check():
            return
        if monotonic() >= end:
            raise TimeoutError(label)
        sleep(0.08)


def ip(n):
    return f"10.122.133.{HOSTS[n]}"


def wan(n):
    return f"10.90.0.{HOSTS[n]}"


def sock(n, service):
    return runtime / f"{n}.{service}"


def query(n, request):
    return netns_uapi.query(sock(n, "ctl"), request)


def peer(n, remote):
    peers = query(n, "GetFullMeshPeers")["peers"]
    return next((p for p in peers if p["peer_id_hex"] == ids[remote]), {})


def ready(n, remote):
    return peer(n, remote).get("baseline_ready", False)


def confirmed(n, remote, mtu):
    p = peer(n, remote)
    return p.get("pmtu") == mtu and p["pmtu_verified"]


def shared_loss():
    return min(peer(*DIRECT)["tx_loss_ppm"] or 0, peer(*DIRECT[::-1])["rx_loss_ppm"] or 0)


def cost(n, remote):
    costs = (OUT / n / "cost.conf").read_text()
    m = re.search(rf'interface "cn-{remote}"\s*\{{[^}}]*rxcost (\d+)', costs)
    return int(m[1]) if m else 500


def healthy_direct():
    for a, b in (DIRECT, DIRECT[::-1]):
        p = peer(a, b)
        if not p.get("baseline_ready") or p["tx_loss_ppm"] != 0 or p["rx_loss_ppm"] != 0:
            return False
        baseline = 25 + p["rtt_ms"] + 0.5 * min(200, p["rtt_var_ms"] or 0)
        if abs(cost(a, b) - baseline) >= DEADBAND:
            return False
    return both(*DIRECT)


def fib(n, remote):
    return ns(n, "ip", "-4", "route", "show", "exact", ip(remote) + "/32").strip()


def via(n, remote, hop):
    routes = fib(n, remote)
    return ("linkdown" not in routes and f"dev cn-{hop} " in routes and f"src {ip(n)}" in routes
            and "via inet6 fe80:" in routes)


def both(a, b, relay=None):
    return via(a, b, relay or b) and via(b, a, relay or a)


def ping(n, remote):
    ns(n, "ping", "-q", "-c2", "-i.1", "-W1", ip(remote))


def cert(*args):
    return run(CRYOC, "cert", *args)


def sign(n, root, target):
    cert("sign", "--ca-crt", root / "ca.crt", "--ca-key", root / "ca.key",
         "--name", n, "--ip", ip(n), *(["--caps", "relay"] if n in RELAYS else []),
         "--out-key", target / "node.key", "--out-crt", target / "node.crt")


def daemon(n):
    d = OUT / n
    # Two independent transit choices and a direct fallback to the service node.
    seeds = {
        "cmcc": ["r1", "r2", "lonicera"], "ct": ["lonicera"],
        "r1": ["lonicera"], "r2": ["lonicera"], "lonicera": [],
    }
    args = [arg for s in seeds[n] for arg in ("--servers", f"{s}@ws://{wan(s)}:2333")]
    sock(n, "ctl").unlink(missing_ok=True)
    launch(n, "cryonet", "env", "CRYONET_LOG_FORMAT=json", f"RUST_LOG=warn,{LIFECYCLE}=debug",
           BIN, "--ca", d / "trust.crt", "--cert", d / "node.crt",
           "--key", d / "node.key", "--network-cidr", NET, "--blocklist-file", d / "deny",
           "--ctl-path", sock(n, "ctl"), "--listen", "0.0.0.0:2333", "--udp-port-range", "30000-31000",
           "--echo-ms", str(ECHO), "--large-ms", str(LARGE), "--rekey-ms", str(REKEY),
           "--handshake-ms", str(HANDSHAKE), "--ws-hello-ms", str(WS_HELLO), *args)
    until(f"{n} UAPI", lambda: sock(n, "ctl").is_socket())


def bird_config(n):
    admissions = []
    for other in sorted(HOSTS.keys() - {n}):
        allowed = f"net ~ [ {NET}{{32,32}} ]" if other in RELAYS else f"net = {ip(other)}/32"
        admissions.append(f'if ifname = "cn-{other}" && {allowed} then accept;')
    # Leak a real static route into Babel from an ordinary neighbor. Importers
    # must reject it even when the sender deliberately bypasses its policy.
    forged = "10.122.133.98/32"
    static = f"protocol static rogue {{ ipv4; route {forged} blackhole; }}" if n == "ct" else ""
    extra = f"if net = {forged} then accept;" if n == "ct" else ""
    if n in RELAYS:
        extra = f"if net ~ [ {NET}{{32,32}} ] then accept;"
    return f"""
router id {ip(n)};
log stderr all;
protocol device {{}}
protocol direct mesh_local {{ interface "mesh0"; ipv4; }}
{static}
protocol kernel kernel4 {{
  scan time 1;
  ipv4 {{
    import none;
    export filter {{
      if source != RTS_BABEL then reject;
      krt_prefsrc = {ip(n)};
      accept;
    }};
  }};
}}
protocol babel mesh_babel {{
  randomize router id yes;
  include "{OUT / n / 'cost.conf'}";
  interface "cn*" {{
    type wired; hello interval {HELLO} ms; update interval {HELLO * 4} ms;
    limit 12; extended next hop on; rxcost 500;
  }};
  ipv4 {{
    import keep filtered on;
    import filter {{
      if net = {ip(n)}/32 then reject;
      {" ".join(admissions)}
      reject;
    }};
    export filter {{
      if net = {ip(n)}/32 then accept;
      {extra}
      reject;
    }};
  }};
}}
"""


def bird(n):
    conf = OUT / n / "bird.conf"
    run(BIRD, "-p", "-c", conf)
    launch(n, "bird", BIRD, "-f", "-c", conf, "-s", sock(n, "bird"), "-P", sock(n, "pid"))
    until(f"{n} BIRD", lambda: sock(n, "bird").is_socket())


def costd(n):
    launch(n, "costd", COSTD, sock(n, "ctl"), OUT / n / "birdc",
           "--config", OUT / n / "cost.conf", "--babel-hello-ms", str(HELLO),
           "--relay-penalty", str(RELAYS.get(n, 0)))


def nft(n, rules):
    ns(n, "nft", "-f", "-", data=rules + "\n")


def counter(n, name):
    resp = ns(n, "nft", "-j", "list", "counter", "inet", "test", name)
    return json.loads(resp)["nftables"][-1]["counter"]["packets"]


def setup(n):
    d = OUT / n
    d.mkdir()
    sign(n, OUT, d)
    ids[n] = json.loads(cert("inspect", d / "node.crt", "--json"))["node_id"]
    (d / "trust.crt").write_bytes((OUT / "ca.crt").read_bytes())
    (d / "deny").touch()
    (d / "cost.conf").touch()
    (d / "bird.conf").write_text(bird_config(n))
    wrapper = d / "birdc"
    wrapper.write_text(f'#!/usr/bin/env bash\nexec {shlex.quote(BIRDC)} -s {sock(n, "bird")} "$@"\n')
    wrapper.chmod(0o755)
    run("ip", "netns", "add", "ns-" + n)
    run("ip", "link", "add", n, "type", "veth", "peer", "name", "wan", "netns", "ns-" + n)
    run("ip", "link", "set", n, "master", "br0", "up")
    ns(n, "ip", "link", "set", "lo", "up")
    ns(n, "ip", "addr", "add", wan(n) + "/24", "dev", "wan")
    ns(n, "ip", "link", "set", "wan", "up")
    ns(n, "ip", "route", "add", "default", "via", "10.90.0.254")
    ns(n, "ip", "link", "add", "mesh0", "type", "dummy")
    ns(n, "ip", "addr", "add", ip(n) + "/32", "dev", "mesh0")
    ns(n, "ip", "link", "set", "mesh0", "up")
    ns(n, "ip", "route", "add", "unreachable", NET, "metric", "4096")
    ns(n, "sysctl", "-qw", f"net.ipv4.ip_forward={int(n in RELAYS)}",
       "net.ipv6.conf.all.forwarding=0", "net.ipv4.conf.all.rp_filter=2")
    forward = ""
    if n in RELAYS:
        forward = f"""
        iifname "cn*" oifname "cn*" ip saddr {NET} ip daddr {NET} tcp flags syn tcp option maxseg size set rt mtu
        iifname "cn*" oifname "cn*" ip saddr {NET} ip daddr {NET} ct state untracked counter name transit accept"""
    nft(n, f"""
table inet test {{
    counter transit {{}}
    counter leaks {{}}
    counter lost {{}}
    chain pre {{
        type filter hook prerouting priority raw; policy accept;
        iifname "cn*" ip saddr {NET} ip daddr {NET} fib daddr type != local notrack
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
        {forward}
    }}
    chain observe {{
        type filter hook output priority filter; policy accept;
        oifname "wan" ip daddr {NET} counter name leaks
    }}
    chain impair {{ type filter hook output priority raw; policy accept; }}
}}
""")


def configure_underlay():
    # Give only the client pair IPv6, so the other paths stay independently
    # controllable by IPv4 endpoint. Delay values are RTTs, imposed at one end.
    for n in ("cmcc", "ct"):
        ns(n, "ip", "addr", "add", f"fd90::{HOSTS[n]}/64", "dev", "wan", "nodad")
    ns("r2", "tc", "qdisc", "add", "dev", "wan", "root", "netem", "delay", "32ms")
    ns("cmcc", "tc", "qdisc", "add", "dev", "wan", "root", "handle", "1:", "prio",
       "bands", "5", "priomap", *(["0"] * 16))
    for band, family, addr, delay in [(2, "ip", wan("ct"), 180), (3, "ipv6", "fd90::72", 35),
                                      (4, "ip", wan("lonicera"), 0)]:
        ns("cmcc", "tc", "qdisc", "add", "dev", "wan", "parent", f"1:{band}",
           "handle", f"{band}0:", "netem", "delay", f"{delay}ms")
        ns("cmcc", "tc", "filter", "add", "dev", "wan", "parent", "1:", "protocol", family,
           "prio", str(band), "flower", "dst_ip", addr, "flowid", f"1:{band}")
    # The second hop's usable MTU is 1417 - IPv4 - UDP - authenticated frame.
    for a, b in [("r1", "lonicera"), ("lonicera", "r1")]:
        nft(a, f"add rule inet test observe ip daddr {wan(b)} ip protocol udp ip length > 1417 drop")


def impair(rule=""):
    rules = "flush chain inet test impair"
    if rule:
        rules += f"\nadd rule inet test impair ip daddr {wan('lonicera')} ip protocol udp {rule} counter name lost drop"
    nft("cmcc", rules)


def test_warmup():
    log("3  Cold start with one-way and two-way large-packet black holes")
    impair(f"ip length > {FLOOR - 16 + OVERHEAD}")
    symmetric = [("ct", "r2"), ("r2", "ct")]
    for a, b in symmetric:
        nft(a, f"add rule inet test impair ip daddr {wan(b)} ip protocol udp ip length >= 1250 drop")
    for n in HOSTS:
        bird(n)
        daemon(n)
        costd(n)

    def warm():
        costs = [cost(*pair) for pair in (DIRECT, DIRECT[::-1], *symmetric)]
        assert min(costs) >= 500, f"premature cold-path promotion {costs}"
        return min(costs) > 500 and ready("cmcc", "r1") and ready("r1", "cmcc")

    until("cold black hole must escape above 500", warm)
    until("healthy cold path did not bypass recovery",
          lambda: max(cost("cmcc", "r1"), cost("r1", "cmcc")) < 100, 1.5)
    until("five-node mesh", lambda: all(
        query(n, "GetStats")["fullmesh"]["connected"] == 4 for n in HOSTS))
    for n in HOSTS:
        expected = str(IPv6Address((0xfe80 << 112) | int(ids[n], 16)))
        links = json.loads(ns(n, "ip", "-j", "-6", "addr", "show", "scope", "link"))
        addresses = {
            link["ifname"]: [a["local"] for a in link["addr_info"] if "local" in a]
            for link in links if link.get("ifname", "").startswith("cn-")
        }
        for p in query(n, "GetFullMeshPeers")["peers"]:
            assert addresses.get(p["interface"]) == [expected], (n, expected, addresses)
            local, remote = int(ids[n], 16), int(p["peer_id_hex"], 16)
            assert p["initiator"] == ((local < remote) ^ bool((local ^ remote) & 1))
            assert p["cert_capabilities"] == int(p["peer_name"] in RELAYS)
    assert netns_uapi.candidate(peer("cmcc", "ct")).hostname == "fd90::72"
    assert netns_uapi.candidate(peer("ct", "cmcc")).hostname == "fd90::71"
    until("one-way loss publication", lambda: shared_loss() >= 468750)
    until("two-way black hole", lambda: all(
        (peer(a, b)["tx_loss_ppm"] or 0) >= 468750 for a, b in symmetric))
    for pair in (DIRECT, DIRECT[::-1], *symmetric):
        assert not ready(*pair) and cost(*pair) > 500
    for a, _ in symmetric:
        nft(a, "flush chain inet test impair")
    paths("r1")


def paths(relay=None, timeout=20):
    until(f"bidirectional {relay or 'direct'} and direct CT routes",
          lambda: both(*DIRECT, relay) and both("ct", "lonicera"), timeout)
    before = counter(relay, "transit") if relay else None
    ping(*DIRECT)
    ping("ct", "lonicera")
    if relay:
        assert counter(relay, "transit") > before


def test_floor():
    log("2  Forward floor - 16 bytes, black-hole the floor, then restore exactly the floor")
    p = peer(*DIRECT)
    assert p["pmtu"] == FLOOR and not p["pmtu_verified"] and p["mtu_state"] == "floor_fallback"
    assert f"mtu {FLOOR} " in ns("cmcc", "ip", "link", "show", "cn-lonicera")
    assert shared_loss() >= 468750 and min(cost(*DIRECT), cost(*DIRECT[::-1])) > 500
    # Pin both directions while Babel avoids this path. Count actual received
    # IP packets independently so a reverse-path failure cannot mask delivery.
    for a, b in (DIRECT, DIRECT[::-1]):
        ns(a, "ip", "route", "add", "table", "77", ip(b), "dev", "cn-" + b, "src", ip(a))
        ns(a, "ip", "rule", "add", "to", ip(b), "lookup", "77")
        nft(a, f"""
add counter inet test smaller
add counter inet test floor
add rule inet test pre iifname "cn-{b}" udp dport 4556 ip length {FLOOR - 16} counter name smaller
add rule inet test pre iifname "cn-{b}" udp dport 4556 ip length {FLOOR} counter name floor
""")

    def probe(a, b, expected):
        ns(a, sys.executable, "-c", """
import socket, sys
for size in sys.argv[3:]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind((sys.argv[1], 0))
        udp.sendto(bytes(int(size) - 28), (sys.argv[2], 4556))
""", ip(a), ip(b), str(FLOOR), str(FLOOR - 16))
        sleep(ECHO / 1000)
        received = (counter(b, "floor"), counter(b, "smaller"))
        log(f"{a} -> {b} received at floor and floor - 16: {received}, expected {expected}")
        assert received == expected

    probe(*DIRECT, (0, 1))
    probe(*DIRECT[::-1], (1, 1))
    impair(f"ip length > {FLOOR + OVERHEAD}")
    until("periodic PMTU recheck of the exact floor", lambda: confirmed(*DIRECT, FLOOR),
          (6 * LARGE + 2 * ECHO) / 1000)
    assert peer(*DIRECT)["conn_gen"] == p["conn_gen"]
    probe(*DIRECT, (1, 2))
    for a, b in (DIRECT, DIRECT[::-1]):
        ns(a, "ip", "rule", "del", "to", ip(b), "lookup", "77")
        ns(a, "ip", "route", "flush", "table", "77")
    impair()


def test_filters():
    log("9  Reject a neighbor's unauthorized advertisement and forged sources")
    forged = "10.122.133.98/32"
    assert forged in run(OUT / "ct" / "birdc", "show route export mesh_babel")
    for n in sorted(HOSTS.keys() - {"ct"}):
        until(f"{n} rejected route", lambda:
              forged in run(OUT / n / "birdc", "show route filtered"))
        assert not ns(n, "ip", "route", "show", "exact", forged)
    link_local = str(IPv6Address((0xfe80 << 112) | int(ids["lonicera"], 16)))
    # Removing a TUN's last IPv4 address flushes its RFC 9229 kernel routes.
    # Keep the interfaces unnumbered and bind the test source on loopback.
    for addr, dst, dev in [
        ("10.122.133.97/32", ip("lonicera"), "lo"),
        ("fe80::dead/128", link_local, "cn-lonicera"),
    ]:
        before = peer("lonicera", "ct")["spoofed_packets_dropped"]
        ns("ct", "ip", "addr", "add", addr, "dev", dev, *(["nodad"] if ":" in addr else []))
        ns("ct", sys.executable, "-c", """
import socket, sys
src, dst = sys.argv[1:]
v6 = ":" in src
scope = (0, socket.if_nametoindex("cn-lonicera")) if v6 else ()
with socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.bind((src, 0, *scope))
    udp.sendto(b"test", (dst, 5555, *scope))
""", addr.split("/")[0], dst)
        ns("ct", "ip", "addr", "del", addr, "dev", dev)
        until("spoof counter", lambda: peer("lonicera", "ct")["spoofed_packets_dropped"] > before)


def test_restart():
    log("10, 12  Withdraw every remote route and restart BIRD and costd independently")
    session = query("cmcc", "GetFullMeshPeers")["session"]
    stop("cmcc", "bird")
    until("no remote /32", lambda: not ns("cmcc", "ip", "route", "show", "proto", "bird"))
    ns("cmcc", sys.executable, "-c", """
import errno,socket,sys,time
wan = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
wan.bind(("wan", 0))
wan.settimeout(.1)
for host in sys.argv[1:]:
    try:
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'test', (host, 8000))
    except OSError as e:
        assert e.errno == errno.EHOSTUNREACH, e
    else:
        raise AssertionError('route leaked')
deadline = time.monotonic() + .15
while time.monotonic() < deadline:
    try:
        packet = wan.recv(65535)
    except TimeoutError:
        break
    if packet[12:14] == bytes.fromhex('0800'):
        assert packet[30:33] != bytes((10,122,133)), 'overlay leaked onto wan'
""", *(ip(n) for n in HOSTS if n != "cmcc"))
    assert counter("cmcc", "leaks") == 0
    bird("cmcc")
    paths("r1")
    stop("cmcc", "costd")
    (OUT / "cmcc" / "cost.conf").write_text("")
    costd("cmcc")
    until("costd republished", lambda: cost(*DIRECT) > 500)
    paths("r1")
    assert query("cmcc", "GetFullMeshPeers")["session"] == session


def test_roaming():
    log("8  IPv6 won over slower IPv4. Remap each UDP source port separately")
    for sender, receiver, port in [("cmcc", "ct", 41001), ("ct", "cmcc", 41002)]:
        before = peer(receiver, sender)
        old_port = netns_uapi.candidate(before).port
        nft(sender, f"""
add rule inet test impair ip6 daddr fd90::{HOSTS[receiver]} udp sport {old_port} udp sport set {port}
add rule inet test pre ip6 saddr fd90::{HOSTS[receiver]} udp dport {port} udp dport set {old_port}
""")

        def roamed():
            now = peer(receiver, sender)
            if now["roamed_count"] <= before["roamed_count"]:
                return False
            endpoint = netns_uapi.candidate(now)
            assert endpoint.hostname == f"fd90::{HOSTS[sender]}" and endpoint.port == port
            assert now["local_path_gen"] > before["local_path_gen"]
            assert now["remote_path_gen"] == before["remote_path_gen"]
            assert not now["baseline_ready"]
            return True
        until("authenticated port change and quality reset", roamed)
        until("remote generation and baseline", lambda:
              peer(sender, receiver)["remote_path_gen"] == peer(receiver, sender)["local_path_gen"]
              and ready(sender, receiver) and ready(receiver, sender))
    # Remove both source translations to restore the initial endpoints.
    for n in ("cmcc", "ct"):
        nft(n, "flush chain inet test impair")
    until("restored endpoints", lambda: all(
        netns_uapi.candidate(peer(a, b)).port not in (41001, 41002)
        for a, b in [("cmcc", "ct"), ("ct", "cmcc")]))


def lifecycle(n, remote, since):
    with (OUT / n / "cryonet.log").open() as stream:
        for line in stream:
            record = json.loads(line)
            if record.get("target") == LIFECYCLE:
                fields = record["fields"]
                if fields["peer_id"] == ids[remote] and fields["monotonic_ns"] >= since:
                    yield fields


def reboot(victim, survivor, *, indirect=False):
    pair = {victim: survivor, survivor: victim}
    until("healthy path before restart", lambda: all(ready(a, b) for a, b in pair.items()))
    old = peer(survivor, victim)
    assert old["rtt_ms"] <= 20
    assert any(link["node"] == ids[victim] for link in query(survivor, "GetLinks")) != indirect
    if indirect:
        assert old["initiator"], "only a restarted responder sends WakeupHint"
    probe = ECHO / 4  # 4 * RTT <= 80 ms on these undelayed paths.
    handoff = HANDSHAKE / 5 + ECHO
    budget = WS_HELLO + probe + handoff
    boots = {survivor: query(survivor, "GetFullMeshPeers")["session"]}

    stop(victim, "cryonet", signal.SIGKILL)
    t = monotonic_ns()
    daemon(victim)
    boots[victim] = query(victim, "GetFullMeshPeers")["session"]
    assert boots[victim] != old["peer_session"]
    until(f"{victim} boot ID recovery", lambda:
          peer(survivor, victim).get("peer_session") == boots[victim]
          and all(peer(a, b).get("state") == "Connected" for a, b in pair.items()), budget / 1000)
    # Before Babel starts, the only possible path is the newly committed TUN.
    for a, b in pair.items():
        ns(a, "ip", "route", "replace", ip(b) + "/32", "dev", "cn-" + b, "src", ip(a))
    for a, b in pair.items():
        ns(a, "ping", "-q", "-c1", "-W1", ip(b))
    elapsed = (monotonic_ns() - t) / 1e6
    events = {a: list(lifecycle(a, b, t)) for a, b in pair.items()}

    def event(n, name, **fields):
        for e in events[n]:
            if e["event"] == name and fields.items() <= e.items():
                return e["monotonic_ns"]
        raise AssertionError(f"{n} missing {name} {fields} in {events[n]}")

    # WakeupHint challenges the old path. Direct WS authentication identifies the new boot.
    observed = (event(survivor, "wakeup_challenge", peer_boot_id=old["peer_session"]) if indirect else
                event(survivor, "peer_boot_authenticated", peer_boot_id=boots[victim]))
    current = peer(survivor, victim)
    generation = dict(initiator_boot_id=boots[survivor if current["initiator"] else victim],
                      conn_gen=current["conn_gen"], key_epoch=current["key_epoch"])
    starts = {n: event(n, "full_connect_started", **generation) for n in pair}
    commits = [event(a, "path_committed", peer_boot_id=boots[b], **generation) for a, b in pair.items()]
    trigger = (starts[survivor] - observed) / 1e6
    negotiate = (max(commits) - min(starts.values())) / 1e6
    log(f"{victim} restarted opposite {survivor}, trigger {trigger:.1f} ms, "
        f"handoff {negotiate:.1f} ms, bidirectional traffic {elapsed:.1f} ms")
    assert 0 <= trigger <= 100 + (probe if indirect else 0)
    assert 0 <= negotiate <= handoff
    assert elapsed <= budget


def test_reboots():
    log("7  Unimpaired restart in both roles, then a responder two WS hops away")
    daemon("lonicera")
    daemon("ct")
    reboot("ct", "lonicera")
    reboot("lonicera", "ct")
    daemon("r1")
    reboot("r1", "ct", indirect=True)
    for n in ("ct", "r1", "lonicera"):
        stop(n, "cryonet")


def drop_probe(target):
    # PMTU rechecks have the same wire length. Retry the one-shot drop if
    # the sender reports no quality loss after a full probe timeout.
    for _ in range(2):
        lost = counter("cmcc", "lost")
        impair("ip length 1500 numgen inc mod 10000 0")
        until("one full-sized datagram dropped", lambda: counter("cmcc", "lost") == lost + 1, 3)
        impair()
        deadline = monotonic() + ECHO / 1000
        while monotonic() < deadline:
            assert ready(*DIRECT) and ready(*DIRECT[::-1]), "burst reset a latched baseline"
            if peer(*DIRECT)["tx_loss_ppm"] >= target:
                until("loss synchronized", lambda: shared_loss() >= target, 2 * ECHO / 1000)
                return
            sleep(.025)
    raise AssertionError(f"quality loss never reached {target} ppm")


def test_tcp():
    log("1, 2, 11  One loss stays direct, then sustained loss moves a live TCP stream")
    until("direct baseline with clean loss windows", healthy_direct, 50)
    paths()
    assert confirmed(*DIRECT, 1500 - OVERHEAD)
    until("small second hop", lambda: confirmed("r1", "lonicera", 1360))
    assert "mtu 1360 " in ns("r1", "ip", "link", "show", "cn-lonicera")
    before = [cost(*DIRECT), cost(*DIRECT[::-1])]
    drop_probe(31250)
    sleep(2 * ECHO / 1000)
    assert shared_loss() == 31250
    assert [cost(*DIRECT), cost(*DIRECT[::-1])] == before
    paths()

    # Observe the forwarding kernel's feedback at the original TCP sender.
    nft("cmcc", f"""
add counter inet test ptb
add rule inet test pre iifname "cn-r1" ip daddr {ip("cmcc")} icmp type destination-unreachable icmp code 4 @th,48,16 1360 counter name ptb
""")

    # Send and acknowledge blocks continuously on a single connection. Stop
    # only after a final full block traverses the smaller relay path.
    server = """
import socket,sys
with socket.create_server((sys.argv[1], 4555)) as s:
    conn, _ = s.accept()
    with conn, conn.makefile("rb") as stream:
        while block := stream.read(1 << 20):
            assert block == b"x" * (1 << 20)
            conn.sendall(b'ok')
"""
    client = """
import socket,sys,time,pathlib
with socket.socket() as s:
    # 1400-byte IP packets exceed the relay MTU but miss the 1500-byte outer drop rule.
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1360)
    s.settimeout(20)
    s.connect((sys.argv[1], 4555))
    def transfer():
        s.sendall(b"x" * (1 << 20))
        assert s.recv(2,socket.MSG_WAITALL) == b'ok'
    transfer()
    pathlib.Path(sys.argv[2]).touch()
    while not pathlib.Path(sys.argv[3]).exists():
        transfer()
        time.sleep(.05)
    transfer()
"""
    with worker("lonicera", server, ip("lonicera")) as srv:
        until("TCP listener", lambda: ":4555" in ns("lonicera", "ss", "-ltn"))
        with worker("cmcc", client, ip("lonicera"), runtime / "ready", runtime / "continue") as cli:
            until("first MiB delivered over direct path", lambda: (runtime / "ready").exists())
            # One more loss in the same slow window crosses the deadband.
            drop_probe(62500)
            until("bidirectional penalty", lambda:
                  shared_loss() >= 62500 and cost(*DIRECT) > before[0] and cost(*DIRECT[::-1]) > before[1])
            paths("r1")
            until("TCP adapted to smaller relay PMTU", lambda:
                  "pmtu:1360" in ns("cmcc", "ss", "-tin", "dst", ip("lonicera")))
            assert counter("cmcc", "ptb") > 0
            (runtime / "continue").touch()
            assert cli.wait(timeout=20) == 0 and srv.wait(timeout=5) == 0

    # Force the next connection to start with a fresh PMTU cache.
    ns("cmcc", "ip", "route", "flush", "cache")
    nft("lonicera", """
add counter inet test clamped
add rule inet test pre iifname "cn-r1" tcp flags syn tcp option maxseg size 1320 counter name clamped
""")
    ns("cmcc", sys.executable, "-c", """
import socket,sys
s = socket.socket()
s.settimeout(1)
s.connect_ex((sys.argv[1], 4999))
""", ip("lonicera"))
    assert counter("lonicera", "clamped") > 0

    log("2  Restore the direct route after the measured loss ages out")
    impair()
    until("both direct costs recovered", healthy_direct, 45)
    paths()
    log("1  CMCC delay and 15% one-way random loss on large UDP packets only")
    impair("ip length >= 1250 numgen random mod 100 < 15")
    until("random loss alone selects R1", lambda:
          shared_loss() >= 62500 and both(*DIRECT, "r1"), 60)
    paths("r1")
    delay("65ms")
    until("CMCC direct RTT reflects netem delay", lambda: peer(*DIRECT)["rtt_ms"] >= 50)
    paths("r1")
    impair("ip length >= 1250")
    until("100% one-way black hole", lambda: min(cost(*DIRECT), cost(*DIRECT[::-1])) > 500)
    paths("r1")


def delay(value):
    ns("cmcc", "tc", "qdisc", "change", "dev", "wan", "parent", "1:4",
       "handle", "40:", "netem", "delay", value)


def test_control():
    log("5  Slow direct WebSocket sends rekey over R1")
    delay("160ms")
    until("IGP via R1", lambda: all(
        query(a, "GetRoutes").get(ids[b]) == ids["r1"] for a, b in (DIRECT, DIRECT[::-1])))
    assert any(link["node"] == ids["lonicera"] and link["alive"] for link in query("cmcc", "GetLinks"))
    before = peer(*DIRECT)["key_epoch"]
    forwarded = query("r1", "GetStats")["mesh"]["forwarded"]
    until("rekey via IGP", lambda: peer(*DIRECT)["key_epoch"] > before, 12)
    assert query("r1", "GetStats")["mesh"]["forwarded"] > forwarded
    delay("0ms")
    log("5  Keep UDP forwarding during a control outage and rekey on recovery")
    for n in HOSTS:
        nft(n, """add chain inet test outage { type filter hook output priority filter; }
add rule inet test outage oifname "wan" ip protocol tcp drop""")
    until("no WS neighbors", lambda: all(not query(n, "GetLinks") for n in HOSTS))
    p = peer("ct", "lonicera")
    tun = json.loads(ns("ct", "ip", "-j", "link", "show", "cn-lonicera"))[0]["ifindex"]
    # Span six soft rekey intervals while staying below the hard key lifetime.
    end = monotonic() + 6 * REKEY / 1000
    while monotonic() < end:
        ping("ct", "lonicera")
        sleep(.9)
    current = peer("ct", "lonicera")
    assert json.loads(ns("ct", "ip", "-j", "link", "show", "cn-lonicera"))[0]["ifindex"] == tun
    assert current["peer_session"] == p["peer_session"]
    assert current["key_epoch"] == p["key_epoch"] and current["conn_gen"] == p["conn_gen"]
    for n in HOSTS:
        nft(n, "flush chain inet test outage")
    until("rekey after control recovery", lambda:
          peer("ct", "lonicera")["key_epoch"] > p["key_epoch"])
    ping("ct", "lonicera")
    paths("r1")


def babel_via(n, remote, hop):
    route = run(OUT / n / "birdc", f"show route primary where net = {ip(remote)}/32")
    return "[mesh_babel " in route and f"on cn-{hop}" in route


def test_failover():
    log("4, 6  Kill R1, then R2, leaving direct data and lighthouse fallback")
    directions = (DIRECT, DIRECT[::-1])
    for dead, via_node in [("r1", "r2"), ("r2", None)]:
        stop(dead, "cryonet", signal.SIGKILL)
        killed = monotonic()
        until(f"Babel withdrawal of {dead}", lambda: all(
            babel_via(a, b, via_node or b) for a, b in directions), HELLO * 8 / 1000)
        selected = monotonic()
        log(f"Babel selected {via_node or 'direct'} both ways after {selected - killed:.3f}s")
        for a, b in directions:
            link = json.loads(ns(a, "ip", "-j", "link", "show", "cn-" + dead))[0]
            assert "LOWER_UP" in link["flags"], f"{a} lost carrier before Babel withdrew {dead}"
            log(f"{a} FIB at Babel selection: {fib(a, b) or 'absent'}")
        until(f"kernel withdrawal of {dead}", lambda: both(*DIRECT, via_node), 4)
        log(f"Kernel installed both routes {monotonic() - selected:.3f}s after Babel selection")
        paths(via_node, timeout=4)

    def direct_igp():
        return all(query(a, "GetRoutes").get(ids[b]) == ids[b] for a, b in directions)

    until("direct IGP routes after relay loss", direct_igp)
    before = peer(*DIRECT)
    until("direct rekey after relay loss", lambda: all(
        peer(a, b)["key_epoch"] > before["key_epoch"] for a, b in directions), 12)
    assert peer(*DIRECT)["conn_gen"] == before["conn_gen"]
    assert direct_igp()
    paths()


def test_rotation():
    log("12  Add a CA, rotate a live identity, then withdraw the old CA")
    new = OUT / "new"
    new.mkdir()
    cert("ca", "--name", "replacement", "--subnets", NET,
         "--out-crt", new / "ca.crt", "--out-key", new / "ca.key")
    for n in ("cmcc", "lonicera", "ct"):
        (OUT / n / "trust.crt").write_bytes((OUT / "ca.crt").read_bytes() + (new / "ca.crt").read_bytes())
        processes[n, "cryonet"].send_signal(signal.SIGHUP)
    for n, other in DIRECT, DIRECT[::-1]:
        old = peer(other, n)["key_epoch"]
        sign(n, new, new)
        for ext in ("crt", "key"):
            (new / f"node.{ext}").replace(OUT / n / f"node.{ext}")
        expiry = json.loads(cert("inspect", OUT / n / "node.crt", "--json"))["not_after"]
        processes[n, "cryonet"].send_signal(signal.SIGHUP)
        until(f"{n} renewed", lambda:
              peer(other, n)["key_epoch"] > old and peer(other, n)["cert_not_after_unix_secs"] == expiry)
        ping(other, n)
    until("old CA peer still connected", lambda: ready("lonicera", "ct"))
    (OUT / "lonicera" / "trust.crt").write_bytes((new / "ca.crt").read_bytes())
    processes["lonicera", "cryonet"].send_signal(signal.SIGHUP)
    until("old CA withdrawn", lambda: peer("lonicera", "ct").get("state") != "Connected"
          and all(link["node"] != ids["ct"] for link in query("lonicera", "GetLinks")))
    ping(*DIRECT)
    fp = json.loads(cert("inspect", OUT / "cmcc" / "node.crt", "--json"))["fingerprint"]
    (OUT / "lonicera" / "deny").write_text(fp + "\n")
    processes["lonicera", "cryonet"].send_signal(signal.SIGHUP)
    until("revoked data session", lambda: peer(*DIRECT[::-1]).get("state") != "Connected"
          and all(link["node"] != ids["cmcc"] for link in query("lonicera", "GetLinks")))


def main():
    if not __debug__ or os.getenv("CRYONET_NETNS_WRAPPED") != "1":
        sys.exit("Use test/run-netns.sh with Python assertions enabled")
    cert("ca", "--name", "lab", "--subnets", NET, "--out-crt", OUT / "ca.crt", "--out-key", OUT / "ca.key")
    run("ip", "link", "add", "br0", "type", "bridge")
    run("ip", "addr", "add", "10.90.0.254/24", "dev", "br0")
    run("ip", "link", "set", "br0", "up")
    for n in HOSTS:
        setup(n)
    test_reboots()
    if sys.argv[1:] == ["--reboots-only"]:
        log("PASS restart timing")
        return
    configure_underlay()
    test_warmup()
    test_filters()
    test_restart()
    test_floor()
    test_roaming()
    test_tcp()
    test_control()
    test_failover()
    test_rotation()
    log("PASS five-node acceptance")


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    with tempfile.TemporaryDirectory(prefix="cn-") as tmp:
        runtime = Path(tmp)
        try:
            main()
        except Exception:
            for node in HOSTS:
                if (node, "cryonet") in processes:
                    print(f"--- {node} ---")
                    for command in ("full-mesh-peers", "routes", "igp-routes", "igp-status"):
                        with suppress(sp.TimeoutExpired):
                            sp.run([CRYOC, "-c", sock(node, "ctl"), command], timeout=3)
                    sp.run(in_ns(node, "ip", "route"))
                    sp.run(in_ns(node, "ip", "-6", "-o", "addr", "show"))
                    sp.run([OUT / node / "birdc", "show", "babel", "neighbors"])
                    sp.run([OUT / node / "birdc", "show", "babel", "interfaces"])
                    sp.run([OUT / node / "birdc", "show", "route"])
            raise
        finally:
            for process in processes.values():
                process.kill()
            for process in processes.values():
                process.wait()
            for node in HOSTS:
                sp.run(["ip", "netns", "del", "ns-" + node])
            sp.run(["ip", "link", "del", "br0"])
