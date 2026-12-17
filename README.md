<div align="center">

# Cryonet

Decentralized encrypted link layer for dynamic routing meshes.

[Certificates](#certificates) · [Quick start](#quick-start) · [NixOS](#nixos) · [Routing](#routing) · [CLI](#cli) · [Build](#build)

</div>

---

Cryonet connects peers over encrypted UDP tunnels and exposes one point-to-point Linux TUN interface per peer (for example, `cn-r1`). Nodes discover each other and exchange handshake signaling over a WebSocket control mesh, punch through NAT with built-in STUN, and authenticate both planes with `Noise_XX` and an offline CA.

Cryonet provides links, not routes. Direct connectivity between every pair is opportunistic; end-to-end reachability and dynamic failover are handled by a routing daemon such as BIRD running Babel over the `cn*` interfaces, paired with `cryonet-costd` to feed live RTT and packet-loss metrics into Babel link costs.

## Certificates

Keep the root CA private key offline. Generate each node's X25519 keypair locally and sign only its public key:

```bash
# Create a root CA (offline)
cryoc cert ca \
  --name example \
  --subnets 10.122.133.0/24 \
  --out-crt ca.crt \
  --out-key ca.key

# Generate a keypair on the node
cryoc cert keygen --out-key seed.key --out-pub seed.pub

# Sign the node certificate (add --caps relay for transit nodes)
cryoc cert sign \
  --ca-crt ca.crt \
  --ca-key ca.key \
  --name seed \
  --ip 10.122.133.1 \
  --caps relay \
  --in-pub seed.pub \
  --out-crt seed.crt
```

Send `SIGHUP` to `cryonet` to hot-reload `--ca`, `--cert`, `--key`, and `--blocklist-file` without interrupting active sessions.

## Quick start

On a publicly reachable bootstrap node (with WebSocket and built-in STUN enabled):

```bash
cryonet \
  --ca ca.crt \
  --cert seed.crt \
  --key seed.key \
  --network-cidr 10.122.133.0/24 \
  --listen 0.0.0.0:2333 \
  --stun-listen 0.0.0.0:3478
```

On any other node:

```bash
cryonet \
  --ca ca.crt \
  --cert laptop.crt \
  --key laptop.key \
  --network-cidr 10.122.133.0/24 \
  --servers seed@ws://seed.example.com:2333 \
  --stun-servers stun:seed.example.com:3478
```

Prefixing `--servers` with `<name>@` pins the expected certificate name of the bootstrap peer. At least one server in `--servers` must be reachable to join the control mesh.

## NixOS

Add `inputs.cryonet.url = "github:unlsycn/cryonet";` to your flake and include
`cryonet.nixosModules.default` in the modules passed to `nixpkgs.lib.nixosSystem`.
For the laptop in the quick start, add the following to `configuration.nix`.

```nix
{
  services.cryonet = {
    enable = true;
    settings = {
      ca = ./ca.crt;
      cert = ./laptop.crt;
      key = "/run/secrets/laptop.key";
      network-cidr = [ "10.122.133.0/24" ];
      servers = [ "seed@ws://seed.example.com:2333" ];
      stun-servers = [ "stun:seed.example.com:3478" ];
    };
  };
}
```

Keep the private key outside the Nix store and make it readable by the
`cryonet` user before startup.
Settings use long CLI option names without the leading `--`. Use lists for
repeatable options.

For dynamic Babel costs, also enable `services.bird.enable` and
`services.cryonet-costd.enable`. Include
`${config.services.cryonet-costd.configFile}` in your BIRD Babel configuration
as described below. The module leaves routing policy and firewall rules to the host.

## Routing

Use `--interface-prefix` to name the local TUNs (1–11 lowercase ASCII letters or digits, default `cn`). For example, `--interface-prefix senesperejo` gives peer `r1` the interface `senesperejo-r1`. To fit Linux's 15-byte limit, Cryonet keeps the prefix and abbreviates long or special names with a hash, so `lonicera` becomes `senesperejo_npm`. Preview a name with `cryoc cert inspect lonicera.crt --interface-prefix senesperejo`.

Adjust BIRD and firewall rules to match both the `-` and `_` forms. The examples below use the default prefix.

Each `cn*` interface is unnumbered for IPv4 and automatically receives a deterministic IPv6 link-local address (`fe80::<node_id>/64`). A typical setup binds the node's overlay IPv4 `/32` to a persistent `dummy` interface (for example `mesh0`), runs BIRD 3 Babel with `extended next hop on` (RFC 9229) over `cn*`, and enables `net.ipv4.ip_forward = 1` on relay nodes.

`cryonet-costd` polls link telemetry from Cryonet's Unix control socket, renders per-interface Babel `rxcost` blocks, and triggers `birdc configure`:

```bash
cryonet-costd /run/cryonet/cryonet.ctl birdc \
  --config /run/cryonet-costd/babel-cost.conf
```

Include `/run/cryonet-costd/babel-cost.conf` in `bird.conf` ahead of the wildcard `interface "cn*"` block so per-peer costs take precedence.

## CLI

Daemon inspection (`cryoc`):

```text
cryoc info              daemon identity, certificate expiry, and configuration
cryoc full-mesh-peers   per-peer UDP endpoints, TUN names, MTU, RTT, and loss
cryoc links             WebSocket control links
cryoc routes            control-plane next hops
cryoc igp-status        control-plane IGP neighbors and timers
cryoc nodes             discovered nodes in the mesh
```

Certificate management:

```text
cryoc cert ca           create a self-signed Ed25519 root CA
cryoc cert keygen       generate a node X25519 keypair
cryoc cert sign         sign a node certificate
cryoc cert inspect      print certificate fields and derived interface name
cryoc cert verify       verify a certificate against a CA bundle
```

## Build

```bash
nix build .#default
```

or with Cargo:

```bash
cargo build --release --workspace
cargo test --workspace
```

End-to-end Linux network-namespace integration tests (requires root and BIRD 3):

```bash
sudo test/run-netns.sh test/babel_cost_netns.sh
```
