#![allow(clippy::new_ret_no_self)]
use std::{env::var, net::SocketAddr, path::PathBuf, rc::Rc, str::FromStr, sync::Arc};

use crate::{
    connection::{ConnManager, IdentityFiles, IdentityStore},
    fullmesh::{FullMesh, registry::Registry, tun::TunManager},
    mesh::{Mesh, igp::Igp},
};
use anyhow::{Result, bail};
use cidr::AnyIpCidr;
use clap::Parser;
use cryonet_cert::IpNet;
use cryonet_uapi::DaemonInfo;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{Mutex, watch},
    task::LocalSet,
};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

mod config;
mod connection;
mod errors;
mod fullmesh;
mod mesh;
mod metrics;
mod transport;
mod uapi;
mod utils;

use crate::uapi::Uapi;

#[derive(Debug, Parser)]
struct Args {
    #[command(flatten)]
    timing: config::Timing,
    /// PEM bundle of trusted root CAs.
    #[clap(env, long)]
    ca: PathBuf,
    /// Local Cryonet node certificate in PEM format.
    #[clap(env, long)]
    cert: PathBuf,
    /// Local Cryonet X25519 private key in PEM format.
    #[clap(env, long)]
    key: PathBuf,
    /// File of revoked certificate fingerprints.
    #[clap(env, long)]
    blocklist_file: Option<PathBuf>,
    /// Noise network domain.
    #[clap(env, long, default_value = "senesperejo")]
    network_id: String,
    /// IPv4 or IPv6 overlay network. Repeat for additional networks.
    #[clap(env, long, required = true, value_delimiter = ',', value_parser = network_cidr)]
    network_cidr: Vec<IpNet>,
    /// Enable incoming WebSocket connections on this address.
    #[clap(env, long, short)]
    listen: Option<SocketAddr>,
    #[clap(env, long, short, value_delimiter = ',')]
    servers: Vec<String>,
    #[clap(env, long, value_delimiter = ',')]
    stun_servers: Vec<String>,
    #[clap(env, long, value_delimiter = ',')]
    stun_listen: Vec<SocketAddr>,
    #[clap(env, long, value_delimiter = ',')]
    underlay_interfaces: Vec<String>,
    #[clap(env, long, value_delimiter = ',')]
    exclude_interfaces: Vec<String>,
    #[clap(env, long)]
    fwmark: Option<u32>,
    #[clap(env, long, value_parser = udp_port_range)]
    udp_port_range: Option<(u16, u16)>,
    #[clap(env, long, short, value_parser = AnyIpCidr::from_str, value_delimiter = ',')]
    candidate_filter_prefixes: Vec<AnyIpCidr>,
    /// Prefix for per-peer TUN interfaces (1 to 11 lowercase ASCII letters or digits).
    #[clap(env, long, default_value = "cn")]
    interface_prefix: String,
    /// Lower bound and black-hole fallback path MTU (default: IPv6 minimum).
    #[clap(env, long, default_value_t = 1280, value_parser = clap::value_parser!(u16).range(1280..=9000))]
    pmtu_floor: u16,
    /// Disable active path MTU discovery. The configured MTU (subject to the address family
    /// limit) and ICMP too-big responses remain in effect.
    #[clap(env, long, default_value_t = false)]
    no_pmtu: bool,
    #[clap(env, long)]
    ctl_path: Option<PathBuf>,
    /// TUN interface MTU. Defaults to the value computed from a 1500-byte underlay.
    #[clap(env, long, value_parser = clap::value_parser!(u16).range(1280..=65535))]
    mtu: Option<u16>,
    /// Serve Prometheus metrics at this HTTP address.
    #[clap(env, long)]
    metrics_listen: Option<SocketAddr>,
}

fn network_cidr(value: &str) -> Result<IpNet> {
    let net = value.parse()?;
    if !cryonet_cert::valid_route(&net) {
        bail!("expected a canonical unicast network");
    }
    Ok(net)
}

fn udp_port_range(value: &str) -> Result<(u16, u16)> {
    let Some((min, max)) = value.split_once('-') else {
        bail!("expected a UDP port range in MIN-MAX format");
    };
    let min = min.parse()?;
    let max = max.parse()?;
    if min == 0 || min > max {
        bail!("expected a nonzero UDP port range with MIN <= MAX");
    }
    Ok((min, max))
}

#[tokio::main]
async fn main() -> Result<()> {
    let logs = tracing_subscriber::fmt().with_env_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    );
    if var("CRYONET_LOG_FORMAT").as_deref() == Ok("json") {
        logs.json().init();
    } else {
        logs.init();
    }
    LocalSet::new().run_until(run(Args::parse())).await
}

async fn run(args: Args) -> Result<()> {
    let timing = args.timing;
    timing.validate()?;
    cryonet_cert::validate_interface_prefix(&args.interface_prefix)?;
    let mut hup = signal(SignalKind::hangup())?;
    let networks: Arc<[IpNet]> = args.network_cidr.into();
    let identities = IdentityStore::load(
        IdentityFiles {
            ca: args.ca,
            cert: args.cert,
            key: args.key,
            blocklist: args.blocklist_file,
        },
        args.network_id,
        networks.clone(),
    )?;
    let pmtu = !args.no_pmtu;
    let ctl_path = match (
        args.ctl_path,
        var("RUNTIME_DIRECTORY"),
        var("XDG_RUNTIME_DIR"),
    ) {
        (Some(path), _, _) => path,
        (None, Ok(dir), _) => PathBuf::from(dir).join("cryonet.ctl"),
        (None, Err(_), Ok(dir)) => PathBuf::from(dir).join("cryonet").join("cryonet.ctl"),
        (None, Err(_), Err(_)) => PathBuf::from("cryonet.ctl"),
    };

    let started_at = std::time::Instant::now();
    let local = identities.snapshot();
    let id = local.cert.node_id();
    let info = DaemonInfo {
        id,
        name: local.cert.name().to_owned(),
        uapi_version: cryonet_uapi::UAPI_VERSION,
        cert_not_after_unix_secs: local.cert.not_after(),
        ca_earliest_not_after_unix_secs: local.pool.earliest_not_after(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        uptime_ms: 0,
        interface: format!("{}*", args.interface_prefix),
        mtu: u32::from(args.mtu.unwrap_or(0)),
        listen: args
            .listen
            .map_or_else(String::new, |addr| addr.to_string()),
        ctl_path: ctl_path.display().to_string(),
        pmtu,
        stun_servers: args.stun_servers.clone(),
        candidate_filter_prefixes: args
            .candidate_filter_prefixes
            .iter()
            .map(|prefix| prefix.to_string())
            .collect(),
        local_routes: local
            .cert
            .routes()
            .iter()
            .map(ToString::to_string)
            .collect(),
    };
    for address in args.stun_listen {
        crate::transport::start_stun_server_with_mark(address, args.fwmark, timing).await?;
    }
    let mesh = Mesh::with_timing(id, timing);
    let igp = Igp::new(id, mesh.clone(), timing).await?;
    let dm = Rc::new(Mutex::new(TunManager::new(
        args.interface_prefix,
        &local.cert,
        networks.clone(),
        timing,
        args.pmtu_floor,
        args.mtu,
    )?));
    let (local_routes_tx, local_routes) = watch::channel(local.cert.routes().to_vec());
    let transport_config = crate::transport::TransportConfig {
        managed_tuns: dm.lock().await.managed_indices(),
        networks,
        local_routes,
        timing,
        stun_servers: args
            .stun_servers
            .iter()
            .map(|server| crate::transport::StunServer::parse(server))
            .collect::<Result<Vec<_>>>()?,
        candidate_filter_prefixes: args.candidate_filter_prefixes.clone(),
        underlay_interfaces: args.underlay_interfaces,
        exclude_interfaces: args.exclude_interfaces,
        fwmark: args.fwmark,
        udp_port_range: args.udp_port_range,
        pmtu,
        ..Default::default()
    };
    drop(local);
    let registry = Registry::new(id, mesh.clone(), identities.clone(), timing).await?;
    let fm = FullMesh::new(
        id,
        mesh.clone(),
        registry.clone(),
        dm,
        transport_config.clone(),
        pmtu,
        identities.clone(),
        timing,
    )
    .await?;
    let _monitor = crate::transport::monitor_underlay(transport_config, {
        let fm = fm.clone();
        move || fm.network_changed()
    })?;
    let mgr = ConnManager::new(
        mesh.clone(),
        identities.clone(),
        args.servers,
        args.listen,
        args.fwmark,
        timing,
    )
    .await?;
    let metrics = args.metrics_listen.map(|addr| {
        let state = metrics::MetricsState::new(
            mesh.clone(),
            igp.clone(),
            fm.clone(),
            registry.clone(),
            info.clone(),
            started_at,
            identities.clone(),
        );
        (addr, state)
    });
    let _uapi = Uapi::new(
        mesh.clone(),
        igp,
        fm,
        registry,
        mgr,
        info,
        started_at,
        ctl_path,
        timing,
        identities.clone(),
    )
    .await?;
    if let Some((addr, state)) = metrics {
        metrics::start(addr, state).await?;
    }

    let mut certificate_check = utils::delayed_interval(timing.cert_interval());
    loop {
        tokio::select! {
            Some(()) = hup.recv() => {
                match identities.reload().await {
                    Ok(()) => {
                        local_routes_tx.send_replace(identities.snapshot().cert.routes().to_vec());
                        info!("Reloaded certificates and blocklist");
                    }
                    Err(err) => {
                        warn!("Keeping previous certificates and blocklist after reload failed: {err:#}");
                        continue;
                    }
                }
            }
            _ = certificate_check.tick() => {}
        }
        mesh.revalidate_links(identities.clone()).await?;
    }
}
