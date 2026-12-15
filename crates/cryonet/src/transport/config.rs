use crate::config::Timing;
use anyhow::{Result, bail};
use cidr::AnyIpCidr;
use cryonet_cert::IpNet;
use std::{
    collections::HashSet,
    sync::{Arc, RwLock},
};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct StunServer {
    pub host: String,
    pub port: u16,
}

impl StunServer {
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("stun:")
            .ok_or_else(|| anyhow::anyhow!("unsupported STUN URL: {url}"))?;
        let (host, port) = if let Some(rest) = rest.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("invalid STUN URL: {url}"))?;
            let port = match tail.strip_prefix(':') {
                Some(port) => port.parse::<u16>()?,
                None => 3478,
            };
            (host.to_owned(), port)
        } else if let Some((host, port)) = rest.rsplit_once(':') {
            (host.to_owned(), port.parse::<u16>()?)
        } else {
            (rest.to_owned(), 3478)
        };
        if host.is_empty() {
            bail!("empty STUN host: {url}");
        }
        Ok(Self { host, port })
    }
}

#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub networks: Arc<[IpNet]>,
    pub local_routes: watch::Receiver<Vec<IpNet>>,
    pub managed_tuns: Arc<RwLock<HashSet<u32>>>,
    pub timing: Timing,
    pub stun_servers: Vec<StunServer>,
    pub candidate_filter_prefixes: Vec<AnyIpCidr>,
    pub include_loopback: bool,
    pub batch_size: usize,
    pub socket_buffer_bytes: usize,
    pub pmtu: bool,
    /// Explicit underlay interface allow-list. Patterns support `*` and `?`.
    pub underlay_interfaces: Vec<String>,
    /// Additional interface name patterns to exclude.
    pub exclude_interfaces: Vec<String>,
    /// Linux SO_MARK applied before binding sockets.
    pub fwmark: Option<u32>,
    /// Inclusive UDP port range. `None` asks the kernel for an ephemeral port.
    pub udp_port_range: Option<(u16, u16)>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            networks: Arc::default(),
            local_routes: watch::channel(Vec::new()).1,
            managed_tuns: Default::default(),
            timing: Timing::default(),
            stun_servers: Vec::new(),
            candidate_filter_prefixes: Vec::new(),
            include_loopback: false,
            batch_size: super::batch::BATCH_SIZE,
            socket_buffer_bytes: 4 * 1024 * 1024,
            pmtu: true,
            underlay_interfaces: Vec::new(),
            exclude_interfaces: Vec::new(),
            fwmark: None,
            udp_port_range: None,
        }
    }
}
