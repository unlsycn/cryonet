//! Convert full-mesh telemetry to Babel interface costs.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, PermissionsExt, chown},
        net::UnixDatagram,
    },
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use cryonet_uapi::{CryonetUapi, FullMeshStatus, PeerInfo};
use tempfile::{NamedTempFile, tempdir};

#[derive(Clone, Copy, Debug)]
pub struct CostConfig {
    pub hop_cost: f64,
    pub loss_weight: f64,
    pub relay_penalty: f64,
}

impl Default for CostConfig {
    fn default() -> Self {
        Self {
            hop_cost: 25.0,
            loss_weight: 1000.0,
            relay_penalty: 0.0,
        }
    }
}

impl CostConfig {
    fn raw_cost(&self, peer: &PeerInfo) -> Option<f64> {
        let loss = (f64::from(peer.tx_loss_ppm?.max(peer.rx_loss_ppm?)) / 1_000_000.0).min(0.95);
        let raw = self.hop_cost
            + peer.rtt_ms?
            + self.loss_weight * loss / (1.0 - loss)
            + 0.5 * peer.rtt_var_ms.unwrap_or_default().min(200.0)
            + self.relay_penalty;
        Some(raw.clamp(20.0, 20_000.0))
    }
}

struct Thresholds {
    stale: Duration,
    recover: Duration,
    deadband: f64,
}

impl Thresholds {
    fn derive(status: &FullMeshStatus, weight: f64) -> Self {
        let n = f64::from(status.slow_window_len);
        Self {
            stale: Duration::from_millis(status.echo_interval_ms) * 3,
            recover: Duration::from_millis(status.large_probe_interval_ms) * 9,
            deadband: (weight / (n - 1.0) + 2.0 * weight / (n - 2.0)) / 2.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinkState {
    Warmup,
    Ready,
    Stale,
}

#[derive(Clone, Debug)]
struct Link {
    path: (u64, u64),
    sample_seq: u64,
    state: LinkState,
    raw_applied: f64,
    applied: u32,
    below_since: Option<Instant>,
}

impl Link {
    fn new(path: (u64, u64)) -> Self {
        Self {
            path,
            sample_seq: 0,
            state: LinkState::Warmup,
            raw_applied: 500.0,
            applied: 500,
            below_since: None,
        }
    }

    fn apply(&mut self, raw: f64, state: LinkState) {
        self.raw_applied = raw;
        self.applied = (raw / 10.0).round() as u32 * 10;
        self.state = state;
        self.below_since = None;
    }

    fn unavailable(&mut self) {
        if self.state != LinkState::Warmup {
            self.apply(self.raw_applied.max(5000.0), LinkState::Stale);
        }
    }

    fn update(&mut self, peer: &PeerInfo, raw: Option<f64>, limits: &Thresholds, now: Instant) {
        let fresh = peer.sample_seq > self.sample_seq;
        self.sample_seq = peer.sample_seq;
        let Some(raw) =
            raw.filter(|_| Duration::from_millis(peer.last_sample_age_ms) <= limits.stale)
        else {
            return self.unavailable();
        };
        // Readiness and IPC recovery can change between consecutive sample settlements.
        match self.state {
            LinkState::Warmup if !peer.baseline_ready => {
                self.apply(raw.max(500.0), LinkState::Warmup)
            }
            LinkState::Warmup | LinkState::Stale => self.apply(raw, LinkState::Ready),
            LinkState::Ready if fresh => {
                let delta = raw - self.raw_applied;
                let threshold = limits.deadband.max(0.25 * self.raw_applied);
                if delta >= threshold {
                    self.apply(raw, LinkState::Ready);
                } else if -delta >= threshold {
                    let since = *self.below_since.get_or_insert(now);
                    if now.duration_since(since) >= limits.recover {
                        self.apply(raw, LinkState::Ready);
                    }
                } else {
                    self.below_since = None;
                }
            }
            LinkState::Ready => {}
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CostController {
    session: Option<u64>,
    links: BTreeMap<String, Link>,
}

impl CostController {
    pub fn observe(&mut self, status: &FullMeshStatus, config: &CostConfig, now: Instant) {
        let limits = Thresholds::derive(status, config.loss_weight);
        if self.session != Some(status.session) {
            self.links.clear();
            self.session = Some(status.session);
        }
        self.links = status
            .peers
            .iter()
            .filter_map(|peer| {
                let name = peer.interface.as_ref()?;
                let path = (peer.local_path_gen, peer.remote_path_gen);
                let mut link = self
                    .links
                    .remove(name)
                    .filter(|link| link.path == path)
                    .unwrap_or_else(|| Link::new(path));
                link.update(peer, config.raw_cost(peer), &limits, now);
                Some((name.clone(), link))
            })
            .collect();
    }

    pub fn unavailable(&mut self) {
        self.links.values_mut().for_each(Link::unavailable);
    }

    /// Returns None until the first successful poll, which may itself report no peers.
    pub fn costs(&self) -> Option<BTreeMap<String, u32>> {
        self.session?;
        Some(
            self.links
                .iter()
                .map(|(name, link)| (name.clone(), link.applied))
                .collect(),
        )
    }
}

pub struct BirdConfigPublisher {
    pub path: PathBuf,
    pub birdc: PathBuf,
    pub hello_ms: u32,
    pub limit: u8,
}

impl BirdConfigPublisher {
    fn render(&self, costs: &BTreeMap<String, u32>) -> Result<String> {
        let mut output = String::new();
        let hello = self.hello_ms;
        let update = 4 * u64::from(hello);
        let limit = self.limit;
        for (name, cost) in costs {
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c)),
                "invalid BIRD interface {name:?}"
            );
            output.push_str(&format!("interface \"{name}\" {{ type wired; hello interval {hello} ms; update interval {update} ms; limit {limit}; extended next hop on; rxcost {cost}; }};\n"));
        }
        Ok(output)
    }

    pub fn publish(&self, costs: &BTreeMap<String, u32>) -> Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut staged = NamedTempFile::new_in(parent)?;
        staged.write_all(self.render(costs)?.as_bytes())?;
        // Preserve the owner and group provisioned by systemd-tmpfiles across renames.
        match self.path.metadata() {
            Ok(meta) => chown(staged.path(), Some(meta.uid()), Some(meta.gid()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o640))?;
        staged
            .persist(&self.path)
            .context("publish Babel interface costs")?;
        let status = Command::new(&self.birdc)
            .arg("configure")
            .status()
            .context("run birdc configure")?;
        ensure!(status.success(), "birdc configure exited with {status}");
        Ok(())
    }
}

pub fn poll_peers(socket_path: &Path, timeout: Duration) -> Result<FullMeshStatus> {
    let dir = tempdir()?;
    let socket = UnixDatagram::bind(dir.path().join("costd"))?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.connect(socket_path)?;
    socket.send(&serde_json::to_vec(&CryonetUapi::GetFullMeshPeers)?)?;
    let mut buffer = vec![0; 1 << 20];
    let length = socket.recv(&mut buffer)?;
    match serde_json::from_slice(&buffer[..length])? {
        CryonetUapi::GetFullMeshPeersResponse(status) => {
            ensure!(
                status.echo_interval_ms > 0
                    && status.large_probe_interval_ms / 2 >= status.echo_interval_ms
                    && status.slow_window_len > 2,
                "invalid UAPI probe parameters"
            );
            Ok(status)
        }
        CryonetUapi::Error(error) => bail!("UAPI error: {error}"),
        other => bail!("unexpected UAPI response: {other:?}"),
    }
}

#[cfg(test)]
mod tests;
