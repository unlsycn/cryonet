use std::{any::Any, collections::HashMap, rc::Rc, sync::Arc};

use anyhow::{Result, anyhow};
use cryonet_uapi::{ConnState, FullMeshStats, FullMeshStatus};
use tokio::{
    sync::{Mutex, Notify, broadcast, mpsc, oneshot, watch},
    time::{Interval, sleep_until},
};
use tracing::{debug, warn};

use super::{
    WireControlMessage, negotiation::PathEvent, peer::Peer, registry::RegistryHandle,
    tun::TunManager,
};
use crate::{
    config::Timing,
    connection::{Identity, IdentityStore},
    mesh::{
        MeshEvent, MeshHandle,
        packet::{NodeId, Packet},
    },
    transport::TransportConfig,
    utils::{Instant, delayed_interval},
};

pub(super) struct Context {
    pub mesh: MeshHandle,
    pub dm: Rc<Mutex<TunManager>>,
    pub transport_config: TransportConfig,
    pub pmtu: bool,
    pub identities: IdentityStore,
    pub timing: Timing,
    pub path_tx: mpsc::Sender<PathEvent>,
    pub confirmed: Arc<Notify>,
}

impl Context {
    pub fn boot_id(&self) -> u64 {
        self.identities.process_boot_id.get()
    }

    pub async fn send(&self, peer: NodeId, wire: WireControlMessage) -> Result<()> {
        self.mesh.send_packet_reliable(peer, Box::new(wire)).await?;
        Ok(())
    }
}

pub(crate) struct Snapshot {
    pub status: FullMeshStatus,
    pub stats: FullMeshStats,
}

pub(crate) struct FullMesh {
    id: NodeId,
    cx: Context,
    registry: RegistryHandle,
    peers: HashMap<NodeId, Peer>,
    packet_rx: mpsc::Receiver<Packet>,
    status_rx: mpsc::Receiver<oneshot::Sender<Snapshot>>,
    path_rx: mpsc::Receiver<PathEvent>,
    mesh_events: broadcast::Receiver<MeshEvent>,
    identity_updates: watch::Receiver<Arc<Identity>>,
    identity_check: Interval,
    peer_tick: Interval,
    roster_tick: Interval,
    roster_changed: Arc<Notify>,
    network_changed: Arc<Notify>,
}

#[derive(Clone)]
pub(crate) struct FullMeshHandle {
    status_tx: mpsc::Sender<oneshot::Sender<Snapshot>>,
    network_changed: Arc<Notify>,
}

impl FullMesh {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new(
        id: NodeId,
        mesh: MeshHandle,
        registry: RegistryHandle,
        dm: Rc<Mutex<TunManager>>,
        transport_config: TransportConfig,
        pmtu: bool,
        identities: IdentityStore,
        timing: Timing,
    ) -> Result<FullMeshHandle> {
        let (status_tx, status_rx) = mpsc::channel(64);
        let (path_tx, path_rx) = mpsc::channel(256);
        let network_changed = Arc::new(Notify::new());
        let handle = FullMeshHandle {
            status_tx,
            network_changed: network_changed.clone(),
        };
        let roster_changed = registry.changed().await?;
        let packet_rx = mesh
            .add_dispatchee(Box::new(|packet| {
                packet
                    .payload
                    .as_payload()
                    .is_some_and(|payload| (payload as &dyn Any).is::<WireControlMessage>())
            }))
            .await?;
        let mesh_events = mesh.subscribe_mesh_events().await?;
        let identity_updates = identities.subscribe();
        let fm = FullMesh {
            id,
            registry,
            peers: HashMap::new(),
            packet_rx,
            status_rx,
            path_rx,
            mesh_events,
            identity_updates,
            identity_check: delayed_interval(timing.cert_interval()),
            peer_tick: delayed_interval(timing.echo.min(timing.handshake).min(timing.rekey) / 20),
            roster_tick: delayed_interval(timing.echo),
            cx: Context {
                mesh,
                dm,
                transport_config,
                pmtu,
                identities,
                timing,
                path_tx,
                confirmed: Arc::default(),
            },
            roster_changed,
            network_changed,
        };
        tokio::task::spawn_local(fm.run());
        Ok(handle)
    }

    async fn run(mut self) {
        loop {
            let deadline = self
                .peers
                .values()
                .filter(|p| p.visible())
                .filter_map(Peer::next_wakeup)
                .min();
            tokio::select! {
                packet = self.packet_rx.recv() => {
                    let Some(packet) = packet else { break };
                    self.on_packet(packet).await;
                }
                reply = self.status_rx.recv() => {
                    let Some(reply) = reply else { break };
                    let _ = reply.send(self.status().await);
                }
                _ = self.roster_changed.notified() => self.sync_roster().await,
                _ = self.network_changed.notified() => {
                    for peer in self.peers.values_mut().filter(|peer| peer.visible()) {
                        if let Err(err) = peer.network_changed(&self.cx).await {
                            debug!(peer = format_args!("{:016x}", peer.id), %err, "failed to prepare new path");
                        }
                    }
                }
                Some(event) = self.path_rx.recv() => {
                    if let Some(peer) = self.peers.get_mut(&event.peer)
                        && let Err(err) = peer.path(&self.cx, event).await
                    {
                        debug!(peer = format_args!("{:016x}", peer.id), %err, "shadow path negotiation failed");
                    }
                }
                event = self.mesh_events.recv() => match event {
                    Ok(MeshEvent::PeerBoot(id, boot)) if id != self.id => {
                        let peer = self.peers.entry(id).or_insert_with(|| Peer::new(self.id, id));
                        if let Err(err) = peer.peer_boot(&self.cx, boot).await {
                            debug!(peer = format_args!("{id:016x}"), %err, "peer restart handshake failed");
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                    _ => {}
                },
                _ = self.peer_tick.tick() => self.tick().await,
                _ = self.cx.confirmed.notified() => self.tick().await,
                _ = async { sleep_until(deadline.unwrap()).await }, if deadline.is_some() => self.tick().await,
                _ = self.roster_tick.tick() => self.sync_roster().await,
                Ok(()) = self.identity_updates.changed() => {
                    self.cx.dm.lock().await.clear_drains().await;
                    self.revalidate().await;
                },
                _ = self.identity_check.tick() => self.revalidate().await,
            }
        }
    }

    async fn on_packet(&mut self, packet: Packet) {
        let src = packet.src;
        if src == self.id || packet.dst != self.id {
            return;
        }
        let Some(wire) = packet.payload.into_payload::<WireControlMessage>() else {
            return;
        };
        if !self.peers.contains_key(&src)
            && !matches!(wire, WireControlMessage::HandshakeInit { .. })
        {
            return;
        }
        let peer = self
            .peers
            .entry(src)
            .or_insert_with(|| Peer::new(self.id, src));
        if let Err(err) = peer.wire(&self.cx, wire).await {
            debug!(peer = format_args!("{src:016x}"), %err, "discarded full mesh control");
        }
    }

    async fn sync_roster(&mut self) {
        let table = match self.registry.get_node_ids().await {
            Ok(table) => table,
            Err(err) => {
                warn!(%err, "failed to synchronize peer roster");
                return;
            }
        };
        for peer in self.peers.values_mut() {
            peer.desired = false;
        }
        for id in table.into_iter().filter(|id| *id != self.id) {
            self.peers
                .entry(id)
                .or_insert_with(|| Peer::new(self.id, id))
                .desired = true;
        }
        self.peers
            .retain(|_, peer| peer.visible() || peer.has_history());
        self.tick().await;
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        for peer in self.peers.values_mut().filter(|p| p.visible()) {
            if let Err(err) = peer.tick(&self.cx, now).await {
                debug!(peer = format_args!("{:016x}", peer.id), %err, "peer timer failed");
            }
            if let Some(last) = peer.last_rx()
                && now.saturating_duration_since(last) < self.cx.timing.registry_protection()
            {
                let _ = self.registry.mark_peer_active(peer.id, last).await;
            }
        }
    }

    async fn revalidate(&mut self) {
        for peer in self.peers.values_mut().filter(|p| p.visible()) {
            if let Err(err) = peer.revalidate(&self.cx).await {
                warn!(peer = format_args!("{:016x}", peer.id), %err, "peer revalidation failed");
            }
        }
    }

    async fn status(&self) -> Snapshot {
        let dm = self.cx.dm.lock().await;
        let now = Instant::now();
        let mut peers = Vec::new();
        let mut pending = Vec::new();
        let mut stats = FullMeshStats {
            peers: 0,
            connected: 0,
            connecting: 0,
            pending: 0,
            sent: 0,
            received: 0,
        };
        for peer in self.peers.values() {
            // Registry eviction hides the peer but preserves its lifetime counters.
            if !peer.visible() {
                let traffic = peer.traffic();
                stats.sent += traffic.sent;
                stats.received += traffic.received;
                continue;
            }
            let info = peer.status(now, &dm);
            stats.sent += info.sent;
            stats.received += info.received;
            stats.peers += 1;
            stats.connected += u64::from(info.state == ConnState::Connected);
            stats.connecting += u64::from(info.state == ConnState::Connecting);
            peers.push(info);
            pending.extend(peer.backoff(now));
        }
        peers.sort_by(|a, b| a.peer_id_hex.cmp(&b.peer_id_hex));
        pending.sort_by_key(|p| p.node);
        stats.pending = pending.len() as u64;
        let status = FullMeshStatus {
            session: self.cx.boot_id(),
            echo_interval_ms: self.cx.timing.echo.as_millis() as u64,
            large_probe_interval_ms: self.cx.timing.large.as_millis() as u64,
            slow_window_len: self.cx.timing.slow_window as u32,
            peers,
            pending,
        };
        Snapshot { status, stats }
    }
}

impl FullMeshHandle {
    pub(crate) fn network_changed(&self) {
        self.network_changed.notify_one();
    }

    pub(crate) async fn snapshot(&self) -> Result<Snapshot> {
        let (tx, rx) = oneshot::channel();
        self.status_tx
            .send(tx)
            .await
            .map_err(|_| anyhow!("full mesh actor is gone"))?;
        Ok(rx.await?)
    }
}
