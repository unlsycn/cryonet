use std::{
    any::Any,
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
    rc::Rc,
    sync::Arc,
};

use anyhow::{Result, anyhow};
use cryonet_uapi::{ConnState, FullMeshStats, FullMeshStatus, NodeName, NodePage};
use tokio::{
    sync::{Mutex, Notify, broadcast, mpsc, oneshot, watch},
    time::{Interval, sleep_until},
};
use tracing::{debug, warn};

use super::{WireControlMessage, negotiation::PathEvent, peer::Peer, tun::TunManager};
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

enum Query {
    Status(oneshot::Sender<Snapshot>),
    Nodes(Option<NodeId>, oneshot::Sender<NodePage>),
    Names(oneshot::Sender<Vec<NodeName>>),
}

// Five maximum-size certificates (255 IPv6 routes each) fit in 60 KiB.
const NODE_PAGE_SIZE: usize = 5;

fn node_page(peers: &BTreeMap<NodeId, Peer>, after: Option<NodeId>) -> NodePage {
    let now = Instant::now();
    let mut entries = peers
        .range((after.map_or(Unbounded, Excluded), Unbounded))
        .filter(|(_, peer)| peer.reachable());
    let nodes: Vec<_> = entries
        .by_ref()
        .take(NODE_PAGE_SIZE)
        .map(|(_, peer)| peer.node_info(now))
        .collect();
    let next = entries.next().and(nodes.last()).map(|node| node.id);
    NodePage { nodes, next }
}

pub(crate) struct FullMesh {
    id: NodeId,
    cx: Context,
    peers: BTreeMap<NodeId, Peer>,
    packet_rx: mpsc::Receiver<Packet>,
    query_rx: mpsc::Receiver<Query>,
    path_rx: mpsc::Receiver<PathEvent>,
    mesh_events: broadcast::Receiver<MeshEvent>,
    identity_updates: watch::Receiver<Arc<Identity>>,
    identity_check: Interval,
    peer_tick: Interval,
    reachability_changed: Arc<Notify>,
    network_changed: Arc<Notify>,
}

#[derive(Clone)]
pub(crate) struct FullMeshHandle {
    query_tx: mpsc::Sender<Query>,
    network_changed: Arc<Notify>,
}

impl FullMesh {
    pub(crate) async fn new(
        id: NodeId,
        mesh: MeshHandle,
        dm: Rc<Mutex<TunManager>>,
        transport_config: TransportConfig,
        pmtu: bool,
        identities: IdentityStore,
        timing: Timing,
    ) -> Result<FullMeshHandle> {
        let (query_tx, query_rx) = mpsc::channel(64);
        let (path_tx, path_rx) = mpsc::channel(256);
        let network_changed = Arc::new(Notify::new());
        let handle = FullMeshHandle {
            query_tx,
            network_changed: network_changed.clone(),
        };
        let packet_rx = mesh
            .add_dispatchee(Box::new(|packet| {
                packet
                    .payload
                    .as_payload()
                    .is_some_and(|payload| (payload as &dyn Any).is::<WireControlMessage>())
            }))
            .await?;
        let mesh_events = mesh.subscribe_mesh_events().await?;
        let reachability_changed = mesh.reachability_changed().await?;
        let identity_updates = identities.subscribe();
        let fm = FullMesh {
            id,
            peers: BTreeMap::new(),
            packet_rx,
            query_rx,
            path_rx,
            mesh_events,
            identity_updates,
            identity_check: delayed_interval(timing.cert_interval()),
            peer_tick: delayed_interval(timing.echo.min(timing.handshake).min(timing.rekey) / 20),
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
            reachability_changed,
            network_changed,
        };
        tokio::task::spawn_local(fm.run());
        Ok(handle)
    }

    async fn run(mut self) {
        self.sync_reachability().await;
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
                query = self.query_rx.recv() => match query {
                    Some(Query::Status(tx)) => { let _ = tx.send(self.status().await); }
                    Some(Query::Nodes(after, tx)) => { let _ = tx.send(node_page(&self.peers, after)); }
                    Some(Query::Names(tx)) => { let _ = tx.send(self.node_names()); }
                    None => break,
                },
                _ = self.reachability_changed.notified() => self.sync_reachability().await,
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

    async fn sync_reachability(&mut self) {
        let targets = match self.cx.mesh.reachable_nodes().await {
            Ok(targets) => targets,
            Err(err) => {
                warn!(%err, "failed to read control-plane reachability");
                return;
            }
        };
        for peer in self.peers.values_mut() {
            if !targets.contains_key(&peer.id) {
                peer.set_desired(false);
            }
        }
        for (id, name) in targets {
            let peer = self
                .peers
                .entry(id)
                .or_insert_with(|| Peer::new(self.id, id));
            peer.set_desired(true);
            if name.is_some() {
                peer.name = name;
            }
        }
        self.tick().await;
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        for peer in self.peers.values_mut().filter(|p| p.visible()) {
            if let Err(err) = peer.tick(&self.cx, now).await {
                debug!(peer = format_args!("{:016x}", peer.id), %err, "peer timer failed");
            }
        }
        self.peers
            .retain(|_, peer| peer.visible() || peer.has_history());
    }

    async fn revalidate(&mut self) {
        for peer in self.peers.values_mut().filter(|p| p.visible()) {
            if let Err(err) = peer.revalidate(&self.cx).await {
                warn!(peer = format_args!("{:016x}", peer.id), %err, "peer revalidation failed");
            }
        }
    }

    fn node_names(&self) -> Vec<NodeName> {
        let local = self.cx.identities.snapshot();
        let mut names = vec![NodeName(self.id, local.cert.name().to_owned())];
        names.extend(
            self.peers
                .values()
                .filter(|p| p.reachable())
                .filter_map(|p| p.name.clone().map(|name| NodeName(p.id, name))),
        );
        names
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
            // A disconnected, unreachable peer still contributes lifetime traffic.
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

    async fn query<T>(&self, request: impl FnOnce(oneshot::Sender<T>) -> Query) -> Result<T> {
        let (tx, rx) = oneshot::channel();
        self.query_tx
            .send(request(tx))
            .await
            .map_err(|_| anyhow!("full mesh actor is gone"))?;
        Ok(rx.await?)
    }

    pub(crate) async fn snapshot(&self) -> Result<Snapshot> {
        self.query(Query::Status).await
    }

    pub(crate) async fn nodes(&self, after: Option<NodeId>) -> Result<NodePage> {
        self.query(|tx| Query::Nodes(after, tx)).await
    }

    pub(crate) async fn node_names(&self) -> Result<Vec<NodeName>> {
        self.query(Query::Names).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fullmesh::fixtures::max_route_identities;
    use cryonet_uapi::CryonetUapi::GetNodesResponse;

    #[test]
    fn reachable_node_pages_fit_full_width_certificates() {
        let [node, _] = max_route_identities();
        let identity = node.snapshot();
        let peers = (1..=20)
            .rev()
            .map(|id| {
                let mut peer = Peer::new(0, id);
                peer.set_desired(id != 6);
                (id, peer)
            })
            .collect();
        let mut ids = Vec::new();
        let mut after = None;
        loop {
            let mut page = node_page(&peers, after);
            for node in &mut page.nodes {
                assert!(node.name.is_empty() && node.routes.is_empty());
                assert_eq!(node.last_seen_ms, -1);
                node.name = identity.cert.name().to_owned();
                node.routes = identity
                    .cert
                    .routes()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
            }
            let bytes = serde_json::to_vec(&GetNodesResponse(page)).unwrap();
            assert!(bytes.len() <= 60 * 1024);
            let GetNodesResponse(page) = serde_json::from_slice(&bytes).unwrap() else {
                unreachable!()
            };
            for node in page.nodes {
                assert_eq!(node.routes.len(), 255);
                ids.push(node.id);
            }
            after = page.next;
            if after.is_none() {
                break;
            }
        }
        assert_eq!(ids, (1..=20).filter(|&id| id != 6).collect::<Vec<_>>());
    }
}
