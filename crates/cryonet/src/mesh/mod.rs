use std::{
    collections::HashMap,
    fmt::Debug,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Error, Result};
use async_trait::async_trait;
use cryonet_cert::{Certificate, Fingerprint};
use cryonet_uapi::{LinkInfo, MeshStats, NodePage};
use futures::future::join_all;
use packet::{NodeId, Packet, PacketPayload, Payload};
use sactor::sactor;
use tokio::{
    select,
    sync::{Notify, broadcast, mpsc, watch},
};
use tracing::{debug, error, warn};

use crate::{
    config::Timing,
    connection::IdentityStore,
    errors::CryonetError,
    utils::{Instant, Interval, delayed_interval, is_initiator, jitter_up},
};

pub(crate) mod igp;
pub(crate) mod packet;
pub(crate) mod seq;

pub(crate) struct Mesh {
    handle: MeshHandle,

    id: NodeId,
    link_idle_timeout: Duration,
    timing: Timing,

    pending: HashMap<(NodeId, u64), PendingPacket>,
    next_seq: u64,
    received: HashMap<NodeId, ReceivedWindow>,
    retry_ticker: Interval,

    links: HashMap<NodeId, Link>,
    routes: HashMap<NodeId, NodeId>,
    stats: MeshCounters,
    #[allow(clippy::type_complexity)]
    dispatchees: Vec<(
        Box<dyn Fn(&Packet) -> bool + Send + Sync>,
        mpsc::Sender<Packet>,
    )>,

    mesh_event_tx: broadcast::Sender<MeshEvent>,
    reachability_changed: Arc<Notify>,
}

#[async_trait]
pub(crate) trait LinkSend: Send {
    async fn send(&mut self, packet: Packet) -> Result<(), LinkError>;
}

#[async_trait]
pub(crate) trait LinkRecv: Send {
    async fn recv(&mut self) -> Result<Packet, LinkError>;
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum LinkError {
    #[error("Link closed")]
    Closed,
    #[error("Link failed: {0}")]
    Failed(#[source] anyhow::Error),
    #[error("Unknown error: {0}")]
    Unknown(#[from] anyhow::Error),
}

struct Link {
    instance_id: u64,
    identity: Option<LinkIdentity>,
    send: Box<dyn LinkSend>,
    stop: watch::Sender<bool>,
    last_recv: Instant,
}

pub(crate) struct LinkIdentity {
    pub(crate) peer_cert: Certificate,
    pub(crate) peer_boot_id: std::num::NonZeroU64,
    pub(crate) local_fingerprint: Fingerprint,
}

pub(crate) enum LinkAuthentication {
    Noise {
        peer: Box<LinkIdentity>,
        identities: IdentityStore,
    },
    #[cfg(test)]
    Simulated(NodeId),
}

pub(crate) fn next_link_instance_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
        next.checked_add(1)
    })
    .expect("WebSocket link instance IDs exhausted")
}

impl LinkError {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Closed | Self::Failed(_))
    }
}

struct PendingPacket {
    payload: Box<dyn Payload>,
    attempts: u32,
    next_retry: Instant,
}

#[derive(Default)]
struct MeshCounters {
    received: u64,
    sent: u64,
    forwarded: u64,
    dropped_ttl: u64,
    dropped_duplicate: u64,
    dropped_unreachable: u64,
    dropped_dispatch_full: u64,
    reliable_retries: u64,
    reliable_given_up: u64,
    reliable_acked: u64,
}

// bit 0 is highest, bit n is highest - n
#[derive(Default)]
struct ReceivedWindow {
    highest: u64,
    bits: u64,
}

impl ReceivedWindow {
    fn contains(&self, seq: u64) -> bool {
        let behind = self.highest.wrapping_sub(seq);
        behind < 64 && self.bits & (1 << behind) != 0
    }

    fn accept(&mut self, seq: u64) {
        let ahead = seq.wrapping_sub(self.highest);
        if self.bits == 0 || ahead < 1 << 63 {
            self.bits = if ahead < 64 { self.bits << ahead } else { 0 } | 1;
            self.highest = seq;
        } else {
            // Deliver older packets even if they fall outside the window.
            let behind = self.highest.wrapping_sub(seq);
            if behind < 64 {
                self.bits |= 1 << behind;
            }
        }
    }
}

const RELIABLE_RETRY_JITTER: f64 = 0.2;
const RELIABLE_MAX_ATTEMPTS: u32 = 10;
const MAX_PENDING_PER_PEER: usize = 256;
const MAX_PENDING_TOTAL: usize = 8192;

// Peers keep a receive window per source; starting at zero makes a restarted
// process look like a duplicate of its previous run and its packets get dropped.
fn initial_seq() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ COUNTER.fetch_add(1, Ordering::Relaxed).rotate_left(32)
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum MeshEvent {
    LinkUp(NodeId),
    LinkDown(NodeId),
    PeerBoot(NodeId, u64),
}

#[sactor(pub(crate))]
impl Mesh {
    #[cfg(test)]
    pub(crate) fn new(id: NodeId) -> MeshHandle {
        Self::with_timing(id, Timing::default())
    }

    #[cfg(test)]
    pub(crate) fn new_with_parameters(id: NodeId, link_idle_timeout: Duration) -> MeshHandle {
        Self::with_timing(
            id,
            Timing {
                ws_hello: link_idle_timeout / 5,
                ..Timing::default()
            },
        )
    }

    pub(crate) fn with_timing(id: NodeId, timing: Timing) -> MeshHandle {
        let (future, mesh) = Mesh::run(move |handle| Mesh {
            handle,
            id,
            link_idle_timeout: timing.ws_timeout(),
            timing,
            pending: HashMap::new(),
            next_seq: initial_seq(),
            received: HashMap::new(),
            retry_ticker: delayed_interval(timing.select_grace() / 4),
            links: HashMap::new(),
            routes: HashMap::new(),
            stats: MeshCounters::default(),
            dispatchees: Vec::new(),
            mesh_event_tx: broadcast::Sender::new(64),
            reachability_changed: Arc::default(),
        });
        tokio::task::spawn_local(future);
        mesh
    }

    #[no_reply]
    async fn handle_packet(
        &mut self,
        from: NodeId,
        instance_id: u64,
        packet: Result<Packet, LinkError>,
    ) -> Result<()> {
        let Some(link) = self
            .links
            .get_mut(&from)
            .filter(|link| link.instance_id == instance_id)
        else {
            return Ok(());
        };
        if packet.is_ok() {
            link.last_recv = Instant::now();
        }
        let mut packet = match packet {
            Ok(packet) => packet,
            Err(err) => {
                self.remove_link(from);
                return match err {
                    LinkError::Closed => Ok(()),
                    err => Err(err.into()),
                };
            }
        };
        debug!(
            "Received packet from {:016x} to {:016x}",
            packet.src, packet.dst
        );
        self.stats.received += 1;
        if packet.dst == self.id {
            let src = packet.src;
            match packet.payload {
                PacketPayload::Ack { seq } => {
                    debug!("Received ack {seq} from node {src:016x}");
                    self.stats.reliable_acked += 1;
                    self.pending.remove(&(src, seq));
                }
                PacketPayload::Payload(_) => {
                    self.dispatch(packet);
                }
                PacketPayload::Reliable { seq, payload } => {
                    if self
                        .received
                        .get(&src)
                        .is_some_and(|window| window.contains(seq))
                    {
                        self.stats.dropped_duplicate += 1;
                    } else {
                        packet.payload = PacketPayload::Payload(payload);
                        if !self.dispatch(packet) {
                            return Ok(());
                        }
                        self.received.entry(src).or_default().accept(seq);
                    }
                    if let Err(err) = self.send_ack(from, src, seq).await {
                        debug!("Failed to acknowledge packet {seq} from node {src:016x}: {err:?}");
                    }
                }
            }
        } else {
            // forward
            if packet.ttl == 0 {
                debug!("Dropping packet to node {:016x}: TTL expired", packet.dst);
                self.stats.dropped_ttl += 1;
                return Ok(());
            }
            packet.ttl -= 1;
            self.stats.forwarded += 1;
            self.send_packet_internal(packet).await?;
        }
        Ok(())
    }

    #[skip]
    fn dispatch(&mut self, packet: Packet) -> bool {
        let Some((_, queue)) = self.dispatchees.iter().find(|(filter, _)| filter(&packet)) else {
            return false;
        };
        if let Err(err) = queue.try_send(packet) {
            self.stats.dropped_dispatch_full += 1;
            warn!("Failed to dispatch packet to handler: {err}");
            return false;
        }
        true
    }

    async fn send_packet_internal(&mut self, packet: Packet) -> Result<()> {
        let Some(&next_hop) = self.routes.get(&packet.dst) else {
            self.stats.dropped_unreachable += 1;
            return Err(CryonetError::Unreachable(packet.dst).into());
        };
        self.send_via(next_hop, packet).await
    }

    async fn send_via(&mut self, next_hop: NodeId, packet: Packet) -> Result<()> {
        let Some(link) = self.links.get_mut(&next_hop) else {
            self.stats.dropped_unreachable += 1;
            return Err(CryonetError::Unreachable(packet.dst).into());
        };
        debug!(
            "Sending packet from {:016x} to {:016x} via link {next_hop:016x}",
            packet.src, packet.dst,
        );
        self.stats.sent += 1;
        let res = link.send.send(packet).await;
        if res.as_ref().is_err_and(LinkError::is_terminal) {
            self.remove_link(next_hop);
        }
        res?;
        Ok(())
    }

    #[no_reply]
    pub(crate) async fn send_packet(
        &mut self,
        dst: NodeId,
        payload: Box<dyn Payload>,
    ) -> Result<()> {
        self.send_packet_internal(Packet {
            src: self.id,
            dst,
            ttl: 16,
            payload: PacketPayload::Payload(payload),
        })
        .await
    }

    #[no_reply]
    pub(crate) async fn send_packet_link(
        &mut self,
        dst: NodeId,
        payload: Box<dyn Payload>,
    ) -> Result<()> {
        if !self.links.contains_key(&dst) {
            self.stats.dropped_unreachable += 1;
            return Err(CryonetError::NoSuchLink(dst).into());
        }
        let packet = Packet {
            src: self.id,
            dst,
            ttl: 16,
            payload: PacketPayload::Payload(payload),
        };
        self.send_via(dst, packet).await
    }

    #[no_reply]
    pub(crate) async fn send_packet_reliable(
        &mut self,
        dst: NodeId,
        payload: Box<dyn Payload>,
    ) -> Result<()> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.trim_pending(dst);
        self.pending.insert(
            (dst, seq),
            PendingPacket {
                payload: dyn_clone::clone_box(&*payload),
                attempts: 1,
                next_retry: Instant::now()
                    + jitter_up(self.timing.select_grace(), RELIABLE_RETRY_JITTER),
            },
        );
        if let Err(err) = self.send_reliable_packet(seq, dst, payload).await {
            // the destination may become routable later
            debug!("Reliable packet {seq} to {dst:016x} is not routable yet: {err:?}");
        }
        Ok(())
    }

    #[skip]
    fn trim_pending(&mut self, dst: NodeId) {
        let per_peer = self.pending.keys().filter(|(peer, _)| *peer == dst).count();
        if per_peer < MAX_PENDING_PER_PEER && self.pending.len() < MAX_PENDING_TOTAL {
            return;
        }
        let victim = if per_peer >= MAX_PENDING_PER_PEER {
            self.pending
                .keys()
                .filter(|(peer, _)| *peer == dst)
                .min_by_key(|(_, seq)| *seq)
                .copied()
        } else {
            self.pending.keys().min_by_key(|(_, seq)| *seq).copied()
        };
        if let Some(victim) = victim {
            self.pending.remove(&victim);
            warn!(
                "Reliable pending queue full; dropping packet {:X} to {:016x}",
                victim.1, victim.0
            );
        }
    }

    async fn send_reliable_packet(
        &mut self,
        seq: u64,
        dst: NodeId,
        payload: Box<dyn Payload>,
    ) -> Result<()> {
        let packet = Packet {
            src: self.id,
            dst,
            ttl: 16,
            payload: PacketPayload::Reliable { seq, payload },
        };
        let next_hop = self.routes.get(&dst).copied().unwrap_or(dst);
        self.send_via(next_hop, packet).await
    }

    async fn send_ack(&mut self, from: NodeId, dst: NodeId, seq: u64) -> Result<()> {
        let ack = Packet {
            src: self.id,
            dst,
            ttl: 16,
            payload: PacketPayload::Ack { seq },
        };
        // the reverse path is valid for multi-hop packets and works before a
        // route back to the source is installed
        if self.links.contains_key(&from) {
            self.send_via(from, ack).await
        } else {
            self.send_packet_internal(ack).await
        }
    }

    #[select]
    fn select(&mut self) -> Vec<Selection<'_>> {
        vec![selection!(self.retry_ticker.tick().await, retry)]
    }

    #[no_reply]
    async fn retry(&mut self) -> Result<()> {
        let now = Instant::now();
        let mut resend = Vec::new();
        let mut given_up = 0;
        let mut retried = 0;
        self.pending.retain(|(dst, seq), pending| {
            if now < pending.next_retry {
                return true;
            }
            if pending.attempts >= RELIABLE_MAX_ATTEMPTS {
                warn!(
                    "Giving up reliable packet {seq} to node {dst:016x} after {} attempts",
                    pending.attempts
                );
                given_up += 1;
                return false;
            }
            pending.attempts += 1;
            pending.next_retry = now + jitter_up(self.timing.select_grace(), RELIABLE_RETRY_JITTER);
            resend.push((*seq, *dst, dyn_clone::clone_box(&*pending.payload)));
            retried += 1;
            true
        });
        self.stats.reliable_given_up += given_up;
        self.stats.reliable_retries += retried;
        for (seq, dst, payload) in resend {
            if let Err(err) = self.send_reliable_packet(seq, dst, payload).await {
                debug!("Reliable packet {seq} to {dst:016x} is still unreachable: {err:?}");
            }
        }
        Ok(())
    }

    #[no_reply]
    pub(crate) async fn broadcast_packet_local(&mut self, payload: Box<dyn Payload>) -> Result<()> {
        debug!("Broadcasting packet {payload:?} to all links");
        self.stats.sent += self.links.len() as u64;
        let futures = self
            .links
            .iter_mut()
            .map(|(dst, link)| async {
                (
                    link.send
                        .send(Packet {
                            src: self.id,
                            dst: *dst,
                            ttl: 16,
                            payload: PacketPayload::Payload(dyn_clone::clone_box(&*payload)),
                        })
                        .await,
                    *dst,
                )
            })
            .collect::<Vec<_>>();
        let results = join_all(futures).await;
        for (result, dst) in &results {
            if result.as_ref().is_err_and(LinkError::is_terminal) {
                self.remove_link(*dst);
            }
        }
        results
            .into_iter()
            .map(|(res, _)| res)
            .collect::<Result<Vec<_>, _>>()
            .map(|_| ())?;
        Ok(())
    }

    pub(crate) fn add_dispatchee(
        &mut self,
        filter: Box<dyn Fn(&Packet) -> bool + Send + Sync>,
    ) -> mpsc::Receiver<Packet> {
        let (tx, rx) = mpsc::channel(512);
        self.dispatchees.push((filter, tx));
        rx
    }

    pub(crate) fn add_authenticated_link(
        &mut self,
        instance_id: u64,
        authentication: LinkAuthentication,
        send: Box<dyn LinkSend>,
        recv: Box<dyn LinkRecv>,
        is_initiator: bool,
    ) -> Result<bool> {
        let (dst, peer) = match authentication {
            LinkAuthentication::Noise { peer, identities } => {
                let local = identities.snapshot();
                anyhow::ensure!(
                    local.cert.fingerprint() == peer.local_fingerprint,
                    "local identity changed during WebSocket authentication"
                );
                local.verify_peer(&peer.peer_cert)?;
                let dst = peer.peer_cert.node_id();
                let _ = self
                    .mesh_event_tx
                    .send(MeshEvent::PeerBoot(dst, peer.peer_boot_id.get()));
                (dst, Some(*peer))
            }
            #[cfg(test)]
            LinkAuthentication::Simulated(node) => (node, None),
        };
        Ok(self.insert_link(dst, instance_id, peer, send, recv, is_initiator))
    }

    #[skip]
    fn insert_link(
        &mut self,
        dst: NodeId,
        instance_id: u64,
        identity: Option<LinkIdentity>,
        send: Box<dyn LinkSend>,
        mut recv: Box<dyn LinkRecv>,
        outbound: bool,
    ) -> bool {
        let mut is_new_neighbor = !self.links.contains_key(&dst);
        if let Some(old) = self.links.get(&dst) {
            let mut restarted = false;
            let mut renewed = false;
            if let (Some(old), Some(new)) = (&old.identity, &identity) {
                restarted = new.peer_boot_id != old.peer_boot_id;
                renewed = new.local_fingerprint != old.local_fingerprint
                    || new.peer_cert.fingerprint() != old.peer_cert.fingerprint();
            }
            let silent = old.last_recv.elapsed() > self.timing.ws_preempt();
            if !restarted && !renewed && !silent && outbound != is_initiator(self.id, dst) {
                return false;
            }
            if restarted {
                is_new_neighbor = true;
                self.received.remove(&dst);
            }
            let _ = old.stop.send(true);
        }

        let mesh = self.handle.clone();
        let (stop, mut stop_rx) = watch::channel(false);
        self.links.insert(
            dst,
            Link {
                instance_id,
                identity,
                send,
                stop,
                last_recv: Instant::now(),
            },
        );

        tokio::task::spawn_local(async move {
            loop {
                select! {
                    _ = stop_rx.changed() => break,
                    packet = recv.recv() => {
                        let failed = packet.is_err();
                        if mesh.handle_packet(dst, instance_id, packet).await.is_err() || failed {
                            break;
                        }
                    }
                }
            }
        });

        if is_new_neighbor {
            self.reachability_changed.notify_one();
            let _ = self.mesh_event_tx.send(MeshEvent::LinkUp(dst));
        }
        true
    }

    pub(crate) fn remove_link(&mut self, dst: NodeId) {
        debug!("Removing link to node {dst:016x}");
        let Some(link) = self.links.remove(&dst) else {
            return;
        };
        self.routes.retain(|_, &mut v| v != dst);
        self.received.remove(&dst);
        let _ = link.stop.send(true);
        self.reachability_changed.notify_one();
        let _ = self.mesh_event_tx.send(MeshEvent::LinkDown(dst));
    }

    pub(crate) fn link_is_alive(&self, dst: NodeId) -> bool {
        self.links
            .get(&dst)
            .is_some_and(|link| link.last_recv.elapsed() < self.link_idle_timeout)
    }

    pub(crate) fn has_current_link(&self, dst: NodeId, fingerprint: Fingerprint) -> bool {
        self.links.get(&dst).is_some_and(|link| {
            link.identity
                .as_ref()
                .is_some_and(|peer| peer.local_fingerprint == fingerprint)
        })
    }

    pub(crate) fn revalidate_links(&mut self, identities: IdentityStore) {
        let local = identities.snapshot();
        let invalid_local = local.verify_peer(&local.cert).is_err();
        let invalid = self
            .links
            .iter()
            .filter_map(|(&node, link)| {
                let peer = link.identity.as_ref()?;
                if invalid_local {
                    return Some((
                        node,
                        anyhow::anyhow!("local certificate is no longer valid"),
                    ));
                }
                local
                    .verify_peer(&peer.peer_cert)
                    .err()
                    .map(|err| (node, err))
            })
            .collect::<Vec<_>>();
        for (node, err) in invalid {
            warn!("Closing control link to node {node:016x}: {err}");
            self.remove_link(node);
        }
    }

    // drop links that stopped receiving, a half-open one would keep rejecting
    // the peer's re-dials forever
    pub(crate) fn reap_stale_links(&mut self) {
        let stale: Vec<NodeId> = self
            .links
            .keys()
            .filter(|dst| !self.link_is_alive(**dst))
            .copied()
            .collect();
        for dst in stale {
            warn!("Link to node {dst:016x} is silent, removing");
            self.remove_link(dst);
        }
    }

    pub(crate) fn get_link_ids(&self) -> Vec<NodeId> {
        self.links.keys().cloned().collect()
    }

    pub(crate) fn get_links(&self) -> Vec<LinkInfo> {
        let now = Instant::now();
        let idle_timeout_ms = self.link_idle_timeout.as_millis() as i64;
        let mut links = self
            .links
            .iter()
            .map(|(node, link)| LinkInfo {
                node: *node,
                alive: self.link_is_alive(*node),
                last_recv_ms: now.duration_since(link.last_recv).as_millis() as i64,
                idle_timeout_ms,
            })
            .collect::<Vec<_>>();
        links.sort_by_key(|link| link.node);
        links
    }

    pub(crate) fn get_stats(&self) -> MeshStats {
        MeshStats {
            links: self.links.len() as u64,
            routes: self.routes.len() as u64,
            received: self.stats.received,
            sent: self.stats.sent,
            forwarded: self.stats.forwarded,
            dropped_ttl: self.stats.dropped_ttl,
            dropped_duplicate: self.stats.dropped_duplicate,
            dropped_unreachable: self.stats.dropped_unreachable,
            dropped_dispatch_full: self.stats.dropped_dispatch_full,
            reliable_pending: self.pending.len() as u64,
            reliable_retries: self.stats.reliable_retries,
            reliable_given_up: self.stats.reliable_given_up,
            reliable_acked: self.stats.reliable_acked,
        }
    }

    pub(crate) fn set_route(&mut self, dst: NodeId, next_hop: NodeId) {
        if dst == self.id {
            // skip routes to self
            return;
        }
        if !self.links.contains_key(&next_hop) {
            warn!("Cannot set route to node {dst:016x}: next hop {next_hop:016x} does not exist");
            return;
        }
        debug!("Setting route: {dst:016x} via {next_hop:016x}");
        if self.routes.insert(dst, next_hop).is_none() {
            self.reachability_changed.notify_one();
        }
    }

    pub(crate) fn remove_route(&mut self, dst: NodeId) {
        debug!("Removing route to node {dst:016x}");
        if self.routes.remove(&dst).is_some() {
            self.reachability_changed.notify_one();
        }
    }

    pub(crate) fn reachability_changed(&self) -> Arc<Notify> {
        self.reachability_changed.clone()
    }

    // Reliable control packets can use a direct link before IGP converges.
    pub(crate) fn reachable_nodes(&self) -> HashMap<NodeId, Option<String>> {
        let mut nodes: HashMap<_, _> = self.routes.keys().map(|&id| (id, None)).collect();
        for (&id, link) in &self.links {
            nodes.insert(
                id,
                link.identity
                    .as_ref()
                    .map(|p| p.peer_cert.name().to_owned()),
            );
        }
        nodes.remove(&self.id);
        nodes
    }

    pub(crate) fn include_link_info(&self, mut page: NodePage) -> NodePage {
        let now = Instant::now();
        for node in &mut page.nodes {
            let Some(link) = self.links.get(&node.id) else {
                continue;
            };
            let age = now.duration_since(link.last_recv).as_millis() as i64;
            if node.last_seen_ms < 0 || age < node.last_seen_ms {
                node.last_seen_ms = age;
            }
            // An active session certificate always supplies at least one route.
            if node.routes.is_empty()
                && let Some(peer) = &link.identity
            {
                node.routes = peer
                    .peer_cert
                    .routes()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
            }
        }
        page
    }

    pub(crate) fn get_routes(&self) -> HashMap<NodeId, NodeId> {
        self.routes.clone()
    }

    pub(crate) fn subscribe_mesh_events(&self) -> broadcast::Receiver<MeshEvent> {
        self.mesh_event_tx.subscribe()
    }

    #[handle_error]
    fn handle_error(&mut self, err: &Error) {
        error!("Error: {err:?}");
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        for link in self.links.values() {
            let _ = link.stop.send(true);
        }
    }
}

#[cfg(test)]
impl MeshHandle {
    async fn add_link(
        &self,
        dst: NodeId,
        send: Box<dyn LinkSend>,
        recv: Box<dyn LinkRecv>,
        is_initiator: bool,
    ) -> Result<bool> {
        self.add_authenticated_link(
            next_link_instance_id(),
            LinkAuthentication::Simulated(dst),
            send,
            recv,
            is_initiator,
        )
        .await?
    }
}
#[cfg(test)]
pub(crate) use tests::connect;

#[cfg(test)]
mod tests {
    use std::{
        any::Any,
        future::Future,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use cryonet_uapi::IgpRoute;
    use serde::{Deserialize, Serialize};
    use tokio::sync::mpsc;

    use super::*;
    use crate::mesh::igp::Igp;

    struct ChannelSend(mpsc::Sender<Packet>);
    struct ChannelRecv(mpsc::Receiver<Packet>);

    #[async_trait]
    impl LinkSend for ChannelSend {
        async fn send(&mut self, packet: Packet) -> Result<(), LinkError> {
            self.0.send(packet).await.map_err(|_| LinkError::Closed)
        }
    }

    #[async_trait]
    impl LinkRecv for ChannelRecv {
        async fn recv(&mut self) -> Result<Packet, LinkError> {
            self.0.recv().await.ok_or(LinkError::Closed)
        }
    }

    #[typetag::serde]
    impl Payload for MeshTestPayload {}

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct MeshTestPayload {
        value: u32,
    }

    fn is_test_payload(packet: &Packet) -> bool {
        packet
            .payload
            .as_payload()
            .is_some_and(|payload| (payload as &dyn Any).is::<MeshTestPayload>())
    }

    struct TestSend {
        tx: mpsc::Sender<Packet>,
        sent: Arc<AtomicUsize>,
        drop_budget: usize,
        matches: Arc<dyn Fn(&Packet) -> bool + Send + Sync>,
    }

    fn counted_send(tx: mpsc::Sender<Packet>) -> (TestSend, Arc<AtomicUsize>) {
        let sent = Arc::new(AtomicUsize::new(0));
        (
            TestSend {
                tx,
                sent: sent.clone(),
                drop_budget: 0,
                matches: Arc::new(|_| false),
            },
            sent,
        )
    }

    fn dropping_send(
        tx: mpsc::Sender<Packet>,
        drop_budget: usize,
        matches: Arc<dyn Fn(&Packet) -> bool + Send + Sync>,
    ) -> (TestSend, Arc<AtomicUsize>) {
        let sent = Arc::new(AtomicUsize::new(0));
        (
            TestSend {
                tx,
                sent: sent.clone(),
                drop_budget,
                matches,
            },
            sent,
        )
    }

    #[async_trait]
    impl LinkSend for TestSend {
        async fn send(&mut self, packet: Packet) -> Result<(), LinkError> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            if self.drop_budget > 0 && (self.matches)(&packet) {
                self.drop_budget -= 1;
                return Ok(());
            }
            self.tx.send(packet).await.map_err(|_| LinkError::Closed)
        }
    }

    pub(crate) async fn connect(a: &MeshHandle, b: &MeshHandle, a_id: NodeId, b_id: NodeId) {
        let (a_tx, b_rx) = mpsc::channel(64);
        let (b_tx, a_rx) = mpsc::channel(64);
        assert!(
            a.add_link(
                b_id,
                Box::new(ChannelSend(a_tx)),
                Box::new(ChannelRecv(a_rx)),
                true
            )
            .await
            .unwrap()
        );
        assert!(
            b.add_link(
                a_id,
                Box::new(ChannelSend(b_tx)),
                Box::new(ChannelRecv(b_rx)),
                true
            )
            .await
            .unwrap()
        );
    }

    async fn wait_until<F, Fut>(mut f: F) -> bool
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        for _ in 0..200 {
            if f().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    #[test]
    fn simulated_three_nodes_propagate_and_fail_over() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let c = 3;
            let mesh_a = Mesh::new_with_parameters(a, Duration::from_secs(2));
            let mesh_b = Mesh::new_with_parameters(b, Duration::from_secs(2));
            let mesh_c = Mesh::new_with_parameters(c, Duration::from_secs(2));

            let igp = |id, mesh| {
                Igp::new_with_parameters(
                    Duration::from_millis(50),
                    Duration::from_millis(100),
                    Duration::from_millis(500),
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                    Duration::from_millis(100),
                    64,
                    1000,
                    64,
                    id,
                    mesh,
                )
            };
            let igp_a = igp(a, mesh_a.clone()).await.unwrap();
            let igp_b = igp(b, mesh_b.clone()).await.unwrap();
            let igp_c = igp(c, mesh_c.clone()).await.unwrap();

            connect(&mesh_a, &mesh_b, a, b).await;
            connect(&mesh_b, &mesh_c, b, c).await;

            assert!(
                wait_until(|| async {
                    let ar = igp_a.get_routes().await.unwrap();
                    let br = igp_b.get_routes().await.unwrap();
                    let cr = igp_c.get_routes().await.unwrap();
                    ar.iter().any(|r| r.dst == c && r.from == b && r.selected)
                        && br.iter().any(|r| r.dst == a && r.from == a && r.selected)
                        && br.iter().any(|r| r.dst == c && r.from == c && r.selected)
                        && cr.iter().any(|r| r.dst == a && r.from == b && r.selected)
                })
                .await,
                "initial IGP routes"
            );

            assert_eq!(mesh_a.get_routes().await.unwrap().get(&c), Some(&b));
            assert_eq!(mesh_b.get_routes().await.unwrap().get(&a), Some(&a));
            assert_eq!(mesh_b.get_routes().await.unwrap().get(&c), Some(&c));
            assert_eq!(mesh_c.get_routes().await.unwrap().get(&a), Some(&b));

            mesh_b.remove_link(c).await.unwrap();
            mesh_c.remove_link(b).await.unwrap();

            assert!(
                wait_until(|| async {
                    !igp_a
                        .get_routes()
                        .await
                        .unwrap()
                        .iter()
                        .any(|r| r.dst == c && r.selected)
                        && !igp_b
                            .get_routes()
                            .await
                            .unwrap()
                            .iter()
                            .any(|r| r.dst == c && r.selected)
                        && !igp_c
                            .get_routes()
                            .await
                            .unwrap()
                            .iter()
                            .any(|r| r.dst == a && r.selected)
                        && !mesh_a.get_routes().await.unwrap().contains_key(&c)
                        && !mesh_c.get_routes().await.unwrap().contains_key(&a)
                })
                .await,
                "routes removed after link failure"
            );

            connect(&mesh_b, &mesh_c, b, c).await;

            assert!(
                wait_until(|| async {
                    igp_a
                        .get_routes()
                        .await
                        .unwrap()
                        .iter()
                        .any(|r| r.dst == c && r.from == b && r.selected)
                        && igp_c
                            .get_routes()
                            .await
                            .unwrap()
                            .iter()
                            .any(|r| r.dst == a && r.from == b && r.selected)
                        && mesh_a.get_routes().await.unwrap().get(&c) == Some(&b)
                })
                .await,
                "routes re-learned after link recovery"
            );
        });
    }

    fn has_route(routes: &[IgpRoute], dst: NodeId, from: NodeId) -> bool {
        routes
            .iter()
            .any(|route| route.dst == dst && route.from == from && route.selected)
    }

    #[tokio::test]
    async fn replaced_receiver_exit_cannot_drop_the_new_link() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mesh = Mesh::new(1);
                let old = next_link_instance_id();
                let new = next_link_instance_id();
                let mut channels = Vec::new();
                // Different parity makes node 2 the preferred dialer.
                for (instance, outbound) in [(old, true), (new, false)] {
                    let (send, sink) = mpsc::channel(1);
                    let (source, recv) = mpsc::channel(1);
                    channels.push((source, sink));
                    assert!(
                        mesh.add_authenticated_link(
                            instance,
                            LinkAuthentication::Simulated(2),
                            Box::new(ChannelSend(send)),
                            Box::new(ChannelRecv(recv)),
                            outbound,
                        )
                        .await
                        .unwrap()
                        .unwrap()
                    );
                }
                mesh.handle_packet(2, old, Err(LinkError::Closed))
                    .await
                    .unwrap();
                assert!(mesh.link_is_alive(2).await.unwrap());
                mesh.handle_packet(2, new, Err(LinkError::Closed))
                    .await
                    .unwrap();
                assert!(!mesh.link_is_alive(2).await.unwrap());
            })
            .await
    }

    #[tokio::test]
    async fn full_dispatch_queue_leaves_new_packets_unacked_and_retryable() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let mesh = Mesh::new(1);
                let mut queue = mesh.add_dispatchee(Box::new(is_test_payload)).await?;
                let (send, mut acks) = mpsc::channel(4);
                let (source, recv) = mpsc::channel(8);
                mesh.add_link(
                    2,
                    Box::new(ChannelSend(send)),
                    Box::new(ChannelRecv(recv)),
                    true,
                )
                .await?;
                let deliver = |payload| {
                    source.send(Packet {
                        src: 2,
                        dst: 1,
                        ttl: 16,
                        payload,
                    })
                };
                let reliable = |seq| PacketPayload::Reliable {
                    seq,
                    payload: Box::new(MeshTestPayload { value: seq as u32 }),
                };
                for _ in 1..queue.max_capacity() {
                    deliver(PacketPayload::Payload(Box::new(MeshTestPayload {
                        value: 0,
                    })))
                    .await?;
                }
                deliver(reliable(1)).await?;
                deliver(reliable(2)).await?;
                deliver(reliable(1)).await?;
                for _ in 0..2 {
                    let ack = tokio::time::timeout(Duration::from_secs(1), acks.recv())
                        .await?
                        .unwrap();
                    assert!(matches!(ack.payload, PacketPayload::Ack { seq: 1 }));
                }

                while queue.try_recv().is_ok() {}
                deliver(reliable(2)).await?;
                let ack = tokio::time::timeout(Duration::from_secs(1), acks.recv())
                    .await?
                    .unwrap();
                assert!(matches!(ack.payload, PacketPayload::Ack { seq: 2 }));
                let packet = queue.try_recv()?;
                let payload = packet.payload.as_payload().unwrap() as &dyn Any;
                assert_eq!(payload.downcast_ref::<MeshTestPayload>().unwrap().value, 2);
                Ok(())
            })
            .await
    }

    #[test]
    fn reliable_packets_follow_the_selected_igp_route_over_a_direct_link() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let mesh = Mesh::new(1);
            let (direct_tx, _direct_rx) = mpsc::channel(8);
            let (relay_tx, mut relay_rx) = mpsc::channel(8);
            let (_direct_return_tx, direct_return_rx) = mpsc::channel(8);
            let (_relay_return_tx, relay_return_rx) = mpsc::channel(8);
            let (direct, direct_sends) = counted_send(direct_tx);
            let (relay, relay_sends) = counted_send(relay_tx);

            assert!(
                mesh.add_link(
                    3,
                    Box::new(direct),
                    Box::new(ChannelRecv(direct_return_rx)),
                    true,
                )
                .await
                .unwrap()
            );
            assert!(
                mesh.add_link(
                    2,
                    Box::new(relay),
                    Box::new(ChannelRecv(relay_return_rx)),
                    true,
                )
                .await
                .unwrap()
            );
            mesh.set_route(3, 2).await.unwrap();

            mesh.send_packet_reliable(3, Box::new(MeshTestPayload { value: 1 }))
                .await
                .unwrap();

            let packet = tokio::time::timeout(Duration::from_secs(1), relay_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(packet.dst, 3);
            assert_eq!(relay_sends.load(Ordering::SeqCst), 1);
            assert_eq!(direct_sends.load(Ordering::SeqCst), 0);
        });
    }

    fn no_route(routes: &[IgpRoute], dst: NodeId) -> bool {
        !routes
            .iter()
            .any(|route| route.dst == dst && route.selected)
    }

    async fn disconnect(a: &MeshHandle, b: &MeshHandle, a_id: NodeId, b_id: NodeId) {
        a.remove_link(b_id).await.unwrap();
        b.remove_link(a_id).await.unwrap();
    }

    #[test]
    fn simulated_five_nodes_reachability_and_reconnect() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let c = 3;
            let d = 4;
            let e = 5;
            let mesh_a = Mesh::new_with_parameters(a, Duration::from_secs(2));
            let mesh_b = Mesh::new_with_parameters(b, Duration::from_secs(2));
            let mesh_c = Mesh::new_with_parameters(c, Duration::from_secs(2));
            let mesh_d = Mesh::new_with_parameters(d, Duration::from_secs(2));
            let mesh_e = Mesh::new_with_parameters(e, Duration::from_secs(2));

            let igp = |id, mesh| {
                Igp::new_with_parameters(
                    Duration::from_millis(50),
                    Duration::from_millis(100),
                    Duration::from_millis(500),
                    Duration::from_secs(2),
                    Duration::from_secs(5),
                    Duration::from_millis(100),
                    64,
                    1000,
                    64,
                    id,
                    mesh,
                )
            };
            let igp_a = igp(a, mesh_a.clone()).await.unwrap();
            let igp_b = igp(b, mesh_b.clone()).await.unwrap();
            let igp_c = igp(c, mesh_c.clone()).await.unwrap();
            let igp_d = igp(d, mesh_d.clone()).await.unwrap();
            let igp_e = igp(e, mesh_e.clone()).await.unwrap();

            connect(&mesh_a, &mesh_b, a, b).await;
            connect(&mesh_b, &mesh_c, b, c).await;
            connect(&mesh_c, &mesh_d, c, d).await;
            connect(&mesh_d, &mesh_e, d, e).await;

            assert!(
                wait_until(|| async {
                    let ar = igp_a.get_routes().await.unwrap();
                    let br = igp_b.get_routes().await.unwrap();
                    let cr = igp_c.get_routes().await.unwrap();
                    let dr = igp_d.get_routes().await.unwrap();
                    let er = igp_e.get_routes().await.unwrap();
                    has_route(&ar, b, b)
                        && has_route(&ar, c, b)
                        && has_route(&ar, d, b)
                        && has_route(&ar, e, b)
                        && has_route(&br, a, a)
                        && has_route(&br, c, c)
                        && has_route(&br, d, c)
                        && has_route(&br, e, c)
                        && has_route(&cr, a, b)
                        && has_route(&cr, b, b)
                        && has_route(&cr, d, d)
                        && has_route(&cr, e, d)
                        && has_route(&dr, a, c)
                        && has_route(&dr, b, c)
                        && has_route(&dr, c, c)
                        && has_route(&dr, e, e)
                        && has_route(&er, a, d)
                        && has_route(&er, b, d)
                        && has_route(&er, c, d)
                        && has_route(&er, d, d)
                })
                .await,
                "initial five-node reachability"
            );
            assert_eq!(mesh_a.get_routes().await.unwrap().get(&e), Some(&b));
            assert_eq!(mesh_e.get_routes().await.unwrap().get(&a), Some(&d));

            disconnect(&mesh_c, &mesh_d, c, d).await;

            assert!(
                wait_until(|| async {
                    let ar = igp_a.get_routes().await.unwrap();
                    let br = igp_b.get_routes().await.unwrap();
                    let cr = igp_c.get_routes().await.unwrap();
                    let dr = igp_d.get_routes().await.unwrap();
                    let er = igp_e.get_routes().await.unwrap();
                    has_route(&ar, b, b)
                        && has_route(&ar, c, b)
                        && no_route(&ar, d)
                        && no_route(&ar, e)
                        && has_route(&br, a, a)
                        && has_route(&br, c, c)
                        && no_route(&br, d)
                        && no_route(&br, e)
                        && has_route(&cr, a, b)
                        && has_route(&cr, b, b)
                        && no_route(&cr, d)
                        && no_route(&cr, e)
                        && no_route(&dr, a)
                        && no_route(&dr, b)
                        && no_route(&dr, c)
                        && has_route(&dr, e, e)
                        && no_route(&er, a)
                        && no_route(&er, b)
                        && no_route(&er, c)
                        && has_route(&er, d, d)
                })
                .await,
                "C-D split reachability"
            );
            assert!(!mesh_a.get_routes().await.unwrap().contains_key(&e));
            assert!(!mesh_e.get_routes().await.unwrap().contains_key(&a));

            connect(&mesh_c, &mesh_d, c, d).await;

            assert!(
                wait_until(|| async {
                    has_route(&igp_a.get_routes().await.unwrap(), e, b)
                        && has_route(&igp_c.get_routes().await.unwrap(), e, d)
                        && has_route(&igp_e.get_routes().await.unwrap(), a, d)
                        && mesh_a.get_routes().await.unwrap().get(&e) == Some(&b)
                })
                .await,
                "C-D reconnect reachability"
            );

            disconnect(&mesh_a, &mesh_b, a, b).await;

            let isolated = wait_until(|| async {
                let ar = igp_a.get_routes().await.unwrap();
                let br = igp_b.get_routes().await.unwrap();
                let cr = igp_c.get_routes().await.unwrap();
                let dr = igp_d.get_routes().await.unwrap();
                let er = igp_e.get_routes().await.unwrap();
                no_route(&ar, b)
                    && no_route(&ar, c)
                    && no_route(&ar, d)
                    && no_route(&ar, e)
                    && no_route(&br, a)
                    && no_route(&cr, a)
                    && no_route(&dr, a)
                    && no_route(&er, a)
                    && has_route(&br, c, c)
                    && has_route(&cr, d, d)
                    && has_route(&dr, e, e)
            })
            .await;
            assert!(isolated, "A isolated");
            assert!(!mesh_a.get_routes().await.unwrap().contains_key(&b));
            assert!(!mesh_b.get_routes().await.unwrap().contains_key(&a));

            connect(&mesh_a, &mesh_b, a, b).await;

            assert!(
                wait_until(|| async {
                    has_route(&igp_a.get_routes().await.unwrap(), e, b)
                        && has_route(&igp_e.get_routes().await.unwrap(), a, d)
                        && mesh_a.get_routes().await.unwrap().get(&e) == Some(&b)
                        && mesh_e.get_routes().await.unwrap().get(&a) == Some(&d)
                })
                .await,
                "A-B reconnect reachability"
            );
        });
    }

    #[test]
    fn reliable_packet_is_delivered_and_acked() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let mesh_a = Mesh::new(a);
            let mesh_b = Mesh::new(b);
            let mut packets = mesh_b
                .add_dispatchee(Box::new(is_test_payload))
                .await
                .unwrap();

            let (a_tx, b_rx) = mpsc::channel(64);
            let (b_tx, a_rx) = mpsc::channel(64);
            let (a_send, a_sent) = counted_send(a_tx);
            let (b_send, b_sent) = counted_send(b_tx);
            assert!(
                mesh_a
                    .add_link(b, Box::new(a_send), Box::new(ChannelRecv(a_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_b
                    .add_link(a, Box::new(b_send), Box::new(ChannelRecv(b_rx)), true)
                    .await
                    .unwrap()
            );

            mesh_a
                .send_packet_reliable(b, Box::new(MeshTestPayload { value: 7 }))
                .await
                .unwrap();
            let packet = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
            let payload = (packet.payload.as_payload().unwrap() as &dyn Any)
                .downcast_ref::<MeshTestPayload>()
                .unwrap();
            assert_eq!(payload.value, 7);

            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(a_sent.load(Ordering::SeqCst), 1);
            assert_eq!(b_sent.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    fn reliable_packet_retries_until_acknowledged() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let mesh_a = Mesh::new(a);
            let mesh_b = Mesh::new(b);
            let mut packets = mesh_b
                .add_dispatchee(Box::new(is_test_payload))
                .await
                .unwrap();

            let (a_tx, b_rx) = mpsc::channel(64);
            let (b_tx, a_rx) = mpsc::channel(64);
            let (a_send, a_sent) = dropping_send(
                a_tx,
                1,
                Arc::new(|packet: &Packet| {
                    matches!(&packet.payload, PacketPayload::Reliable { .. })
                }),
            );
            let (b_send, _) = counted_send(b_tx);
            assert!(
                mesh_a
                    .add_link(b, Box::new(a_send), Box::new(ChannelRecv(a_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_b
                    .add_link(a, Box::new(b_send), Box::new(ChannelRecv(b_rx)), true)
                    .await
                    .unwrap()
            );

            mesh_a
                .send_packet_reliable(b, Box::new(MeshTestPayload { value: 8 }))
                .await
                .unwrap();
            let packet = tokio::time::timeout(Duration::from_secs(3), packets.recv())
                .await
                .unwrap()
                .unwrap();
            let payload = (packet.payload.as_payload().unwrap() as &dyn Any)
                .downcast_ref::<MeshTestPayload>()
                .unwrap();
            assert_eq!(payload.value, 8);
            assert_eq!(a_sent.load(Ordering::SeqCst), 2);

            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(a_sent.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn lost_ack_retransmits_without_duplicate_delivery() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let mesh_a = Mesh::new(a);
            let mesh_b = Mesh::new(b);
            let mut packets = mesh_b
                .add_dispatchee(Box::new(is_test_payload))
                .await
                .unwrap();

            let (a_tx, b_rx) = mpsc::channel(64);
            let (b_tx, a_rx) = mpsc::channel(64);
            let (a_send, a_sent) = counted_send(a_tx);
            let (b_send, b_sent) = dropping_send(
                b_tx,
                1,
                Arc::new(|packet: &Packet| matches!(&packet.payload, PacketPayload::Ack { .. })),
            );
            assert!(
                mesh_a
                    .add_link(b, Box::new(a_send), Box::new(ChannelRecv(a_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_b
                    .add_link(a, Box::new(b_send), Box::new(ChannelRecv(b_rx)), true)
                    .await
                    .unwrap()
            );

            mesh_a
                .send_packet_reliable(b, Box::new(MeshTestPayload { value: 9 }))
                .await
                .unwrap();
            let packet = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
            let payload = (packet.payload.as_payload().unwrap() as &dyn Any)
                .downcast_ref::<MeshTestPayload>()
                .unwrap();
            assert_eq!(payload.value, 9);

            assert!(
                wait_until(|| async { a_sent.load(Ordering::SeqCst) == 2 }).await,
                "retransmit after the lost ack"
            );
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(a_sent.load(Ordering::SeqCst), 2);
            assert_eq!(b_sent.load(Ordering::SeqCst), 2);
            assert!(packets.try_recv().is_err(), "duplicate was delivered");
        });
    }

    #[test]
    fn reliable_ack_routes_back_across_multiple_hops() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let a = 1;
            let b = 2;
            let c = 3;
            let mesh_a = Mesh::new(a);
            let mesh_b = Mesh::new(b);
            let mesh_c = Mesh::new(c);
            let mut packets = mesh_c
                .add_dispatchee(Box::new(is_test_payload))
                .await
                .unwrap();

            let (a_tx, b_rx) = mpsc::channel(64);
            let (b_tx, a_rx) = mpsc::channel(64);
            let (b2_tx, c_rx) = mpsc::channel(64);
            let (c_tx, b2_rx) = mpsc::channel(64);
            let (a_send, a_sent) = counted_send(a_tx);
            let (b_send, _) = counted_send(b_tx);
            let (b2_send, _) = counted_send(b2_tx);
            let (c_send, _) = counted_send(c_tx);
            assert!(
                mesh_a
                    .add_link(b, Box::new(a_send), Box::new(ChannelRecv(a_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_b
                    .add_link(a, Box::new(b_send), Box::new(ChannelRecv(b_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_b
                    .add_link(c, Box::new(b2_send), Box::new(ChannelRecv(b2_rx)), true)
                    .await
                    .unwrap()
            );
            assert!(
                mesh_c
                    .add_link(b, Box::new(c_send), Box::new(ChannelRecv(c_rx)), true)
                    .await
                    .unwrap()
            );

            mesh_a.set_route(c, b).await.unwrap();
            mesh_b.set_route(a, a).await.unwrap();
            mesh_b.set_route(c, c).await.unwrap();
            mesh_c.set_route(a, b).await.unwrap();

            mesh_a
                .send_packet_reliable(c, Box::new(MeshTestPayload { value: 10 }))
                .await
                .unwrap();
            let packet = tokio::time::timeout(Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
            let payload = (packet.payload.as_payload().unwrap() as &dyn Any)
                .downcast_ref::<MeshTestPayload>()
                .unwrap();
            assert_eq!(payload.value, 10);

            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(a_sent.load(Ordering::SeqCst), 1);
        });
    }
}
