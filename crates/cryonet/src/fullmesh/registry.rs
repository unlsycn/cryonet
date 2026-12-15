use std::{
    any::Any,
    collections::{BTreeMap, HashMap},
    ops::Bound::{Excluded, Unbounded},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use cryonet_cert::Certificate;
use cryonet_uapi::{NodeInfo, NodeName, NodePage, RegistryStats};
use sactor::sactor;
use serde::{Deserialize, Serialize};
use tokio::sync::{
    Notify,
    broadcast::{self, error::RecvError},
    mpsc, watch,
};
use tracing::{debug, error};

use crate::{
    config::Timing,
    connection::{Identity, IdentityStore},
    mesh::{
        MeshEvent, MeshHandle,
        packet::{NodeId, Packet, PacketPayload, Payload},
    },
    utils::{Instant, Interval, delayed_interval, random_below},
};

const MAX_GOSSIP_PAYLOAD: usize = 32 * 1024;

// Five nodes with 255 full-width IPv6 CIDRs each fit in a 60 KiB JSON datagram.
const NODE_PAGE_SIZE: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct GossipEntry(NodeId, #[serde(with = "serde_bytes")] Vec<u8>);

#[derive(Debug, Clone, Serialize, Deserialize)]
enum RegistryPayload {
    Gossip {
        entries: Arc<Vec<GossipEntry>>,
        hops: u8,
    },
}

#[typetag::serde]
impl Payload for RegistryPayload {}

// Reserve the widest reliable envelope even for best-effort gossip.
fn encode_gossip(entries: Arc<Vec<GossipEntry>>, hops: u8) -> Result<Vec<u8>> {
    Ok(rmp_serde::to_vec_named(&Packet {
        src: NodeId::MAX,
        dst: NodeId::MAX,
        ttl: u8::MAX,
        payload: PacketPayload::Reliable {
            seq: u64::MAX,
            payload: Box::new(RegistryPayload::Gossip { entries, hops }),
        },
    })?)
}

fn gossip_chunks(
    entries: impl IntoIterator<Item = GossipEntry>,
    hops: u8,
) -> Result<Vec<RegistryPayload>> {
    let capacity = MAX_GOSSIP_PAYLOAD - encode_gossip(Arc::default(), hops)?.len();
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    let mut used = 0;
    let mut scratch = Vec::new();
    for entry in entries {
        scratch.clear();
        rmp_serde::encode::write_named(&mut scratch, &entry)?;
        let cost = scratch.len();
        anyhow::ensure!(cost <= capacity, "gossip entry exceeds packet budget");
        // At 16 entries, array16 adds two bytes over the empty array header
        // already included in the envelope. Array32 cannot fit in 32 KiB.
        let header_extra = if chunk.len() >= 15 { 2 } else { 0 };
        if used + cost + header_extra > capacity {
            chunks.push(RegistryPayload::Gossip {
                entries: Arc::new(std::mem::take(&mut chunk)),
                hops,
            });
            used = 0;
        }
        chunk.push(entry);
        used += cost;
    }
    if !chunk.is_empty() {
        chunks.push(RegistryPayload::Gossip {
            entries: Arc::new(chunk),
            hops,
        });
    }
    Ok(chunks)
}

type Nodes = BTreeMap<NodeId, (Certificate, Instant)>;

fn node_page(nodes: &Nodes, after: Option<NodeId>) -> NodePage {
    let now = Instant::now();
    let mut entries = nodes.range((after.map_or(Unbounded, Excluded), Unbounded));
    let nodes = entries
        .by_ref()
        .take(NODE_PAGE_SIZE)
        .map(|(&id, (cert, seen))| NodeInfo {
            id,
            name: cert.name().to_owned(),
            routes: cert.routes().iter().map(ToString::to_string).collect(),
            last_seen_ms: now.duration_since(*seen).as_millis() as i64,
        })
        .collect::<Vec<_>>();
    let next = entries.next().and(nodes.last()).map(|node| node.id);
    NodePage { nodes, next }
}

pub(crate) struct Registry {
    handle: RegistryHandle,

    id: NodeId,
    mesh: MeshHandle,

    packet_rx: mpsc::Receiver<Packet>,
    gossip_ticker: Interval,
    identity_updates: watch::Receiver<Arc<Identity>>,
    protection: Duration,
    mesh_event_rx: broadcast::Receiver<MeshEvent>,
    node_timeout: Duration,
    identities: IdentityStore,

    fanout: usize,
    gossip_hops: u8,

    nodes: Nodes,
    active_peers: HashMap<NodeId, Instant>,
    changed: Arc<Notify>,
}

#[sactor(pub(crate))]
impl Registry {
    pub(crate) async fn new(
        id: NodeId,
        mesh: MeshHandle,
        identities: IdentityStore,
        timing: Timing,
    ) -> Result<RegistryHandle> {
        let gossip_interval = timing.handshake;
        let packet_rx = mesh
            .add_dispatchee(Box::new(|packet| {
                packet
                    .payload
                    .as_payload()
                    .is_some_and(|payload| (payload as &dyn Any).is::<RegistryPayload>())
            }))
            .await?;
        let mesh_event_rx = mesh.subscribe_mesh_events().await?;
        let (future, registry) = Registry::run(move |handle| Registry {
            handle,
            id,
            mesh,
            packet_rx,
            gossip_ticker: delayed_interval(gossip_interval),
            identity_updates: identities.subscribe(),
            mesh_event_rx,
            node_timeout: gossip_interval * 24,
            protection: timing.registry_protection(),
            identities,
            fanout: 4,
            gossip_hops: 6,
            nodes: Nodes::new(),
            active_peers: HashMap::new(),
            changed: Arc::default(),
        });
        tokio::task::spawn_local(future);
        Ok(registry)
    }

    #[select]
    fn select(&mut self) -> Vec<Selection<'_>> {
        vec![
            selection!(self.packet_rx.recv().await, handle_packet, it => it),
            selection!(self.mesh_event_rx.recv().await, handle_mesh_event, it => it),
            selection!(self.gossip_ticker.tick().await, gossip_tick),
            selection!(self.identity_updates.changed().await.ok(), gossip_tick),
        ]
    }

    #[no_reply]
    async fn handle_packet(&mut self, packet: Option<Packet>) -> Result<()> {
        let Some(packet) = packet else {
            self.handle.stop();
            return Ok(());
        };
        let src = packet.src;
        let RegistryPayload::Gossip { entries, hops } = packet.payload.into_payload().unwrap();
        if encode_gossip(entries.clone(), hops)?.len() > MAX_GOSSIP_PAYLOAD {
            debug!("Ignoring oversized registry gossip from {src:016x}");
            return Ok(());
        }
        self.apply_gossip(src, Arc::unwrap_or_clone(entries), hops)
            .await
    }

    #[skip]
    async fn apply_gossip(
        &mut self,
        src: NodeId,
        entries: Vec<GossipEntry>,
        hops: u8,
    ) -> Result<()> {
        let now = Instant::now();
        let mut changed = Vec::new();
        let identity = self.identities.snapshot();
        for GossipEntry(id, bytes) in entries {
            if id == self.id {
                continue;
            }
            let Ok(cert) = identity.verify_peer_bytes(&bytes) else {
                continue;
            };
            if cert.node_id() != id {
                continue;
            }
            if self
                .nodes
                .get(&id)
                .is_none_or(|(known, _)| known.fingerprint() != cert.fingerprint())
            {
                changed.push(GossipEntry(id, bytes));
            } else if hops == 0 && id != src {
                // A cached copy in a seed says nothing about when its owner was last seen.
                continue;
            }
            self.nodes.insert(id, (cert, now));
        }
        if !changed.is_empty() {
            self.changed.notify_one();
            if hops > 0 {
                self.send_gossip(changed, hops - 1, Some(src)).await?;
            }
        }
        Ok(())
    }

    #[no_reply]
    async fn gossip_tick(&mut self) -> Result<()> {
        let now = Instant::now();
        let identity = self.identities.snapshot();
        self.active_peers
            .retain(|_, seen| now.duration_since(*seen) < self.protection);
        let previous = self.nodes.len();
        self.nodes.retain(|id, (cert, seen)| {
            (self.active_peers.contains_key(id) || now.duration_since(*seen) < self.node_timeout)
                && identity.verify_peer(cert).is_ok()
        });
        if self.nodes.len() != previous {
            self.changed.notify_one();
        }
        self.send_gossip(vec![self.local_entry()], self.gossip_hops, None)
            .await
    }

    #[no_reply]
    async fn handle_mesh_event(&mut self, event: Result<MeshEvent, RecvError>) -> Result<()> {
        let event = match event {
            Ok(event) => event,
            Err(RecvError::Lagged(_)) => {
                // Push our own record again; the next gossip rounds repair the rest.
                self.send_gossip(vec![self.local_entry()], self.gossip_hops, None)
                    .await?;
                return Ok(());
            }
            Err(RecvError::Closed) => {
                self.handle.stop();
                return Ok(());
            }
        };
        if let MeshEvent::LinkUp(dst) = event
            && let Err(err) = self.send_seed(dst).await
        {
            error!("Failed to seed registry to {dst:016x}: {err:?}");
        }
        Ok(())
    }

    #[skip]
    fn local_entry(&self) -> GossipEntry {
        GossipEntry(self.id, self.identities.snapshot().cert.as_bytes().to_vec())
    }

    #[skip]
    async fn send_seed(&mut self, dst: NodeId) -> Result<()> {
        let routes = self.mesh.get_routes().await?;
        let entries = self
            .nodes
            .iter()
            .filter(|(id, _)| **id != dst && routes.contains_key(*id))
            .map(|(id, (cert, _))| GossipEntry(*id, cert.as_bytes().to_vec()))
            .chain([self.local_entry()]);
        for chunk in gossip_chunks(entries, 0)? {
            self.mesh.send_packet_reliable(dst, Box::new(chunk)).await?;
        }
        Ok(())
    }

    #[skip]
    async fn send_gossip(
        &self,
        entries: Vec<GossipEntry>,
        hops: u8,
        exclude: Option<NodeId>,
    ) -> Result<()> {
        if entries.is_empty() || hops == 0 {
            return Ok(());
        }
        let mut peers = self
            .mesh
            .get_routes()
            .await?
            .into_keys()
            .filter(|id| *id != self.id && Some(*id) != exclude)
            .collect::<Vec<_>>();
        let fanout = peers.len().min(self.fanout);
        for i in 0..fanout {
            let j = i + random_below(peers.len() - i);
            peers.swap(i, j);
        }
        let chunks = gossip_chunks(entries, hops)?;
        for peer in &peers[..fanout] {
            for chunk in &chunks {
                if let Err(err) = self.mesh.send_packet(*peer, Box::new(chunk.clone())).await {
                    debug!("Failed to gossip registry to {peer:016x}: {err:?}");
                }
            }
        }
        Ok(())
    }

    #[no_reply]
    pub(crate) async fn mark_peer_active(&mut self, id: NodeId, seen: Instant) {
        if id != self.id {
            self.active_peers.insert(id, seen);
        }
    }

    pub(crate) fn changed(&self) -> Arc<Notify> {
        self.changed.clone()
    }

    pub(crate) fn get_node_ids(&self) -> Vec<NodeId> {
        self.nodes.keys().copied().collect()
    }

    pub(crate) fn get_nodes(&self, after: Option<NodeId>) -> NodePage {
        node_page(&self.nodes, after)
    }

    pub(crate) fn get_node_names(&self) -> Vec<NodeName> {
        let local = self.identities.snapshot();
        std::iter::once(NodeName(self.id, local.cert.name().to_owned()))
            .chain(
                self.nodes
                    .iter()
                    .map(|(&id, (cert, _))| NodeName(id, cert.name().to_owned())),
            )
            .collect()
    }

    pub(crate) async fn get_stats(&self) -> RegistryStats {
        let nodes = self.nodes.len() as u64;
        let routes = self
            .nodes
            .values()
            .map(|(cert, _)| cert.routes().len() as u64)
            .sum();
        RegistryStats { nodes, routes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_pages_return_every_route_in_id_order() {
        use cryonet_uapi::CryonetUapi::GetNodesResponse;

        let [node, _] = super::super::fixtures::max_route_identities();
        let identity = node.snapshot();
        let nodes = (1..=19)
            .rev()
            .map(|id| (id, (identity.cert.clone(), Instant::now())))
            .collect();
        let mut ids = Vec::new();
        let mut after = None;
        loop {
            let page = node_page(&nodes, after);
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
        assert_eq!(ids, (1..=19).collect::<Vec<_>>());
    }

    fn assert_gossip_roundtrip(entries: Vec<GossipEntry>, expected_hops: u8) -> Result<()> {
        let chunks = gossip_chunks(entries.iter().cloned(), expected_hops)?;
        assert!(chunks.len() > 1);
        let mut decoded = Vec::new();
        for RegistryPayload::Gossip { entries, hops } in chunks {
            let frame = encode_gossip(entries, hops)?;
            assert!(frame.len() <= MAX_GOSSIP_PAYLOAD);
            let packet: Packet = rmp_serde::from_slice(&frame)?;
            let RegistryPayload::Gossip { entries, hops } = packet.payload.into_payload().unwrap();
            assert_eq!(hops, expected_hops);
            decoded.extend(Arc::unwrap_or_clone(entries));
        }
        assert_eq!(decoded, entries);
        Ok(())
    }

    #[test]
    fn gossip_respects_packet_budget_at_array_header_boundary() -> Result<()> {
        for count in [15, 16] {
            let mut entries: Vec<_> = (0..count).map(|id| GossipEntry(id, vec![0; 256])).collect();
            // Exceed the budget by one byte on each side of the fixarray limit.
            let size = encode_gossip(Arc::new(entries.clone()), 0)?.len();
            entries[0].1.resize(256 + MAX_GOSSIP_PAYLOAD + 1 - size, 0);
            assert_gossip_roundtrip(entries, 0)?;
        }
        Ok(())
    }

    #[test]
    fn gossip_batches_maximum_route_certificates() -> Result<()> {
        let [node, _] = super::super::fixtures::max_route_identities();
        let identity = node.snapshot();
        let entry = GossipEntry(identity.cert.node_id(), identity.cert.as_bytes().to_vec());
        assert_gossip_roundtrip(vec![entry; 13], 6)
    }
}
