use std::{collections::HashMap, fmt, net::SocketAddr};

use serde::{Deserialize, Serialize};

pub const UAPI_VERSION: u32 = 2;
pub const DEFAULT_ECHO_INTERVAL_MS: u64 = 2_000;

pub type NodeId = u64;

pub mod node_id_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    use super::NodeId;

    pub fn serialize<S: Serializer>(id: &NodeId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{id:016x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<NodeId, D::Error> {
        let value = String::deserialize(deserializer)?;
        parse::<D::Error>(&value)
    }

    pub(super) fn parse<E: de::Error>(value: &str) -> Result<NodeId, E> {
        if value.len() == 16
            && value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            u64::from_str_radix(value, 16).map_err(de::Error::custom)
        } else {
            Err(de::Error::custom(
                "node ID must be 16 lowercase hexadecimal digits",
            ))
        }
    }
}

mod optional_node_id {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::NodeId;

    pub fn serialize<S: Serializer>(id: &Option<NodeId>, serializer: S) -> Result<S::Ok, S::Error> {
        id.map(|id| format!("{id:016x}")).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<NodeId>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|value| super::node_id_serde::parse(&value))
            .transpose()
    }
}

mod node_id_map {
    use std::collections::HashMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::NodeId;

    pub fn serialize<S: Serializer>(
        map: &HashMap<NodeId, NodeId>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        map.iter()
            .map(|(key, value)| (format!("{key:016x}"), format!("{value:016x}")))
            .collect::<HashMap<_, _>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<HashMap<NodeId, NodeId>, D::Error> {
        let map = HashMap::<String, String>::deserialize(deserializer)?;
        map.into_iter()
            .map(|(key, value)| {
                Ok((
                    super::node_id_serde::parse(&key)?,
                    super::node_id_serde::parse(&value)?,
                ))
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpRoute {
    pub seq: u16,
    pub metric: u32,
    pub computed_metric: u32,
    #[serde(with = "node_id_serde")]
    pub dst: NodeId,
    #[serde(with = "node_id_serde")]
    pub from: NodeId,
    pub selected: bool,
    pub timeout_remaining_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnState {
    Connecting,
    Connected,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub uapi_version: u32,
    pub cert_not_after_unix_secs: u64,
    pub ca_earliest_not_after_unix_secs: u64,
    #[serde(with = "node_id_serde")]
    pub id: NodeId,
    pub name: String,
    pub version: String,
    pub uptime_ms: u64,
    pub interface: String,
    pub mtu: u32,
    pub listen: String,
    pub ctl_path: String,
    pub pmtu: bool,
    pub stun_servers: Vec<String>,
    pub candidate_filter_prefixes: Vec<String>,
    pub local_routes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkInfo {
    #[serde(with = "node_id_serde")]
    pub node: NodeId,
    pub alive: bool,
    pub last_recv_ms: i64,
    pub idle_timeout_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeInfo {
    #[serde(with = "node_id_serde")]
    pub id: NodeId,
    pub name: String,
    pub routes: Vec<String>,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeName(#[serde(with = "node_id_serde")] pub NodeId, pub String);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodePage {
    pub nodes: Vec<NodeInfo>,
    /// Pass this ID as the exclusive lower bound for the next page.
    #[serde(with = "optional_node_id")]
    pub next: Option<NodeId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub url: String,
    #[serde(with = "optional_node_id")]
    pub node: Option<NodeId>,
    pub connecting: bool,
    pub connected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpNeighbor {
    #[serde(with = "node_id_serde")]
    pub node: NodeId,
    pub cost: u32,
    pub last_hello_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpSource {
    #[serde(with = "node_id_serde")]
    pub dst: NodeId,
    pub seq: u16,
    pub metric: u32,
    pub expires_in_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpRequest {
    #[serde(with = "node_id_serde")]
    pub dst: NodeId,
    pub seq: u16,
    pub retries: u8,
    pub expires_in_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpStatus {
    pub self_seq: u16,
    pub neighbors: Vec<IgpNeighbor>,
    pub sources: Vec<IgpSource>,
    pub requests: Vec<IgpRequest>,
    pub hello_interval_ms: u64,
    pub dump_interval_ms: u64,
    pub gc_interval_ms: u64,
    pub route_timeout_ms: u64,
    pub source_timeout_ms: u64,
    pub seqno_request_timeout_ms: u64,
    pub diameter: u16,
    pub update_threshold: u32,
    pub dump_batch_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtuState {
    Inactive,
    Off,
    Searching,
    Confirmed,
    FloorFallback,
}

impl fmt::Display for MtuState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Inactive => "inactive",
            Self::Off => "off",
            Self::Searching => "searching",
            Self::Confirmed => "confirmed",
            Self::FloorFallback => "floor_fallback",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    pub peer_id_hex: String,
    pub peer_name: String,
    pub cert_capabilities: u64,
    pub local_path_gen: u64,
    pub remote_path_gen: u64,
    pub key_epoch: u32,
    pub roamed_count: u64,
    pub sample_seq: u64,
    pub baseline_ready: bool,
    pub spoofed_packets_dropped: u64,
    pub last_sample_age_ms: u64,
    pub rtt_ms: Option<f64>,
    pub rtt_var_ms: Option<f64>,
    pub tx_loss_ppm: Option<u32>,
    pub rx_loss_ppm: Option<u32>,
    pub cert_not_after_unix_secs: Option<u64>,
    pub interface: Option<String>,
    pub state: ConnState,
    pub initiator: bool,
    pub peer_session: Option<u64>,
    pub conn_gen: Option<u64>,
    pub once_connected: bool,
    pub selected_candidate: Option<SocketAddr>,
    pub pmtu: Option<u16>,
    pub pmtu_verified: bool,
    pub mtu_state: MtuState,
    pub sent: u64,
    pub received: u64,
    pub last_recv_ms: Option<u64>,
    pub last_rekey_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPeer {
    #[serde(with = "node_id_serde")]
    pub node: NodeId,
    pub retry_in_ms: i64,
    pub backoff_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullMeshStatus {
    pub echo_interval_ms: u64,
    pub large_probe_interval_ms: u64,
    pub slow_window_len: u32,
    pub session: u64,
    pub peers: Vec<PeerInfo>,
    pub pending: Vec<PendingPeer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeshStats {
    pub links: u64,
    pub routes: u64,
    pub received: u64,
    pub sent: u64,
    pub forwarded: u64,
    pub dropped_ttl: u64,
    pub dropped_duplicate: u64,
    pub dropped_unreachable: u64,
    pub dropped_dispatch_full: u64,
    pub reliable_pending: u64,
    pub reliable_retries: u64,
    pub reliable_given_up: u64,
    pub reliable_acked: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgpStats {
    pub routes: u64,
    pub selected: u64,
    pub neighbors: u64,
    pub sources: u64,
    pub requests: u64,
    pub hellos_sent: u64,
    pub hellos_received: u64,
    pub updates_sent: u64,
    pub updates_received: u64,
    pub route_requests: u64,
    pub seqno_requests: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullMeshStats {
    pub peers: u64,
    pub connected: u64,
    pub connecting: u64,
    pub pending: u64,
    pub sent: u64,
    pub received: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryStats {
    pub nodes: u64,
    pub routes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub uptime_ms: u64,
    pub mesh: MeshStats,
    pub igp: IgpStats,
    pub fullmesh: FullMeshStats,
    pub registry: RegistryStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CryonetUapi {
    GetInfo,
    GetInfoResponse(DaemonInfo),
    GetStats,
    GetStatsResponse(Stats),
    GetLinks,
    GetLinksResponse(Vec<LinkInfo>),
    GetRoutes,
    GetRoutesResponse(#[serde(with = "node_id_map")] HashMap<NodeId, NodeId>),
    GetIgpRoutes,
    GetIgpRoutesResponse(Vec<IgpRoute>),
    GetIgpStatus,
    GetIgpStatusResponse(IgpStatus),
    GetFullMeshPeers,
    GetFullMeshPeersResponse(FullMeshStatus),
    GetNodeNames,
    GetNodeNamesResponse(Vec<NodeName>),
    GetNodes {
        #[serde(with = "optional_node_id")]
        after: Option<NodeId>,
    },
    GetNodesResponse(NodePage),
    GetServers,
    GetServersResponse(Vec<ServerInfo>),
    Ping(#[serde(with = "node_id_serde")] NodeId),
    Pong,
    Error(String),
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::CryonetUapi;

    #[test]
    fn node_ids_use_fixed_width_lowercase_hex() {
        let message = CryonetUapi::Ping(0xada8_8fa5_b33e_4e2c);
        let encoded = serde_json::to_string(&message).unwrap();
        assert_eq!(encoded, r#"{"Ping":"ada88fa5b33e4e2c"}"#);
        assert!(serde_json::from_str::<CryonetUapi>(r#"{"Ping":123}"#).is_err());
        assert!(serde_json::from_str::<CryonetUapi>(r#"{"Ping":"ADA88FA5B33E4E2C"}"#).is_err());
    }

    #[test]
    fn route_map_keys_and_values_use_hex_node_ids() {
        let message = CryonetUapi::GetRoutesResponse(HashMap::from([(
            0xada8_8fa5_b33e_4e2c,
            0x0123_4567_89ab_cdef,
        )]));
        let encoded = serde_json::to_string(&message).unwrap();
        assert_eq!(
            encoded,
            r#"{"GetRoutesResponse":{"ada88fa5b33e4e2c":"0123456789abcdef"}}"#
        );
        assert!(
            serde_json::from_str::<CryonetUapi>(r#"{"GetRoutesResponse":{"123":"456"}}"#).is_err()
        );
    }
}
