use serde::{Deserialize, Serialize};

use crate::mesh::packet::Payload;

pub(crate) mod actor;
pub(crate) mod control;
#[cfg(test)]
pub(crate) mod fixtures;
mod negotiation;
pub(crate) mod path;
pub(crate) mod peer;
pub(crate) mod registry;
pub(crate) mod session;
pub(crate) mod tun;

pub(crate) use actor::{FullMesh, FullMeshHandle};

const FULLMESH_PROTO_VERSION: u8 = 2;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
enum HandshakeMode {
    FullConnect = 1,
    InPlaceRekey = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionId {
    initiator_boot_id: u64,
    conn_gen: u64,
    key_epoch: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum WireControlMessage {
    HandshakeInit {
        mode: HandshakeMode,
        initiator_boot_id: u64,
        conn_gen: u64,
        key_epoch: u32,
        #[serde(with = "serde_bytes")]
        noise_msg1: Vec<u8>,
    },
    HandshakeResp {
        initiator_boot_id: u64,
        conn_gen: u64,
        key_epoch: u32,
        #[serde(with = "serde_bytes")]
        noise_msg2: Vec<u8>,
    },
    HandshakeFin {
        initiator_boot_id: u64,
        conn_gen: u64,
        key_epoch: u32,
        #[serde(with = "serde_bytes")]
        noise_msg3: Vec<u8>,
    },
    WakeupHint,
    Authenticated {
        initiator_boot_id: u64,
        conn_gen: u64,
        key_epoch: u32,
        seq: u64,
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
}

#[typetag::serde]
impl Payload for WireControlMessage {}

#[derive(Debug, Serialize, Deserialize)]
enum AuthControlPayload {
    SessionRequest {
        mode: HandshakeMode,
    },
    Candidates {
        candidates: Vec<String>,
    },
    PathSelect {
        attempt_id: u32,
        local: String,
        remote: String,
    },
    PathAccept {
        attempt_id: u32,
    },
    PathReject {
        attempt_id: u32,
        reason: String,
    },
}
