use std::{any::Any, fmt::Debug};

use dyn_clone::{DynClone, clone_trait_object};
use serde::{Deserialize, Serialize};

pub(crate) use cryonet_uapi::NodeId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Packet {
    pub(crate) src: NodeId,
    pub(crate) dst: NodeId,
    pub(crate) ttl: u8,
    pub(crate) payload: PacketPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) enum PacketPayload {
    Payload(Box<dyn Payload>),
    Reliable { seq: u64, payload: Box<dyn Payload> },
    Ack { seq: u64 },
}

impl PacketPayload {
    pub(crate) fn into_payload<T: Payload>(self) -> Option<T> {
        let payload: Box<dyn Any> = match self {
            Self::Payload(payload) | Self::Reliable { payload, .. } => payload,
            Self::Ack { .. } => return None,
        };
        payload.downcast::<T>().ok().map(|value| *value)
    }

    pub(crate) fn as_payload(&self) -> Option<&dyn Payload> {
        match self {
            PacketPayload::Payload(payload) | PacketPayload::Reliable { payload, .. } => {
                Some(payload.as_ref())
            }
            PacketPayload::Ack { .. } => None,
        }
    }
}

#[typetag::serde]
pub(crate) trait Payload: Debug + Send + Sync + Any + DynClone {}
clone_trait_object!(Payload);

#[cfg(test)]
mod tests {
    use super::*;

    #[typetag::serde]
    impl Payload for SerdeTestPayload {}

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct SerdeTestPayload {
        value: u32,
    }

    fn roundtrip(payload: PacketPayload) -> Packet {
        let packet = Packet {
            src: 1,
            dst: 2,
            ttl: 16,
            payload,
        };
        let bytes = rmp_serde::to_vec_named(&packet).unwrap();
        rmp_serde::from_slice(&bytes).unwrap()
    }

    #[test]
    fn packet_payload_roundtrips_through_messagepack() {
        let packet = roundtrip(PacketPayload::Payload(Box::new(SerdeTestPayload {
            value: 1,
        })));
        assert_eq!(packet.src, 1);
        assert_eq!(packet.dst, 2);
        let payload = packet.payload.into_payload::<SerdeTestPayload>().unwrap();
        assert_eq!(payload.value, 1);

        let packet = roundtrip(PacketPayload::Reliable {
            seq: 42,
            payload: Box::new(SerdeTestPayload { value: 2 }),
        });
        assert!(matches!(
            packet.payload,
            PacketPayload::Reliable { seq: 42, .. }
        ));
        let payload = packet.payload.into_payload::<SerdeTestPayload>().unwrap();
        assert_eq!(payload.value, 2);

        assert!(matches!(
            roundtrip(PacketPayload::Ack { seq: 7 }).payload,
            PacketPayload::Ack { seq: 7 }
        ));
    }
}
