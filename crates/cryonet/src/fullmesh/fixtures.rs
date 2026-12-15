use super::{
    HandshakeMode::{self, FullConnect},
    SessionId, WireControlMessage as Wire,
    session::{Negotiated, NoiseHandshake},
};
use crate::{
    config::Timing,
    connection::{IdentityStore, MAX_CONTROL_PLAINTEXT},
    mesh::packet::{NodeId, Packet, PacketPayload},
};
use anyhow::Result;
use cryonet_cert::IpNet;

pub(crate) fn identities() -> [IdentityStore; 2] {
    renewable_identities().0
}

pub(super) fn renewable_identities() -> ([IdentityStore; 2], impl Fn(&IdentityStore)) {
    identities_with_routes(
        "10.0.0.0/24".parse().unwrap(),
        [
            ("a".into(), vec!["10.0.0.1/32".parse().unwrap()]),
            ("b".into(), vec!["10.0.0.2/32".parse().unwrap()]),
        ],
    )
}

pub(crate) fn max_route_identities() -> [IdentityStore; 2] {
    let nodes = ["a", "b"].map(|name| {
        let routes = (1..=255)
            .map(|i| {
                format!("fdff:ffff:ffff:ffff:ffff:ffff:fff{name}:ff{i:02x}/128")
                    .parse()
                    .unwrap()
            })
            .collect();
        (name.repeat(63), routes)
    });
    identities_with_routes("fd00::/8".parse().unwrap(), nodes).0
}

fn identities_with_routes(
    network: IpNet,
    claims: [(String, Vec<IpNet>); 2],
) -> ([IdentityStore; 2], impl Fn(&IdentityStore)) {
    use crate::connection::IdentityFiles;
    use cryonet_cert::{CaPrivateKey, Certificate, NodeClaims, NodePrivateKey, unix_time};

    let dir = tempfile::tempdir().unwrap();
    let now = unix_time().unwrap();
    let signer = CaPrivateKey::generate().unwrap();
    let ca = Certificate::new_ca(
        "test".into(),
        now - 1,
        now + 3600,
        vec![network],
        0,
        &signer,
    )
    .unwrap();
    let identity = move |name: &str, routes: Vec<IpNet>| {
        let key = NodePrivateKey::generate().unwrap();
        let cert = Certificate::sign_node(
            NodeClaims {
                name: name.into(),
                not_before: now,
                not_after: now + 1800,
                public_key: key.public_key().to_bytes(),
                routes,
                capabilities: 0,
            },
            &ca,
            &signer,
        )
        .unwrap();
        let files = IdentityFiles {
            ca: dir.path().join("ca"),
            cert: dir.path().join(name),
            key: dir.path().join(format!("{name}.key")),
            blocklist: None,
        };
        std::fs::write(&files.ca, ca.to_pem()).unwrap();
        std::fs::write(&files.cert, cert.to_pem()).unwrap();
        std::fs::write(&files.key, key.to_pem().as_bytes()).unwrap();
        (
            cert.node_id(),
            IdentityStore::load(files, "test".into(), [network].into()).unwrap(),
        )
    };
    let mut nodes = claims.map(|(name, routes)| identity(&name, routes));
    if !crate::utils::is_initiator(nodes[0].0, nodes[1].0) {
        nodes.swap(0, 1);
    }

    let renew = move |node: &IdentityStore| {
        let cert = &node.snapshot().cert;
        identity(cert.name(), cert.routes().to_vec());
    };
    (nodes.map(|(_, identity)| identity), renew)
}

pub(super) fn exchange(
    nodes: &[IdentityStore; 2],
    mode: HandshakeMode,
    epoch: u32,
) -> Result<(Negotiated, Negotiated)> {
    exchange_with_candidates(nodes, mode, epoch, Vec::new)
}

fn transmit(msg: Wire) -> Result<Wire> {
    let bytes = rmp_serde::to_vec_named(&Packet {
        src: NodeId::MAX,
        dst: NodeId::MAX,
        ttl: u8::MAX,
        payload: PacketPayload::Reliable {
            seq: u64::MAX,
            payload: Box::new(msg),
        },
    })?;
    assert!(bytes.len() <= MAX_CONTROL_PLAINTEXT);
    let packet: Packet = rmp_serde::from_slice(&bytes)?;
    Ok(packet.payload.into_payload().unwrap())
}

fn exchange_with_candidates(
    [a, b]: &[IdentityStore; 2],
    mode: HandshakeMode,
    epoch: u32,
    candidates: fn() -> Vec<String>,
) -> Result<(Negotiated, Negotiated)> {
    let id = SessionId {
        initiator_boot_id: a.process_boot_id.get(),
        conn_gen: 1,
        key_epoch: epoch,
    };
    let timing = Timing::default();
    let (initiator, init) =
        NoiseHandshake::start(a, b.snapshot().cert.node_id(), mode, id, candidates, None)?;
    let Wire::HandshakeInit { noise_msg1, .. } = transmit(init)? else {
        unreachable!()
    };
    let (responder, resp) = NoiseHandshake::start(
        b,
        a.snapshot().cert.node_id(),
        mode,
        id,
        candidates,
        Some(&noise_msg1),
    )?;
    let Wire::HandshakeResp { noise_msg2, .. } = transmit(resp)? else {
        unreachable!()
    };
    let mut first = initiator.finish(a, &noise_msg2, timing, candidates)?;
    let Wire::HandshakeFin { noise_msg3, .. } = transmit(first.fin.take().unwrap())? else {
        unreachable!()
    };
    let second = responder.finish(b, &noise_msg3, timing, candidates)?;
    assert_eq!(first.offers.is_some(), mode == FullConnect);
    assert_eq!(second.offers.is_some(), mode == FullConnect);
    Ok((first, second))
}

#[test]
fn full_connect_with_maximum_route_certificates() -> Result<()> {
    let candidates = || {
        vec![
            "a 1 udp 2130706431 192.0.2.1 4000 typ host".into(),
            "b 1 udp 2130706431 2001:db8::1 5000 typ host".into(),
        ]
    };
    let (first, second) =
        exchange_with_candidates(&max_route_identities(), FullConnect, u32::MAX, candidates)?;
    assert_eq!(first.offers.unwrap().1.candidates, candidates());
    assert_eq!(second.offers.unwrap().1.candidates, candidates());
    Ok(())
}
