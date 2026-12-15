use super::*;
use crate::fullmesh::{
    AuthControlPayload,
    HandshakeMode::{FullConnect, InPlaceRekey},
    SessionId, WireControlMessage as Wire,
    fixtures::{exchange, identities},
};
use crate::transport::loopback_config;

async fn receive(
    receiver: &mut PathReceiver,
    packet: Bytes,
    source: SocketAddr,
) -> Option<InnerFrame> {
    let socket = receiver.route.socket_idx();
    receiver
        .authenticate(vec![(packet, socket, source)])
        .await
        .pop()
}

#[test]
fn fullmesh_binds_the_network_and_rejects_replayed_control() -> Result<()> {
    let mut nodes = identities();
    let (a, b) = exchange(&nodes, FullConnect, 1)?;
    let timing = Timing::default();
    let first = Session::new(a, true, timing, Arc::default());
    let second = Session::new(b, false, timing, Arc::default());
    let Wire::Authenticated {
        seq, ciphertext, ..
    } = second.seal(AuthControlPayload::PathAccept { attempt_id: 1 })?
    else {
        unreachable!()
    };
    let id = first.id();
    let other_boot = SessionId {
        initiator_boot_id: id.initiator_boot_id ^ 1,
        ..id
    };
    assert!(first.open(other_boot, seq, &ciphertext).is_err());
    assert!(first.open(id, seq + 1, &ciphertext).is_err());
    assert!(matches!(
        first.open(id, seq, &ciphertext)?,
        AuthControlPayload::PathAccept { attempt_id: 1 }
    ));
    assert!(first.open(id, seq, &ciphertext).is_err());
    nodes[1].network_id = "different".into();
    assert!(exchange(&nodes, FullConnect, 1).is_err());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn rekey_timeout_preserves_nonce_and_only_authenticated_udp_promotes() -> Result<()> {
    let nodes = identities();
    let timing = Timing::default();
    let (a, b) = exchange(&nodes, FullConnect, 1)?;
    let first = Arc::new(Session::new(a, true, timing, Arc::default()));
    let second = Arc::new(Session::new(b, false, timing, Arc::default()));
    let transport = Transport::gather(loopback_config()).await?;
    let local = &transport.candidates()[0];
    let source = local.address;
    let route = Arc::new(transport.open_route(local.id, source).await?);
    let (_, mut i) = PathSender::attach(route.clone(), first.clone(), Traffic::new());
    let (_, mut r) = PathSender::attach(route, second.clone(), Traffic::new());
    let packet = first.tx().encrypt(INNER_TUN_PACKET, b"before")?;
    assert_eq!(packet.len(), 6 + 29);
    assert!(receive(&mut r, packet.clone(), source).await.is_some());
    let (a, _) = exchange(&nodes, InPlaceRekey, 2)?;
    let now = Instant::now();
    first.stage(a, now)?;
    assert_eq!(first.id().key_epoch, 1);
    assert!(!first.expire(now + timing.confirm_timeout()));
    assert!(first.expire(now + timing.previous_grace()));
    let after = first.tx().encrypt(INNER_TUN_PACKET, b"after")?;
    assert!(after[4..12] > packet[4..12]);
    assert!(receive(&mut r, after, source).await.is_some());
    assert!(receive(&mut r, packet, source).await.is_none());

    let delayed = second.tx().encrypt(INNER_TUN_PACKET, b"delayed")?;
    let (a, b) = exchange(&nodes, InPlaceRekey, 0x0100_0003)?;
    first.stage(a, Instant::now())?;
    second.stage(b, Instant::now())?;
    let confirm = second.tx().encrypt(INNER_CONTROL, b"echo")?;
    assert_eq!(confirm[..4], [0x82, 0, 0, 3]);
    let mut changed = confirm.to_vec();
    changed[4] ^= 1;
    assert!(receive(&mut i, changed.into(), source).await.is_none());
    assert_eq!(first.id().key_epoch, 1);
    assert!(matches!(
        receive(&mut i, confirm.clone(), source).await,
        Some(InnerFrame::InBandControl(_, (0x0100_0003, _)))
    ));
    assert_eq!(first.id().key_epoch, 0x0100_0003);
    assert!(receive(&mut i, confirm, source).await.is_none());
    assert!(receive(&mut i, delayed, source).await.is_some());
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn roaming_follows_authenticated_epochs_until_the_peer_uses_the_new_key() -> Result<()> {
    use futures::FutureExt;
    use tokio::sync::Notify;
    let nodes = identities();
    let timing = Timing::default();
    let (a, b) = exchange(&nodes, FullConnect, 1)?;
    let first = Arc::new(Session::new(a, true, timing, Arc::default()));
    let wake = Arc::new(Notify::new());
    let second = Arc::new(Session::new(b, false, timing, wake.clone()));
    let transport = Transport::gather(loopback_config()).await?;
    let local = &transport.candidates()[0];
    let mut original = local.address;
    original.set_port(6000);
    let mut changed = original;
    changed.set_port(6001);
    let route = Arc::new(transport.open_route(local.id, original).await?);
    let (_, mut receiver) = PathSender::attach(route.clone(), first.clone(), Traffic::new());
    let mut other = original;
    other.set_port(6002);
    let reverse = Arc::new(transport.open_route(local.id, other).await?);
    let traffic = Traffic::new();
    let (_, mut responder) = PathSender::attach(reverse.clone(), second.clone(), traffic.clone());
    let mut remapped = other;
    remapped.set_port(6003);

    let (a, b) = exchange(&nodes, InPlaceRekey, 2)?;
    first.stage(a, Instant::now())?;
    second.stage(b, Instant::now())?;
    let previous = first.tx();
    let packet = previous.encrypt(INNER_CONTROL, b"old key")?;
    receive(&mut responder, packet, other).await.unwrap();
    let last = traffic.last_rx().unwrap();
    tokio::time::advance(timing.soft_timeout() + timing.echo).await;
    assert!(second.silence(&traffic, Instant::now(), last) >= timing.soft_timeout());

    // The old key can unlock NAT roaming but cannot restore carrier.
    let packet = previous.encrypt(INNER_TUN_PACKET, b"old key, new port")?;
    receive(&mut responder, packet, remapped).await.unwrap();
    assert_eq!(reverse.remote(), remapped);
    assert!(second.has_unconfirmed_rekey());
    assert_eq!(traffic.last_rx(), Some(last));
    assert!(wake.notified().now_or_never().is_none());

    let confirm = second.tx().encrypt(INNER_CONTROL, b"confirm")?;
    receive(&mut receiver, confirm, changed).await.unwrap();
    assert_eq!(route.remote(), changed);
    let current = first.tx().encrypt(INNER_CONTROL, b"confirmed")?;
    receive(&mut responder, current, remapped).await.unwrap();
    assert!(wake.notified().now_or_never().is_some());
    assert_eq!(traffic.last_rx(), Some(Instant::now()));
    assert!(!second.has_unconfirmed_rekey());
    let old = previous.encrypt(INNER_TUN_PACKET, b"late old key")?;
    receive(&mut responder, old, other).await.unwrap();
    assert_eq!(reverse.remote(), remapped);
    assert!(wake.notified().now_or_never().is_none());

    let late = second.tx().encrypt(INNER_TUN_PACKET, b"late")?;
    let newest = second.tx().encrypt(INNER_TUN_PACKET, b"roam")?;
    receive(&mut receiver, newest, original).await.unwrap();
    receive(&mut receiver, late, changed).await.unwrap();
    assert_eq!(route.remote(), original);
    assert_eq!(receiver.take_roamed(), 2);
    Ok(())
}

#[tokio::test]
async fn drain_only_delivers_in_flight_ip_once_without_refreshing_the_route() -> Result<()> {
    let nodes = identities();
    let timing = Timing::default();
    let (a, b) = exchange(&nodes, FullConnect, 1)?;
    let local = Arc::new(Session::new(a, true, timing, Arc::default()));
    let remote = Session::new(b, false, timing, Arc::default());
    let transport = Transport::gather(loopback_config()).await?;
    let candidate = &transport.candidates()[0];
    let source = tokio::net::UdpSocket::bind((candidate.address.ip(), 0)).await?;
    let route = Arc::new(
        transport
            .open_route(candidate.id, candidate.address)
            .await?,
    );
    let traffic = Traffic::new();
    let (sender, receiver) = PathSender::attach(route.clone(), local.clone(), traffic.clone());
    let (a, b) = exchange(&nodes, InPlaceRekey, 2)?;
    local.stage(a, Instant::now())?;
    remote.stage(b, Instant::now())?;
    let transport = Arc::new(transport);
    let workers = Arc::downgrade(&transport);
    let mut drain = Some(
        Handoff {
            transport,
            sender,
            receiver,
            first_batch: vec![],
        }
        .retire(timing),
    );
    let packet = remote.tx().encrypt(INNER_TUN_PACKET, b"in flight")?;
    let echo = remote.tx().encrypt(INNER_CONTROL, b"echo")?;
    for (frame, expected) in [
        (&packet, vec![Bytes::from_static(b"in flight")]),
        (&packet, vec![]),
        (&echo, vec![]),
    ] {
        source.send_to(frame, candidate.address).await?;
        let (packets, _) = Drain::receive(drain.as_ref()).await.unwrap();
        assert_eq!(packets, expected);
    }
    assert_eq!(route.remote(), candidate.address);
    assert_eq!(local.id().key_epoch, 1);
    assert!(traffic.last_rx().is_none());
    tokio::time::pause();
    tokio::time::advance(timing.confirm_timeout()).await;
    assert!(Drain::receive(drain.as_ref()).await.is_none());
    Drain::close(&mut drain).await;
    assert!(workers.upgrade().is_none());
    assert!(
        route
            .roam(candidate.socket, source.local_addr()?)
            .await
            .is_err()
    );
    Ok(())
}
