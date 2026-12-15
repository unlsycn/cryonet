mod batch;
mod candidate;
mod config;
mod iface;
mod mux;
mod stun;

pub(crate) use candidate::CandidateId;
pub use candidate::RemoteCandidate;
pub use config::{StunServer, TransportConfig};
pub(crate) use iface::monitor_underlay;
pub use mux::{ProbePair, ProbeRegistration, RouteHandle, Transport};

use anyhow::{Context, Result};
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::{Domain, SockRef, Socket, Type};
use std::{
    collections::HashMap,
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    time::Instant,
};
use tokio::{io::Interest, net::UdpSocket};

use crate::config::Timing;

pub(crate) fn set_tcp_socket_mark(socket: &tokio::net::TcpSocket, mark: u32) -> Result<()> {
    SockRef::from(socket)
        .set_mark(mark)
        .context("setting control socket SO_MARK")
}

fn udp_socket(ip: IpAddr, mark: Option<u32>) -> Result<Socket> {
    let socket = Socket::new(
        if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        None,
    )?;
    socket.set_nonblocking(true)?;
    if ip.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    if let Some(mark) = mark {
        socket
            .set_mark(mark)
            .context("setting UDP socket SO_MARK")?;
    }
    Ok(socket)
}

/// Serve public Binding requests separately from authenticated peer probes.
pub(crate) async fn start_stun_server_with_mark(
    address: SocketAddr,
    fwmark: Option<u32>,
    timing: Timing,
) -> Result<tokio::task::JoinHandle<()>> {
    let socket = binding_socket(address, fwmark)?;
    Ok(tokio::spawn(serve_bindings(socket, timing)))
}

fn binding_socket(address: SocketAddr, fwmark: Option<u32>) -> Result<UdpSocket> {
    let socket = udp_socket(address.ip(), fwmark)?;
    if address.is_ipv4() {
        setsockopt(&socket, sockopt::Ipv4PacketInfo, &true)?;
    } else {
        setsockopt(&socket, sockopt::Ipv6RecvPacketInfo, &true)?;
    }
    socket.bind(&address.into())?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn receive_binding(
    socket: &UdpSocket,
    buffer: &mut [u8],
    ancillary: &mut [u8],
) -> io::Result<(usize, SocketAddr, ControlMessageOwned)> {
    let mut data = [IoSliceMut::new(buffer)];
    let msg = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut data,
        Some(ancillary),
        MsgFlags::empty(),
    )?;
    let source = msg.address.and_then(|addr| {
        addr.as_sockaddr_in()
            .copied()
            .map(SocketAddr::from)
            .or_else(|| addr.as_sockaddr_in6().copied().map(SocketAddr::from))
    });
    let info = msg.cmsgs()?.next().ok_or(io::ErrorKind::InvalidData)?;
    Ok((msg.bytes, source.ok_or(io::ErrorKind::InvalidData)?, info))
}

async fn serve_bindings(socket: UdpSocket, timing: Timing) {
    let mut buffer = [0u8; 2048];
    let mut ancillary = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
    let mut last_reply = HashMap::new();
    let interval = timing.echo / 100;
    let mut prune_at = Instant::now() + interval;
    loop {
        let Ok((length, source, mut info)) = socket
            .async_io(Interest::READABLE, || {
                receive_binding(&socket, &mut buffer, &mut ancillary)
            })
            .await
        else {
            continue;
        };
        let data = &buffer[..length];
        let Some((stun_codec::MessageClass::Request, txid)) = stun::peek(data) else {
            continue;
        };
        let now = Instant::now();
        if now >= prune_at {
            last_reply.retain(|_, last| now.duration_since(*last) < interval);
            prune_at = now + interval;
        }
        if last_reply
            .get(&source.ip())
            .is_some_and(|last| now.duration_since(*last) < interval)
        {
            continue;
        }
        let Ok(response) = stun::binding_response(txid, source) else {
            continue;
        };
        // A wildcard listener must reply from the queried address even if
        // the return route would select another source on this host.
        let reply = match &mut info {
            ControlMessageOwned::Ipv4PacketInfo(ip) => {
                ip.ipi_ifindex = 0;
                ip.ipi_spec_dst = ip.ipi_addr;
                ControlMessage::Ipv4PacketInfo(ip)
            }
            ControlMessageOwned::Ipv6PacketInfo(ip) => ControlMessage::Ipv6PacketInfo(ip),
            _ => continue,
        };
        let dest = SockaddrStorage::from(source);
        let sent = socket
            .async_io(Interest::WRITABLE, || {
                Ok(sendmsg(
                    socket.as_raw_fd(),
                    &[IoSlice::new(&response)],
                    &[reply],
                    MsgFlags::empty(),
                    Some(&dest),
                )?)
            })
            .await;
        if sent.is_ok() {
            last_reply.insert(source.ip(), now);
        }
    }
}

#[cfg(test)]
pub(crate) fn loopback_config() -> TransportConfig {
    let mut config = TransportConfig {
        include_loopback: true,
        ..Default::default()
    };
    config.underlay_interfaces = iface::local_interfaces(&config)
        .unwrap()
        .into_iter()
        .filter_map(|(_, name, ip)| ip.is_loopback().then_some(name))
        .collect();
    assert!(!config.underlay_interfaces.is_empty());
    config
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use bytecodec::EncodeExt;
    use bytes::Bytes;
    use stun_codec::{
        Message, MessageClass, MessageEncoder, TransactionId,
        rfc5389::{Attribute, attributes::XorMappedAddress, methods::BINDING},
    };

    use super::*;

    fn pair(from: &Transport, to: &Transport) -> ProbePair {
        let local = &from.candidates()[0];
        let remote = &to.candidates()[0];
        ProbePair {
            local: local.address,
            remote: remote.to_sdp(),
            score: local.priority as u64 + remote.priority as u64,
            local_id: local.id,
            remote_addr: remote.address,
            local_mapped: None,
            remote_observed: None,
        }
    }

    #[tokio::test]
    async fn reload_excludes_pending_pairs_without_breaking_an_open_route() {
        let (reload, local_routes) = tokio::sync::watch::channel(vec![]);
        let a = Transport::gather(TransportConfig {
            local_routes,
            ..loopback_config()
        })
        .await
        .unwrap();
        let b = Transport::gather(loopback_config()).await.unwrap();
        let a_local = &a.candidates()[0];
        let b_local = &b.candidates()[0];
        let a_route = a.open_route(a_local.id, b_local.address).await.unwrap();
        let b_route = b.open_route(b_local.id, a_local.address).await.unwrap();
        let pending = pair(&a, &b);
        reload.send_replace(vec![a_local.address.ip().into()]);
        assert!(a.open_pair(&pending).await.is_none());
        assert!(a.open_route(a_local.id, b_local.address).await.is_err());
        a_route
            .send_batch(&[Bytes::from_static(b"hello")])
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), b_route.recv_batch_with_source())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got,
            vec![(
                Bytes::from_static(b"hello"),
                b_local.socket,
                a_local.address
            )]
        );
    }

    #[tokio::test]
    async fn routes_deliver_more_than_one_batch_on_each_address_family() -> Result<()> {
        let transport = Transport::gather(loopback_config()).await?;
        let packets = (0..=batch::BATCH_SIZE)
            .map(|n| Bytes::copy_from_slice(&n.to_be_bytes()))
            .collect::<Vec<_>>();
        for local in transport.candidates() {
            let route = transport.open_route(local.id, local.address).await?;
            assert_eq!(route.send_batch(&packets).await?, packets.len());
            let mut received = Vec::new();
            while received.len() < packets.len() {
                let batch =
                    tokio::time::timeout(Duration::from_secs(2), route.recv_batch_with_source())
                        .await??;
                for (packet, socket, source) in batch {
                    assert_eq!((socket, source), (local.socket, local.address));
                    received.push(packet);
                }
            }
            assert_eq!(received, packets);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn authenticated_probes_round_trip() {
        let a = Transport::gather(loopback_config()).await.unwrap();
        let b = Transport::gather(loopback_config()).await.unwrap();
        let pairs_a = vec![pair(&a, &b)];
        let pairs_b = vec![pair(&b, &a)];
        let (_updates_tx_a, updates_rx_a) = tokio::sync::mpsc::channel(1);
        let (_updates_tx_b, updates_rx_b) = tokio::sync::mpsc::channel(1);
        let mut a_probe = a
            .register_probe("left".into(), "one".into(), "right".into(), "two".into())
            .await;
        let b_probe = b
            .register_probe("right".into(), "two".into(), "left".into(), "one".into())
            .await;
        let timing = Timing::default();
        let deadline = tokio::time::Instant::now() + timing.select_timeout();
        let (successes, ()) = tokio::try_join!(
            a_probe.probe(pairs_a, updates_rx_a, deadline, timing),
            b_probe.open(pairs_b, updates_rx_b, deadline, timing),
        )
        .unwrap();
        assert!(!successes.is_empty());
    }

    #[tokio::test]
    async fn public_binding_echoes_the_transaction_and_observed_address() {
        let txid = [7; 12];
        let mut request = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        request.extend_from_slice(&txid);
        for (wildcard, queried, local) in [
            ("0.0.0.0:0", "127.0.0.2", "127.0.0.1:0"),
            ("[::]:0", "::1", "[::1]:0"),
        ] {
            let server = binding_socket(wildcard.parse().unwrap(), None).unwrap();
            let addr = SocketAddr::new(
                queried.parse().unwrap(),
                server.local_addr().unwrap().port(),
            );
            let task = tokio::spawn(serve_bindings(server, Timing::default()));
            let client = UdpSocket::bind(local).await.unwrap();
            client.send_to(&request, addr).await.unwrap();
            let mut bytes = [0; 128];
            let (size, source) =
                tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut bytes))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(source, addr);
            assert_eq!(
                stun::parse_binding_response(&bytes[..size]),
                Some((txid, client.local_addr().unwrap()))
            );
            task.abort();
        }
    }

    #[tokio::test]
    async fn stun_candidate_is_streamed_after_gather() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((len, from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                if len < 20 {
                    continue;
                }
                let mut txid = [0u8; 12];
                txid.copy_from_slice(&buf[8..20]);
                let mapped: SocketAddr = "127.0.0.2:1000".parse().unwrap();
                let mut response = Message::<Attribute>::new(
                    MessageClass::SuccessResponse,
                    BINDING,
                    TransactionId::new(txid),
                );
                response.add_attribute(Attribute::from(XorMappedAddress::new(mapped)));
                let Ok(response) = MessageEncoder::new().encode_into_bytes(response) else {
                    continue;
                };
                let _ = server.send_to(&response, from).await;
            }
        });

        let (reload, local_routes) = tokio::sync::watch::channel(vec![]);
        let transport = Transport::gather(TransportConfig {
            local_routes,
            stun_servers: vec![StunServer {
                host: "127.0.0.1".to_owned(),
                port,
            }],
            ..loopback_config()
        })
        .await
        .unwrap();
        let mut updates = transport.take_candidate_updates().unwrap();
        let candidate = tokio::time::timeout(Duration::from_secs(2), updates.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(candidate.address, "127.0.0.2:1000".parse().unwrap());
        let host = candidate.related.unwrap();
        let id = transport.candidate_id(host).unwrap();
        let initial = transport.host_candidates_sdp();
        assert!(initial.contains(&transport.candidate(id).unwrap().to_sdp()));
        assert!(!initial.contains(&candidate.to_sdp()));
        for ip in [candidate.address.ip(), host.ip()] {
            reload.send_replace(vec![ip.into()]);
            assert!(transport.candidate(candidate.id).is_none());
            assert!(transport.candidate_id(candidate.address).is_none());
            assert!(!transport.candidates().iter().any(|c| c.id == candidate.id));
        }
        assert!(transport.candidate_id(host).is_none());
        reload.send_replace(vec![]);
        assert_eq!(transport.candidate_id(host), Some(id));
        assert_eq!(
            transport.candidate_id(candidate.address),
            Some(candidate.id)
        );
        task.abort();
    }

    #[tokio::test]
    async fn candidate_filter_applies_to_remote_addresses() {
        let transport = Transport::gather(TransportConfig {
            candidate_filter_prefixes: vec!["10.0.0.0/8".parse().unwrap()],
            ..loopback_config()
        })
        .await
        .unwrap();
        assert!(!transport.allows_candidate("10.1.2.3:5000".parse().unwrap()));
        assert!(transport.allows_candidate("192.0.2.1:5000".parse().unwrap()));
    }
}
