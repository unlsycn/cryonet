use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, RwLock},
    time::Instant,
};

use anyhow::{Context, Result, bail};
use bytes::{Buf, Bytes};
use cryonet_cert::{
    CAP_RELAY, Certificate, IpNet, derive_interface_name, validate_interface_prefix,
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
use tracing::{debug, error, warn};
use tun_rs::{AsyncDevice, DeviceBuilder};
#[cfg(target_os = "linux")]
use tun_rs::{GROTable, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};

use super::{
    control::{Frame, MtuProber, MtuView, Quality, QualityView},
    path::{Drain, Handoff, InnerFrame, PathSender},
};
use crate::{config::Timing, mesh::packet::NodeId};

#[derive(Clone)]
struct Settings {
    networks: Arc<[IpNet]>,
    timing: Timing,
    floor: u16,
    mtu: Option<u16>,
}

impl Settings {
    fn ceiling(&self, sender: &PathSender) -> u16 {
        let ceiling = sender.tun_mtu();
        self.mtu.map_or(ceiling, |cap| cap.min(ceiling))
    }

    fn prober(&self, sender: &PathSender, enabled: bool, now: Instant) -> MtuProber {
        MtuProber::new(self.timing, enabled, self.floor, self.ceiling(sender), now)
    }
}

pub(crate) struct TunManager {
    prefix: String,
    link_local: Ipv6Addr,
    settings: Settings,
    names: HashMap<String, NodeId>,
    managed: Arc<RwLock<HashSet<u32>>>,
    interfaces: HashMap<NodeId, Interface>,
}

#[derive(Clone, Copy)]
struct Status {
    quality: QualityView,
    mtu: MtuView,
    kernel_mtu: u16,
}

struct Interface {
    device: Arc<AsyncDevice>,
    carrier: bool,
    commands: mpsc::UnboundedSender<Command>,
    status: watch::Receiver<Status>,
    task: Option<JoinHandle<()>>,
}

impl Interface {
    fn set_carrier(&mut self, up: bool) -> Result<()> {
        if self.carrier == up {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let value = libc::c_uint::from(up);
            // SAFETY: Linux TUNSETCARRIER copies one unsigned int from this
            // pointer. Both it and the open device live through the ioctl.
            if unsafe { libc::ioctl(self.device.as_raw_fd(), libc::TUNSETCARRIER, &value) } < 0 {
                return Err(std::io::Error::last_os_error()).context("TUNSETCARRIER");
            }
        }
        self.carrier = up;
        Ok(())
    }

    async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = self.commands.send(Command::Stop);
            let _ = task.await;
        }
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn link_local(id: NodeId) -> Ipv6Addr {
    Ipv6Addr::from((0xfe80_u128 << 112) | u128::from(id))
}

impl TunManager {
    pub(crate) fn new(
        interface_prefix: String,
        local_cert: &Certificate,
        networks: Arc<[IpNet]>,
        timing: Timing,
        pmtu_floor: u16,
        mtu: Option<u16>,
    ) -> Result<Self> {
        validate_interface_prefix(&interface_prefix)?;
        Ok(Self {
            prefix: interface_prefix,
            link_local: link_local(local_cert.node_id()),
            settings: Settings {
                networks,
                timing,
                floor: pmtu_floor,
                mtu,
            },
            names: HashMap::new(),
            managed: Default::default(),
            interfaces: HashMap::new(),
        })
    }

    fn create_device(
        &mut self,
        node: NodeId,
        peer_name: &str,
        mtu: u16,
    ) -> Result<Arc<AsyncDevice>> {
        let name = derive_interface_name(&self.prefix, peer_name)?;
        let build = |offload: bool| -> Result<AsyncDevice> {
            #[cfg(unix)]
            let exists = {
                let c_name = std::ffi::CString::new(name.as_str())?;
                // SAFETY: c_name is a live, nul-terminated interface name.
                unsafe { libc::if_nametoindex(c_name.as_ptr()) != 0 }
            };
            #[cfg(not(unix))]
            let exists = false;
            if exists || self.names.contains_key(&name) {
                error!("TUN interface {name} already exists, refusing peer {node:016x}");
                bail!("TUN interface name collision for {name}");
            }
            let builder = DeviceBuilder::new()
                .name(name.clone())
                .mtu(mtu)
                .enable(false);
            #[cfg(target_os = "linux")]
            let builder = builder.offload(offload);
            Ok(builder.build_async()?)
        };
        #[cfg(target_os = "linux")]
        let device = build(true).or_else(|err| {
            if !err.is::<std::io::Error>() {
                return Err(err);
            }
            warn!("Cannot create {name} with offload, retrying without it: {err}");
            build(false)
        })?;
        #[cfg(not(target_os = "linux"))]
        let device = build(false)?;
        // Disable kernel-generated link-local addresses before IFF_UP so
        // Babel can only select the source authenticated by the remote peer.
        #[cfg(target_os = "linux")]
        std::fs::write(
            format!("/proc/sys/net/ipv6/conf/{name}/addr_gen_mode"),
            "1\n",
        )
        .with_context(|| format!("disabling IPv6 address generation on {name}"))?;
        device.add_address_v6(self.link_local, 64)?;
        device.enabled(true)?;
        self.managed.write().unwrap().insert(device.if_index()?);
        self.names.insert(name, node);
        Ok(Arc::new(device))
    }

    pub(super) async fn connected(
        &mut self,
        node: NodeId,
        handoff: Handoff,
        pmtu: bool,
        peer_cert: &Certificate,
    ) -> Result<()> {
        // Complete all fallible setup before relinquishing an existing route.
        // A retained TUN always has exactly one reader, including during handoff.
        let ceiling = self.settings.ceiling(&handoff.sender);
        let (device, previous, kernel_mtu) = if let Some(interface) = self.interfaces.get_mut(&node)
        {
            interface.set_carrier(true)?;
            if interface.task.is_some() {
                let (done, installed) = oneshot::channel();
                interface
                    .commands
                    .send(Command::Switch {
                        handoff,
                        pmtu,
                        done,
                    })
                    .map_err(|_| crate::errors::CryonetError::ChannelClosed)?;
                return installed.await.context("switching TUN path");
            }
            let status = *interface.status.borrow();
            (interface.device.clone(), status.quality, status.kernel_mtu)
        } else {
            (
                self.create_device(node, peer_cert.name(), ceiling)?,
                QualityView::default(),
                ceiling,
            )
        };
        let view = next_path(previous);
        let now = Instant::now();
        let mtu = self.settings.prober(&handoff.sender, pmtu, now);
        let (status_tx, status) = watch::channel(Status {
            quality: view,
            mtu: mtu.view(),
            kernel_mtu,
        });
        let (commands, requests) = mpsc::unbounded_channel();
        let mut path = ActivePath {
            node,
            path: handoff,
            settings: self.settings.clone(),
            io: TunIo::new(device.clone()),
            quality: Quality::new(self.settings.timing, view, now),
            mtu,
            pmtu,
            status: status_tx,
        };
        path.publish();
        let task = tokio::spawn(path.run(requests));
        self.interfaces.insert(
            node,
            Interface {
                device,
                carrier: true,
                commands,
                status,
                task: Some(task),
            },
        );
        Ok(())
    }

    pub(crate) async fn clear_drains(&self) {
        let pending = self.interfaces.values().map(|interface| {
            let (done, cleared) = oneshot::channel();
            let _ = interface.commands.send(Command::ClearDrain(done));
            cleared
        });
        futures::future::join_all(pending).await;
    }

    pub(crate) async fn disconnected(&mut self, node: NodeId) -> Result<()> {
        if let Some(interface) = self.interfaces.get_mut(&node) {
            interface.stop().await;
            interface.set_carrier(false)?;
        }
        Ok(())
    }

    pub(crate) fn set_carrier(&mut self, node: NodeId, up: bool) -> Result<()> {
        if let Some(interface) = self.interfaces.get_mut(&node) {
            interface.set_carrier(up)?;
        }
        Ok(())
    }

    pub(crate) fn echo(&self, node: NodeId) {
        if let Some(interface) = self.interfaces.get(&node) {
            let _ = interface.commands.send(Command::Echo);
        }
    }

    pub(crate) fn managed_indices(&self) -> Arc<RwLock<HashSet<u32>>> {
        self.managed.clone()
    }

    pub(crate) fn interface(&self, node: NodeId) -> Option<String> {
        self.interfaces.get(&node)?.device.name().ok()
    }

    pub(crate) fn mtu_view(&self, node: NodeId) -> Option<MtuView> {
        let interface = self.interfaces.get(&node)?;
        interface.task.as_ref()?;
        Some(interface.status.borrow().mtu)
    }

    pub(crate) fn quality_view(&self, node: NodeId) -> Option<QualityView> {
        let interface = self.interfaces.get(&node)?;
        let view = interface.status.borrow().quality;
        Some(if interface.task.is_some() {
            view
        } else {
            QualityView {
                roamed_count: view.roamed_count,
                spoofed_packets_dropped: view.spoofed_packets_dropped,
                ..QualityView::default()
            }
        })
    }
}

fn allows_source(packet: &[u8], peer: NodeId, cert: &Certificate, networks: &[IpNet]) -> bool {
    let authorized = |src: IpAddr| {
        networks.iter().any(|net| net.contains(&src))
            && (cert.capabilities() & CAP_RELAY != 0 || cert.allows(src))
    };
    match packet.first().map(|v| v >> 4) {
        Some(4) if (20..=packet.len()).contains(&(usize::from(packet[0] & 15) * 4)) => {
            let mut addresses = &packet[12..20];
            let src = Ipv4Addr::from(addresses.get_u32());
            let dst = Ipv4Addr::from(addresses.get_u32());
            let unicast = |ip: Ipv4Addr| {
                (1..224).contains(&ip.octets()[0]) && !ip.is_loopback() && !ip.is_link_local()
            };
            unicast(src) && unicast(dst) && authorized(src.into())
        }
        Some(6) if packet.len() >= 40 => {
            let mut addresses = &packet[8..40];
            let src = Ipv6Addr::from(addresses.get_u128());
            let dst = Ipv6Addr::from(addresses.get_u128());
            if src.is_unicast_link_local() {
                return src == link_local(peer)
                    && (dst.is_unicast_link_local() || dst.segments()[0] == 0xff02);
            }
            let unicast = |ip: Ipv6Addr| {
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none()
            };
            unicast(src) && unicast(dst) && authorized(src.into())
        }
        _ => false,
    }
}

fn next_path(previous: QualityView) -> QualityView {
    QualityView {
        local_path_gen: previous.local_path_gen + 1,
        roamed_count: previous.roamed_count,
        spoofed_packets_dropped: previous.spoofed_packets_dropped,
        ..QualityView::default()
    }
}

enum Command {
    Switch {
        handoff: Handoff,
        pmtu: bool,
        done: oneshot::Sender<()>,
    },
    ClearDrain(oneshot::Sender<()>),
    Echo,
    Stop,
}

struct ActivePath {
    node: NodeId,
    settings: Settings,
    io: TunIo,
    path: Handoff,
    quality: Quality,
    mtu: MtuProber,
    pmtu: bool,
    status: watch::Sender<Status>,
}

impl ActivePath {
    async fn run(mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let mut drain = None;
        self.start().await;
        loop {
            let wakeup = self.next_wakeup();
            tokio::select! {
                command = commands.recv() => match command {
                    Some(Command::Switch { handoff, pmtu, done }) => {
                        Drain::close(&mut drain).await;
                        let old = std::mem::replace(&mut self.path, handoff);
                        drain = Some(old.retire(self.settings.timing));
                        let now = Instant::now();
                        self.quality = Quality::new(self.settings.timing, next_path(self.quality.view), now);
                        self.pmtu = pmtu;
                        self.reset_mtu(now);
                        self.start().await;
                        let _ = done.send(());
                    }
                    Some(Command::ClearDrain(done)) => {
                        Drain::close(&mut drain).await;
                        let _ = done.send(());
                    }
                    Some(Command::Echo) => {
                        let frame = self.quality.echo(Instant::now());
                        self.send_control(frame).await;
                        self.publish();
                    }
                    Some(Command::Stop) | None => break,
                },
                // Select only on dequeue. Once a batch is ours, an asynchronous
                // route update must finish even if a switch arrives meanwhile.
                result = self.path.receiver.route.recv_batch_with_source() => match result {
                    Ok(packets) => {
                        let frames = self.path.receiver.authenticate(packets).await;
                        self.inbound(frames).await;
                    }
                    Err(err) => {
                        debug!("Route for {:016x} closed: {err}", self.node);
                        break;
                    }
                },
                result = Drain::receive(drain.as_ref()) => match result {
                    Some((packets, cert)) => self.inject(packets, &cert).await,
                    None => Drain::close(&mut drain).await,
                },
                _ = tokio::time::sleep_until(wakeup.into()) => self.tick().await,
                result = self.io.read() => match result {
                    Ok(packets) => self.outbound(packets).await,
                    Err(err) => warn!("TUN read for {:016x} failed: {err}", self.node),
                },
            }
        }
        Drain::close(&mut drain).await;
        self.path.receiver.route.close().await;
    }

    async fn start(&mut self) {
        // Echo must be the first datagram on a newly committed path.
        let now = Instant::now();
        if let Some(echo) = self.quality.poll(now, None) {
            self.send_control(echo).await;
        }
        let first = std::mem::take(&mut self.path.first_batch);
        self.inbound(first).await;
        self.tick().await;
    }

    async fn inbound(&mut self, frames: Vec<InnerFrame>) {
        let roamed = self.path.receiver.take_roamed();
        if roamed != 0 {
            let now = Instant::now();
            self.quality.roam(roamed, now);
            self.reset_mtu(now);
        }
        let mut packets = Vec::with_capacity(frames.len());
        for frame in frames {
            match frame {
                InnerFrame::InBandControl(bytes, order) => {
                    if let Some(frame) = Frame::parse(&bytes) {
                        self.receive_control(frame, order).await;
                    }
                }
                InnerFrame::TunIpPacket(packet) => packets.push(packet),
            }
        }
        if !packets.is_empty() {
            // An in-place rekey can change the peer certificate mid-batch.
            let cert = self.path.receiver.peer_cert();
            self.inject(packets, &cert).await;
        }
    }

    async fn inject(&mut self, mut packets: Vec<Bytes>, cert: &Certificate) {
        let count = packets.len();
        packets.retain(|packet| allows_source(packet, self.node, cert, &self.settings.networks));
        if count > packets.len() {
            self.quality.view.spoofed_packets_dropped += (count - packets.len()) as u64;
            self.publish();
        }
        if !packets.is_empty() {
            self.io.write(packets).await;
        }
    }

    fn next_wakeup(&self) -> Instant {
        let quality = self.quality.next_wakeup(self.mtu.view().pmtu.is_some());
        self.mtu
            .next_wakeup()
            .map_or(quality, |mtu| mtu.min(quality))
    }

    fn reset_mtu(&mut self, now: Instant) {
        self.mtu = self.settings.prober(&self.path.sender, self.pmtu, now);
        self.publish();
    }

    fn publish(&mut self) {
        if let Some(size) = self.quality.take_recheck() {
            self.mtu.start_recheck(size, Instant::now());
        }
        let mut kernel_mtu = self.status.borrow().kernel_mtu;
        let target = self.mtu.target_mtu(kernel_mtu);
        if target != kernel_mtu {
            match self.io.device.set_mtu(target) {
                Ok(()) => kernel_mtu = target,
                Err(err) => warn!(
                    "Failed to set TUN MTU for {:016x} to {target}: {err}",
                    self.node
                ),
            }
        }
        self.status.send_replace(Status {
            quality: self.quality.view,
            mtu: self.mtu.view(),
            kernel_mtu,
        });
    }

    async fn tick(&mut self) {
        let now = Instant::now();
        if let Some(frame) = self.mtu.poll(now, self.quality.timeout()) {
            self.send_control(frame).await;
        }
        self.publish();
        while let Some(frame) = self.quality.poll(Instant::now(), self.mtu.view().pmtu) {
            self.send_control(frame).await;
        }
        self.publish();
    }

    async fn send_control(&mut self, frame: Frame) {
        let data = frame.encode();
        let size = data.len() as u16;
        if let Err(err) = self.path.sender.send_control(data).await {
            self.send_error(&err, size);
        }
    }

    async fn receive_control(&mut self, frame: Frame, order: (u32, u64)) {
        let now = Instant::now();
        let response = match frame {
            Frame::Probe { token, size } => Some(Frame::Ack { token, size }),
            Frame::Ack { token, size } => {
                self.mtu.ack(token, size, now);
                None
            }
            _ => {
                let previous = self.quality.view.remote_path_gen;
                let reply = self.quality.receive(frame, order, now);
                if previous != 0 && previous != self.quality.view.remote_path_gen {
                    self.reset_mtu(now);
                }
                reply
            }
        };
        if let Some(reply) = response {
            self.send_control(reply).await;
        }
        self.publish();
    }

    async fn outbound(&mut self, mut packets: Vec<Bytes>) {
        let limit = self.mtu.limit();
        packets.retain(|packet| packet.len() <= usize::from(limit));
        if !packets.is_empty()
            && let Err(err) = self.path.sender.send_batch(&packets).await
        {
            let size = packets.iter().map(Bytes::len).max().unwrap() as u16;
            self.send_error(&err, size);
        }
    }

    fn send_error(&mut self, err: &anyhow::Error, size: u16) {
        if err
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.raw_os_error() == Some(libc::EMSGSIZE))
        {
            self.mtu.too_big(size, Instant::now());
            self.publish();
        }
        debug!("Failed to send to {:016x}: {err}", self.node);
    }
}

// tun-rs's Linux batch API also supports IFF_NO_PI without IFF_VNET_HDR:
// recv_multiple reads a single packet and send_multiple skips the reserved
// header in each buffer. Both modes use exactly the same authenticated path.
struct TunIo {
    device: Arc<AsyncDevice>,
    original: Vec<u8>,
    #[cfg(target_os = "linux")]
    segments: Vec<Vec<u8>>,
    #[cfg(target_os = "linux")]
    sizes: Vec<usize>,
    #[cfg(target_os = "linux")]
    gro: GROTable,
}

impl TunIo {
    fn new(device: Arc<AsyncDevice>) -> Self {
        Self {
            device,
            #[cfg(target_os = "linux")]
            original: vec![0; VIRTIO_NET_HDR_LEN + usize::from(u16::MAX)],
            #[cfg(not(target_os = "linux"))]
            original: vec![0; usize::from(u16::MAX)],
            #[cfg(target_os = "linux")]
            segments: vec![vec![0; 2048]; IDEAL_BATCH_SIZE],
            #[cfg(target_os = "linux")]
            sizes: vec![0; IDEAL_BATCH_SIZE],
            #[cfg(target_os = "linux")]
            gro: GROTable::default(),
        }
    }

    #[cfg(target_os = "linux")]
    async fn read(&mut self) -> std::io::Result<Vec<Bytes>> {
        let n = self
            .device
            .recv_multiple(&mut self.original, &mut self.segments, &mut self.sizes, 0)
            .await?;
        Ok(self
            .segments
            .iter()
            .zip(&self.sizes)
            .take(n)
            .map(|(buf, &size)| Bytes::copy_from_slice(&buf[..size]))
            .collect())
    }

    #[cfg(not(target_os = "linux"))]
    async fn read(&mut self) -> std::io::Result<Vec<Bytes>> {
        let n = self.device.recv(&mut self.original).await?;
        Ok(vec![Bytes::copy_from_slice(&self.original[..n])])
    }

    async fn write(&mut self, packets: Vec<Bytes>) {
        #[cfg(target_os = "linux")]
        {
            let mut buffers = packets
                .into_iter()
                .map(|packet| {
                    let mut data = vec![0; VIRTIO_NET_HDR_LEN + packet.len()];
                    data[VIRTIO_NET_HDR_LEN..].copy_from_slice(&packet);
                    data
                })
                .collect::<Vec<_>>();
            if let Err(err) = self
                .device
                .send_multiple(&mut self.gro, &mut buffers, VIRTIO_NET_HDR_LEN)
                .await
            {
                warn!("TUN write failed: {err}");
            }
        }
        #[cfg(not(target_os = "linux"))]
        for packet in packets {
            if let Err(err) = self.device.send(&packet).await {
                warn!("TUN write failed: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(capabilities: u64) -> Certificate {
        use cryonet_cert::{CaPrivateKey, NodeClaims, NodePrivateKey};

        let key = CaPrivateKey::generate().unwrap();
        let routes = vec!["10.0.0.0/25".parse().unwrap(), "fd00::/65".parse().unwrap()];
        let ca =
            Certificate::new_ca("test".into(), 1, 100, routes.clone(), CAP_RELAY, &key).unwrap();
        Certificate::sign_node(
            NodeClaims {
                name: "peer".into(),
                not_before: 1,
                not_after: 100,
                public_key: NodePrivateKey::generate().unwrap().public_key().to_bytes(),
                routes,
                capabilities,
            },
            &ca,
            &key,
        )
        .unwrap()
    }

    fn ipv6(src: &str, dst: &str) -> [u8; 40] {
        let mut packet = [0; 40];
        packet[0] = 0x60;
        packet[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        packet
    }

    #[test]
    fn source_must_match_local_networks_and_non_relay_claims() {
        let networks = ["10.0.0.0/24".parse().unwrap(), "fd00::/64".parse().unwrap()];
        let node = peer(0);
        let relay = peer(CAP_RELAY);
        let ipv4 = |src: [u8; 4]| {
            let mut packet = [0; 20];
            packet[0] = 0x45;
            packet[12..16].copy_from_slice(&src);
            packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
            packet
        };
        let check = |inside: &[u8], other: &[u8], outside: &[u8]| {
            assert!(allows_source(inside, 1, &node, &networks));
            assert!(!allows_source(inside, 1, &node, &[]));
            assert!(!allows_source(other, 1, &node, &networks));
            assert!(allows_source(other, 1, &relay, &networks));
            assert!(!allows_source(outside, 1, &relay, &networks));
            assert!(!allows_source(
                &inside[..inside.len() - 1],
                1,
                &relay,
                &networks
            ));
        };
        check(
            &ipv4([10, 0, 0, 12]),
            &ipv4([10, 0, 0, 132]),
            &ipv4([10, 0, 1, 1]),
        );
        let v6 = |src| ipv6(src, "2001:db8::1");
        check(&v6("fd00::12"), &v6("fd00::8000:0:0:1"), &v6("fd01::1"));
    }

    #[test]
    fn ipv6_babel_is_separate_from_business_unicast_even_for_relays() {
        let relay = peer(CAP_RELAY);
        let networks = ["::/0".parse().unwrap()];
        let accept = |src, dst| allows_source(&ipv6(src, dst), 0x1234, &relay, &networks);
        assert!(accept("fe80::1234", "ff02::1:6"));
        assert!(accept("fe80::1234", "febf::1"));
        assert!(!accept("fe80::1235", "ff02::1:6"));
        assert!(!accept("fe80::1234", "ff05::1"));
        for bad in ["fe80::1234", "ff02::1:6", "::", "::1", "::ffff:10.0.0.1"] {
            assert!(!accept(bad, "fd00::1"));
            assert!(!accept("fd00::1", bad));
        }
    }
}
