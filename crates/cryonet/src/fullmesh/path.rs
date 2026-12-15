use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::{Result, ensure};
use bytes::{Bytes, BytesMut};
use cryonet_cert::Certificate;
use snow::StatelessTransportState;
use tracing::debug;

use super::session::Session;
use crate::{
    config::Timing,
    transport::{RouteHandle, Transport},
    utils::Instant,
};

const DEFAULT_UNDERLAY_MTU: u16 = 1500;
const DATA_FRAME_VERSION: u8 = 2;
const DATA_FRAME_HEADER: usize = 12;
const DATA_FRAME_TAG: usize = 16;
const INNER_FRAME_KIND: usize = 1;
pub(crate) const DATA_OVERHEAD: u16 =
    (DATA_FRAME_HEADER + DATA_FRAME_TAG + INNER_FRAME_KIND) as u16;
const INNER_TUN_PACKET: u8 = 0x01;
const INNER_CONTROL: u8 = 0x02;

pub(crate) fn tun_mtu(underlay_mtu: u16, ipv4: bool) -> u16 {
    underlay_mtu.saturating_sub(DATA_OVERHEAD + if ipv4 { 28 } else { 48 })
}

pub(crate) enum InnerFrame {
    TunIpPacket(Bytes),
    InBandControl(Bytes, (u32, u64)),
}

pub(super) struct PathKey {
    epoch: u32,
    transport: StatelessTransportState,
    nonce: AtomicU64,
    replay: Mutex<ReplayWindow>,
    pub created_at: Instant,
    max_age: Duration,
}

impl PathKey {
    pub fn new(epoch: u32, transport: StatelessTransportState, timing: Timing) -> Self {
        Self {
            epoch,
            transport,
            nonce: AtomicU64::new(0),
            replay: Mutex::default(),
            created_at: Instant::now(),
            max_age: timing.key_max_age(),
        }
    }

    pub fn hard_expired(&self) -> bool {
        self.created_at.elapsed() >= self.max_age || self.nonce.load(Ordering::Relaxed) >= 1 << 32
    }

    fn encrypt(&self, kind: u8, data: &[u8]) -> Result<Bytes> {
        ensure!(self.created_at.elapsed() < self.max_age, "data key expired");
        let nonce = self
            .nonce
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < 1 << 32).then_some(n + 1)
            })
            .map_err(|_| anyhow::anyhow!("data nonce limit reached"))?;
        let mut frame = BytesMut::zeroed(data.len() + DATA_OVERHEAD as usize);
        let (header, ciphertext) = frame.split_at_mut(DATA_FRAME_HEADER);
        header[0] = 0x80 | (DATA_FRAME_VERSION & 0x3f);
        header[1..4].copy_from_slice(&self.epoch.to_be_bytes()[1..]);
        header[4..].copy_from_slice(&nonce.to_be_bytes());
        let mut plaintext = Vec::with_capacity(data.len() + INNER_FRAME_KIND);
        plaintext.push(kind);
        plaintext.extend_from_slice(data);
        self.transport
            .write_message_with_additional_data(nonce, header, &plaintext, ciphertext)?;
        Ok(frame.freeze())
    }

    fn decrypt(&self, header: &[u8], ciphertext: &[u8]) -> Result<(InnerFrame, bool)> {
        ensure!(self.created_at.elapsed() < self.max_age, "data key expired");
        let nonce = u64::from_be_bytes(header[4..12].try_into()?);
        let mut plaintext = BytesMut::zeroed(ciphertext.len() - DATA_FRAME_TAG);
        self.transport.read_message_with_additional_data(
            nonce,
            header,
            ciphertext,
            &mut plaintext,
        )?;
        let mut replay = self.replay.lock().unwrap();
        let newest = replay.highest.is_none_or(|last| nonce > last);
        ensure!(replay.accept(nonce), "replayed data frame");
        let data = plaintext.freeze();
        let frame = match data[0] {
            INNER_TUN_PACKET => InnerFrame::TunIpPacket(data.slice(1..)),
            INNER_CONTROL => InnerFrame::InBandControl(data.slice(1..), (self.epoch, nonce)),
            _ => anyhow::bail!("unknown inner frame kind"),
        };
        Ok((frame, newest))
    }
}

#[derive(Clone)]
pub(crate) struct Traffic {
    sent: Arc<AtomicU64>,
    received: Arc<AtomicU64>,
    last_rx: Arc<AtomicU64>,
    current_rx: Arc<AtomicU64>,
    epoch: Instant,
}

#[derive(Clone, Copy, Default)]
pub(super) struct TrafficTotals {
    pub sent: u64,
    pub received: u64,
}

impl Traffic {
    pub(crate) fn new() -> Self {
        Self {
            sent: Arc::new(AtomicU64::new(0)),
            received: Arc::new(AtomicU64::new(0)),
            last_rx: Arc::new(AtomicU64::new(0)),
            current_rx: Arc::new(AtomicU64::new(0)),
            epoch: Instant::now(),
        }
    }

    fn mark_sent(&self, len: usize) {
        self.sent.fetch_add(len as u64, Ordering::Relaxed);
    }

    pub fn current_rx(&self) -> u64 {
        self.current_rx.load(Ordering::Relaxed)
    }

    pub(super) fn mark_received(&self, len: usize, current: bool, carrier: bool) {
        if current {
            self.current_rx.fetch_add(1, Ordering::Relaxed);
        }
        self.received.fetch_add(len as u64, Ordering::Relaxed);
        if current || carrier {
            self.last_rx.store(
                (self.epoch.elapsed().as_nanos() as u64).max(1),
                Ordering::Relaxed,
            );
        }
    }

    pub(super) fn last_rx(&self) -> Option<Instant> {
        let last = self.last_rx.load(Ordering::Relaxed);
        (last != 0).then(|| self.epoch + Duration::from_nanos(last))
    }

    pub(super) fn add_to(&self, totals: &mut TrafficTotals) {
        totals.sent += self.sent.load(Ordering::Relaxed);
        totals.received += self.received.load(Ordering::Relaxed);
    }
}

pub(super) struct Handoff {
    pub transport: Arc<Transport>,
    pub sender: PathSender,
    pub receiver: PathReceiver,
    pub first_batch: Vec<InnerFrame>,
}

impl Handoff {
    pub(super) fn retire(self, timing: Timing) -> Drain {
        Drain {
            receiver: self.receiver,
            _transport: self.transport,
            deadline: Instant::now() + timing.confirm_timeout(),
        }
    }
}

/// Only the receive half survives a switch. Keep the UDP workers alive until
/// this route is explicitly closed, even if the actor drops its last reference.
pub(super) struct Drain {
    receiver: PathReceiver,
    _transport: Arc<Transport>,
    deadline: Instant,
}

impl Drain {
    pub(super) async fn receive(drain: Option<&Self>) -> Option<(Vec<Bytes>, Arc<Certificate>)> {
        let Some(drain) = drain else {
            return std::future::pending().await;
        };
        let packets = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(drain.deadline) => return None,
            batch = drain.receiver.route.recv_batch_with_source() => batch.ok()?,
        };
        let packets = packets
            .into_iter()
            .filter_map(|(data, _, _)| {
                let (epoch, header, ciphertext) = PathReceiver::split_frame(&data).ok()?;
                let (frame, _) = drain
                    .receiver
                    .session
                    .drain(epoch, |key| key.decrypt(header, ciphertext))
                    .ok()?;
                match frame {
                    InnerFrame::TunIpPacket(packet) => Some(packet),
                    InnerFrame::InBandControl(..) => None,
                }
            })
            .collect();
        Some((packets, drain.receiver.peer_cert()))
    }

    pub(super) async fn close(drain: &mut Option<Self>) {
        if let Some(old) = drain.take() {
            old.receiver.route.close().await;
        }
    }
}

pub(crate) struct PathSender {
    pub(super) route: Arc<RouteHandle>,
    session: Arc<Session>,
    pub(super) traffic: Traffic,
}

impl PathSender {
    pub(super) fn attach(
        route: Arc<RouteHandle>,
        session: Arc<Session>,
        traffic: Traffic,
    ) -> (Self, PathReceiver) {
        let sender = Self {
            route: route.clone(),
            session: session.clone(),
            traffic: traffic.clone(),
        };
        (
            sender,
            PathReceiver {
                route,
                session,
                traffic,
                roamed: 0,
            },
        )
    }

    pub(crate) fn tun_mtu(&self) -> u16 {
        tun_mtu(DEFAULT_UNDERLAY_MTU, self.route.remote().is_ipv4())
    }

    pub(crate) async fn send_control(&mut self, data: Bytes) -> Result<usize> {
        self.send_frames(INNER_CONTROL, &[data]).await
    }

    pub(crate) async fn send_batch(&mut self, data: &[Bytes]) -> Result<usize> {
        self.send_frames(INNER_TUN_PACKET, data).await
    }

    async fn send_frames(&self, kind: u8, data: &[Bytes]) -> Result<usize> {
        let key = self.session.tx();
        let frames = data
            .iter()
            .map(|packet| key.encrypt(kind, packet))
            .collect::<Result<Vec<_>>>()?;
        let sent = self.route.send_batch(&frames).await?;
        self.traffic
            .mark_sent(data.iter().take(sent).map(Bytes::len).sum());
        Ok(sent)
    }
}

pub(crate) struct PathReceiver {
    pub(super) route: Arc<RouteHandle>,
    session: Arc<Session>,
    traffic: Traffic,
    roamed: u64,
}

impl PathReceiver {
    pub(crate) fn peer_cert(&self) -> Arc<Certificate> {
        self.session.peer_cert()
    }

    pub(super) fn take_roamed(&mut self) -> u64 {
        std::mem::take(&mut self.roamed)
    }

    fn split_frame(data: &[u8]) -> Result<(u32, &[u8], &[u8])> {
        ensure!(data.len() >= DATA_OVERHEAD as usize, "short data frame");
        let (header, ciphertext) = data.split_at(DATA_FRAME_HEADER);
        ensure!(
            header[0] == (0x80 | (DATA_FRAME_VERSION & 0x3f)),
            "unsupported data frame version"
        );
        let epoch = u32::from_be_bytes([0, header[1], header[2], header[3]]);
        Ok((epoch, header, ciphertext))
    }

    async fn decrypt(
        &mut self,
        data: Bytes,
        socket: usize,
        source: SocketAddr,
    ) -> Result<InnerFrame> {
        let (epoch, header, ciphertext) = Self::split_frame(&data)?;
        let ((frame, newest), received) = self.session.receive(
            epoch,
            &self.traffic,
            data.len() - DATA_OVERHEAD as usize,
            |key| key.decrypt(header, ciphertext),
        )?;
        if received.can_roam()
            && newest
            && (socket != self.route.socket_idx() || source != self.route.remote())
        {
            self.route.roam(socket, source).await?;
            self.roamed += 1;
        }
        Ok(frame)
    }

    pub(crate) async fn recv_batch(&mut self) -> Result<Vec<InnerFrame>> {
        let packets = self.route.recv_batch_with_source().await?;
        Ok(self.authenticate(packets).await)
    }

    pub(super) async fn authenticate(
        &mut self,
        packets: Vec<(Bytes, usize, SocketAddr)>,
    ) -> Vec<InnerFrame> {
        let mut out = Vec::with_capacity(packets.len());
        for (packet, socket, source) in packets {
            match self.decrypt(packet, socket, source).await {
                Ok(packet) => out.push(packet),
                Err(err) => debug!("dropping invalid data packet: {err}"),
            }
        }
        out
    }
}

#[derive(Default)]
struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; 32],
}

impl ReplayWindow {
    fn accept(&mut self, nonce: u64) -> bool {
        let Some(highest) = self.highest else {
            self.highest = Some(nonce);
            self.bitmap[0] = 1;
            return true;
        };
        if nonce > highest {
            let shift = (nonce - highest) as usize;
            self.shift(shift);
            self.highest = Some(nonce);
            self.bitmap[0] |= 1;
            return true;
        }
        let distance = (highest - nonce) as usize;
        if distance >= 2048 {
            return false;
        }
        let word = distance / 64;
        let bit = distance % 64;
        if self.bitmap[word] & (1 << bit) != 0 {
            return false;
        }
        self.bitmap[word] |= 1 << bit;
        true
    }

    fn shift(&mut self, shift: usize) {
        if shift >= 2048 {
            self.bitmap.fill(0);
            return;
        }
        let words = shift / 64;
        let bits = shift % 64;
        let mut next = [0; 32];
        for (index, word) in next.iter_mut().enumerate().skip(words) {
            let source = index - words;
            *word = self.bitmap[source] << bits;
            if bits != 0 && source > 0 {
                *word |= self.bitmap[source - 1] >> (64 - bits);
            }
        }
        self.bitmap = next;
    }
}

#[cfg(test)]
mod tests;
