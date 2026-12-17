use std::{sync::Arc, time::Duration};

use anyhow::{Result, anyhow, ensure};
use cryonet_uapi::{ConnState, NodeInfo, PeerInfo, PendingPeer};
use nix::{sys::time::TimeValLike, time::ClockId};
use tracing::{debug, warn};

use super::{
    AuthControlPayload as Auth,
    HandshakeMode::{self, FullConnect, InPlaceRekey},
    SessionId, WireControlMessage as Wire,
    actor::Context,
    negotiation::{Event, PathEvent, Phase, Probing},
    path::{Handoff, Traffic, TrafficTotals},
    session::{NoiseHandshake, Session},
    tun::TunManager,
};
use crate::{
    mesh::packet::NodeId,
    transport::{RouteHandle, Transport},
    utils::{Instant, is_initiator},
};

const LIFECYCLE: &str = "cryonet::lifecycle";

// Comparable across processes in the same Linux time namespace.
fn monotonic_ns() -> Option<i64> {
    ClockId::CLOCK_MONOTONIC
        .now()
        .ok()
        .map(|time| time.num_nanoseconds())
}

struct Running {
    _transport: Arc<Transport>,
    route: Arc<RouteHandle>,
    session: Arc<Session>,
    traffic: Traffic,
    connected_at: Instant,
    carrier: bool,
}

#[derive(Default)]
enum ActiveSlot {
    #[default]
    Down,
    Running(Running),
}

impl ActiveSlot {
    fn running(&self) -> Option<&Running> {
        match self {
            Self::Down => None,
            Self::Running(active) => Some(active),
        }
    }
}

#[derive(Default)]
enum PendingSlot {
    #[default]
    Idle,
    Backoff {
        until: Instant,
        delay: Duration,
    },
    Handshaking {
        noise: Box<NoiseHandshake>,
        transport: Option<Arc<Transport>>,
        retry_init: Option<Wire>,
        retry_on_rx: bool,
        deadline: Instant,
    },
    Probing(Box<Probing>),
}

impl PendingSlot {
    fn deadline(&self) -> Option<Instant> {
        match self {
            // PathAccept is valid through T_confirm, including the deadline itself.
            Self::Probing(p) if matches!(p.phase, Phase::AwaitingAccept(_)) => {
                Some(p.deadline + Duration::from_nanos(1))
            }
            Self::Probing(p) => Some(p.deadline),
            Self::Handshaking { deadline, .. } => Some(*deadline),
            Self::Backoff { until, .. } => Some(*until),
            Self::Idle => None,
        }
    }

    fn mode(&self) -> Option<HandshakeMode> {
        match self {
            Self::Handshaking { noise, .. } => Some(noise.mode),
            Self::Probing(_) => Some(FullConnect),
            _ => None,
        }
    }
}

struct Challenge {
    received: u64,
    deadline: Instant,
}

/// The actor owns both slots. A shadow transport is never looked up by a
/// connection generation, which can repeat when the initiator restarts.
pub(super) struct Peer {
    pub id: NodeId,
    // Display only. Authorization always uses a live, verified certificate.
    pub name: Option<String>,
    desired: bool,
    initiator: bool,
    active: ActiveSlot,
    retired: TrafficTotals,
    pending: PendingSlot,
    allocated_gen: u64,
    allocated_epoch: u32,
    committed: Option<SessionId>,
    next_request: Instant,
    backoff: Duration,
    hint_after: Instant,
    challenge: Option<Challenge>,
    ws_boot: Option<u64>,
    deferred: Option<HandshakeMode>,
}

impl Peer {
    pub fn new(me: NodeId, id: NodeId) -> Self {
        let now = Instant::now();
        Self {
            id,
            name: None,
            desired: false,
            initiator: is_initiator(me, id),
            active: ActiveSlot::Down,
            retired: TrafficTotals::default(),
            pending: PendingSlot::Idle,
            allocated_gen: 0,
            allocated_epoch: 0,
            committed: None,
            next_request: now,
            backoff: Duration::ZERO,
            hint_after: now,
            challenge: None,
            ws_boot: None,
            deferred: None,
        }
    }

    pub fn set_desired(&mut self, desired: bool) {
        if desired && !self.desired {
            self.next_request = Instant::now();
            self.backoff = Duration::ZERO;
            if matches!(self.pending, PendingSlot::Backoff { .. }) {
                self.pending = PendingSlot::Idle;
            }
        }
        self.desired = desired;
    }

    pub fn visible(&self) -> bool {
        self.reachable() || self.pending.mode().is_some()
    }

    pub fn reachable(&self) -> bool {
        self.desired || self.active.running().is_some()
    }

    // Preserve issued counters and authenticated high-water marks across
    // route withdrawals. An unauthenticated msg1 leaves no permanent entry.
    pub fn has_history(&self) -> bool {
        self.allocated_epoch != 0 || self.committed.is_some()
    }

    pub fn traffic(&self) -> TrafficTotals {
        let mut totals = self.retired;
        if let Some(active) = self.active.running() {
            active.traffic.add_to(&mut totals);
        }
        totals
    }

    fn fail(&mut self, cx: &Context) {
        self.pending = if self.active.running().is_some() {
            PendingSlot::Idle
        } else {
            self.backoff = (self.backoff * 2).clamp(cx.timing.echo, cx.timing.hard_timeout());
            PendingSlot::Backoff {
                until: Instant::now() + self.backoff,
                delay: self.backoff,
            }
        };
    }

    async fn reset(&mut self, cx: &Context) -> Result<()> {
        self.pending = PendingSlot::Idle;
        self.challenge = None;
        self.deferred = None;
        if self.active.running().is_some() {
            let result = cx.dm.lock().await.disconnected(self.id).await;
            self.retired = self.traffic();
            self.active = ActiveSlot::Down;
            return result;
        }
        Ok(())
    }

    pub async fn revalidate(&mut self, cx: &Context) -> Result<()> {
        let identity = cx.identities.snapshot();
        if identity.verify_peer(&identity.cert).is_err()
            || self
                .active
                .running()
                .is_some_and(|a| a.session.verify(&identity).is_err())
        {
            return self.reset(cx).await;
        }
        let stale_pending = match &self.pending {
            PendingSlot::Handshaking { noise, .. } => noise.verify(&identity).is_err(),
            PendingSlot::Probing(p) => p.session.verify(&identity).is_err(),
            _ => false,
        };
        if stale_pending {
            self.pending = PendingSlot::Idle;
        }
        self.dispatch(cx).await
    }

    pub async fn network_changed(&mut self, cx: &Context) -> Result<()> {
        self.backoff = Duration::ZERO;
        self.request(cx, FullConnect).await
    }

    pub async fn peer_boot(&mut self, cx: &Context, boot: u64) -> Result<()> {
        debug!(
            target: LIFECYCLE,
            event = "peer_boot_authenticated",
            monotonic_ns = monotonic_ns(),
            peer_id = format_args!("{:016x}", self.id),
            peer_boot_id = boot,
        );
        let previous = self.ws_boot.replace(boot);
        if previous == Some(boot)
            || self
                .active
                .running()
                .map_or(previous.is_none(), |a| a.session.peer_boot_id == boot)
        {
            return Ok(());
        }
        match &mut self.pending {
            PendingSlot::Probing(p) if p.session.peer_boot_id == boot => return Ok(()),
            PendingSlot::Handshaking {
                noise,
                retry_init: Some(init),
                deadline,
                ..
            } if noise.mode == FullConnect => {
                // Msg1 may have reached either process. Reuse the transcript in
                // case the new responder has already sent its reply.
                *deadline = Instant::now() + cx.timing.handshake;
                return cx.send(self.id, init.clone()).await;
            }
            PendingSlot::Handshaking { noise, .. }
                if !self.initiator
                    && noise.mode == FullConnect
                    && noise.id.initiator_boot_id == boot =>
            {
                return Ok(());
            }
            _ => self.pending = PendingSlot::Idle,
        }
        self.next_request = Instant::now();
        self.request(cx, FullConnect).await
    }

    async fn request(&mut self, cx: &Context, mode: HandshakeMode) -> Result<()> {
        if mode == FullConnect {
            self.challenge = None;
            if matches!(self.pending, PendingSlot::Backoff { .. }) {
                self.pending = PendingSlot::Idle;
            }
        }
        // FullConnect also installs fresh keys. Its wire tag is the smaller one.
        if self.deferred != Some(FullConnect) {
            self.deferred = Some(mode);
        }
        self.dispatch(cx).await
    }

    async fn dispatch(&mut self, cx: &Context) -> Result<()> {
        // Losing the control path pauses new negotiations. The active data
        // session keeps its own traffic, key expiry and carrier deadlines.
        if !self.desired || !matches!(self.pending, PendingSlot::Idle) {
            return Ok(());
        }
        let active = self.active.running();
        let now = Instant::now();
        let mode = match (self.deferred, active) {
            (Some(FullConnect), _) => FullConnect,
            (requested, Some(a))
                if a.session.rekey_deadline().is_none()
                    && (requested.is_some()
                        || now >= self.next_request
                            && (a.session.needs_rekey()
                                || a.session.local_fingerprint()
                                    != cx.identities.snapshot().cert.fingerprint())) =>
            {
                InPlaceRekey
            }
            _ => return Ok(()),
        };
        if !self.initiator {
            if now < self.next_request {
                return Ok(());
            }
            let wire = match active {
                Some(a) => a.session.seal(Auth::SessionRequest { mode })?,
                None => Wire::WakeupHint,
            };
            self.next_request = now + cx.timing.echo;
            cx.send(self.id, wire).await?;
            self.deferred = None;
            return Ok(());
        }
        let conn_gen = if mode == FullConnect {
            self.allocated_gen = self
                .allocated_gen
                .checked_add(1)
                .ok_or_else(|| anyhow!("connection generation exhausted"))?;
            self.allocated_gen
        } else {
            active
                .expect("an in-place rekey always has an active path")
                .session
                .id()
                .conn_gen
        };
        self.allocated_epoch = self
            .allocated_epoch
            .checked_add(1)
            .ok_or_else(|| anyhow!("key epoch exhausted"))?;
        let id = SessionId {
            initiator_boot_id: cx.boot_id(),
            conn_gen,
            key_epoch: self.allocated_epoch,
        };
        self.next_request = now + cx.timing.echo;
        self.deferred = None;
        self.start(cx, mode, id, None).await
    }

    async fn start(
        &mut self,
        cx: &Context,
        mode: HandshakeMode,
        id: SessionId,
        msg1: Option<&[u8]>,
    ) -> Result<()> {
        debug!(
            target: LIFECYCLE,
            event = match mode {
                FullConnect => "full_connect_started",
                InPlaceRekey => "rekey_started",
            },
            monotonic_ns = monotonic_ns(),
            peer_id = format_args!("{:016x}", self.id),
            initiator_boot_id = id.initiator_boot_id,
            conn_gen = id.conn_gen,
            key_epoch = id.key_epoch,
        );
        let result = async {
            let transport = if mode == FullConnect {
                Some(Arc::new(
                    Transport::gather(cx.transport_config.clone()).await?,
                ))
            } else {
                None
            };
            let candidates = || {
                transport
                    .as_deref()
                    .map_or_else(Vec::new, Transport::host_candidates_sdp)
            };
            let (noise, wire) =
                NoiseHandshake::start(&cx.identities, self.id, mode, id, candidates, msg1)?;
            let retry_on_rx = self.initiator
                && self.active.running().is_some_and(|a| {
                    a.traffic.current_rx() == 0
                        && a.connected_at.elapsed() < 2 * cx.timing.confirm_timeout()
                });
            let retry_init =
                (self.initiator && (mode == FullConnect || retry_on_rx)).then(|| wire.clone());
            cx.send(self.id, wire).await?;
            self.pending = PendingSlot::Handshaking {
                noise: Box::new(noise),
                transport,
                retry_init,
                retry_on_rx,
                deadline: Instant::now() + cx.timing.handshake,
            };
            Ok(())
        }
        .await;
        if result.is_err() {
            self.fail(cx);
        }
        result
    }

    async fn finish(&mut self, cx: &Context, id: SessionId, msg: &[u8]) -> Result<()> {
        if !matches!(&self.pending, PendingSlot::Handshaking { noise, .. } if noise.id == id) {
            return Ok(());
        }
        let PendingSlot::Handshaking {
            noise,
            transport,
            deadline,
            ..
        } = std::mem::take(&mut self.pending)
        else {
            unreachable!()
        };
        ensure!(Instant::now() <= deadline, "handshake expired");
        let mut negotiated = noise.finish(&cx.identities, msg, cx.timing, || {
            transport
                .as_deref()
                .map_or_else(Vec::new, Transport::host_candidates_sdp)
        })?;
        // Only authenticated msg3 can establish a new initiator lifetime.
        if let Some(prev) = self.committed
            && prev.initiator_boot_id == id.initiator_boot_id
        {
            ensure!(id.key_epoch > prev.key_epoch, "stale key epoch");
            if transport.is_some() {
                ensure!(id.conn_gen > prev.conn_gen, "stale connection generation");
            }
        }
        self.name = Some(negotiated.peer_cert.name().to_owned());
        if let Some(fin) = negotiated.fin.take() {
            cx.send(self.id, fin).await?;
        }
        if let Some(transport) = transport {
            let offers = negotiated
                .offers
                .take()
                .ok_or_else(|| anyhow!("missing authenticated probe credentials"))?;
            let session = Arc::new(Session::new(
                negotiated,
                self.initiator,
                cx.timing,
                cx.confirmed.clone(),
            ));
            let probe = Probing::start(
                transport,
                session.clone(),
                offers,
                self.id,
                self.initiator,
                cx.timing,
                cx.path_tx.clone(),
            )
            .await;
            self.pending = PendingSlot::Probing(Box::new(probe));
            if !self.initiator {
                // The empty trickle is proof the responder has installed the shadow keys.
                cx.send(
                    self.id,
                    session.seal(Auth::Candidates { candidates: vec![] })?,
                )
                .await?;
            }
        } else {
            let active = self
                .active
                .running()
                .ok_or_else(|| anyhow!("no path to rekey"))?;
            active.session.stage(negotiated, Instant::now())?;
            if !self.initiator {
                self.committed = Some(id);
                cx.dm.lock().await.echo(self.id);
            }
        }
        Ok(())
    }

    pub async fn wire(&mut self, cx: &Context, message: Wire) -> Result<()> {
        let result = match message {
            Wire::HandshakeInit {
                mode,
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg1,
            } if !self.initiator => {
                let id = SessionId {
                    initiator_boot_id,
                    conn_gen,
                    key_epoch,
                };
                if self.pending.mode().is_some()
                    || mode == InPlaceRekey
                        && !self.active.running().is_some_and(|a| {
                            let curr = a.session.id();
                            curr.initiator_boot_id == initiator_boot_id
                                && curr.conn_gen == conn_gen
                                && key_epoch > curr.key_epoch
                        })
                {
                    return Ok(());
                }
                return self.start(cx, mode, id, Some(&noise_msg1)).await;
            }
            Wire::HandshakeResp {
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg2,
            } if self.initiator => {
                let id = SessionId {
                    initiator_boot_id,
                    conn_gen,
                    key_epoch,
                };
                self.finish(cx, id, &noise_msg2).await
            }
            Wire::HandshakeFin {
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg3,
            } if !self.initiator => {
                let id = SessionId {
                    initiator_boot_id,
                    conn_gen,
                    key_epoch,
                };
                self.finish(cx, id, &noise_msg3).await
            }
            Wire::Authenticated {
                initiator_boot_id,
                conn_gen,
                key_epoch,
                seq,
                ciphertext,
            } => {
                let id = SessionId {
                    initiator_boot_id,
                    conn_gen,
                    key_epoch,
                };
                if let PendingSlot::Probing(probe) = &self.pending
                    && probe.session.id() == id
                {
                    let payload = probe.session.open(id, seq, &ciphertext)?;
                    self.shadow_control(cx, payload).await
                } else if let Some(active) = self.active.running()
                    && self.initiator
                    && let Auth::SessionRequest { mode } =
                        active.session.open(id, seq, &ciphertext)?
                {
                    return self.request(cx, mode).await;
                } else {
                    return Ok(());
                }
            }
            Wire::WakeupHint if self.initiator => return self.wakeup(cx).await,
            _ => return Ok(()),
        };
        self.settle(cx, result).await
    }

    async fn settle(&mut self, cx: &Context, result: Result<()>) -> Result<()> {
        if result.is_err() {
            self.fail(cx);
        }
        result.and(self.dispatch(cx).await)
    }

    async fn shadow_control(&mut self, cx: &Context, payload: Auth) -> Result<()> {
        let PendingSlot::Probing(probe) = &mut self.pending else {
            return Ok(());
        };
        if Instant::now() > probe.deadline {
            return Ok(());
        }
        match payload {
            Auth::Candidates { candidates } => {
                probe.forward_candidates();
                probe.add_remote_candidates(candidates);
            }
            Auth::PathSelect {
                attempt_id,
                local,
                remote,
            } if !self.initiator && attempt_id > probe.attempt_id => {
                let reply = match probe.selected(attempt_id, &remote, &local).await {
                    Ok(()) => Auth::PathAccept { attempt_id },
                    Err(err) => Auth::PathReject {
                        attempt_id,
                        reason: err.to_string(),
                    },
                };
                cx.send(self.id, probe.session.seal(reply)?).await?;
            }
            Auth::PathAccept { attempt_id } => {
                if let Some(path) = probe.accept(attempt_id) {
                    self.commit(cx, path).await?;
                }
            }
            Auth::PathReject { attempt_id, reason }
                if attempt_id == probe.attempt_id
                    && matches!(probe.phase, Phase::AwaitingAccept(_)) =>
            {
                debug!(peer = format_args!("{:016x}", self.id), %reason, "path rejected");
                probe.retry(cx).await?;
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn path(&mut self, cx: &Context, event: PathEvent) -> Result<()> {
        let result = self.path_event(cx, event).await;
        self.settle(cx, result).await
    }

    async fn path_event(&mut self, cx: &Context, event: PathEvent) -> Result<()> {
        let PendingSlot::Probing(probe) = &mut self.pending else {
            return Ok(());
        };
        if !event.owner.ptr_eq(&Arc::downgrade(&probe.transport)) || Instant::now() > probe.deadline
        {
            return Ok(());
        }
        let payload = match event.event {
            Event::Candidate(id) => {
                let Some(candidate) = probe.transport.candidate(id) else {
                    return Ok(());
                };
                probe.refresh_pairs();
                Auth::Candidates {
                    candidates: vec![candidate.to_sdp()],
                }
            }
            Event::Probed(result) => probe.probed(result?).await?,
            Event::FirstBatch { attempt_id, path } => {
                if attempt_id == probe.attempt_id && matches!(probe.phase, Phase::ShadowRx { .. }) {
                    self.commit(cx, *path?).await?;
                }
                return Ok(());
            }
        };
        cx.send(self.id, probe.session.seal(payload)?).await
    }

    async fn commit(&mut self, cx: &Context, path: Handoff) -> Result<()> {
        let PendingSlot::Probing(probe) = &self.pending else {
            unreachable!()
        };
        let session = probe.session.clone();
        let cert = session.peer_cert();
        session.verify(&cx.identities.snapshot())?;
        let pmtu = cx.pmtu && probe.transport.pmtu_supported();
        let route = path.sender.route.clone();
        let traffic = path.sender.traffic.clone();
        cx.dm
            .lock()
            .await
            .connected(self.id, path, pmtu, &cert)
            .await?;
        let id = session.id();
        debug!(
            target: LIFECYCLE,
            event = "path_committed",
            monotonic_ns = monotonic_ns(),
            peer_id = format_args!("{:016x}", self.id),
            peer_boot_id = session.peer_boot_id,
            initiator_boot_id = id.initiator_boot_id,
            conn_gen = id.conn_gen,
            key_epoch = id.key_epoch,
            attempt_id = probe.attempt_id,
        );
        self.committed = Some(id);
        // The TUN worker acknowledged the switch, so the old totals are final.
        self.retired = self.traffic();
        self.active = ActiveSlot::Running(Running {
            _transport: probe.transport.clone(),
            route,
            session,
            traffic,
            connected_at: Instant::now(),
            carrier: true,
        });
        self.ws_boot = None;
        self.backoff = Duration::ZERO;
        self.challenge = None;
        if self.initiator {
            self.next_request = Instant::now();
        }
        probe.stop().await;
        self.pending = PendingSlot::Idle;
        Ok(())
    }

    async fn wakeup(&mut self, cx: &Context) -> Result<()> {
        let now = Instant::now();
        if now < self.hint_after || self.pending.mode().is_some() || self.challenge.is_some() {
            return Ok(());
        }
        self.hint_after = now + cx.timing.echo;
        let Some(active) = self.active.running() else {
            return self.request(cx, FullConnect).await;
        };
        if self
            .ws_boot
            .is_some_and(|boot| active.session.peer_boot_id != boot)
        {
            return self.request(cx, FullConnect).await;
        }
        debug!(
            target: LIFECYCLE,
            event = "wakeup_challenge",
            monotonic_ns = monotonic_ns(),
            peer_id = format_args!("{:016x}", self.id),
            peer_boot_id = active.session.peer_boot_id,
        );
        let dm = cx.dm.lock().await;
        let rtt = dm
            .quality_view(self.id)
            .and_then(|view| view.rtt_ms)
            .map(|ms| Duration::from_secs_f64(ms / 1000.0));
        self.challenge = Some(Challenge {
            received: active.traffic.current_rx(),
            deadline: now + cx.timing.probe_timeout(rtt),
        });
        dm.echo(self.id);
        Ok(())
    }

    pub fn next_wakeup(&self) -> Option<Instant> {
        self.pending
            .deadline()
            .into_iter()
            .chain(self.challenge.as_ref().map(|c| c.deadline))
            .chain(
                self.active
                    .running()
                    .and_then(|a| a.session.rekey_deadline()),
            )
            .min()
    }

    pub async fn tick(&mut self, cx: &Context, now: Instant) -> Result<()> {
        if self.pending.deadline().is_some_and(|t| now >= t) {
            match &mut self.pending {
                PendingSlot::Backoff { .. } => self.pending = PendingSlot::Idle,
                PendingSlot::Probing(p) if matches!(p.phase, Phase::AwaitingAccept(_)) => {
                    if let Err(err) = p.retry(cx).await {
                        debug!(peer = format_args!("{:016x}", self.id), %err, "shadow path negotiation failed");
                        self.fail(cx);
                    }
                }
                _ => self.fail(cx),
            }
        }
        let ActiveSlot::Running(active) = &mut self.active else {
            if self.desired && matches!(self.pending, PendingSlot::Idle) && now >= self.next_request
            {
                return self.request(cx, FullConnect).await;
            }
            return self.dispatch(cx).await;
        };
        let timeout = active.session.expire(now);
        let unconfirmed = active.session.has_unconfirmed_rekey();
        let silence = active
            .session
            .silence(&active.traffic, now, active.connected_at);
        if active.session.tx().hard_expired() || silence >= cx.timing.hard_timeout() {
            warn!(
                peer = format_args!("{:016x}", self.id),
                "data session expired"
            );
            return self.reset(cx).await;
        }
        let carrier = silence < cx.timing.soft_timeout();
        if carrier != active.carrier {
            cx.dm.lock().await.set_carrier(self.id, carrier)?;
            active.carrier = carrier;
        }
        self.committed = Some(active.session.id());
        // A follow-up msg1 can overtake the first UDP batch that releases the
        // responder's ShadowRx. Retry the same transcript once we hear it back.
        if let PendingSlot::Handshaking {
            retry_init: Some(init),
            retry_on_rx,
            ..
        } = &mut self.pending
            && *retry_on_rx
            && active.traffic.current_rx() != 0
        {
            *retry_on_rx = false;
            cx.send(self.id, init.clone()).await?;
        }
        if let Some(challenge) = &mut self.challenge {
            if active.traffic.current_rx() != challenge.received {
                self.challenge = None;
            } else if now >= challenge.deadline {
                return self.request(cx, FullConnect).await;
            }
        }
        if timeout
            || self.desired
                && !carrier
                && !unconfirmed
                && now >= self.next_request
                && matches!(self.pending, PendingSlot::Idle)
        {
            return self.request(cx, FullConnect).await;
        }
        self.dispatch(cx).await
    }

    pub fn backoff(&self, now: Instant) -> Option<PendingPeer> {
        if let PendingSlot::Backoff { until, delay } = self.pending {
            Some(PendingPeer {
                node: self.id,
                retry_in_ms: until.saturating_duration_since(now).as_millis() as i64,
                backoff_ms: delay.as_millis() as u64,
            })
        } else {
            None
        }
    }

    pub fn node_info(&self, now: Instant) -> NodeInfo {
        let active = self.active.running();
        NodeInfo {
            id: self.id,
            name: self.name.clone().unwrap_or_default(),
            routes: active
                .map(|a| {
                    a.session
                        .peer_cert()
                        .routes()
                        .iter()
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            last_seen_ms: active
                .and_then(|a| a.traffic.last_rx())
                .map_or(-1, |t| now.saturating_duration_since(t).as_millis() as i64),
        }
    }

    pub fn status(&self, now: Instant, dm: &TunManager) -> PeerInfo {
        let active = self.active.running();
        let cert = active.map(|a| a.session.peer_cert());
        let traffic = self.traffic();
        let mtu = active.and_then(|_| dm.mtu_view(self.id));
        let quality = dm.quality_view(self.id).unwrap_or_default();
        let age = |t| now.saturating_duration_since(t).as_millis() as u64;
        PeerInfo {
            peer_id_hex: format!("{:016x}", self.id),
            peer_name: cert
                .as_ref()
                .map(|c| c.name().to_owned())
                .or_else(|| self.name.clone())
                .unwrap_or_default(),
            cert_capabilities: cert.as_ref().map_or(0, |c| c.capabilities()),
            cert_not_after_unix_secs: cert.as_ref().map(|c| c.not_after()),
            interface: dm.interface(self.id),
            state: if active.is_some_and(|a| a.carrier) {
                ConnState::Connected
            } else {
                ConnState::Connecting
            },
            initiator: self.initiator,
            peer_session: active.map(|a| a.session.peer_boot_id),
            conn_gen: active.map(|a| a.session.id().conn_gen),
            key_epoch: active.map_or(0, |a| a.session.id().key_epoch),
            once_connected: self.committed.is_some(),
            selected_candidate: active.map(|a| a.route.remote()),
            pmtu: mtu.and_then(|m| m.pmtu),
            pmtu_verified: mtu.is_some_and(|m| m.pmtu_verified),
            mtu_state: mtu.map_or(cryonet_uapi::MtuState::Inactive, |m| m.state),
            sent: traffic.sent,
            received: traffic.received,
            last_recv_ms: active.and_then(|a| a.traffic.last_rx()).map(age),
            last_rekey_ms: active.map(|a| age(a.session.tx().created_at)),
            local_path_gen: quality.local_path_gen,
            remote_path_gen: quality.remote_path_gen,
            roamed_count: quality.roamed_count,
            sample_seq: quality.sample_seq,
            baseline_ready: quality.baseline_ready,
            spoofed_packets_dropped: quality.spoofed_packets_dropped,
            last_sample_age_ms: quality.last_sample.map_or(u64::MAX, |t| {
                now.into_std().saturating_duration_since(t).as_millis() as u64
            }),
            rtt_ms: quality.rtt_ms,
            rtt_var_ms: quality.rtt_var_ms,
            tx_loss_ppm: quality.tx_loss_ppm,
            rx_loss_ppm: quality.rx_loss_ppm,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Timing,
        connection::IdentityStore,
        fullmesh::{
            fixtures::{exchange, identities, renewable_identities},
            path::{PathReceiver, PathSender},
        },
        mesh::{Mesh, connect, packet::Packet},
        transport::loopback_config,
    };
    use bytes::Bytes;
    use futures::FutureExt;
    use std::rc::Rc;
    use tokio::{
        sync::{Mutex, mpsc},
        time::{advance, timeout},
    };

    struct Endpoint {
        peer: Peer,
        cx: Context,
        inbox: mpsc::Receiver<Packet>,
        paths: mpsc::Receiver<PathEvent>,
        tx: PathSender,
        rx: PathReceiver,
        session: Arc<Session>,
    }

    impl Endpoint {
        async fn status(&self) -> PeerInfo {
            self.peer.status(Instant::now(), &*self.cx.dm.lock().await)
        }

        async fn tick(&mut self) -> Result<()> {
            self.peer.tick(&self.cx, Instant::now()).await
        }

        async fn next_wire(&mut self) -> Result<Wire> {
            let packet = timeout(self.cx.timing.echo, self.inbox.recv())
                .await?
                .unwrap();
            Ok(packet.payload.into_payload::<Wire>().unwrap())
        }

        async fn deliver(&mut self) -> Result<()> {
            let wire = self.next_wire().await?;
            self.peer.wire(&self.cx, wire).await
        }

        async fn expect_silence(&mut self, duration: Duration) {
            assert!(timeout(duration, self.inbox.recv()).await.is_err());
        }

        async fn expect_init(&mut self, expected: HandshakeMode) -> Result<SessionId> {
            let Wire::HandshakeInit {
                mode,
                initiator_boot_id,
                conn_gen,
                key_epoch,
                ..
            } = self.next_wire().await?
            else {
                panic!("expected {expected:?} handshake")
            };
            assert_eq!(mode, expected);
            Ok(SessionId {
                initiator_boot_id,
                conn_gen,
                key_epoch,
            })
        }

        async fn rekey(&mut self, responder: &mut Self) -> Result<()> {
            let request = responder
                .session
                .seal(Auth::SessionRequest { mode: InPlaceRekey })?;
            self.peer.wire(&self.cx, request).await?;
            responder.deliver().await?;
            self.deliver().await?;
            responder.deliver().await
        }

        async fn echo_to(&mut self, other: &mut Self) -> Result<()> {
            self.tx.send_control(Bytes::from_static(b"echo")).await?;
            let frames = timeout(self.cx.timing.echo, other.rx.recv_batch()).await??;
            assert_eq!(frames.len(), 1);
            Ok(())
        }
    }

    // Seed one established loopback route in lieu of a privileged TUN. Subsequent
    // handshakes use the mesh, and the test controls delivery of each message.
    async fn running(nodes: &[IdentityStore; 2]) -> Result<[Endpoint; 2]> {
        let timing = Timing::default();
        let (a, b) = exchange(nodes, FullConnect, 1)?;
        let config = loopback_config();
        let local = Transport::gather(config.clone()).await?;
        let remote = Transport::gather(config.clone()).await?;
        let src = &local.candidates()[0];
        let dst = &remote.candidates()[0];
        let forward = local.open_route(src.id, dst.address).await?;
        let reverse = remote.open_route(dst.id, src.address).await?;
        let [i, r] = nodes.each_ref().map(|node| node.snapshot().cert.node_id());
        let meshes = [Mesh::new(i), Mesh::new(r)];
        connect(&meshes[0], &meshes[1], i, r).await;
        let endpoint =
            async |index: usize, keys, transport, route: RouteHandle| -> Result<Endpoint> {
                let identities = nodes[index].clone();
                let me = identities.snapshot();
                let id = [r, i][index];
                let mesh = meshes[index].clone();
                mesh.set_route(id, id).await?;
                let inbox = mesh.add_dispatchee(Box::new(|_| true)).await?;
                let dm = TunManager::new(
                    "cn".into(),
                    &me.cert,
                    ["10.0.0.0/24".parse()?].into(),
                    timing,
                    1280,
                    None,
                )?;
                let (path_tx, paths) = mpsc::channel(4);
                let cx = Context {
                    mesh,
                    dm: Rc::new(Mutex::new(dm)),
                    transport_config: config.clone(),
                    identities,
                    timing,
                    path_tx,
                    confirmed: Arc::default(),
                    pmtu: false,
                };
                let session =
                    Arc::new(Session::new(keys, index == 0, timing, cx.confirmed.clone()));
                let route = Arc::new(route);
                let traffic = Traffic::new();
                let (tx, rx) = PathSender::attach(route.clone(), session.clone(), traffic.clone());
                let peer = Peer {
                    desired: true,
                    active: ActiveSlot::Running(Running {
                        _transport: Arc::new(transport),
                        route,
                        session: session.clone(),
                        traffic,
                        connected_at: Instant::now(),
                        carrier: true,
                    }),
                    committed: Some(session.id()),
                    allocated_gen: u64::from(index == 0),
                    allocated_epoch: u32::from(index == 0),
                    ..Peer::new(me.cert.node_id(), id)
                };
                Ok(Endpoint {
                    peer,
                    cx,
                    inbox,
                    paths,
                    tx,
                    rx,
                    session,
                })
            };
        Ok([
            endpoint(0, a, local, forward).await?,
            endpoint(1, b, remote, reverse).await?,
        ])
    }

    #[tokio::test(start_paused = true)]
    async fn authenticated_name_survives_failed_udp_probing_without_retaining_routes() -> Result<()>
    {
        tokio::task::LocalSet::new()
            .run_until(async {
                let nodes = identities();
                let [mut i, mut r] = running(&nodes).await?;
                i.peer.reset(&i.cx).await?;
                i.tick().await?;
                r.deliver().await?;
                i.deliver().await?;
                advance(i.cx.timing.hard_timeout()).await;
                i.tick().await?;
                let node = i.peer.node_info(Instant::now());
                assert_eq!(node.name, nodes[1].snapshot().cert.name());
                assert_eq!(i.status().await.peer_name, node.name);
                assert!(node.routes.is_empty());
                assert_eq!(node.last_seen_ms, -1);
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn disconnect_keeps_peer_bytes_but_clears_path_diagnostics() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let [mut i, mut r] = running(&identities()).await?;
                i.peer.set_desired(false);
                advance(i.cx.timing.echo).await;
                r.echo_to(&mut i).await?;
                let connected = i.status().await;
                assert_eq!(connected.last_recv_ms, Some(0));
                let json = serde_json::to_value(&connected)?;
                let remote = connected.selected_candidate.unwrap();
                assert_eq!(json["selected_candidate"], remote.to_string());
                let decoded = serde_json::from_value::<PeerInfo>(json)?;
                assert_eq!(decoded.selected_candidate, Some(remote));
                advance(i.cx.timing.hard_timeout()).await;
                i.tick().await?;
                assert!(!i.peer.visible());
                let info = i.status().await;
                assert_eq!(info.received, 4);
                assert_eq!(info.mtu_state, cryonet_uapi::MtuState::Inactive);
                assert_eq!((info.peer_session, info.conn_gen), (None, None));
                assert_eq!((info.last_recv_ms, info.last_rekey_ms), (None, None));
                assert_eq!(info.selected_candidate, None);
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn authenticated_restart_supersedes_only_the_old_handshake() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let nodes = identities();
                let old_boot = nodes[0].process_boot_id.get();
                let new_boot = if old_boot == 1 { 2 } else { 1 };
                let init = |initiator_boot_id, generation| {
                    let id = SessionId {
                        initiator_boot_id,
                        conn_gen: generation,
                        key_epoch: generation as u32,
                    };
                    NoiseHandshake::start(
                        &nodes[0], nodes[1].snapshot().cert.node_id(), FullConnect, id, Vec::new, None,
                    )
                };
                for first in [old_boot, new_boot] {
                    let [mut i, mut r] = running(&nodes).await?;
                    let (mut noise, wire) = init(first, 1)?;
                    r.peer.wire(&r.cx, wire).await?;
                    r.peer.wire(&r.cx, init(first, 2)?.1).await?;
                    r.peer.peer_boot(&r.cx, new_boot).await?;
                    if first == old_boot {
                        assert!(matches!(i.next_wire().await?, Wire::HandshakeResp { .. }));
                        assert!(matches!(i.next_wire().await?, Wire::Authenticated { .. }));
                        let (new, wire) = init(new_boot, 1)?;
                        noise = new;
                        r.peer.wire(&r.cx, wire).await?;
                    }
                    let Wire::HandshakeResp { noise_msg2, .. } = i.next_wire().await? else {
                        panic!("expected a response to the new process")
                    };
                    let keys = noise.finish(&nodes[0], &noise_msg2, i.cx.timing, Vec::new)?;
                    r.peer.wire(&r.cx, keys.fin.unwrap()).await?;
                    assert!(matches!(
                        i.next_wire().await?,
                        Wire::Authenticated { initiator_boot_id, .. } if initiator_boot_id == new_boot
                    ));
                    let status = r.status().await;
                    assert_eq!(status.state, ConnState::Connected);
                    assert_eq!(status.peer_session, Some(old_boot));
                }
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn full_connect_retries_after_timeout_and_ignores_the_old_accept() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let [mut i, mut r] = running(&identities()).await?;
                let timing = i.cx.timing;
                let confirm = timing.confirm_timeout();
                i.peer.network_changed(&i.cx).await?;
                r.deliver().await?;
                i.deliver().await?;
                r.deliver().await?;
                i.deliver().await?; // Responder's authenticated candidate update.

                let mut event = timeout(timing.select_timeout(), i.paths.recv())
                    .await?
                    .unwrap();
                let Event::Probed(Ok(pairs)) = &mut event.event else {
                    panic!("expected successful loopback probes")
                };
                // Supply a fallback even on hosts with just one loopback address.
                pairs.push(pairs[0].clone());
                i.peer.path(&i.cx, event).await?;
                r.deliver().await?;
                let late = i.next_wire().await?;
                advance(confirm + Duration::from_millis(1)).await;
                i.tick().await?;
                r.deliver().await?;
                i.peer.wire(&i.cx, late).await?;
                assert_eq!(i.status().await.conn_gen, Some(1));
                assert!(matches!(i.next_wire().await?, Wire::Authenticated { .. }));
                assert_eq!(r.peer.next_wakeup(), Some(Instant::now() + 2 * confirm));
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn wakeup_requires_one_silent_probe_window_to_reconnect() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let [mut i, mut r] = running(&identities()).await?;
                let timing = i.cx.timing;
                let window = timing.probe_timeout(None);
                i.peer.wire(&i.cx, Wire::WakeupHint).await?;
                assert_eq!(i.peer.next_wakeup(), Some(Instant::now() + window));
                r.echo_to(&mut i).await?;
                advance(timing.echo).await;
                i.tick().await?;
                assert!(i.peer.next_wakeup().is_none());
                let status = i.status().await;
                assert_eq!(status.state, ConnState::Connected);
                assert_eq!(status.conn_gen, Some(1));

                i.peer.wire(&i.cx, Wire::WakeupHint).await?;
                advance(window).await;
                i.tick().await?;
                r.expect_init(FullConnect).await?;
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn network_changes_coalesce_ahead_of_renewal_without_interrupting_noise() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (nodes, renew) = renewable_identities();
                let [mut i, mut r] = running(&nodes).await?;
                let rekey = || r.session.seal(Auth::SessionRequest { mode: InPlaceRekey });
                i.peer.wire(&i.cx, rekey()?).await?;
                renew(&i.cx.identities);
                i.cx.identities.reload().await?;
                i.peer.revalidate(&i.cx).await?;
                i.peer.network_changed(&i.cx).await?;
                i.peer.network_changed(&i.cx).await?;
                i.peer.wire(&i.cx, rekey()?).await?;

                r.expect_init(InPlaceRekey).await?;
                r.expect_silence(i.cx.timing.handshake).await;
                i.tick().await?;
                r.expect_init(FullConnect).await?;
                r.expect_silence(i.cx.timing.handshake).await;
                r.echo_to(&mut i).await?;
                i.tick().await?;
                r.expect_init(InPlaceRekey).await?;
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn silent_rekey_restores_carrier_in_place_on_both_sides() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let [mut i, mut r] = running(&identities()).await?;
                let timing = i.cx.timing;
                i.rekey(&mut r).await?;

                advance(timing.soft_timeout()).await;
                for end in [&mut i, &mut r] {
                    end.tick().await?;
                    assert_eq!(end.status().await.state, ConnState::Connecting);
                    assert_eq!(
                        end.peer.next_wakeup(),
                        Some(Instant::now() + timing.previous_grace() - timing.soft_timeout())
                    );
                }
                advance(timing.echo).await;
                r.echo_to(&mut i).await?;
                i.echo_to(&mut r).await?;
                for end in [&mut i, &mut r] {
                    assert!(end.cx.confirmed.notified().now_or_never().is_some());
                    end.tick().await?;
                    let status = end.status().await;
                    assert_eq!(status.state, ConnState::Connected);
                    assert_eq!((status.conn_gen, status.key_epoch), (Some(1), 2));
                    assert!(end.inbox.is_empty());
                }
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_waits_for_the_control_route_while_data_keeps_flowing() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (nodes, renew) = renewable_identities();
                let [mut i, mut r] = running(&nodes).await?;
                i.peer.set_desired(false);
                renew(&i.cx.identities);
                i.cx.identities.reload().await?;
                i.peer.revalidate(&i.cx).await?;
                r.expect_silence(i.cx.timing.echo).await;
                i.echo_to(&mut r).await?;

                i.peer.set_desired(true);
                i.tick().await?;
                assert_eq!(r.expect_init(InPlaceRekey).await?.conn_gen, 1);
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn rekey_renews_once_after_delayed_confirmation_and_previous_key_retirement() -> Result<()>
    {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (nodes, renew) = renewable_identities();
                let [mut i, mut r] = running(&nodes).await?;
                let timing = i.cx.timing;
                i.rekey(&mut r).await?;

                for delay in [
                    timing.confirm_timeout() + timing.echo,
                    timing.previous_grace(),
                ] {
                    renew(&i.cx.identities);
                    i.cx.identities.reload().await?;
                    i.peer.revalidate(&i.cx).await?;
                    r.expect_silence(delay).await;
                    r.echo_to(&mut i).await?;
                    i.tick().await?;
                    assert_eq!(i.status().await.key_epoch, 2);
                }
                assert_eq!(r.expect_init(InPlaceRekey).await?.key_epoch, 3);
                Ok(())
            })
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn lost_renewal_retries_on_the_old_path_after_full_connect_timeout() -> Result<()> {
        tokio::task::LocalSet::new()
            .run_until(async {
                let (nodes, renew) = renewable_identities();
                for in_flight in [false, true] {
                    let [mut i, mut r] = running(&nodes).await?;
                    let timing = i.cx.timing;
                    let old = i.session.local_fingerprint();
                    renew(&i.cx.identities);
                    i.cx.identities.reload().await?;
                    i.peer.revalidate(&i.cx).await?;
                    r.deliver().await?;
                    i.deliver().await?;
                    assert!(matches!(r.next_wire().await?, Wire::HandshakeFin { .. }));
                    assert_eq!(i.session.local_fingerprint(), old);

                    advance(timing.previous_grace()).await;
                    // A lost msg3 leaves healthy old-key traffic flowing.
                    r.echo_to(&mut i).await?;
                    if in_flight {
                        i.peer.network_changed(&i.cx).await?;
                    }
                    i.tick().await?;
                    for _ in 0..=usize::from(in_flight) {
                        r.expect_init(FullConnect).await?;
                        advance(timing.handshake).await;
                        r.echo_to(&mut i).await?;
                        i.tick().await?;
                    }

                    // Immediate renewal failures must still respect the retry interval.
                    let SessionId {
                        initiator_boot_id,
                        conn_gen,
                        key_epoch,
                    } = r.expect_init(InPlaceRekey).await?;
                    let bad_response = Wire::HandshakeResp {
                        initiator_boot_id,
                        conn_gen,
                        key_epoch,
                        noise_msg2: vec![],
                    };
                    assert!(i.peer.wire(&i.cx, bad_response).await.is_err());
                    i.tick().await?;
                    r.expect_silence(timing.echo).await;
                    i.tick().await?;
                    r.expect_init(InPlaceRekey).await?;
                    let status = i.status().await;
                    assert_eq!((status.state, status.key_epoch), (ConnState::Connected, 1));
                }
                Ok(())
            })
            .await
    }
}
