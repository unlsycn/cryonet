//! Resources owned exclusively by one uncommitted FullConnect.
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
};

use anyhow::{Result, anyhow, ensure};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinHandle,
};

use super::{
    AuthControlPayload as Auth,
    actor::Context,
    path::{Handoff, PathSender, Traffic},
    session::{ProbeOffer, Session},
};
use crate::{
    config::Timing,
    mesh::packet::NodeId,
    transport::{
        CandidateId, ProbePair, ProbeRegistration, RemoteCandidate, RouteHandle, Transport,
    },
    utils::Instant,
};

pub(super) struct PathEvent {
    pub peer: NodeId,
    pub owner: Weak<Transport>,
    pub event: Event,
}

pub(super) enum Event {
    Candidate(CandidateId),
    Probed(Result<Vec<ProbePair>>),
    FirstBatch {
        attempt_id: u32,
        path: Result<Box<Handoff>>,
    },
}

#[derive(Clone)]
struct Events {
    peer: NodeId,
    owner: Weak<Transport>,
    tx: mpsc::Sender<PathEvent>,
}

impl Events {
    async fn send(&self, event: Event) -> Result<()> {
        self.tx
            .send(PathEvent {
                peer: self.peer,
                owner: self.owner.clone(),
                event,
            })
            .await
            .map_err(|_| anyhow!("full mesh actor stopped"))
    }
}

pub(super) struct Probing {
    pub transport: Arc<Transport>,
    pub session: Arc<Session>,
    pub deadline: Instant,
    pub phase: Phase,
    pub attempt_id: u32,
    timing: Timing,
    events: Events,
    registration: Arc<Mutex<ProbeRegistration>>,
    probe_task: JoinHandle<()>,
    candidate_task: Option<JoinHandle<()>>,
    pair_tx: mpsc::Sender<Vec<ProbePair>>,
    remote_candidates: Vec<String>,
    successes: VecDeque<ProbePair>,
}

pub(super) enum Phase {
    Selecting,
    AwaitingAccept(Arc<RouteHandle>),
    ShadowRx {
        route: Arc<RouteHandle>,
        task: JoinHandle<()>,
    },
}

impl Drop for Probing {
    fn drop(&mut self) {
        self.probe_task.abort();
        if let Some(task) = &self.candidate_task {
            task.abort();
        }
        if let Phase::ShadowRx { task, .. } = &self.phase {
            task.abort();
        }
    }
}

impl Probing {
    pub async fn start(
        transport: Arc<Transport>,
        session: Arc<Session>,
        offers: (ProbeOffer, ProbeOffer),
        peer: NodeId,
        initiator: bool,
        timing: Timing,
        tx: mpsc::Sender<PathEvent>,
    ) -> Self {
        let events = Events {
            peer,
            owner: Arc::downgrade(&transport),
            tx,
        };
        let (local, remote) = offers;
        let hex = |bytes: [u8; 16]| format!("{:032x}", u128::from_be_bytes(bytes));
        let registration = transport
            .register_probe(
                hex(local.ufrag),
                hex(local.pwd),
                hex(remote.ufrag),
                hex(remote.pwd),
            )
            .await;
        let registration = Arc::new(Mutex::new(registration));
        let pairs = build_pairs(&transport, &remote.candidates);
        let (pair_tx, pair_rx) = mpsc::channel(16);
        let task_registration = registration.clone();
        let task_events = events.clone();
        let deadline = Instant::now() + timing.select_timeout();
        let probe_task = tokio::spawn(async move {
            let mut probe = task_registration.lock().await;
            let result = if initiator {
                probe.probe(pairs, pair_rx, deadline, timing).await
            } else {
                match probe.open(pairs, pair_rx, deadline, timing).await {
                    Ok(()) => return,
                    Err(err) => Err(err),
                }
            };
            let _ = task_events.send(Event::Probed(result)).await;
        });
        let mut state = Self {
            transport,
            session,
            events,
            registration,
            probe_task,
            pair_tx,
            candidate_task: None,
            remote_candidates: remote.candidates,
            successes: VecDeque::new(),
            deadline,
            phase: Phase::Selecting,
            attempt_id: 0,
            timing,
        };
        if !initiator {
            state.forward_candidates();
        }
        state
    }

    /// Leave the stream queued until the peer has proved receipt of msg3.
    pub fn forward_candidates(&mut self) {
        if let Some(mut rx) = self.transport.take_candidate_updates() {
            let events = self.events.clone();
            self.candidate_task = Some(tokio::spawn(async move {
                while let Some(candidate) = rx.recv().await {
                    if events.send(Event::Candidate(candidate.id)).await.is_err() {
                        break;
                    }
                }
            }));
        }
    }

    pub fn add_remote_candidates(&mut self, candidates: Vec<String>) {
        for candidate in candidates {
            if !self.remote_candidates.contains(&candidate) {
                self.remote_candidates.push(candidate);
            }
        }
        self.refresh_pairs();
    }

    pub fn refresh_pairs(&self) {
        let pairs = build_pairs(&self.transport, &self.remote_candidates);
        let _ = self.pair_tx.try_send(pairs);
    }

    pub async fn probed(&mut self, successes: Vec<ProbePair>) -> Result<Auth> {
        self.successes = successes.into();
        self.try_next_success().await
    }

    pub async fn retry(&mut self, cx: &Context) -> Result<()> {
        let select = self.try_next_success().await?;
        cx.send(self.events.peer, self.session.seal(select)?).await
    }

    async fn try_next_success(&mut self) -> Result<Auth> {
        if let Phase::AwaitingAccept(route) = &self.phase {
            route.close().await;
        }
        while let Some(pair) = self.successes.pop_front() {
            // Registration only takes the local mux lock. Finish it before
            // advertising the pair so an old open cannot race a fallback.
            let Some((local, route)) = self.transport.open_pair(&pair).await else {
                continue;
            };
            self.attempt_id += 1;
            self.phase = Phase::AwaitingAccept(Arc::new(route));
            self.deadline = Instant::now() + self.timing.confirm_timeout();
            return Ok(Auth::PathSelect {
                attempt_id: self.attempt_id,
                local: local.to_sdp(),
                remote: pair.remote,
            });
        }
        Err(anyhow!("no working candidate pair"))
    }

    pub fn accept(&self, attempt_id: u32) -> Option<Handoff> {
        match &self.phase {
            Phase::AwaitingAccept(route)
                if self.attempt_id == attempt_id && Instant::now() <= self.deadline =>
            {
                Some(self.attach(route.clone()))
            }
            _ => None,
        }
    }

    fn attach(&self, route: Arc<RouteHandle>) -> Handoff {
        let (sender, receiver) = PathSender::attach(route, self.session.clone(), Traffic::new());
        Handoff {
            transport: self.transport.clone(),
            sender,
            receiver,
            first_batch: Vec::new(),
        }
    }

    pub async fn selected(&mut self, attempt_id: u32, local: &str, remote: &str) -> Result<()> {
        if let Phase::ShadowRx { task, route } = &self.phase {
            task.abort();
            route.close().await;
        }
        self.attempt_id = attempt_id;
        self.phase = Phase::Selecting;
        self.deadline = Instant::now() + self.timing.select_timeout();
        let local = RemoteCandidate::from_sdp(local)?.address;
        let remote = RemoteCandidate::from_sdp(remote)?.address;
        ensure!(
            self.transport.allows_candidate(remote) && local.is_ipv4() == remote.is_ipv4(),
            "unusable remote candidate"
        );
        let id = self
            .transport
            .candidate_id(local)
            .ok_or_else(|| anyhow!("unknown local candidate"))?;
        let route = Arc::new(self.transport.open_route(id, remote).await?);
        let mut path = self.attach(route.clone());
        let events = self.events.clone();
        self.deadline = Instant::now() + 2 * self.timing.confirm_timeout();
        let task = tokio::spawn(async move {
            let path = loop {
                match path.receiver.recv_batch().await {
                    Ok(batch) if batch.is_empty() => continue,
                    Ok(batch) => {
                        path.first_batch = batch;
                        break Ok(Box::new(path));
                    }
                    Err(err) => break Err(err),
                }
            };
            let _ = events.send(Event::FirstBatch { attempt_id, path }).await;
        });
        self.phase = Phase::ShadowRx { route, task };
        Ok(())
    }

    pub async fn stop(&self) {
        self.probe_task.abort();
        self.registration.lock().await.close().await;
    }
}

fn build_pairs(transport: &Transport, peer_candidates: &[String]) -> Vec<ProbePair> {
    let remotes = peer_candidates
        .iter()
        .filter_map(|sdp| {
            crate::transport::RemoteCandidate::from_sdp(sdp)
                .ok()
                .map(|remote| (sdp.clone(), remote))
        })
        .collect::<Vec<_>>();
    let mut pairs = Vec::new();
    for local in transport.candidates() {
        for (remote_sdp, remote) in &remotes {
            if local.address.is_ipv4() != remote.address.is_ipv4()
                || !transport.allows_candidate(remote.address)
            {
                continue;
            }
            pairs.push(ProbePair {
                local: local.address,
                remote: remote_sdp.clone(),
                score: local.priority as u64 + remote.priority as u64,
                local_id: local.id,
                remote_addr: remote.address,
                local_mapped: None,
                remote_observed: None,
            });
        }
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        fullmesh::{
            HandshakeMode::FullConnect,
            fixtures::{exchange, identities},
            path::InnerFrame,
            session::Negotiated,
        },
        transport::{TransportConfig, loopback_config},
    };
    use bytes::Bytes;
    use tokio::time::{Duration, advance, sleep, timeout, timeout_at};

    async fn probing(
        mut keys: Negotiated,
        initiator: bool,
        timing: Timing,
    ) -> Result<(Probing, mpsc::Receiver<PathEvent>)> {
        let transport = Transport::gather(TransportConfig {
            timing,
            ..loopback_config()
        })
        .await?;
        let offers = keys.offers.take().unwrap();
        let session = Arc::new(Session::new(keys, initiator, timing, Arc::default()));
        let (tx, rx) = mpsc::channel(4);
        let probe = Probing::start(
            Arc::new(transport),
            session.clone(),
            offers,
            session.peer_cert().node_id(),
            initiator,
            timing,
            tx,
        )
        .await;
        Ok((probe, rx))
    }

    #[tokio::test(start_paused = true)]
    async fn selects_a_candidate_arriving_after_the_handshake_budget() -> Result<()> {
        let timing = Timing {
            handshake: Duration::from_millis(500),
            ..Timing::default()
        };
        for delay in [
            timing.handshake + timing.select_grace(),
            timing.select_timeout() - timing.select_grace() / 2,
        ] {
            let (a, b) = exchange(&identities(), FullConnect, 1)?;
            let (mut i, mut events) = probing(a, true, timing).await?;
            let (r, _) = probing(b, false, timing).await?;
            let candidate = r.transport.host_candidates_sdp().pop().unwrap();

            let deadline = Instant::now() + timing.select_timeout();
            sleep(delay).await;
            i.add_remote_candidates(vec![candidate.clone()]);
            let event = timeout_at(deadline, events.recv()).await?.unwrap();
            let Event::Probed(result) = event.event else {
                panic!("expected probe results")
            };
            let Auth::PathSelect { remote, .. } = i.probed(result?).await? else {
                panic!("expected a selected path")
            };
            assert_eq!(remote, candidate);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn acceptance_at_the_deadline_preserves_the_first_authenticated_batch() -> Result<()> {
        let (a, b) = exchange(&identities(), FullConnect, 1)?;
        let timing = Timing::default();
        let (mut i, mut probes) = probing(a, true, timing).await?;
        let (mut r, mut events) = probing(b, false, timing).await?;
        let confirm = timing.confirm_timeout();
        i.add_remote_candidates(r.transport.host_candidates_sdp());
        let Event::Probed(result) = timeout(timing.select_timeout(), probes.recv())
            .await?
            .unwrap()
            .event
        else {
            panic!("expected probe results")
        };
        let Auth::PathSelect {
            attempt_id,
            local,
            remote,
        } = i.probed(result?).await?
        else {
            panic!("expected a selected path")
        };
        r.selected(attempt_id, &remote, &local).await?;
        advance(confirm).await;
        let mut sending = i.accept(attempt_id).expect("accept at T_confirm");
        advance(confirm / 2).await;
        let data = [Bytes::from_static(b"one"), Bytes::from_static(b"two")];
        sending.sender.send_batch(&data).await?;
        let Event::FirstBatch {
            attempt_id: received_id,
            path,
        } = timeout(confirm, events.recv()).await?.unwrap().event
        else {
            panic!("expected the current shadow to authenticate the batch")
        };
        assert_eq!(received_id, attempt_id);
        let mut received = path?;
        let mut frames = received.first_batch;
        assert!(!frames.is_empty());
        sending
            .sender
            .send_batch(&[Bytes::from_static(b"three")])
            .await?;
        while frames.len() < 3 {
            frames.extend(timeout(confirm, received.receiver.recv_batch()).await??);
        }
        let packets: Vec<_> = frames
            .into_iter()
            .map(|frame| match frame {
                InnerFrame::TunIpPacket(packet) => packet,
                _ => panic!("expected data"),
            })
            .collect();
        assert_eq!(
            packets,
            [
                data[0].clone(),
                data[1].clone(),
                Bytes::from_static(b"three")
            ]
        );
        Ok(())
    }
}
