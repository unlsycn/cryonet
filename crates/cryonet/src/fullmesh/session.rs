use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use cryonet_cert::{Certificate, Fingerprint};
use serde::{Deserialize, Serialize};
use snow::HandshakeState;
use tokio::sync::Notify;

use super::{
    AuthControlPayload, FULLMESH_PROTO_VERSION, HandshakeMode, SessionId, WireControlMessage,
    path::{PathKey, Traffic},
};
use crate::{
    config::Timing,
    connection::{Identity, IdentityStore, noise_builder},
    mesh::packet::NodeId,
    utils::{Instant, is_initiator},
};

const MAX_NOISE_MESSAGE: usize = u16::MAX as usize;
const CONTROL_REKEY: u64 = 1 << 60;

#[derive(Serialize, Deserialize)]
pub(super) struct ProbeOffer {
    #[serde(with = "serde_bytes")]
    pub ufrag: [u8; 16],
    #[serde(with = "serde_bytes")]
    pub pwd: [u8; 16],
    pub candidates: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Credentials {
    #[serde(with = "serde_bytes")]
    cert_bytes: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    responder_boot_id: Option<u64>,
    #[serde(with = "serde_bytes")]
    ctrl_key: [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none")]
    probe: Option<ProbeOffer>,
}

pub(super) struct NoiseHandshake {
    noise: HandshakeState,
    local: Credentials,
    expected_peer: NodeId,
    pub id: SessionId,
    pub mode: HandshakeMode,
}

impl NoiseHandshake {
    pub fn start(
        identities: &IdentityStore,
        peer: NodeId,
        mode: HandshakeMode,
        id: SessionId,
        candidates: impl FnOnce() -> Vec<String>,
        msg1: Option<&[u8]>,
    ) -> Result<(Self, WireControlMessage)> {
        let identity = identities.snapshot();
        identity.cert.validate_time(cryonet_cert::unix_time()?)?;
        let me = identity.cert.node_id();
        let initiator = is_initiator(me, peer);
        let (initiator_id, responder_id) = if initiator { (me, peer) } else { (peer, me) };
        let SessionId {
            initiator_boot_id,
            conn_gen,
            key_epoch,
        } = id;
        ensure!(
            me != peer && initiator == msg1.is_none(),
            "wrong handshake direction"
        );
        ensure!(
            initiator_boot_id != 0 && conn_gen != 0 && key_epoch != 0,
            "zero session id"
        );
        let network = identities.network_id.as_bytes();
        let prologue = [
            format!("cryonet-fm-v{FULLMESH_PROTO_VERSION}\0").as_bytes(),
            &u16::try_from(network.len())?.to_be_bytes(),
            network,
            &initiator_id.to_be_bytes(),
            &responder_id.to_be_bytes(),
            &[mode as u8],
            &initiator_boot_id.to_be_bytes(),
            &conn_gen.to_be_bytes(),
            &key_epoch.to_be_bytes(),
        ]
        .concat();
        let builder = noise_builder()?
            .local_private_key(identity.key.as_bytes())?
            .prologue(&prologue)?;
        let mut state = Self {
            noise: if initiator {
                builder.build_initiator()?
            } else {
                builder.build_responder()?
            },
            local: Credentials {
                cert_bytes: identity.cert.as_bytes().to_vec(),
                responder_boot_id: (!initiator).then_some(identities.process_boot_id.get()),
                ctrl_key: rand::random(),
                probe: (mode == HandshakeMode::FullConnect).then(|| ProbeOffer {
                    ufrag: rand::random(),
                    pwd: rand::random(),
                    candidates: Vec::new(),
                }),
            },
            expected_peer: peer,
            mode,
            id,
        };
        let wire = if let Some(msg1) = msg1 {
            ensure!(
                state.noise.read_message(msg1, &mut [])? == 0,
                "unexpected msg1 payload"
            );
            WireControlMessage::HandshakeResp {
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg2: state.write_credentials(candidates)?,
            }
        } else {
            let mut noise_msg1 = vec![0; 32];
            state.noise.write_message(&[], &mut noise_msg1)?;
            WireControlMessage::HandshakeInit {
                mode,
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg1,
            }
        };
        Ok((state, wire))
    }

    fn write_credentials(&mut self, candidates: impl FnOnce() -> Vec<String>) -> Result<Vec<u8>> {
        // Address filters can change between msg1 and msg3.
        if let Some(probe) = &mut self.local.probe {
            probe.candidates = candidates();
        }
        let mut bytes = vec![0; MAX_NOISE_MESSAGE];
        let length = self
            .noise
            .write_message(&rmp_serde::to_vec_named(&self.local)?, &mut bytes)?;
        bytes.truncate(length);
        Ok(bytes)
    }

    // Noise is bound to the original static key. A renewal can leave its
    // certificate valid, but the latest CA pool and blocklist still apply.
    pub fn verify(&self, identity: &Identity) -> Result<Certificate> {
        identity.verify_peer_bytes(&self.local.cert_bytes)
    }

    pub fn finish(
        mut self,
        identities: &IdentityStore,
        msg: &[u8],
        timing: Timing,
        candidates: impl FnOnce() -> Vec<String>,
    ) -> Result<Negotiated> {
        let mut bytes = vec![0; MAX_NOISE_MESSAGE];
        let len = self.noise.read_message(msg, &mut bytes)?;
        let peer: Credentials = rmp_serde::from_slice(&bytes[..len])?;
        let identity = identities.snapshot();
        let local_cert = self.verify(&identity)?;
        let cert = identity.verify_peer_bytes(&peer.cert_bytes)?;
        ensure!(
            cert.node_id() == self.expected_peer,
            "unexpected Noise peer"
        );
        ensure!(
            self.noise.get_remote_static() == Some(cert.public_key().as_slice()),
            "Noise static key mismatch"
        );
        let initiator = self.local.responder_boot_id.is_none();
        ensure!(
            peer.responder_boot_id.is_some() == initiator,
            "invalid Noise direction"
        );
        ensure!(
            peer.probe.is_some() == self.local.probe.is_some(),
            "invalid probe offer"
        );
        let SessionId {
            initiator_boot_id,
            conn_gen,
            key_epoch,
        } = self.id;
        let peer_boot_id = peer.responder_boot_id.unwrap_or(initiator_boot_id);
        ensure!(peer_boot_id != 0, "invalid boot id");
        let fin = if initiator {
            Some(WireControlMessage::HandshakeFin {
                initiator_boot_id,
                conn_gen,
                key_epoch,
                noise_msg3: self.write_credentials(candidates)?,
            })
        } else {
            None
        };
        let epoch = Epoch {
            id: self.id,
            local_cert: Arc::new(local_cert),
            data: Arc::new(PathKey::new(
                key_epoch,
                self.noise.into_stateless_transport_mode()?,
                timing,
            )),
            send: ChaCha20Poly1305::new(&self.local.ctrl_key.into()),
            recv: ChaCha20Poly1305::new(&peer.ctrl_key.into()),
            seq: 0,
            replay: ControlReplay::default(),
        };
        Ok(Negotiated {
            fin,
            offers: self.local.probe.zip(peer.probe),
            epoch,
            peer_boot_id,
            peer_cert: Arc::new(cert),
        })
    }
}

pub(super) struct Negotiated {
    pub fin: Option<WireControlMessage>,
    pub offers: Option<(ProbeOffer, ProbeOffer)>,
    epoch: Epoch,
    pub peer_boot_id: u64,
    pub peer_cert: Arc<Certificate>,
}

struct Epoch {
    id: SessionId,
    local_cert: Arc<Certificate>,
    data: Arc<PathKey>,
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    seq: u64,
    replay: ControlReplay,
}

struct TimedEpoch {
    epoch: Epoch,
    deadline: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceivedEpoch {
    Current,
    Confirmed,
    Previous { peer_used_curr: bool },
}

impl ReceivedEpoch {
    pub fn can_roam(self) -> bool {
        !matches!(
            self,
            Self::Previous {
                peer_used_curr: true
            }
        )
    }
}

struct KeyRing {
    curr: Epoch,
    prev: Option<TimedEpoch>,
    next: Option<TimedEpoch>,
    peer_used_curr: bool,
    wake_on_rx: bool,
    peer_cert: Arc<Certificate>,
}

impl KeyRing {
    fn rotate(&mut self, epoch: Epoch, deadline: Instant, peer_used_curr: bool) {
        self.prev = Some(TimedEpoch {
            epoch: std::mem::replace(&mut self.curr, epoch),
            deadline,
        });
        self.peer_used_curr = peer_used_curr;
    }

    fn data_key(&self, low24: u32, now: Instant) -> Result<(&PathKey, ReceivedEpoch)> {
        let matches = |key: &Epoch| key.id.key_epoch & 0x00ff_ffff == low24;
        if matches(&self.curr) {
            return Ok((&self.curr.data, ReceivedEpoch::Current));
        }
        if let Some(next) = &self.next
            && now < next.deadline
            && matches(&next.epoch)
        {
            return Ok((&next.epoch.data, ReceivedEpoch::Confirmed));
        }
        if let Some(prev) = &self.prev
            && now < prev.deadline
            && matches(&prev.epoch)
        {
            return Ok((
                &prev.epoch.data,
                ReceivedEpoch::Previous {
                    peer_used_curr: self.peer_used_curr,
                },
            ));
        }
        Err(anyhow!("unknown or expired key epoch"))
    }
}

pub(super) struct Session {
    pub peer_boot_id: u64,
    initiator: bool,
    timing: Timing,
    keys: Mutex<KeyRing>,
    confirmed: Arc<Notify>,
}

impl Session {
    pub fn new(
        negotiated: Negotiated,
        initiator: bool,
        timing: Timing,
        confirmed: Arc<Notify>,
    ) -> Self {
        Self {
            confirmed,
            peer_boot_id: negotiated.peer_boot_id,
            initiator,
            timing,
            keys: Mutex::new(KeyRing {
                curr: negotiated.epoch,
                prev: None,
                next: None,
                peer_used_curr: true,
                wake_on_rx: false,
                peer_cert: negotiated.peer_cert,
            }),
        }
    }

    pub fn peer_cert(&self) -> Arc<Certificate> {
        self.keys.lock().unwrap().peer_cert.clone()
    }

    pub fn local_fingerprint(&self) -> Fingerprint {
        self.keys.lock().unwrap().curr.local_cert.fingerprint()
    }

    pub fn verify(&self, identity: &Identity) -> Result<()> {
        let (current, next, peer) = {
            let keys = self.keys.lock().unwrap();
            (
                keys.curr.local_cert.clone(),
                keys.next.as_ref().map(|k| k.epoch.local_cert.clone()),
                keys.peer_cert.clone(),
            )
        };
        identity.verify_peer(&current)?;
        if let Some(next) = next
            && next.fingerprint() != current.fingerprint()
        {
            identity.verify_peer(&next)?;
        }
        identity.verify_peer(&peer)
    }

    pub fn id(&self) -> SessionId {
        self.keys.lock().unwrap().curr.id
    }

    pub fn tx(&self) -> Arc<PathKey> {
        self.keys.lock().unwrap().curr.data.clone()
    }

    pub fn rekey_deadline(&self) -> Option<Instant> {
        let keys = self.keys.lock().unwrap();
        keys.next
            .as_ref()
            .or(keys.prev.as_ref())
            .map(|key| key.deadline)
    }

    pub fn has_unconfirmed_rekey(&self) -> bool {
        let keys = self.keys.lock().unwrap();
        keys.next.is_some() || (!keys.peer_used_curr && keys.prev.is_some())
    }

    // Arm the recovery wake under the receive lock so a concurrent packet
    // either refreshes this timestamp or wakes the actor after it goes down.
    pub fn silence(&self, traffic: &Traffic, now: Instant, connected_at: Instant) -> Duration {
        let mut keys = self.keys.lock().unwrap();
        let silence = now.saturating_duration_since(traffic.last_rx().unwrap_or(connected_at));
        keys.wake_on_rx = silence >= self.timing.soft_timeout();
        silence
    }

    pub fn needs_rekey(&self) -> bool {
        let keys = self.keys.lock().unwrap();
        keys.curr.seq >= CONTROL_REKEY
            || (self.initiator && keys.curr.data.created_at.elapsed() >= self.timing.rekey)
    }

    pub fn expire(&self, now: Instant) -> bool {
        let mut keys = self.keys.lock().unwrap();
        keys.prev.take_if(|key| now >= key.deadline);
        keys.next.take_if(|key| now >= key.deadline).is_some()
    }

    pub fn stage(&self, next: Negotiated, now: Instant) -> Result<()> {
        let mut keys = self.keys.lock().unwrap();
        let id = next.epoch.id;
        let curr = keys.curr.id;
        ensure!(
            next.peer_boot_id == self.peer_boot_id
                && id.initiator_boot_id == curr.initiator_boot_id
                && id.conn_gen == curr.conn_gen
                && id.key_epoch > curr.key_epoch
                && (id.key_epoch ^ curr.key_epoch) & 0x00ff_ffff != 0
                && keys.next.is_none()
                && keys.prev.as_ref().is_none_or(|prev| now >= prev.deadline),
            "invalid rekey transaction"
        );
        keys.prev = None;
        keys.peer_cert = next.peer_cert;
        if self.initiator {
            keys.next = Some(TimedEpoch {
                epoch: next.epoch,
                deadline: now + self.timing.previous_grace(),
            });
        } else {
            keys.rotate(next.epoch, now + self.timing.previous_grace(), false);
        }
        Ok(())
    }

    /// Only the first authentic UDP frame can confirm a staged transmit key.
    /// The receive nonce and replay state stay with their epoch across promotion.
    pub fn receive<T>(
        &self,
        low24: u32,
        traffic: &Traffic,
        len: usize,
        decrypt: impl FnOnce(&PathKey) -> Result<T>,
    ) -> Result<(T, ReceivedEpoch)> {
        let mut keys = self.keys.lock().unwrap();
        let now = Instant::now();
        let (key, received) = keys.data_key(low24, now)?;
        let result = decrypt(key)?;
        match received {
            ReceivedEpoch::Current => keys.peer_used_curr = true,
            ReceivedEpoch::Confirmed => {
                let next = keys.next.take().unwrap();
                keys.rotate(next.epoch, now + self.timing.previous_grace(), true);
            }
            ReceivedEpoch::Previous { .. } => {}
        }
        let current = !matches!(received, ReceivedEpoch::Previous { .. });
        traffic.mark_received(len, current, !keys.wake_on_rx);
        let recovered = current && std::mem::take(&mut keys.wake_on_rx);
        if recovered || matches!(received, ReceivedEpoch::Confirmed) {
            self.confirmed.notify_one();
        }
        Ok((result, received))
    }

    /// Drain RX uses the old replay windows without committing a rekey.
    pub fn drain<T>(&self, low24: u32, decrypt: impl FnOnce(&PathKey) -> Result<T>) -> Result<T> {
        let keys = self.keys.lock().unwrap();
        let (key, _) = keys.data_key(low24, Instant::now())?;
        decrypt(key)
    }

    pub fn seal(&self, payload: AuthControlPayload) -> Result<WireControlMessage> {
        let mut keys = self.keys.lock().unwrap();
        let key = &mut keys.curr;
        let seq = key.seq;
        key.seq = seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("control sequence exhausted"))?;
        let aad = control_aad(key.id, self.initiator);
        let ciphertext = key
            .send
            .encrypt(
                &control_nonce(seq),
                Payload {
                    msg: &rmp_serde::to_vec_named(&payload)?,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("control encryption failed"))?;
        let SessionId {
            initiator_boot_id,
            conn_gen,
            key_epoch,
        } = key.id;
        Ok(WireControlMessage::Authenticated {
            initiator_boot_id,
            conn_gen,
            key_epoch,
            seq,
            ciphertext,
        })
    }

    pub fn open(&self, id: SessionId, seq: u64, ciphertext: &[u8]) -> Result<AuthControlPayload> {
        let mut keys = self.keys.lock().unwrap();
        let KeyRing {
            curr, next, prev, ..
        } = &mut *keys;
        let now = Instant::now();
        let key = if id == curr.id {
            curr
        } else {
            &mut next
                .iter_mut()
                .chain(prev)
                .find(|key| key.epoch.id == id && now < key.deadline)
                .ok_or_else(|| anyhow!("unmatched control session"))?
                .epoch
        };
        let plaintext = key
            .recv
            .decrypt(
                &control_nonce(seq),
                Payload {
                    msg: ciphertext,
                    aad: &control_aad(id, !self.initiator),
                },
            )
            .map_err(|_| anyhow!("control authentication failed"))?;
        ensure!(key.replay.accept(seq), "replayed control");
        Ok(rmp_serde::from_slice(&plaintext)?)
    }
}

fn control_nonce(seq: u64) -> Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&seq.to_be_bytes());
    bytes.into()
}

fn control_aad(id: SessionId, from_initiator: bool) -> [u8; 21] {
    let mut aad = [0; 21];
    aad[..8].copy_from_slice(&id.initiator_boot_id.to_be_bytes());
    aad[8..16].copy_from_slice(&id.conn_gen.to_be_bytes());
    aad[16..20].copy_from_slice(&id.key_epoch.to_be_bytes());
    aad[20] = if from_initiator { 1 } else { 2 };
    aad
}

#[derive(Default)]
struct ControlReplay {
    highest: Option<u64>,
    bitmap: u64,
}

impl ControlReplay {
    fn accept(&mut self, seq: u64) -> bool {
        match self.highest {
            Some(high) if seq <= high => {
                let distance = high - seq;
                if distance >= 64 || self.bitmap & (1 << distance) != 0 {
                    return false;
                }
                self.bitmap |= 1 << distance;
            }
            highest => {
                let shift = seq - highest.unwrap_or(seq);
                self.bitmap = if shift < 64 { self.bitmap << shift } else { 0 } | 1;
                self.highest = Some(seq);
            }
        }
        true
    }
}
