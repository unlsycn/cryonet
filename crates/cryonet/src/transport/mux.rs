use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock},
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use tokio::{
    net::{UdpSocket, lookup_host},
    sync::{Mutex, RwLock, mpsc, oneshot},
    task::JoinHandle,
    time::{self, Instant},
};
use tracing::{debug, trace, warn};

use super::{
    batch::{RecvSlot, recv_mmsg, send_mmsg},
    candidate::{Candidate, CandidateId, CandidateType},
    config::TransportConfig,
    iface, stun,
};
use crate::config::Timing;

const ROUTE_QUEUE: usize = 8;
const RECV_BUF: usize = 2048;

pub struct Transport {
    inner: Arc<Inner>,
    updates: StdMutex<Option<mpsc::UnboundedReceiver<Candidate>>>,
    tasks: Vec<JoinHandle<()>>,
}

pub struct RouteHandle {
    inner: Arc<Route>,
    mux: Arc<Inner>,
}

#[derive(Clone, Debug)]
pub struct ProbePair {
    pub local: SocketAddr,
    pub remote: String,
    pub score: u64,
    pub local_id: CandidateId,
    pub remote_addr: SocketAddr,
    pub local_mapped: Option<SocketAddr>,
    pub remote_observed: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug)]
struct ProbeSuccess {
    index: usize,
    mapped: SocketAddr,
    observed: SocketAddr,
    rtt: Duration,
}

pub struct ProbeRegistration {
    inner: Arc<Inner>,
    local_id: String,
    remote_id: String,
    remote_password: String,
    success_tx: mpsc::Sender<ProbeSuccess>,
    success_rx: mpsc::Receiver<ProbeSuccess>,
}

struct Inner {
    sockets: Vec<Arc<UdpSocket>>,
    candidates: StdRwLock<Vec<Candidate>>,
    by_addr: StdRwLock<HashMap<SocketAddr, CandidateId>>,
    config: TransportConfig,
    routes: RwLock<HashMap<(usize, SocketAddr), Arc<Route>>>,
    probes: Mutex<HashMap<String, String>>,
    probe_txs: Mutex<HashMap<[u8; 12], ProbeTx>>,
    stun_txs: Mutex<HashMap<[u8; 12], BindingTx>>,
    pmtu_supported: bool,
}

impl TransportConfig {
    fn allows_address(&self, address: SocketAddr) -> bool {
        address.port() != 0
            && iface::allowed_ip(address.ip(), self)
            && !self
                .candidate_filter_prefixes
                .iter()
                .any(|prefix| prefix.contains(&address.ip()))
    }

    fn allows_local(&self, candidate: &Candidate) -> bool {
        // A filtered host can still back a usable STUN mapping.
        self.allows_address(candidate.address)
            && candidate
                .related
                .is_none_or(|addr| iface::allowed_ip(addr.ip(), self))
    }
}

impl Inner {
    fn allows_endpoint(&self, socket: usize, remote: SocketAddr) -> bool {
        self.config.allows_address(remote)
            && self
                .candidates
                .read()
                .unwrap()
                .iter()
                .any(|candidate| candidate.socket == socket && self.config.allows_local(candidate))
    }

    fn candidate(&self, id: CandidateId) -> Option<Candidate> {
        self.candidates
            .read()
            .unwrap()
            .get(id)
            .filter(|c| self.config.allows_local(c))
            .cloned()
    }

    fn pair_candidate(&self, pair: &ProbePair) -> Option<Candidate> {
        let mut local = self.candidate(pair.local_id)?;
        if let Some(mapped) = pair.local_mapped {
            local.address = mapped;
        }
        [
            Some(pair.remote_addr),
            pair.remote_observed,
            pair.local_mapped,
        ]
        .into_iter()
        .flatten()
        .all(|addr| self.config.allows_address(addr))
        .then_some(local)
    }
}

type Ingress = Vec<(Bytes, usize, SocketAddr)>;

struct Route {
    endpoint: StdRwLock<(usize, SocketAddr)>,
    tx: mpsc::Sender<Ingress>,
    rx: Mutex<mpsc::Receiver<Ingress>>,
}

struct BindingTx {
    socket: usize,
    server: SocketAddr,
    reply: oneshot::Sender<SocketAddr>,
}

struct ProbeTx {
    id: String,
    pair: usize,
    socket: usize,
    password: String,
    tx: mpsc::Sender<ProbeSuccess>,
    sent_at: Instant,
}

fn bind_udp(config: &TransportConfig, interface: &str, ip: IpAddr) -> Result<UdpSocket> {
    let socket = super::udp_socket(ip, config.fwmark)?;
    if let Err(err) = socket.bind_device(Some(interface.as_bytes()))
        && !(cfg!(test) && ip.is_loopback() && err.raw_os_error() == Some(libc::EPERM))
    {
        return Err(err).context("SO_BINDTODEVICE");
    }
    socket.set_recv_buffer_size(config.socket_buffer_bytes)?;
    socket.set_send_buffer_size(config.socket_buffer_bytes)?;
    let (min, max) = config.udp_port_range.unwrap_or((0, 0));
    let start = rand::random_range(min..=max);
    for port in (start..=max).chain(min..start) {
        match socket.bind(&SocketAddr::new(ip, port).into()) {
            Ok(()) => return Ok(UdpSocket::from_std(socket.into())?),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("UDP port range {min}-{max} exhausted on {interface}")
}

impl Transport {
    pub async fn gather(config: TransportConfig) -> Result<Self> {
        let ips = iface::local_interfaces(&config)?;
        anyhow::ensure!(!ips.is_empty(), "no usable underlay interfaces");
        let mut sockets = Vec::new();
        let mut pmtu_supported = config.pmtu;
        let mut candidates = Vec::new();
        let mut by_addr = HashMap::new();
        for (_, interface, ip) in ips {
            let socket = bind_udp(&config, &interface, ip)
                .with_context(|| format!("failed to bind UDP socket on {interface} ({ip})"))?;
            if config.pmtu && !set_pmtu(&socket) {
                pmtu_supported = false;
            }
            let local = socket.local_addr()?;
            let id = candidates.len();
            by_addr.insert(local, id);
            candidates.push(Candidate::new(
                id,
                local,
                CandidateType::Host,
                None,
                sockets.len(),
            ));
            sockets.push(Arc::new(socket));
        }

        let (update_tx, update_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            sockets,
            candidates: StdRwLock::new(candidates),
            by_addr: StdRwLock::new(by_addr),
            config,
            routes: RwLock::new(HashMap::new()),
            probes: Mutex::new(HashMap::new()),
            probe_txs: Mutex::new(HashMap::new()),
            stun_txs: Mutex::new(HashMap::new()),
            pmtu_supported,
        });
        let mut tasks = Vec::new();
        for (idx, socket) in inner.sockets.iter().enumerate() {
            let inner = inner.clone();
            let socket = socket.clone();
            let batch = inner.config.batch_size.max(1);
            tasks.push(tokio::spawn(async move {
                read_loop(inner, idx, socket, batch).await;
            }));
        }
        if !inner.config.stun_servers.is_empty() {
            let inner = inner.clone();
            tasks.push(tokio::spawn(async move {
                gather_srflx_stream(inner, update_tx).await;
            }));
        }
        Ok(Self {
            inner,
            updates: StdMutex::new(Some(update_rx)),
            tasks,
        })
    }

    pub fn take_candidate_updates(&self) -> Option<mpsc::UnboundedReceiver<Candidate>> {
        self.updates.lock().unwrap().take()
    }

    // IDs index an append-only vector, including candidates temporarily
    // excluded by a certificate reload.
    pub fn candidate(&self, id: CandidateId) -> Option<Candidate> {
        self.inner.candidate(id)
    }

    pub fn candidates(&self) -> Vec<Candidate> {
        self.inner
            .candidates
            .read()
            .unwrap()
            .iter()
            .filter(|c| self.inner.config.allows_local(c))
            .cloned()
            .collect()
    }

    // Server-reflexive candidates are advertised separately after key readiness.
    pub fn host_candidates_sdp(&self) -> Vec<String> {
        self.candidates()
            .iter()
            .filter(|c| c.typ == CandidateType::Host)
            .map(Candidate::to_sdp)
            .collect()
    }

    pub fn candidate_id(&self, addr: SocketAddr) -> Option<CandidateId> {
        let id = *self.inner.by_addr.read().unwrap().get(&addr)?;
        self.candidate(id).map(|c| c.id)
    }

    pub(crate) fn allows_candidate(&self, addr: SocketAddr) -> bool {
        self.inner.config.allows_address(addr)
    }

    pub(crate) async fn open_pair(&self, pair: &ProbePair) -> Option<(Candidate, RouteHandle)> {
        let local = self.inner.pair_candidate(pair)?;
        let remote = pair.remote_observed.unwrap_or(pair.remote_addr);
        let route = self.register_route(local.socket, remote).await;
        Some((local, route))
    }

    pub fn pmtu_supported(&self) -> bool {
        self.inner.pmtu_supported
    }

    pub async fn open_route(&self, local: CandidateId, remote: SocketAddr) -> Result<RouteHandle> {
        anyhow::ensure!(self.allows_candidate(remote), "unusable remote candidate");
        let candidate = self
            .candidate(local)
            .ok_or_else(|| anyhow!("unknown local candidate {local}"))?;
        Ok(self.register_route(candidate.socket, remote).await)
    }

    async fn register_route(&self, socket: usize, remote: SocketAddr) -> RouteHandle {
        let key = (socket, remote);
        let mut routes = self.inner.routes.write().await;
        let route = routes.entry(key).or_insert_with(|| {
            let (tx, rx) = mpsc::channel(ROUTE_QUEUE);
            Arc::new(Route {
                endpoint: StdRwLock::new(key),
                tx,
                rx: Mutex::new(rx),
            })
        });
        RouteHandle {
            inner: route.clone(),
            mux: self.inner.clone(),
        }
    }

    pub async fn register_probe(
        &self,
        local_id: String,
        local_password: String,
        remote_id: String,
        remote_password: String,
    ) -> ProbeRegistration {
        let (tx, rx) = mpsc::channel(64);
        self.inner
            .probes
            .lock()
            .await
            .insert(local_id.clone(), local_password);
        ProbeRegistration {
            inner: self.inner.clone(),
            local_id,
            remote_id,
            remote_password,
            success_tx: tx,
            success_rx: rx,
        }
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl RouteHandle {
    pub fn remote(&self) -> SocketAddr {
        self.inner.endpoint.read().unwrap().1
    }

    pub fn socket_idx(&self) -> usize {
        self.inner.endpoint.read().unwrap().0
    }

    pub async fn send_batch(&self, packets: &[Bytes]) -> io::Result<usize> {
        let (index, remote) = *self.inner.endpoint.read().unwrap();
        let socket = &self.mux.sockets[index];
        let mut sent = 0;
        while sent < packets.len() {
            let n = send_mmsg(socket, remote, &packets[sent..]).await?;
            if n == 0 {
                return Ok(sent);
            }
            sent += n;
        }
        Ok(sent)
    }

    pub async fn recv_batch_with_source(&self) -> io::Result<Ingress> {
        self.inner
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "route closed"))
    }

    /// Update this route's destination after the peer's authenticated roaming packet.
    pub async fn roam(&self, socket_idx: usize, new_remote: SocketAddr) -> io::Result<()> {
        let mut routes = self.mux.routes.write().await;
        if !self.mux.allows_endpoint(socket_idx, new_remote) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unusable roaming endpoint",
            ));
        }
        let key = (socket_idx, new_remote);
        if routes
            .get(&key)
            .is_some_and(|route| !Arc::ptr_eq(route, &self.inner))
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another route already uses the roaming address",
            ));
        }
        let mut endpoint = self.inner.endpoint.write().unwrap();
        let old_key = *endpoint;
        if old_key == key {
            return Ok(());
        }
        if !routes
            .get(&old_key)
            .is_some_and(|route| Arc::ptr_eq(route, &self.inner))
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "route is no longer registered",
            ));
        }
        routes.remove(&old_key);
        *endpoint = key;
        routes.insert(key, self.inner.clone());
        Ok(())
    }

    pub async fn close(&self) {
        let mut routes = self.mux.routes.write().await;
        routes.retain(|_, route| !Arc::ptr_eq(route, &self.inner));
    }
}

impl ProbeRegistration {
    pub async fn probe(
        &mut self,
        mut pairs: Vec<ProbePair>,
        mut updates: mpsc::Receiver<Vec<ProbePair>>,
        deadline: Instant,
        timing: Timing,
    ) -> Result<Vec<ProbePair>> {
        let grace = timing.select_grace();
        let mut successes = HashMap::<usize, (ProbePair, Duration)>::new();
        let mut wait = grace / 10;
        let mut next_send = Instant::now();
        let mut select_at = deadline;
        let mut updates_open = true;
        loop {
            let now = Instant::now();
            if now >= select_at {
                break;
            }
            if now >= next_send {
                self.send_round(&pairs, true).await?;
                next_send = now + wait;
                wait = (wait * 2).min(grace);
            }
            tokio::select! {
                Some(success) = self.success_rx.recv() => {
                    let mut pair = pairs[success.index].clone();
                    pair.local_mapped = Some(success.mapped);
                    pair.remote_observed = Some(success.observed);
                    if self.inner.pair_candidate(&pair).is_none() {
                        continue;
                    }
                    if successes
                        .get(&success.index)
                        .is_none_or(|(_, rtt)| success.rtt < *rtt)
                    {
                        successes.insert(success.index, (pair, success.rtt));
                    }
                    if select_at == deadline {
                        select_at = Instant::now() + grace;
                        // Waiting until the hard deadline would make the actor discard the result.
                        if select_at >= deadline {
                            break;
                        }
                    }
                }
                new = updates.recv(), if updates_open => {
                    match new {
                        Some(new) => {
                            merge_pairs(&mut pairs, new);
                            next_send = Instant::now();
                        }
                        None => updates_open = false,
                    }
                }
                _ = time::sleep_until(next_send.min(select_at)) => {}
            }
        }
        self.clear_transactions().await;
        Ok(rank_pairs(
            successes
                .into_values()
                .filter(|(pair, _)| self.inner.pair_candidate(pair).is_some())
                .collect(),
            timing.handshake,
        ))
    }

    pub async fn open(
        &self,
        mut pairs: Vec<ProbePair>,
        mut updates: mpsc::Receiver<Vec<ProbePair>>,
        deadline: Instant,
        timing: Timing,
    ) -> Result<()> {
        let grace = timing.select_grace();
        let mut wait = grace / 10;
        let mut updates_open = true;
        while Instant::now() < deadline {
            self.send_round(&pairs, false).await?;
            tokio::select! {
                new = updates.recv(), if updates_open => {
                    match new {
                        Some(new) => merge_pairs(&mut pairs, new),
                        None => updates_open = false,
                    }
                }
                _ = time::sleep(wait) => {
                    wait = (wait * 2).min(grace);
                }
                _ = time::sleep_until(deadline) => break,
            }
        }
        Ok(())
    }

    async fn send_round(&self, pairs: &[ProbePair], collect: bool) -> Result<()> {
        for (index, pair) in pairs.iter().enumerate() {
            let Some(local) = self.inner.pair_candidate(pair) else {
                continue;
            };
            let socket = local.socket;
            let txid = stun::random_txid();
            let request = stun::probe_request(txid, &self.remote_id, &self.remote_password)?;
            if collect {
                self.inner.probe_txs.lock().await.insert(
                    txid,
                    ProbeTx {
                        id: self.local_id.clone(),
                        pair: index,
                        socket,
                        password: self.remote_password.clone(),
                        tx: self.success_tx.clone(),
                        sent_at: Instant::now(),
                    },
                );
            }
            if let Err(err) = self.inner.sockets[socket]
                .send_to(&request, pair.remote_addr)
                .await
            {
                debug!("STUN probe to {} failed: {err}", pair.remote_addr);
                if collect {
                    self.inner.probe_txs.lock().await.remove(&txid);
                }
            }
        }
        Ok(())
    }

    async fn clear_transactions(&self) {
        self.inner
            .probe_txs
            .lock()
            .await
            .retain(|_, tx| tx.id != self.local_id);
    }

    pub async fn close(&self) {
        self.clear_transactions().await;
        self.inner.probes.lock().await.remove(&self.local_id);
    }
}

fn rank_pairs(mut pairs: Vec<(ProbePair, Duration)>, handshake: Duration) -> Vec<ProbePair> {
    // Cluster from each group's fastest RTT to keep the ordering transitive.
    let floor = (handshake / 1000).clamp(Duration::from_millis(1), Duration::from_millis(5));
    pairs.sort_by_key(|(_, rtt)| *rtt);
    let mut remaining = pairs.as_mut_slice();
    while let Some((_, best)) = remaining.first() {
        let cutoff = *best + floor.max(*best / 10);
        let count = remaining.partition_point(|(_, rtt)| *rtt <= cutoff);
        let (group, tail) = remaining.split_at_mut(count);
        group
            .sort_by_key(|(pair, _)| (std::cmp::Reverse(pair.score), pair.remote_addr, pair.local));
        remaining = tail;
    }
    pairs.into_iter().map(|(pair, _)| pair).collect()
}

fn merge_pairs(pairs: &mut Vec<ProbePair>, new: Vec<ProbePair>) {
    for pair in new {
        if !pairs.iter().any(|existing| {
            existing.local_id == pair.local_id && existing.remote_addr == pair.remote_addr
        }) {
            pairs.push(pair);
        }
    }
}

fn insert_candidate(
    inner: &Arc<Inner>,
    address: SocketAddr,
    related: SocketAddr,
    socket: usize,
) -> Option<Candidate> {
    let mut by_addr = inner.by_addr.write().unwrap();
    if by_addr.contains_key(&address) {
        return None;
    }
    let id = inner.candidates.read().unwrap().len();
    let candidate = Candidate::new(
        id,
        address,
        CandidateType::ServerReflexive,
        Some(related),
        socket,
    );
    if !inner.config.allows_local(&candidate) {
        return None;
    }
    inner.candidates.write().unwrap().push(candidate.clone());
    by_addr.insert(address, id);
    Some(candidate)
}

async fn gather_srflx_stream(inner: Arc<Inner>, updates: mpsc::UnboundedSender<Candidate>) {
    let mut tasks = tokio::task::JoinSet::new();
    for server in &inner.config.stun_servers {
        let addrs = match lookup_host((server.host.as_str(), server.port)).await {
            Ok(addrs) => addrs.collect::<Vec<_>>(),
            Err(err) => {
                warn!("failed to resolve STUN server {}: {err}", server.host);
                continue;
            }
        };
        for (socket_idx, socket) in inner.sockets.iter().enumerate() {
            let socket = socket.clone();
            let addrs = addrs.clone();
            let inner = inner.clone();
            let updates = updates.clone();
            tasks.spawn(async move {
                let Ok(related) = socket.local_addr() else { return };
                let ipv6 = related.is_ipv6();
                let Some(server_addr) = addrs.into_iter().find(|addr| addr.is_ipv6() == ipv6)
                else {
                    return;
                };
                let txid = stun::random_txid();
                let Ok(request) = stun::binding_request(txid) else {
                    return;
                };
                let (reply, mut rx) = oneshot::channel();
                inner.stun_txs.lock().await.insert(txid, BindingTx {
                    socket: socket_idx, server: server_addr, reply,
                });
                // Concurrent peer transports can share one NAT address. Retry
                // within the handshake budget if the responder rate limits us.
                let timing = inner.config.timing;
                let query = async {
                    let mut delay = timing.select_grace() / 10;
                    loop {
                        if !iface::allowed_ip(related.ip(), &inner.config) {
                            return None;
                        }
                        socket.send_to(&request, server_addr).await.ok()?;
                        tokio::select! {
                            mapped = &mut rx => return mapped.ok(),
                            _ = time::sleep(delay) => delay = (delay * 2).min(timing.select_grace()),
                        }
                    }
                };
                let mapped = time::timeout(timing.handshake, query).await.ok().flatten();
                inner.stun_txs.lock().await.remove(&txid);
                let Some(mapped) = mapped else {
                    debug!("STUN query to {server_addr} failed");
                    return;
                };
                if let Some(candidate) = insert_candidate(&inner, mapped, related, socket_idx) {
                    debug!("STUN server {server_addr} mapped us to {mapped}");
                    let _ = updates.send(candidate);
                }
            });
        }
    }
    while tasks.join_next().await.is_some() {}
}

async fn read_loop(inner: Arc<Inner>, socket_idx: usize, socket: Arc<UdpSocket>, batch: usize) {
    let mut slots = (0..batch)
        .map(|_| RecvSlot::new(RECV_BUF))
        .collect::<Vec<_>>();
    loop {
        let n = match recv_mmsg(&socket, &mut slots).await {
            Ok(n) => n,
            Err(err) => {
                debug!("UDP receive error on socket {socket_idx}: {err}");
                continue;
            }
        };
        let mut data = HashMap::<SocketAddr, Vec<Bytes>>::new();
        for slot in slots.iter_mut().take(n) {
            let bytes = &slot.buf[..slot.len];
            if stun::is_stun(bytes) {
                handle_stun(&inner, socket_idx, slot.addr, bytes).await;
                continue;
            }
            data.entry(slot.addr)
                .or_default()
                .push(Bytes::copy_from_slice(bytes));
        }
        if data.is_empty() {
            continue;
        }
        let routes = inner.routes.read().await;
        for (source, packets) in data {
            // Each transport belongs to one peer and one FullConnect. A new
            // source or local socket must reach that peer for authentication,
            // but the dispatch key changes only after PathReceiver verifies it.
            if let Some(route) = routes
                .get(&(socket_idx, source))
                .or_else(|| routes.values().next())
            {
                let batch = packets
                    .into_iter()
                    .map(|packet| (packet, socket_idx, source))
                    .collect();
                if let Err(err) = route.tx.try_send(batch) {
                    trace!("dropping ingress batch: {err}");
                }
            }
        }
    }
}

async fn handle_stun(inner: &Arc<Inner>, socket_idx: usize, from: SocketAddr, bytes: &[u8]) {
    let socket = &inner.sockets[socket_idx];
    let Some((class, txid)) = stun::peek(bytes) else {
        return;
    };
    match class {
        stun_codec::MessageClass::Request => {
            let Ok((_, username)) = stun::parse_probe_request(bytes) else {
                debug!("malformed STUN probe request from {from}");
                return;
            };
            let password = inner.probes.lock().await.get(&username).cloned();
            let Some(password) = password else {
                debug!("STUN probe from {from} has no registration for {username}");
                return;
            };
            if stun::verify_probe_request(bytes, &password).is_err() {
                debug!("STUN probe from {from} failed integrity for {username}");
                return;
            }
            if inner.allows_endpoint(socket_idx, from)
                && let Ok(response) = stun::probe_response(txid, from, &password)
            {
                if let Err(err) = socket.send_to(&response, from).await {
                    debug!("failed to send STUN probe response to {from}: {err}");
                } else {
                    trace!("sent STUN probe response to {from} for {username}");
                }
            }
        }
        stun_codec::MessageClass::SuccessResponse => {
            let arrived = Instant::now();
            let mut probes = inner.probe_txs.lock().await;
            if let std::collections::hash_map::Entry::Occupied(entry) = probes.entry(txid) {
                let tx = entry.get();
                if tx.socket != socket_idx {
                    return;
                }
                let Ok((_, mapped)) = stun::parse_probe_response(bytes, &tx.password) else {
                    return;
                };
                let tx = entry.remove();
                drop(probes);
                let _ = tx
                    .tx
                    .send(ProbeSuccess {
                        index: tx.pair,
                        mapped,
                        observed: from,
                        rtt: arrived.duration_since(tx.sent_at),
                    })
                    .await;
                return;
            }
            drop(probes);
            let mut bindings = inner.stun_txs.lock().await;
            if let std::collections::hash_map::Entry::Occupied(entry) = bindings.entry(txid)
                && entry.get().socket == socket_idx
                && entry.get().server == from
                && let Some((_, mapped)) = stun::parse_binding_response(bytes)
                && mapped.is_ipv4() == from.is_ipv4()
            {
                let _ = entry.remove().reply.send(mapped);
            }
        }
        _ => {}
    }
}

fn set_pmtu(socket: &UdpSocket) -> bool {
    let fd = socket.as_raw_fd();
    let ipv6 = socket.local_addr().is_ok_and(|addr| addr.is_ipv6());
    let (level, option, value) = if ipv6 {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_DO,
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_DO,
        )
    };
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            option,
            &value as *const _ as *const _,
            std::mem::size_of::<libc::c_int>() as _,
        )
    };
    if result != 0 {
        warn!(
            "failed to enable MTU discovery on UDP socket: {}",
            std::io::Error::last_os_error()
        );
    }
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn significant_rtt_advantage_precedes_host_preference_and_address_ties() {
        let pair = |ip: &str, score, ms| {
            (
                ProbePair {
                    local: "192.0.2.10:1000".parse().unwrap(),
                    remote: ip.into(),
                    local_id: 0,
                    remote_addr: ip.parse().unwrap(),
                    local_mapped: None,
                    remote_observed: None,
                    score,
                },
                Duration::from_millis(ms),
            )
        };
        let ranked = rank_pairs(
            vec![
                pair("192.0.2.1:1000", 2, 180),
                pair("[2001:db8::1]:1000", 1, 35),
                pair("[2001:db8::3]:1000", 2, 36),
                pair("[2001:db8::2]:1000", 2, 37),
            ],
            Duration::from_secs(5),
        );
        let addresses = ranked.into_iter().map(|p| p.remote).collect::<Vec<_>>();
        assert_eq!(
            addresses,
            [
                "[2001:db8::2]:1000",
                "[2001:db8::3]:1000",
                "[2001:db8::1]:1000",
                "192.0.2.1:1000"
            ]
        );

        let host = "192.0.2.1:1000";
        let reflexive = "192.0.2.2:1000";
        for (window_ms, host_ms, expected) in [(500, 3, host), (10_000, 8, reflexive)] {
            let ranked = rank_pairs(
                vec![pair(host, 2, host_ms), pair(reflexive, 1, 2)],
                Duration::from_millis(window_ms),
            );
            assert_eq!(ranked[0].remote, expected);
        }
    }

    #[tokio::test]
    async fn only_an_explicit_roam_moves_the_return_path_to_the_observed_socket() {
        let transport = Transport::gather(crate::transport::loopback_config())
            .await
            .unwrap();
        let candidates = transport.candidates();
        let first = &candidates[0];
        let next = candidates.last().unwrap();
        let old = SocketAddr::new(first.address.ip(), 1);
        let route = transport.open_route(first.id, old).await.unwrap();
        let peer = UdpSocket::bind(SocketAddr::new(next.address.ip(), 0))
            .await
            .unwrap();
        peer.send_to(b"new", next.address).await.unwrap();
        let received = time::timeout(Duration::from_secs(1), route.recv_batch_with_source())
            .await
            .unwrap()
            .unwrap();
        let (_, index, source) = received[0];
        assert_eq!(index, next.socket);
        assert_eq!(route.remote(), old);
        route.roam(index, source).await.unwrap();
        route
            .send_batch(&[Bytes::from_static(b"ack")])
            .await
            .unwrap();
        let mut buffer = [0; 3];
        let (_, sender) = time::timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sender, next.address);
        assert_eq!(&buffer, b"ack");
    }
}
