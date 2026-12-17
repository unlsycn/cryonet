use std::{
    any::Any,
    cell::RefCell,
    collections::HashMap,
    path::PathBuf,
    time::{Duration, Instant},
};

use crate::{
    connection::{ConnManagerHandle, IdentityStore},
    fullmesh::FullMeshHandle,
    mesh::{
        MeshHandle,
        igp::IgpHandle,
        packet::{NodeId, Packet, Payload},
    },
};
use anyhow::{Result, anyhow};
use cryonet_uapi::{
    CryonetUapi, DaemonInfo, FullMeshStats, Stats,
    transport::{self, MAX_REQUEST, MAX_RESPONSE},
};
use futures::{StreamExt, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use tokio::{
    fs::{create_dir_all, remove_file},
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Interest},
    net::{UnixListener, UnixStream},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tracing::{debug, warn};
use uuid::Uuid;

pub(crate) async fn collect_stats(
    mesh: &MeshHandle,
    igp: &IgpHandle,
    fullmesh: FullMeshStats,
    uptime_ms: u64,
) -> Result<Stats> {
    Ok(Stats {
        uptime_ms,
        mesh: mesh.get_stats().await?,
        igp: igp.get_stats().await?,
        fullmesh,
    })
}

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLIENTS: usize = 128;

pub(crate) struct Uapi {
    mesh: MeshHandle,
    igp: IgpHandle,
    fm: FullMeshHandle,
    mgr: ConnManagerHandle,
    info: DaemonInfo,
    identities: IdentityStore,
    started_at: Instant,

    ping_timeout: Duration,
    pings: RefCell<HashMap<(NodeId, Uuid), oneshot::Sender<()>>>,
}

#[typetag::serde]
impl Payload for UapiPayload {}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum UapiPayload {
    Ping(Uuid),
    Pong(Uuid),
}

impl Uapi {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start(
        mesh: MeshHandle,
        igp: IgpHandle,
        fm: FullMeshHandle,
        mgr: ConnManagerHandle,
        info: DaemonInfo,
        started_at: Instant,
        path: PathBuf,
        timing: crate::config::Timing,
        identities: IdentityStore,
    ) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            create_dir_all(parent).await?;
        }
        let _ = remove_file(&path).await;
        let listener = UnixListener::bind(path)?;
        let packet_rx = mesh
            .add_dispatchee(Box::new(|packet| {
                packet
                    .payload
                    .as_payload()
                    .is_some_and(|payload| (payload as &dyn Any).is::<UapiPayload>())
            }))
            .await?;
        let uapi = Self {
            mesh,
            igp,
            fm,
            mgr,
            info,
            identities,
            started_at,
            ping_timeout: timing.hard_timeout() * 2,
            pings: RefCell::default(),
        };
        tokio::task::spawn_local(uapi.serve(listener, packet_rx));
        Ok(())
    }

    async fn serve(self, listener: UnixListener, mut packets: mpsc::Receiver<Packet>) {
        let mut clients = FuturesUnordered::new();
        loop {
            tokio::select! {
                accepted = listener.accept(), if clients.len() < MAX_CLIENTS => match accepted {
                    Ok((stream, _)) => clients.push(self.handle(stream)),
                    Err(err) => warn!("UAPI accept failed: {err}"),
                },
                result = clients.next(), if !clients.is_empty() => {
                    if let Some(Err(err)) = result {
                        debug!("UAPI client disconnected: {err:#}");
                    }
                }
                packet = packets.recv() => {
                    let Some(packet) = packet else { break };
                    if let Err(err) = self.handle_packet(packet).await {
                        debug!("UAPI control packet failed: {err:#}");
                    }
                }
            }
        }
    }

    async fn handle_packet(&self, packet: Packet) -> Result<()> {
        let src = packet.src;
        match packet.payload.into_payload::<UapiPayload>() {
            Some(UapiPayload::Ping(id)) => {
                self.mesh
                    .send_packet(src, Box::new(UapiPayload::Pong(id)))
                    .await?;
            }
            Some(UapiPayload::Pong(id)) => {
                if let Some(reply) = self.pings.borrow_mut().remove(&(src, id)) {
                    let _ = reply.send(());
                }
            }
            None => {}
        }
        Ok(())
    }

    async fn handle(&self, mut stream: UnixStream) -> Result<()> {
        let mut request = Vec::new();
        let mut reader = BufReader::new((&mut stream).take(MAX_REQUEST as u64 + 1));
        timeout(IO_TIMEOUT, reader.read_until(b'\n', &mut request)).await??;
        let result = match transport::decode(&request, MAX_REQUEST) {
            Ok(CryonetUapi::Ping(dst)) => self.ping(dst, &mut stream).await,
            Ok(cmd) => timeout(IO_TIMEOUT, self.dispatch(cmd)).await?,
            Err(err) => Err(anyhow!("invalid request: {err}")),
        };
        let response = result.and_then(|msg| Ok(transport::encode(&msg, MAX_RESPONSE)?));
        let line = match response {
            Ok(line) => line,
            Err(err) => transport::encode(&CryonetUapi::Error(format!("{err:#}")), MAX_RESPONSE)?,
        };
        timeout(IO_TIMEOUT, stream.write_all(&line)).await??;
        Ok(())
    }

    async fn ping(&self, dst: NodeId, stream: &mut UnixStream) -> Result<CryonetUapi> {
        let id = Uuid::new_v4();
        let (tx, mut rx) = oneshot::channel();
        self.pings.borrow_mut().insert((dst, id), tx);
        let wait = async {
            self.mesh
                .send_packet(dst, Box::new(UapiPayload::Ping(id)))
                .await?;
            tokio::select! {
                result = &mut rx => result?,
                _ = stream.read_u8() => {
                    // A half-close still permits the client to read the reply.
                    if stream.ready(Interest::WRITABLE).await?.is_write_closed() {
                        anyhow::bail!("ping client disconnected");
                    }
                    rx.await?;
                }
            }
            Ok(CryonetUapi::Pong)
        };
        let result = timeout(self.ping_timeout, wait).await;
        self.pings.borrow_mut().remove(&(dst, id));
        result.unwrap_or_else(|_| Err(anyhow!("ping timed out")))
    }

    async fn dispatch(&self, cmd: CryonetUapi) -> Result<CryonetUapi> {
        use CryonetUapi::*;
        let response = match cmd {
            GetLinks => GetLinksResponse(self.mesh.get_links().await?),
            GetRoutes => GetRoutesResponse(self.mesh.get_routes().await?),
            GetIgpRoutes => GetIgpRoutesResponse(self.igp.get_routes().await?),
            GetIgpStatus => GetIgpStatusResponse(self.igp.get_status().await?),
            GetFullMeshPeers => GetFullMeshPeersResponse(self.fm.snapshot().await?.status),
            GetServers => GetServersResponse(self.mgr.get_servers().await?),
            GetNodeNames => GetNodeNamesResponse(self.fm.node_names().await?),
            GetNodes { after } => {
                let page = self.fm.nodes(after).await?;
                GetNodesResponse(self.mesh.include_link_info(page).await?)
            }
            GetInfo => {
                let mut info = self.info.clone();
                info.uptime_ms = self.started_at.elapsed().as_millis() as u64;
                let identity = self.identities.snapshot();
                info.local_routes = identity
                    .cert
                    .routes()
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                info.cert_not_after_unix_secs = identity.cert.not_after();
                info.ca_earliest_not_after_unix_secs = identity.pool.earliest_not_after();
                GetInfoResponse(info)
            }
            GetStats => GetStatsResponse(
                collect_stats(
                    &self.mesh,
                    &self.igp,
                    self.fm.snapshot().await?.stats,
                    self.started_at.elapsed().as_millis() as u64,
                )
                .await?,
            ),
            other => Error(format!("unexpected request: {other:?}")),
        };
        Ok(response)
    }
}
