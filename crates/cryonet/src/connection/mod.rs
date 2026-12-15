use std::{
    collections::{HashMap, HashSet},
    io,
    net::SocketAddr,
    sync::Arc,
};

use anyhow::{Context, Error, Result, bail};
use cryonet_uapi::ServerInfo;
use sactor::sactor;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpSocket, TcpStream, lookup_host},
    sync::{Mutex, watch},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, accept_async_with_config, client_async_tls_with_config,
    connect_async_with_config, tungstenite::client::IntoClientRequest,
};
use tracing::{error, info, warn};

use crate::{
    config::Timing,
    mesh::{LinkAuthentication, LinkIdentity, MeshHandle, next_link_instance_id, packet::NodeId},
    transport::set_tcp_socket_mark,
    utils::{Interval, delayed_interval, jitter, timeout},
};

mod auth;
mod identity;
mod link;
mod noise;

pub(crate) use noise::noise_builder;

pub(crate) use identity::{Identity, IdentityFiles, IdentityStore};

pub(crate) const MAX_CONTROL_PLAINTEXT: usize = 60 * 1024;

pub(crate) struct ConnManager {
    identities: IdentityStore,
    identity_updates: watch::Receiver<Arc<Identity>>,
    mesh: MeshHandle,
    servers: Vec<String>,
    fwmark: Option<u32>,
    connect_timer: Interval,
    timing: Timing,
    servers_map: Arc<Mutex<HashMap<String, NodeId>>>,
    connecting: Arc<Mutex<HashSet<String>>>,
    listener: Option<TcpListener>,
}

fn server_endpoint(server: &str) -> Result<(Option<&str>, &str)> {
    let (name, url) = match server.split_once('@') {
        Some((name, url)) if !name.contains("://") => {
            anyhow::ensure!(!name.is_empty(), "missing server name");
            (Some(name), url)
        }
        _ => (None, server),
    };
    anyhow::ensure!(
        url.starts_with("ws://") || url.starts_with("wss://"),
        "expected [name@]ws[s]:// server URL"
    );
    url.into_client_request()?;
    Ok((name, url))
}

#[sactor(pub(crate))]
impl ConnManager {
    pub(crate) async fn new(
        mesh: MeshHandle,
        identities: IdentityStore,
        servers: Vec<String>,
        listen: Option<SocketAddr>,
        fwmark: Option<u32>,
        timing: Timing,
    ) -> Result<ConnManagerHandle> {
        for server in &servers {
            server_endpoint(server)?;
        }
        let listener = if let Some(listen) = listen {
            let listener = TcpListener::bind(listen).await?;
            info!("Listening on {}", listener.local_addr()?);
            Some(listener)
        } else {
            None
        };
        let identity_updates = identities.subscribe();
        let (future, mgr) = ConnManager::run(move |_| ConnManager {
            identities,
            identity_updates,
            mesh,
            servers,
            fwmark,
            timing,
            connect_timer: delayed_interval(jitter(timing.ws_hello / 2, 0.1)),
            servers_map: Arc::new(Mutex::new(HashMap::new())),
            connecting: Arc::new(Mutex::new(HashSet::new())),
            listener,
        });
        tokio::task::spawn_local(future);
        Ok(mgr)
    }

    #[select]
    fn select(&mut self) -> Vec<Selection<'_>> {
        vec![
            selection!(self.connect_timer.tick().await, connect),
            selection!(self.identity_updates.changed().await.ok(), connect),
            selection!(accept_if_listening(&self.listener).await, accept, it => it),
        ]
    }

    #[no_reply]
    async fn connect(&mut self) -> Result<()> {
        if let Err(err) = self.mesh.reap_stale_links().await {
            warn!("Failed to reap stale mesh links: {err}");
        }
        for server in self.servers.iter().filter(|server| !server.is_empty()) {
            if !self.connecting.lock().await.insert(server.clone()) {
                continue;
            }
            let mesh = self.mesh.clone();
            let identities = self.identities.clone();
            let servers_map = self.servers_map.clone();
            let connecting = self.connecting.clone();
            let fwmark = self.fwmark;
            let timing = self.timing;
            let server = server.clone();
            tokio::task::spawn_local(async move {
                let result = timeout(timing.handshake, async {
                    let known = servers_map.lock().await.get(&server).copied();
                    let local_fingerprint = identities.snapshot().cert.fingerprint();
                    if let Some(node) = known
                        && mesh.has_current_link(node, local_fingerprint).await?
                    {
                        return Ok(());
                    }
                    let (expected_name, url) = server_endpoint(&server)?;
                    let ws = dial(url, fwmark).await?;
                    let instance_id = next_link_instance_id();
                    let (node, added) = register(
                        &mesh,
                        &identities,
                        ws,
                        instance_id,
                        true,
                        expected_name,
                        timing,
                    )
                    .await?;
                    servers_map.lock().await.insert(server.clone(), node);
                    if added {
                        info!("Connected to server {server} (node {node:016x})");
                    }
                    Ok::<_, Error>(())
                })
                .await;
                match result {
                    Ok(Err(err)) => warn!("Failed to connect to server {server}: {err:#}"),
                    Err(_) => warn!("Timed out connecting to server {server}"),
                    Ok(Ok(())) => {}
                }
                connecting.lock().await.remove(&server);
            });
        }
        Ok(())
    }

    #[no_reply]
    async fn accept(&mut self, accepted: io::Result<(TcpStream, SocketAddr)>) -> Result<()> {
        let (stream, addr) = accepted?;
        stream.set_nodelay(true)?;
        let mesh = self.mesh.clone();
        let identities = self.identities.clone();
        let instance_id = next_link_instance_id();
        let timing = self.timing;
        tokio::task::spawn_local(async move {
            let result = timeout(timing.handshake, async {
                let ws = accept_async_with_config(stream, Some(auth::websocket_config())).await?;
                register(&mesh, &identities, ws, instance_id, false, None, timing).await
            })
            .await;
            match result {
                Ok(Ok((node, true))) => {
                    info!("Accepted connection from node {node:016x} at {addr}")
                }
                Ok(Ok((_, false))) => {}
                Ok(Err(err)) => warn!("Failed to authenticate connection from {addr}: {err:#}"),
                Err(_) => warn!("Timed out authenticating connection from {addr}"),
            }
        });
        Ok(())
    }

    pub(crate) async fn get_servers(&self) -> Vec<ServerInfo> {
        let links = self.mesh.get_link_ids().await.unwrap_or_default();
        let map = self.servers_map.lock().await;
        let connecting = self.connecting.lock().await;
        self.servers
            .iter()
            .filter(|server| !server.is_empty())
            .map(|url| {
                let node = map.get(url).copied();
                ServerInfo {
                    url: url.clone(),
                    node,
                    connecting: connecting.contains(url),
                    connected: node.is_some_and(|node| links.contains(&node)),
                }
            })
            .collect()
    }

    #[handle_error]
    async fn handle_error(&mut self, err: &Error) {
        error!("Connection manager error: {err:#}");
    }
}

async fn accept_if_listening(
    listener: &Option<TcpListener>,
) -> io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

async fn register<T>(
    mesh: &MeshHandle,
    identities: &IdentityStore,
    mut ws: WebSocketStream<T>,
    instance_id: u64,
    is_initiator: bool,
    expected_name: Option<&str>,
    timing: Timing,
) -> Result<(NodeId, bool)>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let peer = auth::authenticate(&mut ws, identities, is_initiator, expected_name).await?;
    let node = peer.cert.node_id();
    let (sink, stream) = link::new_tungstenite_ws_link(ws, peer.transport, timing.handshake);
    let added = mesh
        .add_authenticated_link(
            instance_id,
            LinkAuthentication::Noise {
                peer: Box::new(LinkIdentity {
                    peer_cert: peer.cert,
                    peer_boot_id: peer.boot_id,
                    local_fingerprint: peer.local_fingerprint,
                }),
                identities: identities.clone(),
            },
            Box::new(sink),
            Box::new(stream),
            is_initiator,
        )
        .await??;
    Ok((node, added))
}

async fn dial(
    url: &str,
    fwmark: Option<u32>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>> {
    let config = Some(auth::websocket_config());
    let Some(mark) = fwmark else {
        return Ok(connect_async_with_config(url, config, true).await?.0);
    };
    let request = url.into_client_request()?;
    let host = request
        .uri()
        .host()
        .context("missing WebSocket server host")?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = match request.uri().scheme_str() {
        Some("ws") => request.uri().port_u16().unwrap_or(80),
        Some("wss") => request.uri().port_u16().unwrap_or(443),
        _ => bail!("expected ws:// or wss:// server URL"),
    };
    let mut last_error = None;
    for addr in lookup_host((host.as_str(), port)).await? {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        set_tcp_socket_mark(&socket, mark)?;
        match socket.connect(addr).await {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(client_async_tls_with_config(request, stream, config, None)
                    .await?
                    .0);
            }
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error
        .context("no WebSocket server addresses resolved")?
        .into())
}
