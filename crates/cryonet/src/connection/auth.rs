use std::num::NonZeroU64;

use anyhow::{Context, Result, bail, ensure};
use cryonet_cert::Certificate;
use futures::{SinkExt, StreamExt};
use snow::{HandshakeState, TransportState};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

use super::IdentityStore;

pub(crate) const CONTROL_PROTO_VERSION: u8 = 2;
pub(super) const MAX_NOISE_MESSAGE: usize = u16::MAX as usize;

pub(super) struct AuthenticatedPeer {
    pub(super) cert: Certificate,
    pub(super) boot_id: NonZeroU64,
    pub(super) local_fingerprint: cryonet_cert::Fingerprint,
    pub(super) transport: TransportState,
}

pub(super) fn websocket_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_NOISE_MESSAGE))
        .max_frame_size(Some(MAX_NOISE_MESSAGE))
}

pub(super) async fn authenticate<T>(
    ws: &mut WebSocketStream<T>,
    identity: &IdentityStore,
    is_initiator: bool,
    expected_name: Option<&str>,
) -> Result<AuthenticatedPeer>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let local = identity.snapshot();
    local.cert.validate_time(cryonet_cert::unix_time()?)?;
    let network_len = u16::try_from(identity.network_id.len())?;
    let domain = format!("cryonet-ws-v{CONTROL_PROTO_VERSION}\0");
    let prologue = [
        domain.as_bytes(),
        &network_len.to_be_bytes(),
        identity.network_id.as_bytes(),
    ]
    .concat();
    let builder = super::noise_builder()?
        .local_private_key(local.key.as_bytes())?
        .prologue(&prologue)?;
    let mut noise = if is_initiator {
        builder.build_initiator()?
    } else {
        builder.build_responder()?
    };
    let payload = [
        local.cert.as_bytes(),
        &identity.process_boot_id.get().to_be_bytes(),
    ]
    .concat();
    let mut buffer = vec![0; MAX_NOISE_MESSAGE];

    let (cert, boot_id) = if is_initiator {
        send(ws, &mut noise, &[], &mut buffer).await?;
        let len = recv(ws, &mut noise, &mut buffer).await?;
        let peer = verify_peer(identity, &noise, &buffer[..len])?;
        if let Some(name) = expected_name {
            ensure!(
                peer.0.name() == name,
                "WebSocket peer certificate does not match {name}"
            );
        }
        send(ws, &mut noise, &payload, &mut buffer).await?;
        peer
    } else {
        ensure!(
            recv(ws, &mut noise, &mut buffer).await? == 0,
            "unexpected Noise msg1 payload"
        );
        send(ws, &mut noise, &payload, &mut buffer).await?;
        let len = recv(ws, &mut noise, &mut buffer).await?;
        verify_peer(identity, &noise, &buffer[..len])?
    };
    Ok(AuthenticatedPeer {
        cert,
        boot_id,
        local_fingerprint: local.cert.fingerprint(),
        transport: noise.into_transport_mode()?,
    })
}

fn verify_peer(
    identity: &IdentityStore,
    noise: &HandshakeState,
    payload: &[u8],
) -> Result<(Certificate, NonZeroU64)> {
    let (cert_bytes, boot_id) = payload
        .split_last_chunk::<8>()
        .context("missing peer boot ID")?;
    let boot_id = NonZeroU64::new(u64::from_be_bytes(*boot_id)).context("zero peer boot ID")?;
    let local = identity.snapshot();
    let cert = local.verify_peer_bytes(cert_bytes)?;
    ensure!(
        noise.get_remote_static() == Some(cert.public_key().as_slice()),
        "Noise peer key does not match its certificate"
    );
    ensure!(
        cert.node_id() != local.cert.node_id(),
        "refusing a connection to our own node ID"
    );
    Ok((cert, boot_id))
}

async fn send<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut HandshakeState,
    payload: &[u8],
    buffer: &mut [u8],
) -> Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let len = noise.write_message(payload, buffer)?;
    ws.send(Message::binary(buffer[..len].to_vec())).await?;
    Ok(())
}

async fn recv<T>(
    ws: &mut WebSocketStream<T>,
    noise: &mut HandshakeState,
    buffer: &mut [u8],
) -> Result<usize>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    match ws.next().await {
        Some(Ok(Message::Binary(bytes))) => Ok(noise.read_message(&bytes, buffer)?),
        Some(Err(err)) => Err(err.into()),
        Some(Ok(_)) => bail!("expected a binary Noise handshake message"),
        None => bail!("WebSocket ended during the Noise handshake"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn server_name_is_checked_before_sending_the_client_identity() {
        let [client, server] = crate::fullmesh::fixtures::max_route_identities();
        let name = server.snapshot().cert.name().to_owned();
        for expected in [name.as_str(), "wrong-host"] {
            let (dial, accept) = tokio::io::duplex(MAX_NOISE_MESSAGE);
            let (outgoing, incoming) = tokio::join!(
                async {
                    let mut socket =
                        WebSocketStream::from_raw_socket(dial, Role::Client, None).await;
                    authenticate(&mut socket, &client, true, Some(expected)).await
                },
                async {
                    let mut socket =
                        WebSocketStream::from_raw_socket(accept, Role::Server, None).await;
                    authenticate(&mut socket, &server, false, None).await
                }
            );
            assert_eq!(outgoing.is_ok(), expected == name);
            assert_eq!(incoming.is_ok(), expected == name);
        }
    }
}
