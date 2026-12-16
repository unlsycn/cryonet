use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::anyhow;
use async_trait::async_trait;
use futures::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use super::MAX_CONTROL_PLAINTEXT;
use crate::mesh::{LinkError, LinkRecv, LinkSend, packet::Packet};

const NOISE_TAG_LEN: usize = 16;

pub(super) struct WebSocketLinkSend<T> {
    send_timeout: Duration,
    sink: SplitSink<WebSocketStream<T>, Message>,
    noise: Arc<Mutex<TransportState>>,
}

pub(super) struct WebSocketLinkRecv<T> {
    stream: SplitStream<WebSocketStream<T>>,
    noise: Arc<Mutex<TransportState>>,
}

pub(super) fn new_tungstenite_ws_link<T>(
    ws: WebSocketStream<T>,
    noise: TransportState,
    send_timeout: Duration,
) -> (WebSocketLinkSend<T>, WebSocketLinkRecv<T>)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (sink, stream) = ws.split();
    let noise = Arc::new(Mutex::new(noise));
    (
        WebSocketLinkSend {
            sink,
            send_timeout,
            noise: noise.clone(),
        },
        WebSocketLinkRecv { stream, noise },
    )
}

#[async_trait]
impl<T> LinkSend for WebSocketLinkSend<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn send(&mut self, packet: Packet) -> Result<(), LinkError> {
        let data = rmp_serde::to_vec_named(&packet).map_err(|e| LinkError::Unknown(e.into()))?;
        if data.len() > MAX_CONTROL_PLAINTEXT {
            return Err(LinkError::Unknown(anyhow!("control packet exceeds 60 KiB")));
        }
        let mut ciphertext = vec![0; data.len() + NOISE_TAG_LEN];
        let len = self
            .noise
            .lock()
            .expect("Noise state poisoned")
            .write_message(&data, &mut ciphertext)
            .map_err(|e| LinkError::Failed(e.into()))?;
        ciphertext.truncate(len);
        tokio::time::timeout(
            self.send_timeout,
            self.sink.send(Message::binary(ciphertext)),
        )
        .await
        .map_err(|e| LinkError::Failed(e.into()))?
        .map_err(|e| LinkError::Failed(e.into()))?;
        Ok(())
    }
}

#[async_trait]
impl<T> LinkRecv for WebSocketLinkRecv<T>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    async fn recv(&mut self) -> Result<Packet, LinkError> {
        let ciphertext = loop {
            match self.stream.next().await {
                Some(Ok(Message::Binary(data))) => break data,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                None | Some(Ok(Message::Close(_))) => return Err(LinkError::Closed),
                Some(Err(e)) => return Err(LinkError::Unknown(e.into())),
                Some(Ok(_)) => {
                    return Err(LinkError::Unknown(anyhow!(
                        "expected binary Noise ciphertext"
                    )));
                }
            }
        };
        if !(NOISE_TAG_LEN..=MAX_CONTROL_PLAINTEXT + NOISE_TAG_LEN).contains(&ciphertext.len()) {
            return Err(LinkError::Unknown(anyhow!("invalid control frame length")));
        }
        let mut plaintext = vec![0; ciphertext.len() - NOISE_TAG_LEN];
        let len = self
            .noise
            .lock()
            .expect("Noise state poisoned")
            .read_message(&ciphertext, &mut plaintext)
            .map_err(|e| LinkError::Unknown(e.into()))?;
        rmp_serde::from_slice(&plaintext[..len]).map_err(|e| LinkError::Unknown(e.into()))
    }
}
