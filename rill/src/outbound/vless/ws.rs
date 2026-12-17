use futures_util::{Sink, Stream};
use std::{
    env, io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{client::TlsStream, rustls::pki_types::ServerName};
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{
        Bytes, Error, Message,
        http::{Uri, uri::Authority},
    },
};

#[derive(Clone)]
pub(crate) struct WsEndpoint(Uri);

impl WsEndpoint {
    pub(super) fn parse(args: &mut pico_args::Arguments) -> Result<Option<Self>, &'static str> {
        let invalid = "invalid WSS options";
        let from_env = args.contains("--ws-path-env");
        let host: Option<String> = args.opt_value_from_str("--ws-host").map_err(|_| invalid)?;
        let path: Option<String> = args.opt_value_from_str("--ws-path").map_err(|_| invalid)?;
        let path = match (path, from_env) {
            (None, false) if host.is_none() => return Ok(None),
            (Some(path), false) => path,
            (None, true) => {
                env::var("RILL_WS_PATH").map_err(|_| "missing or invalid RILL_WS_PATH")?
            }
            _ => return Err("provide exactly one of --ws-path or --ws-path-env"),
        };
        let host = host.ok_or("WSS requires --ws-host")?;
        let authority: Authority = host.parse().map_err(|_| invalid)?;
        let name = authority.host();
        let valid_name = if name.starts_with('[') {
            name.strip_prefix('[')
                .and_then(|n| n.strip_suffix(']'))
                .is_some_and(|n| n.parse::<std::net::Ipv6Addr>().is_ok())
        } else {
            ServerName::try_from(name).is_ok()
        };
        if !valid_name
            || host.contains('@')
            || (host != name && !matches!(authority.port_u16(), Some(1..)))
        {
            return Err("invalid WSS host");
        }
        if !path.starts_with('/')
            || path.bytes().enumerate().any(|(i, b)| match b {
                b'%' => !path
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit)),
                _ => !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b),
            })
        {
            return Err("invalid WSS path");
        }
        let uri = Uri::builder()
            .scheme("wss")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|_| invalid)?;
        Ok(Some(Self(uri)))
    }

    pub(super) async fn upgrade<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        tls: TlsStream<S>,
    ) -> io::Result<Binary<TlsStream<S>>> {
        // Generate a fresh handshake key per dial. The URI supplies Host, not the TLS name.
        let (socket, _) = client_async(self.0, tls).await.map_err(ws_error)?;
        Ok(Binary::new(socket))
    }
}

fn ws_error(error: Error) -> io::Error {
    match error {
        Error::Io(e) => e,
        Error::AlreadyClosed | Error::ConnectionClosed => io::ErrorKind::BrokenPipe.into(),
        _ => io::ErrorKind::InvalidData.into(),
    }
}

pub(super) struct Binary<S> {
    socket: WebSocketStream<S>,
    remaining: Bytes,
    closed: bool,
    control: bool,
    pending_write: bool,
}

impl<S> Binary<S> {
    fn new(socket: WebSocketStream<S>) -> Self {
        Self {
            socket,
            remaining: Bytes::new(),
            closed: false,
            control: false,
            pending_write: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Binary<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while self.remaining.is_empty() {
            // Tungstenite queues Pong and Close replies while reading. Drive them even
            // when the upload side is idle, retaining the flush across Pending.
            if self.control {
                ready!(self.as_mut().poll_flush(cx))?;
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            let Some(msg) = ready!(Pin::new(&mut self.socket).poll_next(cx)) else {
                self.closed = true;
                return Poll::Ready(Ok(()));
            };
            match msg.map_err(ws_error)? {
                Message::Binary(data) => self.remaining = data,
                Message::Ping(_) => self.control = true,
                Message::Pong(_) => (),
                Message::Close(_) => {
                    self.closed = true;
                    self.control = true;
                }
                _ => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
            }
        }
        let n = dst.remaining().min(self.remaining.len());
        dst.put_slice(&self.remaining.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Binary<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.pending_write {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        let mut socket = Pin::new(&mut self.socket);
        ready!(socket.as_mut().poll_ready(cx)).map_err(ws_error)?;
        let n = data.len().min(16 * 1024);
        socket
            .as_mut()
            .start_send(Message::Binary(Bytes::copy_from_slice(&data[..n])))
            .map_err(ws_error)?;
        // Once accepted, never retry these bytes. Flush even tiny frames now,
        // and block the next write if this frame has not drained yet.
        self.pending_write = true;
        if let Poll::Ready(result) = self.as_mut().poll_flush(cx) {
            result?;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.socket).poll_flush(cx)).map_err(ws_error)?;
        self.pending_write = false;
        self.control = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed {
            return self.poll_flush(cx);
        }
        Pin::new(&mut self.socket).poll_close(cx).map_err(ws_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test]
    async fn stalled_peer_backpressures_without_replaying_bytes() {
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (a, b) = duplex(64);
            let mut stream =
                Binary::new(WebSocketStream::from_raw_socket(a, Role::Client, None).await);
            let mut peer = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
            let data = vec![23; 2048];
            stream.write_all(&data).await.unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(
                Pin::new(&mut stream)
                    .poll_write(&mut cx, &[42])
                    .is_pending()
            );
            let (write, frame) = tokio::join!(stream.flush(), peer.next());
            write.unwrap();
            assert_eq!(frame.unwrap().unwrap(), Message::binary(data));
            stream.write_all(&[42]).await.unwrap();
            // No explicit flush: a lone byte must reach the peer immediately.
            assert_eq!(
                peer.next().await.unwrap().unwrap(),
                Message::binary(vec![42])
            );
            peer.send(Message::text("invalid")).await.unwrap();
            assert_eq!(
                stream.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        })
        .await
        .unwrap();
    }
}
