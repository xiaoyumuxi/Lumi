//! Shared Xray Gun (gRPC over HTTP/2) transport used by Trojan, VMess, and VLESS.
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{Request, StatusCode, Uri, header, uri::Authority};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_GUN_CHUNK: usize = 16 * 1024;
const MAX_GRPC_FRAME: usize = 1024 * 1024;
const GRPC_USER_AGENT: &str = "grpc-go/1.64.0";

#[derive(Clone, Debug)]
pub(crate) struct GrpcEndpoint {
    service: String,
    authority: Option<String>,
}

impl GrpcEndpoint {
    pub(crate) fn parse(args: &mut pico_args::Arguments) -> Result<Option<Self>, &'static str> {
        let invalid = "invalid gRPC options";
        let service: Option<String> = args
            .opt_value_from_str("--grpc-service")
            .map_err(|_| invalid)?;
        let authority: Option<String> = args
            .opt_value_from_str("--grpc-authority")
            .map_err(|_| invalid)?;
        let Some(raw_service) = service else {
            if authority.is_some() {
                return Err("gRPC authority requires --grpc-service");
            }
            return Ok(None);
        };
        let normalized = validate_service_name(&raw_service)?;
        if let Some(ref auth) = authority {
            validate_authority(auth)?;
        }
        Ok(Some(Self {
            service: normalized,
            authority,
        }))
    }

    pub(crate) async fn upgrade<S>(
        self,
        io: S,
        default_authority: &str,
        secure: bool,
    ) -> io::Result<GrpcStream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let authority = self.authority.as_deref().unwrap_or(default_authority);
        validate_authority(authority)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let scheme = if secure { "https" } else { "http" };
        let path = format!("/{}/Tun", self.service);
        let uri = Uri::builder()
            .scheme(scheme)
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(2 * 1024 * 1024)
            .enable_push(false);
        let (client, conn) = builder.handshake(io).await.map_err(io::Error::other)?;
        let conn_task = AbortOnDrop(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let mut client = client.ready().await.map_err(io::Error::other)?;
        let request = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .header(header::USER_AGENT, GRPC_USER_AGENT)
            .body(())
            .map_err(io::Error::other)?;
        let (response_fut, send) = client
            .send_request(request, false)
            .map_err(io::Error::other)?;
        Ok(GrpcStream {
            send,
            pending_send: Bytes::new(),
            recv_state: RecvState::Pending(response_fut),
            raw_rx: BytesMut::with_capacity(4096),
            decoded_rx: BytesMut::with_capacity(4096),
            _conn_task: conn_task,
        })
    }
}

pub(crate) fn validate_service_name(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.ends_with('/')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            b <= 0x20
                || b == 0x7f
                || matches!(b, b'?' | b'#' | b'\\')
                || (!b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/".contains(&b))
        })
    {
        return Err("invalid gRPC service name");
    }
    Ok(trimmed.to_owned())
}

fn validate_authority(raw: &str) -> Result<(), &'static str> {
    if raw.is_empty() || raw.contains('@') || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid gRPC authority");
    }
    raw.parse::<Authority>()
        .map_err(|_| "invalid gRPC authority")?;
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

enum RecvState {
    Pending(h2::client::ResponseFuture),
    Streaming(h2::RecvStream),
    Done,
}

pub(crate) struct GrpcStream {
    send: h2::SendStream<Bytes>,
    pending_send: Bytes,
    recv_state: RecvState,
    raw_rx: BytesMut,
    decoded_rx: BytesMut,
    _conn_task: AbortOnDrop,
}

impl GrpcStream {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_send.is_empty() {
            self.send.reserve_capacity(self.pending_send.len());
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(cap)) => {
                    let take = cap.min(self.pending_send.len());
                    let chunk = self.pending_send.split_to(take);
                    self.send
                        .send_data(chunk, false)
                        .map_err(io::Error::other)?;
                }
                Some(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "gRPC stream closed",
                    )));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn drain_frames(&mut self) -> io::Result<()> {
        while self.raw_rx.len() >= 5 {
            let compressed = self.raw_rx[0];
            if compressed != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "compressed gRPC frames are unsupported",
                ));
            }
            let msg_len = u32::from_be_bytes([
                self.raw_rx[1],
                self.raw_rx[2],
                self.raw_rx[3],
                self.raw_rx[4],
            ]) as usize;
            if msg_len > MAX_GRPC_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC frame too large",
                ));
            }
            if self.raw_rx.len() < 5 + msg_len {
                break;
            }
            self.raw_rx.advance(5);
            let proto = self.raw_rx.split_to(msg_len);
            decode_gun_payload(&proto, &mut self.decoded_rx)?;
        }
        Ok(())
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded_rx.is_empty() {
                let take = this.decoded_rx.len().min(buf.remaining());
                buf.put_slice(&this.decoded_rx.split_to(take));
                return Poll::Ready(Ok(()));
            }
            match &mut this.recv_state {
                RecvState::Pending(fut) => {
                    let response = ready!(Pin::new(fut).poll(cx)).map_err(io::Error::other)?;
                    if response.status() != StatusCode::OK {
                        this.recv_state = RecvState::Done;
                        return Poll::Ready(Err(io::Error::other(format!(
                            "gRPC HTTP status {}",
                            response.status()
                        ))));
                    }
                    this.recv_state = RecvState::Streaming(response.into_body());
                }
                RecvState::Streaming(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        if len > 0 {
                            let _ = body.flow_control().release_capacity(len);
                            this.raw_rx.extend_from_slice(&chunk);
                            this.drain_frames()?;
                        }
                    }
                    Some(Err(err)) => {
                        this.recv_state = RecvState::Done;
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                    None => {
                        this.recv_state = RecvState::Done;
                        if !this.raw_rx.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated gRPC frame",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                },
                RecvState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.flush_pending(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_GUN_CHUNK);
        let mut frame = encode_gun_frame(&buf[..n]);
        this.send.reserve_capacity(frame.len());
        match ready!(this.send.poll_capacity(cx)) {
            Some(Ok(cap)) => {
                let take = cap.min(frame.len());
                let chunk = frame.split_to(take);
                this.send
                    .send_data(chunk, false)
                    .map_err(io::Error::other)?;
                if !frame.is_empty() {
                    this.pending_send = frame;
                }
                Poll::Ready(Ok(n))
            }
            Some(Err(err)) => Poll::Ready(Err(io::Error::other(err))),
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "gRPC stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flush_pending(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.flush_pending(cx))?;
        let _ = this.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

fn encode_varint(mut value: usize, out: &mut BytesMut) {
    while value >= 0x80 {
        out.put_u8(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.put_u8(value as u8);
}

fn decode_varint(input: &[u8], pos: &mut usize) -> io::Result<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= input.len() || shift >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid protobuf varint",
            ));
        }
        let b = input[*pos];
        *pos += 1;
        value |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

fn encode_gun_frame(payload: &[u8]) -> Bytes {
    let mut varint = BytesMut::with_capacity(10);
    encode_varint(payload.len(), &mut varint);
    let proto_len = 1 + varint.len() + payload.len();
    let mut out = BytesMut::with_capacity(5 + proto_len);
    out.put_u8(0);
    out.put_u32(proto_len as u32);
    out.put_u8(0x0a);
    out.extend_from_slice(&varint);
    out.extend_from_slice(payload);
    out.freeze()
}

fn decode_gun_payload(proto: &[u8], out: &mut BytesMut) -> io::Result<()> {
    let mut pos = 0;
    while pos < proto.len() {
        let tag = decode_varint(proto, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match wire {
            0 => {
                let _ = decode_varint(proto, &mut pos)?;
            }
            1 => {
                if pos + 8 > proto.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed64",
                    ));
                }
                pos += 8;
            }
            2 => {
                let len = decode_varint(proto, &mut pos)? as usize;
                if pos.checked_add(len).is_none_or(|end| end > proto.len()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf bytes",
                    ));
                }
                if field == 1 {
                    out.extend_from_slice(&proto[pos..pos + len]);
                }
                pos += len;
            }
            5 => {
                if pos + 4 > proto.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated protobuf fixed32",
                    ));
                }
                pos += 4;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported protobuf wire type",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn gun_frame_round_trip_and_service_validation() {
        let payload = b"hello xray gun grpc transport";
        let frame = encode_gun_frame(payload);
        assert_eq!(frame[0], 0);
        let proto_len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        assert_eq!(frame.len(), 5 + proto_len);
        let mut decoded = BytesMut::new();
        decode_gun_payload(&frame[5..], &mut decoded).unwrap();
        assert_eq!(&decoded[..], payload);

        assert_eq!(validate_service_name("GunService").unwrap(), "GunService");
        assert_eq!(validate_service_name("/my/grpc").unwrap(), "my/grpc");
        assert!(validate_service_name("").is_err());
        assert!(validate_service_name("/").is_err());
        assert!(validate_service_name("../evil").is_err());
        assert!(validate_service_name("svc?x=1").is_err());
    }

    #[tokio::test]
    async fn grpc_stream_bidirectional_echo_over_h2() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            while let Some(accepted) = conn.accept().await {
                let (req, mut respond) = accepted.unwrap();
                tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(req.uri().path(), "/GunService/Tun");
                    assert_eq!(req.headers()["content-type"], "application/grpc");

                    let mut recv = req.into_body();
                    let first = recv.data().await.unwrap().unwrap();
                    let _ = recv.flow_control().release_capacity(first.len());

                    let resp = http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(first, true).unwrap();
                });
            }
        });

        let endpoint = GrpcEndpoint {
            service: "GunService".into(),
            authority: None,
        };
        let mut stream = endpoint
            .upgrade(client_io, "example.test", true)
            .await
            .unwrap();
        stream.write_all(b"trojan-grpc-payload").await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"trojan-grpc-payload");
        drop(stream);
        server.await.unwrap();
    }
}
