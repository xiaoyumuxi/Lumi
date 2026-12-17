use super::Request;
use rsteria2::{ReconnectableClient, UdpSession};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
};

pub(super) async fn serve(client: Arc<ReconnectableClient>, request: Request) -> io::Result<()> {
    let mut pipe = TcpStream::from_std(request.pipe)?;
    if let Some(target) = request.target {
        let mut stream = establish(&mut pipe, client.tcp_connect(&target)).await?;
        copy_bidirectional(&mut pipe, &mut stream).await?;
        Ok(())
    } else {
        let session = establish(&mut pipe, client.udp()).await?;
        udp(&mut pipe, session).await
    }
}

pub(super) async fn establish<T>(
    pipe: &mut TcpStream,
    handshake: impl Future<Output = rsteria2::Result<T>>,
) -> io::Result<T> {
    // The host waits for status before sending data. Watch for cancellation
    // even while queued behind another handshake in ReconnectableClient.
    let mut byte = [0];
    let session = tokio::select! {
        result = handshake => result.map_err(io::Error::other)?,
        Ok(0) | Err(_) = pipe.peek(&mut byte) => return Err(io::ErrorKind::ConnectionAborted.into()),
    };
    pipe.write_u8(0).await?;
    Ok(session)
}

async fn udp(pipe: &mut TcpStream, mut session: UdpSession) -> io::Result<()> {
    let (mut reader, mut writer) = pipe.split();
    loop {
        // read_exact is not cancellation safe: keep the partial frame alive
        // across any number of replies in the other direction.
        let frame = read_frame(&mut reader);
        tokio::pin!(frame);
        loop {
            tokio::select! {
                packet = &mut frame => {
                    let (addr, data) = packet?;
                    session.send(&data, &addr).map_err(io::Error::other)?;
                    break;
                }
                packet = session.recv() => {
                    let (data, addr) = packet.map_err(io::Error::other)?;
                    write_frame(&mut writer, &addr, &data).await?;
                }
            }
        }
    }
}

pub(super) async fn read_frame(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<(String, Vec<u8>)> {
    let addr_len = reader.read_u16().await?;
    let data_len = reader.read_u16().await?;
    if addr_len == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut addr = vec![0; usize::from(addr_len)];
    reader.read_exact(&mut addr).await?;
    let addr = String::from_utf8(addr).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut data = vec![0; usize::from(data_len)];
    reader.read_exact(&mut data).await?;
    Ok((addr, data))
}

pub(super) async fn write_frame(
    writer: &mut (impl AsyncWrite + Unpin),
    addr: &str,
    data: &[u8],
) -> io::Result<()> {
    let len = |n| u16::try_from(n).map_err(|_| io::ErrorKind::InvalidData);
    let mut frame = Vec::with_capacity(4 + addr.len() + data.len());
    frame.extend(len(addr.len())?.to_be_bytes());
    frame.extend(len(data.len())?.to_be_bytes());
    frame.extend_from_slice(addr.as_bytes());
    frame.extend_from_slice(data);
    writer.write_all(&frame).await
}
