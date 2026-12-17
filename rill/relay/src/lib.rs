//! A read buffer per active worker, not per idle stream direction.
#![forbid(unsafe_code)]
use std::{cell::RefCell, future::poll_fn, io, pin::Pin, task::Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, split};

const CHUNK: usize = 16 * 1024;
thread_local! {
    static SCRATCH: RefCell<[u8; CHUNK]> = const { RefCell::new([0; CHUNK]) };
}

enum Step {
    End,
    Flush,
    Sent,
    Tail(Vec<u8>),
}

/// No scratch borrow survives a poll. A blocked direction stops reading until
/// its owned suffix is drained; buffered writers flush before waiting for input.
pub async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
) -> io::Result<()> {
    let mut dirty = false;
    loop {
        let step = poll_fn(|cx| {
            SCRATCH.with(|slot| -> Poll<io::Result<Step>> {
                let mut scratch = slot
                    .try_borrow_mut()
                    .map_err(|_| io::Error::other("recursive relay poll"))?;
                let mut buf = ReadBuf::new(&mut scratch[..]);
                match Pin::new(&mut reader).poll_read(cx, &mut buf) {
                    Poll::Pending if dirty => return Poll::Ready(Ok(Step::Flush)),
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result?,
                }
                let data = buf.filled();
                if data.is_empty() {
                    return Poll::Ready(Ok(Step::End));
                }
                let written = match Pin::new(&mut writer).poll_write(cx, data) {
                    Poll::Pending => 0,
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(n) => n?,
                };
                Poll::Ready(Ok(if written == data.len() {
                    Step::Sent
                } else {
                    Step::Tail(data[written..].to_vec())
                }))
            })
        })
        .await?;
        match step {
            Step::End => {
                writer.flush().await?;
                return writer.shutdown().await;
            }
            Step::Flush => {
                writer.flush().await?;
                dirty = false;
            }
            Step::Sent => dirty = true,
            Step::Tail(bytes) => {
                writer.write_all(&bytes).await?;
                dirty = true;
            }
        }
        tokio::task::consume_budget().await;
    }
}

pub async fn relay<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    a: A,
    b: B,
) -> io::Result<()> {
    let (ar, aw) = split(a);
    let (br, bw) = split(b);
    tokio::try_join!(pump(ar, bw), pump(br, aw))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, duplex};

    #[tokio::test]
    async fn interleaved_slow_writers_keep_distinct_tails_and_half_close() {
        async fn exercise(byte: u8) {
            let (mut client, a) = duplex(CHUNK * 2);
            let (b, mut peer) = duplex(31);
            let task = tokio::spawn(relay(a, b));
            let data = vec![byte; CHUNK * 3 + 17];
            let client_side = async {
                client.write_all(&data).await.unwrap();
                client.shutdown().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, [byte, 7]);
            };
            let server_side = async {
                tokio::task::yield_now().await;
                let mut received = Vec::new();
                peer.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, data);
                peer.write_all(&[byte, 7]).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            tokio::join!(client_side, server_side);
            task.await.unwrap().unwrap();
        }
        tokio::join!(exercise(13), exercise(51));
    }
}
