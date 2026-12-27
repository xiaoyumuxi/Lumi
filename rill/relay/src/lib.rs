//! A read buffer per active worker, not per idle stream direction.
#![forbid(unsafe_code)]
use std::{
    cell::RefCell,
    future::poll_fn,
    io,
    pin::{Pin, pin},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, split},
    time::{Instant, sleep},
};

const HALF_CLOSE_IDLE: Duration = Duration::from_secs(60);

// Both pumps run in the same task. Keep their shared state Send without an
// extra task, lock, or timer per full-duplex connection.
#[derive(Default)]
struct Drain {
    started: AtomicBool,
    progress: AtomicBool,
}

impl Drain {
    fn advanced(&self) {
        if self.started.load(Relaxed) {
            self.progress.store(true, Relaxed);
        }
    }

    async fn run(&self, transfer: impl Future<Output = io::Result<()>>) -> io::Result<()> {
        let mut transfer = pin!(transfer);
        let mut deadline = None;
        poll_fn(|cx| {
            let result = transfer.as_mut().poll(cx);
            if result.is_ready() || !self.started.load(Relaxed) {
                return result;
            }
            let timer = deadline.get_or_insert_with(|| Box::pin(sleep(HALF_CLOSE_IDLE)));
            if self.progress.swap(false, Relaxed) {
                timer.as_mut().reset(Instant::now() + HALF_CLOSE_IDLE);
            }
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "no TCP relay progress for 60s after half-close",
                )));
            }
            Poll::Pending
        })
        .await
    }
}

const KIB: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Limits {
    initial: usize,
    max: usize,
}

const DEFAULT: Limits = Limits {
    initial: 16 * KIB,
    max: 16 * KIB,
};
static LIMITS: OnceLock<Limits> = OnceLock::new();

/// Configure this linked image at startup, before starting pumps. Both sizes
/// are in KiB (1..=256); equal sizes give a fixed window (default 16/16).
/// Repeating the same settings is harmless; conflicting settings are rejected.
pub fn configure(initial_kib: usize, max_kib: usize) -> io::Result<()> {
    configure_once(&LIMITS, initial_kib, max_kib)
}

fn current_limits() -> Limits {
    LIMITS.get().copied().unwrap_or(DEFAULT)
}

/// Return the initial and maximum windows in KiB without locking in defaults.
pub fn limits_kib() -> (usize, usize) {
    let limits = current_limits();
    (limits.initial / KIB, limits.max / KIB)
}

fn configure_once(slot: &OnceLock<Limits>, initial_kib: usize, max_kib: usize) -> io::Result<()> {
    if initial_kib == 0 || initial_kib > max_kib || max_kib > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "relay requires 1 <= initial_kib <= max_kib <= 256",
        ));
    }
    let limits = Limits {
        initial: initial_kib * KIB,
        max: max_kib * KIB,
    };
    if *slot.get_or_init(|| limits) != limits {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "relay already configured with different limits",
        ));
    }
    Ok(())
}

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

enum Step {
    End,
    Flush,
    Sent { full: bool },
    Tail(Vec<u8>),
}

/// No scratch borrow survives a poll. A blocked direction stops reading until
/// its owned suffix is drained; buffered writers flush before waiting for input.
pub async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: W,
) -> io::Result<()> {
    pump_with_limits(reader, writer, current_limits()).await
}

async fn pump_with_limits<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: W,
    limits: Limits,
) -> io::Result<()> {
    pump_inner(reader, writer, limits, &Drain::default()).await
}

async fn pump_inner<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    limits: Limits,
    drain: &Drain,
) -> io::Result<()> {
    let mut window = limits.initial;
    let mut previous_full = None;
    let mut dirty = false;
    loop {
        let step = poll_fn(|cx| {
            SCRATCH.with(|slot| -> Poll<io::Result<Step>> {
                let mut scratch = slot
                    .try_borrow_mut()
                    .map_err(|_| io::Error::other("recursive relay poll"))?;
                let available = scratch.len();
                if available < window {
                    scratch
                        .try_reserve_exact(window - available)
                        .map_err(io::Error::other)?;
                    scratch.resize(window, 0);
                }
                let mut buf = ReadBuf::new(&mut scratch[..window]);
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
                    Step::Sent {
                        full: data.len() == window,
                    }
                } else {
                    let suffix = &data[written..];
                    let mut tail = Vec::new();
                    tail.try_reserve_exact(suffix.len())
                        .map_err(io::Error::other)?;
                    tail.extend_from_slice(suffix);
                    Step::Tail(tail)
                }))
            })
        })
        .await?;
        match step {
            Step::End => {
                // Flush and shutdown may themselves block after the first EOF.
                drain.started.store(true, Relaxed);
                writer.flush().await?;
                return writer.shutdown().await;
            }
            Step::Flush => {
                writer.flush().await?;
                dirty = false;
            }
            Step::Sent { full } => {
                drain.advanced();
                // Require two matching, immediately written reads per adjustment.
                if previous_full == Some(full) {
                    window = if full {
                        (window * 2).min(limits.max)
                    } else {
                        limits.initial
                    };
                    previous_full = None;
                } else {
                    previous_full = Some(full);
                }
                dirty = true;
            }
            Step::Tail(bytes) => {
                window = limits.initial;
                previous_full = None;
                drain.advanced();
                let mut tail = bytes.as_slice();
                while !tail.is_empty() {
                    let written = writer.write(tail).await?;
                    if written == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    drain.advanced();
                    tail = &tail[written..];
                }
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
    relay_with_response(a, b, async |_| Ok(())).await
}

/// A framed peer may wait for the first upload before sending its response
/// header. Read it concurrently, under the same half-close policy as raw TCP.
pub async fn relay_with_response<A, B>(
    a: A,
    b: B,
    response: impl AsyncFnOnce(&mut ReadHalf<B>) -> io::Result<()>,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (ar, aw) = split(a);
    let (mut br, bw) = split(b);
    let limits = current_limits();
    let drain = Drain::default();
    drain
        .run(async {
            tokio::try_join!(pump_inner(ar, bw, limits, &drain), async {
                response(&mut br).await?;
                pump_inner(br, aw, limits, &drain).await
            })?;
            Ok(())
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};
    use tokio::io::{AsyncReadExt, duplex, sink};

    const CHUNK: usize = DEFAULT.initial;
    const ADAPTIVE: Limits = Limits {
        initial: KIB,
        max: 3 * KIB,
    };

    #[test]
    fn configuration_is_validated_and_idempotent() {
        let slot = OnceLock::new();
        for (initial, max) in [(0, 1), (2, 1), (1, 257), (usize::MAX, usize::MAX)] {
            assert_eq!(
                configure_once(&slot, initial, max).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        configure_once(&slot, 1, 256).unwrap();
        configure_once(&slot, 1, 256).unwrap();
        assert_eq!(
            configure_once(&slot, 1, 255).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let limits = slot.get().unwrap();
        assert_eq!((limits.initial, limits.max), (KIB, 256 * KIB));
        assert_eq!(limits_kib(), (16, 16));
    }

    // Each entry caps one successful read. Record the actual window, including EOF.
    struct Reads<'a> {
        chunks: &'a [usize],
        windows: Vec<usize>,
    }

    impl<'a> Reads<'a> {
        fn new(chunks: &'a [usize]) -> Self {
            Self {
                chunks,
                windows: Vec::new(),
            }
        }
    }

    impl AsyncRead for Reads<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let window = buf.remaining();
            self.windows.push(window);
            if let Some((&cap, rest)) = self.chunks.split_first() {
                self.chunks = rest;
                let n = cap.min(window);
                buf.initialize_unfilled_to(n).fill(self.windows.len() as u8);
                buf.advance(n);
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn actual_windows_grow_cap_shrink_and_reuse_scratch() {
        const FULL: usize = usize::MAX;
        let mut reads = Reads::new(&[FULL, FULL, FULL, FULL, FULL, FULL, 7, FULL, 7, 7]);
        pump_with_limits(&mut reads, sink(), ADAPTIVE)
            .await
            .unwrap();
        assert_eq!(
            reads.windows,
            [1, 1, 2, 2, 3, 3, 3, 3, 3, 3, 1].map(|n| n * KIB)
        );
        let workspace = SCRATCH.with(|s| s.borrow().as_ptr());
        let mut fixed = Reads::new(&[FULL; 4]);
        pump_with_limits(
            &mut fixed,
            sink(),
            Limits {
                initial: KIB,
                max: KIB,
            },
        )
        .await
        .unwrap();
        assert_eq!(fixed.windows, [KIB; 5]);
        SCRATCH.with(|s| {
            assert_eq!(s.borrow().len(), 3 * KIB);
            assert_eq!(s.borrow().as_ptr(), workspace);
        });
    }

    #[tokio::test]
    async fn blocked_tail_stops_reads_and_survives_another_pumps_cancellation() {
        for prefix in [0, 7] {
            let mut reads = Reads::new(&[usize::MAX; 4]);
            let (writer, mut peer) = duplex(2 * KIB + prefix);
            let mut cx = Context::from_waker(Waker::noop());
            let mut pump = Box::pin(pump_with_limits(&mut reads, writer, ADAPTIVE));
            assert!(pump.as_mut().poll(&mut cx).is_pending());
            // The first two windows and only the prefix of the third fit.
            let mut received = vec![0; 2 * KIB + prefix];
            assert_eq!(peer.read(&mut received).await.unwrap(), received.len());
            {
                let (writer, mut blocked) = duplex(1);
                let mut other = Reads::new(&[usize::MAX; 2]);
                let mut cancelled = Box::pin(pump_with_limits(&mut other, writer, ADAPTIVE));
                assert!(cancelled.as_mut().poll(&mut cx).is_pending());
                // Let one more byte through. No second read is allowed yet.
                assert_eq!(blocked.read_u8().await.unwrap(), 1);
                assert!(cancelled.as_mut().poll(&mut cx).is_pending());
                drop(cancelled);
                assert_eq!(other.windows, [KIB]);
            }
            let (result, drained) = tokio::join!(pump, peer.read_to_end(&mut received));
            result.unwrap();
            drained.unwrap();
            assert_eq!(reads.windows, [KIB, KIB, 2 * KIB, KIB, KIB]);
            assert_eq!(
                received,
                [vec![1; KIB], vec![2; KIB], vec![3; 2 * KIB], vec![4; KIB]].concat()
            );
        }
    }

    #[test]
    fn maximum_window_streams_on_a_small_stack() {
        std::thread::Builder::new()
            .stack_size(128 * KIB)
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                let mut source = tokio::io::repeat(42).take(32 * 1024 * 1024);
                let limits = Limits {
                    initial: KIB,
                    max: 256 * KIB,
                };
                runtime
                    .block_on(pump_with_limits(&mut source, sink(), limits))
                    .unwrap();
                assert_eq!(source.limit(), 0);
                SCRATCH.with(|s| assert_eq!(s.borrow().len(), limits.max));
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn only_stalled_half_closed_relays_expire() {
        let (mut client, a) = duplex(32);
        let (b, mut peer) = duplex(32);
        let task = tokio::spawn(relay(a, b));
        tokio::task::yield_now().await;
        tokio::time::advance(HALF_CLOSE_IDLE * 5).await;
        client.write_u8(42).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), 42);
        client.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);

        // The response can take far longer than the idle timeout in total.
        for byte in 0..4 {
            tokio::time::advance(HALF_CLOSE_IDLE * 3 / 4).await;
            peer.write_u8(byte).await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), byte);
        }
        tokio::time::advance(HALF_CLOSE_IDLE - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn remote_fin_bounds_a_stalled_upload_but_not_partial_writes() {
        let (mut client, a) = duplex(32);
        let (b, mut peer) = duplex(1);
        let task = tokio::spawn(relay(a, b));
        peer.shutdown().await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        client.write_all(b"abcdef").await.unwrap();
        tokio::task::yield_now().await;
        for byte in b"abc" {
            tokio::time::advance(HALF_CLOSE_IDLE * 3 / 4).await;
            assert_eq!(peer.read_u8().await.unwrap(), *byte);
            tokio::task::yield_now().await;
            assert!(!task.is_finished());
        }
        tokio::time::advance(HALF_CLOSE_IDLE + Duration::from_secs(1)).await;
        assert_eq!(
            task.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(client.write_u8(1).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn missing_response_header_cannot_pin_a_finished_upload() {
        let (mut client, a) = duplex(32);
        let (b, mut peer) = duplex(32);
        let task = tokio::spawn(relay_with_response(a, b, async |rx| {
            rx.read_u16().await?;
            Ok(())
        }));
        client.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let result = tokio::time::timeout(HALF_CLOSE_IDLE * 2, task)
            .await
            .unwrap();
        assert_eq!(result.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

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
