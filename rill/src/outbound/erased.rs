use crate::{
    dispatch::{Driver, UdpFlow},
    socks::Target,
};
use std::{any::Any, io, pin::Pin, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream},
    net::TcpStream,
};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + Any {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Any> Stream for T {}

type Operation<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

// Erase only the connection-level operations. Recover the concrete stream
// before entering the driver's own relay loop (including custom framing).
trait Erased: Send + Sync {
    fn open<'a>(&'a self, target: &'a Target) -> Operation<'a, Box<dyn Stream>>;
    fn relay(&self, local: TcpStream, remote: Box<dyn Stream>) -> Operation<'_, ()>;
    fn relay_counted(
        &self,
        local: crate::tracker::CountedStream<TcpStream>,
        remote: Box<dyn Stream>,
    ) -> Operation<'_, ()>;
    fn relay_duplex(&self, local: DuplexStream, remote: Box<dyn Stream>) -> Operation<'_, ()>;
    fn relay_boxed(&self, local: Box<dyn Stream>, remote: Box<dyn Stream>) -> Operation<'_, ()>;
    fn udp_flow(&self, flow: UdpFlow, deadline: Duration) -> Operation<'_, ()>;
    fn associate(&self, control: TcpStream, hint: Target, deadline: Duration) -> Operation<'_, ()>;
}

impl<D: Driver + Send> Erased for D
where
    D::Connection: 'static,
{
    fn open<'a>(&'a self, target: &'a Target) -> Operation<'a, Box<dyn Stream>> {
        Box::pin(async move { Ok(Box::new(Driver::open(self, target).await?) as Box<dyn Stream>) })
    }
    fn relay(&self, local: TcpStream, remote: Box<dyn Stream>) -> Operation<'_, ()> {
        Box::pin(async move {
            let remote: Box<dyn Any> = remote;
            let remote = remote
                .downcast::<D::Connection>()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            Driver::relay(self, local, *remote).await
        })
    }
    fn relay_counted(
        &self,
        local: crate::tracker::CountedStream<TcpStream>,
        remote: Box<dyn Stream>,
    ) -> Operation<'_, ()> {
        Box::pin(async move {
            let remote: Box<dyn Any> = remote;
            let remote = remote
                .downcast::<D::Connection>()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            Driver::relay_stream(self, local, *remote).await
        })
    }
    fn relay_duplex(&self, local: DuplexStream, remote: Box<dyn Stream>) -> Operation<'_, ()> {
        Box::pin(async move {
            let remote: Box<dyn Any> = remote;
            let remote = remote
                .downcast::<D::Connection>()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            Driver::relay_stream(self, local, *remote).await
        })
    }
    fn relay_boxed(&self, local: Box<dyn Stream>, remote: Box<dyn Stream>) -> Operation<'_, ()> {
        Box::pin(async move {
            let remote: Box<dyn Any> = remote;
            let remote = remote
                .downcast::<D::Connection>()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            Driver::relay_stream(self, local, *remote).await
        })
    }
    fn udp_flow(&self, flow: UdpFlow, deadline: Duration) -> Operation<'_, ()> {
        Box::pin(Driver::udp_flow(self, flow, deadline))
    }
    fn associate(&self, control: TcpStream, hint: Target, deadline: Duration) -> Operation<'_, ()> {
        Box::pin(Driver::associate(self, control, hint, deadline))
    }
}

/// A runtime-selected driver. Relay each stream with the driver that opened it.
pub struct Outbound(Box<dyn Erased>);

impl Outbound {
    pub fn new<D: Driver + Send + 'static>(driver: D) -> Self
    where
        D::Connection: 'static,
    {
        Self(Box::new(driver))
    }

    pub fn relay_counted(
        &self,
        local: crate::tracker::CountedStream<TcpStream>,
        remote: Box<dyn Stream>,
    ) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.0.relay_counted(local, remote)
    }

    /// Run the driver's own framing relay over a duplex stream. Used by delay
    /// probes so protocols with response headers are stripped before TLS.
    pub fn relay_duplex(
        &self,
        local: DuplexStream,
        remote: Box<dyn Stream>,
    ) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.0.relay_duplex(local, remote)
    }

    /// Run the driver's own framing relay over any boxed local stream.
    /// Used by the shared TUN engine so netstack streams never need a loopback
    /// TCP socket pair.
    pub fn relay_boxed(
        &self,
        local: Box<dyn Stream>,
        remote: Box<dyn Stream>,
    ) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.0.relay_boxed(local, remote)
    }
}

impl Driver for Outbound {
    type Connection = Box<dyn Stream>;
    async fn open(&self, target: &Target) -> io::Result<Self::Connection> {
        self.0.open(target).await
    }
    async fn open_forward<'a>(
        &'a self,
        target: &Target,
        local: DuplexStream,
    ) -> io::Result<crate::dispatch::Forward<'a>> {
        let remote = Driver::open(self, target).await?;
        Ok(Box::pin(self.relay_duplex(local, remote)))
    }
    async fn relay(&self, local: TcpStream, remote: Self::Connection) -> io::Result<()> {
        self.0.relay(local, remote).await
    }
    async fn udp_flow(&self, flow: UdpFlow, deadline: Duration) -> io::Result<()> {
        self.0.udp_flow(flow, deadline).await
    }
    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        self.0.associate(control, hint, deadline).await
    }
}
