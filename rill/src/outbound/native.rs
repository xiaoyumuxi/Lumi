use super::{Outbound, Parameters};
use crate::{dispatch::Driver, socks::Target};
use std::{io, net, path::Path, sync::Arc, time::Duration};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

pub(super) fn factory(params: &mut Parameters) -> Result<Outbound, &'static str> {
    // Validate the entire argument list before executing any module code.
    let args =
        std::mem::replace(&mut params.args, pico_args::Arguments::from_vec(Vec::new())).finish();
    let [flag, dir] = args.as_slice() else {
        return Err("invalid arguments");
    };
    if flag != "--module-dir" || dir.is_empty() || dir.as_encoded_bytes().starts_with(b"--") {
        return Err("invalid arguments");
    }
    let module =
        rill_loader::load_direct(Path::new(dir)).map_err(|_| "cannot load direct module")?;
    Ok(Outbound::new(Native(Arc::new(module))))
}

struct Native(Arc<rill_loader::DirectModule>);

impl Driver for Native {
    type Connection = TcpStream;

    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        let addresses = lookup_host(target.address()).await?;
        first_connected(addresses.map(|addr| self.0.connect(addr))).await
    }

    async fn udp_flow(&self, flow: crate::dispatch::UdpFlow, deadline: Duration) -> io::Result<()> {
        super::direct::run(flow, deadline, |peer| {
            std::future::ready(self.0.udp(peer).and_then(UdpSocket::from_std))
        })
        .await
    }

    async fn associate(
        &self,
        control: TcpStream,
        hint: Target,
        deadline: Duration,
    ) -> io::Result<()> {
        let module = Arc::clone(&self.0);
        super::direct::associate(control, hint, deadline, move |peer| {
            std::future::ready(module.udp(peer).and_then(UdpSocket::from_std))
        })
        .await
    }
}

async fn first_connected(
    attempts: impl Iterator<Item = io::Result<net::TcpStream>>,
) -> io::Result<TcpStream> {
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    for attempt in attempts {
        match complete(attempt).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn complete(attempt: io::Result<net::TcpStream>) -> io::Result<TcpStream> {
    let stream = TcpStream::from_std(attempt?)?;
    stream.writable().await?;
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    stream.peer_addr()?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_before_loading_and_never_falls_back() {
        let missing = tempfile::tempdir().unwrap();
        let dir = missing.path().to_str().unwrap();
        let build = |args: &[&str]| {
            factory(&mut Parameters {
                name: "direct".into(),
                timeout: Duration::from_secs(1),
                args: pico_args::Arguments::from_vec(args.iter().map(Into::into).collect()),
            })
            .err()
        };
        for args in [
            &[][..],
            &["--module-dir"],
            &["--module-dir", ""],
            &["--module-dir", "--other"],
            &["--module-dir", dir, "extra"],
            &["--module-dir", dir, "--module-dir", dir],
        ] {
            assert_eq!(build(args), Some("invalid arguments"));
        }
        assert_eq!(
            build(&["--module-dir", dir]),
            Some("cannot load direct module")
        );
    }

    #[tokio::test]
    async fn retries_until_first_success() {
        let listener = net::TcpListener::bind((net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
        stream.set_nonblocking(true).unwrap();
        let mut attempts = [
            Err(io::ErrorKind::NetworkUnreachable.into()),
            Ok(stream),
            Err(io::ErrorKind::ConnectionRefused.into()),
        ]
        .into_iter();
        let connected =
            tokio::time::timeout(Duration::from_secs(2), first_connected(&mut attempts))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(connected.peer_addr().unwrap(), addr);
        assert_eq!(attempts.len(), 1);
    }

    #[tokio::test]
    async fn reports_last_error_or_no_addresses() {
        let mut attempts = [
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::ConnectionRefused,
        ]
        .into_iter()
        .map(|kind| Err(kind.into()));
        assert_eq!(
            first_connected(&mut attempts).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            first_connected(attempts).await.unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
    }
}
