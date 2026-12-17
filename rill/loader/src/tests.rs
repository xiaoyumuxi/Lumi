use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn configuration_fails_closed() {
    fn assert_shared<T: Send + Sync>() {}
    assert_shared::<DirectModule>();
    assert!(configured_hex(None).is_err());
    for value in [
        "a".repeat(63),
        "0".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
    ] {
        assert!(configured_hex(Some(&value)).is_err());
    }
    assert!(configured_hex(Some(&"af03".repeat(16))).is_ok());
    if option_env!("RILL_MODULE_PUBLIC_KEY").is_none() || option_env!("RILL_BUILD_ID").is_none() {
        assert!(
            matches!(load_direct(Path::new("")), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }
}

#[test]
fn signed_manifest_must_match_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let key = pair.public_key().as_ref().try_into().unwrap();
    let build = "ab".repeat(32);
    let manifest = format!(
        "rill-module-v1\nid=outbound.direct\nabi=2\nbuild={build}\ntarget={TARGET}\nsha256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
    );
    let sign = |text: &str| {
        fs::write(dir.join("direct.manifest"), text).unwrap();
        fs::write(dir.join("direct.sig"), pair.sign(text.as_bytes()).as_ref()).unwrap();
    };
    let verify = || verified_image(dir, key, &build);
    assert!(verify().is_err());
    fs::write(dir.join(LIB_NAME), b"abc").unwrap();
    for wrong in [
        manifest.replace("outbound.direct", "direct"),
        manifest.replace("abi=2", "abi=1"),
        manifest.replace(&build, &"cd".repeat(32)),
        manifest.replace(TARGET, "other"),
        manifest.replace('\n', "\r\n"),
        manifest.trim_end().to_owned(),
        format!("{manifest}abi=2\n"),
    ] {
        sign(&wrong);
        assert!(verify().is_err());
    }
    sign(&manifest);
    assert!(verified_image(dir, &[1; 32], &build).is_err());
    let verified = verify().unwrap();
    fs::write(dir.join(LIB_NAME), b"xyz").unwrap();
    assert!(verify().is_err());
    let (guard, copy) = stage(&verified).unwrap();
    assert!(copy.is_absolute());
    assert_eq!(fs::read(&copy).unwrap(), b"abc");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            guard.path().metadata().unwrap().permissions().mode() & 0o077,
            0
        );
    }
    drop(guard);
    assert!(!copy.exists());
    fs::write(dir.join(LIB_NAME), b"abc").unwrap();
    for size in [0, 63, 64, 65] {
        fs::write(dir.join("direct.sig"), vec![0; size]).unwrap();
        assert!(verify().is_err());
    }
}

#[test]
fn rejects_non_regular_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_file(dir.path(), MAX_LIBRARY).is_err());
    let file = dir.path().join(LIB_NAME);
    fs::write(&file, b"abc").unwrap();
    assert!(read_file(&file, 2).is_err());
    #[cfg(unix)]
    {
        let link = dir.path().join("direct.sig");
        std::os::unix::fs::symlink(file, &link).unwrap();
        assert!(read_file(&link, 64).is_err());
    }
}

#[test]
fn scalar_abi_and_failures() {
    assert_eq!(
        address_parts("192.0.2.1:80".parse().unwrap()),
        (4, 0, 0xc0000201, 0)
    );
    assert_eq!(
        address_parts("[fe80:1:2:3:4:5:6:7%9]:443".parse().unwrap()),
        (6, 0xfe80000100020003, 0x0004000500060007, 9)
    );
    // SAFETY: neither failure value can be converted to an owned descriptor.
    assert!(unsafe { adopt(-1) }.is_err());
    #[cfg(unix)]
    assert!(unsafe { adopt(i64::MAX) }.is_err());
}

#[test]
fn adopted_udp_requires_a_peer_and_is_nonblocking() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = peer.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(udp_socket(client.try_clone().unwrap().into()).is_err());
    client.connect(addr).unwrap();
    let socket = udp_socket(client.into()).unwrap();
    assert_eq!(socket.peer_addr().unwrap(), addr);
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        socket.recv(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn adopted_stream_is_nonblocking() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect_timeout(
        &listener.local_addr().unwrap(),
        std::time::Duration::from_secs(2),
    )
    .unwrap();
    #[cfg(unix)]
    let raw = i64::from(std::os::fd::IntoRawFd::into_raw_fd(client));
    #[cfg(windows)]
    let raw = std::os::windows::io::IntoRawSocket::into_raw_socket(client) as i64;
    // SAFETY: the stream just transferred sole ownership to the raw handle.
    let stream = tcp_stream(unsafe { adopt(raw) }.unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: F_GETFL takes no third argument and the descriptor is live.
        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_NONBLOCK != 0);
    }
    #[cfg(windows)]
    {
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        assert_eq!(
            stream.peek(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
