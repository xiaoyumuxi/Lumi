use super::*;
use ring::signature::{Ed25519KeyPair, KeyPair};

#[test]
fn configuration_fails_closed() {
    fn assert_shared<T: Send + Sync>() {}
    assert_shared::<DirectModule>();
    assert_shared::<VlessModule>();
    assert_shared::<Hy2Module>();
    assert_shared::<StreamProtocolModule>();
    assert_shared::<StreamProtocolConfig>();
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
}

#[test]
fn module_names_are_strict_generic_identifiers() {
    for valid in [
        "direct",
        "vless",
        "hy2",
        "ss",
        "a",
        "0test",
        "a-b_c",
        "ss2024",
        &"a".repeat(32),
    ] {
        assert!(valid_module_name(valid), "{valid}");
    }
    for invalid in [
        "",
        "A",
        "SS",
        "-ss",
        "_ss",
        "s.s",
        "s/s",
        "s\\s",
        "s s",
        "s\ns",
        "..",
        "../ss",
        "ss\u{00e9}",
        &"a".repeat(33),
    ] {
        assert!(!valid_module_name(invalid), "{invalid}");
    }
    assert!(!valid_module_name(&"a".repeat(33)));
}

#[test]
fn freeze_serializes_with_loading_and_rejects_every_entry() {
    use std::sync::mpsc;
    use std::time::Duration;

    if option_env!("RILL_MODULE_PUBLIC_KEY").is_none() || option_env!("RILL_BUILD_ID").is_none() {
        assert!(
            matches!(load_direct(Path::new("")), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
        assert!(
            matches!(load_stream_protocol("ss", Path::new("")), Err(e) if e.kind() == io::ErrorKind::PermissionDenied)
        );
    }
    let timeout = Duration::from_secs(5);
    let (entered, ready) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    let loader = std::thread::spawn(move || {
        during_startup(|_| {
            entered.send(()).unwrap();
            resume.recv_timeout(timeout).unwrap();
            finished.send(()).unwrap();
            Ok(())
        })
        .unwrap();
    });
    ready.recv_timeout(timeout).unwrap();
    assert!(matches!(
        STARTUP.try_lock(),
        Err(std::sync::TryLockError::WouldBlock)
    ));
    let (started, starting) = mpsc::channel();
    let freezer = std::thread::spawn(move || {
        started.send(()).unwrap();
        freeze();
        done.try_recv().expect("freeze returned during a load");
    });
    starting.recv_timeout(timeout).unwrap();
    release.send(()).unwrap();
    loader.join().unwrap();
    freezer.join().unwrap();
    freeze();
    let dir = Path::new("");
    for err in [
        load_direct(dir).err(),
        load_vless(dir).err(),
        load_hy2(dir).err(),
        load_stream_protocol("ss", dir).err(),
        load_stream_protocol("future_module-1", dir).err(),
    ] {
        let err = err.unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(err.to_string(), "module loading frozen");
    }
    // Invalid names fail before touching the loader state or filesystem.
    for invalid in ["", "../ss", "SS", "a.b", &"a".repeat(33)] {
        let err = match load_stream_protocol(invalid, dir) {
            Err(err) => err,
            Ok(_) => panic!("invalid module name accepted"),
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn vless_checks_output_lengths_and_response() {
    #[allow(clippy::too_many_arguments)]
    unsafe fn header(
        uuid: *const u8,
        command: u8,
        port: u16,
        kind: u8,
        address: *const u8,
        len: usize,
        out: *mut u8,
        capacity: usize,
    ) -> usize {
        assert_eq!((port, kind, len, capacity), (443, 1, 4, 300));
        // SAFETY: the test supplies a UUID, four address bytes and a 300-byte output.
        unsafe {
            *out = *uuid.add(15);
            *out.add(1) = *address.add(3);
        }
        match command {
            0 => 0,
            1 => 2,
            2 => capacity,
            _ => capacity + 1,
        }
    }
    let module = VlessModule {
        header,
        response: |version, len| if version == 0 { len.into() } else { -1 },
    };
    let encode = |cmd| module.header(&[42; 16], cmd, 443, 1, &[192, 0, 2, 5]);
    assert!(encode(0).is_err());
    assert_eq!(encode(1).unwrap(), [42, 5]);
    assert_eq!(encode(2).unwrap().len(), 300);
    assert!(encode(3).is_err());
    assert_eq!(module.response([0, 0]).unwrap(), 0);
    assert_eq!(module.response([0, 255]).unwrap(), 255);
    assert!(module.response([1, 0]).is_err());
}

static STREAM_API: StreamProtocolApi = StreamProtocolApi {
    abi: ABI,
    create_config: |_, _| 0,
    destroy_config: |_| {},
    create_session: |_, _, _, _, _| 0,
    destroy_session: |_| {},
    seal: |_, _, _, _, _| -1,
    open: |_, _, _, _, _, _| -1,
    seal_udp: None,
    open_udp: None,
};

static STREAM_WRONG_ABI: StreamProtocolApi = StreamProtocolApi {
    abi: 2,
    create_config: |_, _| 0,
    destroy_config: |_| {},
    create_session: |_, _, _, _, _| 0,
    destroy_session: |_| {},
    seal: |_, _, _, _, _| -1,
    open: |_, _, _, _, _, _| -1,
    seal_udp: None,
    open_udp: None,
};

const ID: &[u8] = b"outbound.ss";

fn stream_descriptor(api: *const StreamProtocolApi) -> ModuleDescriptor {
    ModuleDescriptor {
        abi: ABI,
        kind: KIND_STREAM_PROTOCOL,
        id_ptr: ID.as_ptr(),
        id_len: ID.len(),
        api: api as *const core::ffi::c_void,
    }
}

#[test]
fn stream_protocol_descriptor_validation() {
    let valid = stream_descriptor(&STREAM_API);
    assert!(StreamProtocolModule::from_descriptor("ss", &valid).is_ok());
    // Name, ABI, ID, kind, null API and API table ABI are each checked.
    assert!(StreamProtocolModule::from_descriptor("SS", &valid).is_err());
    assert!(StreamProtocolModule::from_descriptor("direct", &valid).is_err());
    let mut wrong = stream_descriptor(&STREAM_API);
    wrong.abi = 2;
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let mut wrong = stream_descriptor(&STREAM_API);
    wrong.kind = KIND_SESSION;
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let mut wrong = stream_descriptor(&STREAM_API);
    wrong.api = std::ptr::null();
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let mut wrong = stream_descriptor(&STREAM_API);
    wrong.id_ptr = std::ptr::null();
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let mut wrong = stream_descriptor(&STREAM_API);
    wrong.id_len = 0;
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let wrong = stream_descriptor(&STREAM_WRONG_ABI);
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
    let wrong = ModuleDescriptor {
        id_ptr: b"outbound.other".as_ptr(),
        id_len: b"outbound.other".len(),
        ..stream_descriptor(&STREAM_API)
    };
    assert!(StreamProtocolModule::from_descriptor("ss", &wrong).is_err());
}

#[test]
fn signed_manifest_must_match_exactly() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pair = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let key = pair.public_key().as_ref().try_into().unwrap();
    let build = "ab".repeat(32);
    for name in ["direct", "vless", "hy2", "ss", "future_protol"] {
        let manifest = format!(
            "rill-module-v1\nid=outbound.{name}\nabi=3\nbuild={build}\ntarget={TARGET}\nsha256=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"
        );
        let sign = |text: &str| {
            fs::write(dir.join(format!("{name}.manifest")), text).unwrap();
            fs::write(
                dir.join(format!("{name}.sig")),
                pair.sign(text.as_bytes()).as_ref(),
            )
            .unwrap();
        };
        let verify = || verified_image(name, dir, key, &build);
        assert!(verify().is_err());
        let library = library_name(name);
        fs::write(dir.join(&library), b"abc").unwrap();
        for wrong in [
            manifest.replace(&format!("outbound.{name}"), name),
            manifest.replace(name, if name == "direct" { "hy2" } else { "direct" }),
            manifest.replace("abi=3", "abi=2"),
            manifest.replace(&build, &"cd".repeat(32)),
            manifest.replace(TARGET, "other"),
            manifest.replace('\n', "\r\n"),
            manifest.trim_end().to_owned(),
            format!("{manifest}abi=3\n"),
        ] {
            sign(&wrong);
            assert!(verify().is_err());
        }
        sign(&manifest);
        assert!(verified_image(name, dir, &[1; 32], &build).is_err());
        let verified = verify().unwrap();
        fs::write(dir.join(&library), b"xyz").unwrap();
        assert!(verify().is_err());
        let (guard, copy) = stage(name, &verified).unwrap();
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
        fs::write(dir.join(&library), b"abc").unwrap();
        for size in [0, 63, 64, 65] {
            fs::write(dir.join(format!("{name}.sig")), vec![0; size]).unwrap();
            assert!(verify().is_err());
        }
    }
    assert!(verified_image("../direct", dir, key, &build).is_err());
}

#[test]
fn rejects_non_regular_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_file(dir.path(), MAX_LIBRARY).is_err());
    let file = dir.path().join(library_name("direct"));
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
