fn demand_connection(scale: Option<u8>, budget: std::sync::Arc<BufferBudget>) -> TestSocket {
    let mut s = socket();
    s.socket = Socket::new_demand(96 * 1024, 32 * 1024, budget);
    s.socket.connect(&mut s.cx, REMOTE_END, LOCAL_END).unwrap();
    s.set_ack_delay(None);
    recv(&mut s, Instant::ZERO, |result| {
        let syn = result.unwrap();
        assert_eq!(syn.control, TcpControl::Syn);
        assert_eq!(syn.window_scale, Some(1));
        assert_eq!(syn.window_len, 16384);
    });
    send!(
        s,
        TcpRepr {
            control: TcpControl::Syn,
            seq_number: REMOTE_SEQ,
            ack_number: Some(LOCAL_SEQ + 1),
            window_scale: scale,
            ..SEND_TEMPL
        }
    );
    recv(&mut s, Instant::ZERO, |result| {
        let ack = result.unwrap();
        assert_eq!(ack.ack_number, Some(REMOTE_SEQ + 1));
        assert_eq!(ack.window_len, if scale.is_some() { 8192 } else { 16384 });
    });
    s
}

#[test]
fn demand_reassembly_wrap_and_window() {
    for scale in [None, Some(2)] {
        let budget = std::sync::Arc::new(BufferBudget::new(80 * 1024));
        let mut s = demand_connection(scale, budget.clone());
        let data: Vec<u8> = (0..18000).map(|i| (i ^ (i >> 8)) as u8).collect();
        let packet = |start: usize, end: usize| TcpRepr {
            seq_number: REMOTE_SEQ + 1 + start,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &data[start..end],
            ..SEND_TEMPL
        };
        send!(s, packet(0, 12000));
        let mut out = vec![0; data.len()];
        let n = s.recv_slice(&mut out[..5000]).unwrap();
        s.note_read(n);
        assert_eq!(s.recv_capacity(), 16384);
        // Unallocated region wraps, with a hole between queued and SACKed data.
        let ack = send(&mut s, Instant::ZERO, &packet(14000, 18000)).unwrap();
        let shift = s.remote_win_shift;
        let edge = ack.ack_number.unwrap() + ((ack.window_len as usize) << shift);
        assert_eq!(edge, REMOTE_SEQ + 1 + 5000 + 16384);
        let n = s.recv_slice(&mut out[5000..7000]).unwrap();
        s.note_read(n);
        assert!(s.recv_capacity() > 16384);
        recv(&mut s, Instant::ZERO, |result| {
            let update = result.unwrap();
            assert!(update.ack_number.unwrap() + ((update.window_len as usize) << shift) >= edge);
        });
        let ack = send(&mut s, Instant::ZERO, &packet(12000, 14000)).unwrap();
        assert_eq!(ack.ack_number, Some(REMOTE_SEQ + 1 + data.len()));
        assert_eq!(s.recv_slice(&mut out[7000..]).unwrap(), 11000);
        assert!(out == data);
        s.note_read(11000);
        let final_size = if scale.is_some() { 98304 } else { 65535 };
        assert_eq!(s.recv_capacity(), final_size);
        assert_eq!(budget.used(), final_size - 16384);
        assert_eq!(s.remote_win_shift, shift);
        drop(s);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn demand_wrapped_tx_retransmits_after_growth() {
    let mut s = demand_connection(None, std::sync::Arc::new(BufferBudget::new(32768)));
    let data: Vec<u8> = (0..4225).map(|i| (i ^ (i >> 8)) as u8).collect();
    assert_eq!(s.send_slice(&data).unwrap(), 4096);
    recv(&mut s, Instant::ZERO, |p| {
        assert_eq!(p.unwrap().payload, &data[..256])
    });
    send!(s, time 5, TcpRepr {
        seq_number: REMOTE_SEQ + 1,
        ack_number: Some(LOCAL_SEQ + 129),
        window_len: 128,
        ..SEND_TEMPL
    });
    assert_eq!(s.send_slice(&data[4096..]).unwrap(), 128);
    assert_eq!(s.send_slice(&data[4224..]).unwrap(), 1);
    assert_eq!(s.send_capacity(), 16384);
    let now = std::time::Instant::now();
    s.reclaim_idle(now);
    s.reclaim_idle(now + std::time::Duration::from_secs(10));
    assert_eq!(s.send_capacity(), 16384);
    recv(&mut s, Instant::from_secs(2), |p| {
        let retry = p.unwrap();
        assert_eq!(retry.seq_number, LOCAL_SEQ + 129);
        assert_eq!(retry.payload, &data[128..256]);
    });
    let mut remaining = vec![0; data.len() - 128];
    assert_eq!(
        s.tx_buffer.read_allocated(0, &mut remaining),
        remaining.len()
    );
    assert!(remaining == data[128..]);
}

#[test]
fn demand_idle_returns_only_acked_tx_credit() {
    let budget = std::sync::Arc::new(BufferBudget::new(128 * 1024));
    let mut s = demand_connection(Some(0), budget.clone());
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &[7; 8192],
            window_len: 16384,
            ..SEND_TEMPL
        }
    );
    let n = s.recv_slice(&mut [0; 8192]).unwrap();
    s.note_read(n);
    s.set_nagle_enabled(false);
    assert_eq!(s.send_slice(&[4; 4096]).unwrap(), 4096);
    assert_eq!(s.send_slice(&[5]).unwrap(), 1);
    while s.remote_last_seq < LOCAL_SEQ + 4098 {
        recv(&mut s, Instant::ZERO, |p| {
            assert!(!p.unwrap().payload.is_empty())
        });
    }
    let now = std::time::Instant::now();
    let idle = std::time::Duration::from_secs(3);
    s.reclaim_idle(now);
    s.reclaim_idle(now + idle);
    assert_eq!(budget.used(), 60 * 1024);
    send!(s, time 50, TcpRepr {
        seq_number: REMOTE_SEQ + 8193,
        ack_number: Some(LOCAL_SEQ + 4098),
        ..SEND_TEMPL
    });
    s.reclaim_idle(now + idle);
    assert_eq!(budget.used(), 60 * 1024);
    s.reclaim_idle(now + idle + idle);
    assert_eq!(s.allocated_bytes(), (65536, 4096));
    assert_eq!(budget.used(), 48 * 1024);
    drop(s);
    assert_eq!(budget.used(), 0);
}

#[test]
fn demand_fin_tail_survives_time_wait() {
    let budget = std::sync::Arc::new(BufferBudget::new(80 * 1024));
    let mut s = demand_connection(Some(0), budget.clone());
    send!(
        s,
        TcpRepr {
            seq_number: REMOTE_SEQ + 1,
            ack_number: Some(LOCAL_SEQ + 1),
            payload: &[7; 8192],
            ..SEND_TEMPL
        }
    );
    let n = s.recv_slice(&mut [0; 8192]).unwrap();
    s.note_read(n);
    assert!(budget.used() > 0);
    s.close();
    recv(&mut s, Instant::ZERO, |p| {
        assert_eq!(p.unwrap().control, TcpControl::Fin)
    });
    send!(
        s,
        TcpRepr {
            control: TcpControl::Fin,
            seq_number: REMOTE_SEQ + 8193,
            ack_number: Some(LOCAL_SEQ + 2),
            payload: b"tail",
            ..SEND_TEMPL
        }
    );
    recv(&mut s, Instant::ZERO, |p| {
        assert_eq!(p.unwrap().ack_number, Some(REMOTE_SEQ + 8198))
    });
    assert_eq!(s.state(), State::TimeWait);
    recv_nothing!(s, time 60_000);
    assert!(s.retain_eof());
    assert!(budget.used() > 0);
    let mut tail = [0; 4];
    assert_eq!(s.recv_slice(&mut tail), Ok(4));
    assert_eq!(&tail, b"tail");
    assert!(s.retain_eof());
    assert_eq!(s.recv_slice(&mut tail), Err(RecvError::Finished));
    assert_eq!(budget.used(), 0);
}

#[test]
fn demand_concurrent_credit() {
    use std::sync::{Arc, Barrier};
    let budget = Arc::new(BufferBudget::new(2 * 12288));
    let barrier = Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let mut s = demand_connection(None, budget.clone());
                assert_eq!(s.send_slice(&[0; 4096]).unwrap(), 4096);
                barrier.wait();
                let wrote = s.send_slice(&[1]).unwrap();
                barrier.wait();
                let used = budget.used();
                barrier.wait();
                assert_eq!(used, 2 * 12288);
                assert_eq!(s.send_capacity(), 4096 + wrote * 12288);
            });
        }
    });
    assert_eq!(budget.used(), 0);
}
