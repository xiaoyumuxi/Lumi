const _: rill_sdk::VlessHeader = rill_vless_header_v2;
const _: rill_sdk::VlessResponse = rill_vless_response_v2;

/// Encode a fixed-destination request without addons. Zero means failure.
///
/// # Safety
/// Non-null inputs must be readable for 16 and `len` bytes respectively,
/// and `out` must be writable for `capacity` bytes and disjoint from both.
#[allow(clippy::too_many_arguments, reason = "fixed VlessHeader v2 ABI")]
#[unsafe(no_mangle)]
pub unsafe fn rill_vless_header_v2(
    uuid: *const u8,
    command: u8,
    port: u16,
    kind: u8,
    address: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if uuid.is_null()
        || address.is_null()
        || out.is_null()
        || !matches!(command, 1 | 2)
        || port == 0
    {
        return 0;
    }
    let offset = match (kind, len) {
        (1, 4) | (3, 16) => 22,
        (2, 1..=255) => 23,
        _ => return 0,
    };
    let size = offset + len;
    if capacity < size {
        return 0;
    }
    let [hi, lo] = port.to_be_bytes();
    // SAFETY: the caller supplies disjoint buffers; validated lengths bound all writes.
    unsafe {
        out.write(0);
        out.add(1).copy_from_nonoverlapping(uuid, 16);
        out.add(17)
            .copy_from_nonoverlapping([0, command, hi, lo, kind].as_ptr(), 5);
        if kind == 2 {
            out.add(22).write(len as u8);
        }
        out.add(offset).copy_from_nonoverlapping(address, len);
    }
    size
}

#[unsafe(no_mangle)]
pub fn rill_vless_response_v2(version: u8, addons: u8) -> i32 {
    if version == 0 { i32::from(addons) } else { -1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(command: u8, kind: u8, address: &[u8], out: &mut [u8]) -> usize {
        unsafe {
            rill_vless_header_v2(
                [7; 16].as_ptr(),
                command,
                443,
                kind,
                address.as_ptr(),
                address.len(),
                out.as_mut_ptr(),
                out.len(),
            )
        }
    }

    #[test]
    fn wire_layout_and_capacity() {
        for (kind, address) in [
            (1, &[192, 0, 2, 1][..]),
            (2, b"a.test"),
            (2, &[b'a'; 255]),
            (3, &[1; 16]),
        ] {
            for command in [1, 2] {
                let mut expected = vec![0];
                expected.extend([7; 16]);
                expected.extend([0, command, 1, 187, kind]);
                if kind == 2 {
                    expected.push(address.len() as u8);
                }
                expected.extend(address);
                let n = expected.len();
                let mut out = vec![99; n];
                assert_eq!(encode(command, kind, address, &mut out[..n - 1]), 0);
                assert_eq!(out, vec![99; n]);
                assert_eq!(encode(command, kind, address, &mut out), n);
                assert_eq!(out, expected);
            }
        }
    }

    #[test]
    fn rejects_invalid_inputs() {
        let mut out = [0; 300];
        for (kind, len) in [(1, 3), (2, 0), (2, 256), (3, 17), (4, 4)] {
            assert_eq!(encode(1, kind, &vec![0; len], &mut out), 0);
        }
        assert_eq!(encode(3, 1, &[0; 4], &mut out), 0);
        assert_eq!(rill_vless_response_v2(0, 0), 0);
        assert_eq!(rill_vless_response_v2(0, 255), 255);
        assert!(rill_vless_response_v2(1, 0) < 0);
    }
}
