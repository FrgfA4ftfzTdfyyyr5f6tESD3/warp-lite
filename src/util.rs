use crate::bail;
use crate::error::Result;

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes raw bytes into standard Base64 (RFC 4648, with `=` padding).
pub fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[(triple >> 18) & 0x3F] as char);
        out.push(B64_ALPHABET[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes a standard Base64 string (ignoring ASCII whitespace, validating `=` padding).
pub fn b64_decode(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.len() % 4 != 0 {
        bail!("invalid base64 length ({})", clean.len());
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == clean.len() / 4;
        let v0 = decode_b64_char(chunk[0])?;
        let v1 = decode_b64_char(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';

        if (pad2 || pad3) && !is_last {
            bail!("unexpected base64 padding before end");
        }
        if pad2 && !pad3 {
            bail!("invalid base64 padding");
        }

        let v2 = if pad2 { 0 } else { decode_b64_char(chunk[2])? };
        let v3 = if pad3 { 0 } else { decode_b64_char(chunk[3])? };
        let triple = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);

        out.push((triple >> 16) as u8);
        if !pad2 {
            out.push((triple >> 8) as u8);
        }
        if !pad3 {
            out.push(triple as u8);
        }
    }
    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => bail!("invalid base64 character '{}'", b as char),
    }
}

/// Fills `buf` with cryptographically secure random bytes from BoringSSL (`RAND_bytes`).
pub fn rand_bytes(buf: &mut [u8]) {
    if !buf.is_empty() {
        boring::rand::rand_bytes(buf).expect("BoringSSL RAND_bytes failed");
    }
}

/// Returns a uniform random `usize` in `[min_inclusive, max_inclusive]`.
pub fn rand_range_usize(min_inclusive: usize, max_inclusive: usize) -> usize {
    assert!(min_inclusive <= max_inclusive, "invalid range");
    let span = (max_inclusive - min_inclusive) as u64 + 1;
    if span == 1 {
        return min_inclusive;
    }
    let zone = u64::MAX - (u64::MAX % span);
    let mut raw = [0u8; 8];
    loop {
        rand_bytes(&mut raw);
        let val = u64::from_le_bytes(raw);
        if val < zone {
            return min_inclusive + (val % span) as usize;
        }
    }
}

/// Returns a uniform random `u16` in `[min_inclusive, max_inclusive]`.
pub fn rand_u16_range(min_inclusive: u16, max_inclusive: u16) -> u16 {
    rand_range_usize(min_inclusive as usize, max_inclusive as usize) as u16
}

/// Returns `true` for transient UDP send buffer-full errors (`WSAENOBUFS` 10055, `ENOBUFS`, `WouldBlock`)
/// where a single packet should be dropped instead of tearing down the tunnel.
pub fn is_transient_udp_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || matches!(err.raw_os_error(), Some(10055) | Some(105) | Some(55))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for &(raw, enc) in cases {
            assert_eq!(b64_encode(raw), enc);
            assert_eq!(b64_decode(enc).unwrap(), raw);
        }
    }

    #[test]
    fn transient_udp_error_matches_nobufs_and_wouldblock() {
        let nobufs = std::io::Error::from_raw_os_error(10055);
        assert!(is_transient_udp_error(&nobufs));
        let wb = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        assert!(is_transient_udp_error(&wb));
        let fatal = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(!is_transient_udp_error(&fatal));
    }

    #[test]
    fn rand_range_stays_in_bounds() {
        for _ in 0..100 {
            let p = rand_u16_range(49152, 65535);
            assert!(p >= 49152);
        }
        assert_eq!(rand_range_usize(7, 7), 7);
    }

    #[test]
    fn base64_rejects_malformed_inputs() {
        assert!(b64_decode("Zg=").is_err());
        assert!(b64_decode("Zg=a").is_err());
        assert!(b64_decode("Z=== ").is_err());
        assert!(b64_decode("Zg==Zg==").is_err());
        assert!(b64_decode("Zg*!").is_err());
        assert_eq!(b64_decode("  Zm 9v\n").unwrap(), b"foo");
    }

    #[test]
    fn base64_property_roundtrip_and_fuzz_no_panic() {
        let mut raw = [0u8; 128];
        for len in 0..=128 {
            crate::util::rand_bytes(&mut raw[..len]);
            let enc = b64_encode(&raw[..len]);
            let dec = b64_decode(&enc).unwrap();
            assert_eq!(dec, &raw[..len]);
        }

        let mut fuzz = [0u8; 48];
        for len in 0..=48 {
            crate::util::rand_bytes(&mut fuzz[..len]);
            let s = String::from_utf8_lossy(&fuzz[..len]);
            let _ = b64_decode(&s);
        }
    }
}
