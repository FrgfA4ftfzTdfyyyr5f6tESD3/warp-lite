/// Standard RFC 9484 Context ID for raw IP packets.
pub const IP_CONTEXT_ID: u8 = 0x00;

/// Encodes an integer in RFC 9000 variable-length integer format.
pub fn encode_varint(buf: &mut Vec<u8>, val: u64) {
    if val < 64 {
        buf.push(val as u8);
    } else if val < 16_384 {
        let bytes = ((val as u16) | 0x4000).to_be_bytes();
        buf.extend_from_slice(&bytes);
    } else if val < 1_073_741_824 {
        let bytes = ((val as u32) | 0x8000_0000).to_be_bytes();
        buf.extend_from_slice(&bytes);
    } else {
        let bytes = (val | 0xC000_0000_0000_0000).to_be_bytes();
        buf.extend_from_slice(&bytes);
    }
}

/// Decodes an RFC 9000 variable-length integer, returning `(value, remaining_slice)`.
pub fn decode_varint(input: &[u8]) -> Option<(u64, &[u8])> {
    let first = *input.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if input.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &input[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, &input[len..]))
}

/// Prepends the RFC 9484 `IP_CONTEXT_ID` (`0x00`) to a raw IP packet for H3 datagram transmission.
pub fn wrap_context_only(ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ip_packet.len());
    out.push(IP_CONTEXT_ID);
    out.extend_from_slice(ip_packet);
    out
}

/// Prepends the RFC 9297 Quarter Stream ID (`flow_id`) and RFC 9484 `IP_CONTEXT_ID` (`0x00`).
pub fn wrap_h3_dgram(flow_id: u64, ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + ip_packet.len());
    encode_varint(&mut out, flow_id);
    out.push(IP_CONTEXT_ID);
    out.extend_from_slice(ip_packet);
    out
}

/// Decodes an inbound QUIC DATAGRAM frame carrying an HTTP/3 `CONNECT-IP` packet.
pub fn unwrap_h3_dgram(payload: &[u8]) -> Option<(u64, &[u8])> {
    let (flow_id, after_flow) = decode_varint(payload)?;
    let ip_pkt = unwrap_context_only(after_flow)?;
    Some((flow_id, ip_pkt))
}

/// Strips the leading `IP_CONTEXT_ID` (`0x00`) from an inbound datagram payload, returning `None` if invalid or empty.
pub fn unwrap_context_only(payload: &[u8]) -> Option<&[u8]> {
    let (&ctx_id, rest) = payload.split_first()?;
    if ctx_id != IP_CONTEXT_ID || rest.is_empty() {
        return None;
    }
    Some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_widths() {
        for val in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824, 1 << 60] {
            let mut buf = Vec::new();
            encode_varint(&mut buf, val);
            let (decoded, rest) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, val);
            assert!(rest.is_empty());
        }
        assert!(decode_varint(&[]).is_none());
        assert!(decode_varint(&[0x40]).is_none()); // truncated 2-byte varint
    }

    #[test]
    fn h3_dgram_roundtrip_and_invalid_context() {
        let pkt = b"\x45\x00\x00\x14";
        let framed = wrap_h3_dgram(42, pkt);
        let (fid, decoded) = unwrap_h3_dgram(&framed).unwrap();
        assert_eq!(fid, 42);
        assert_eq!(decoded, pkt);

        // Wrong context ID (0x01 != 0x00)
        assert!(unwrap_h3_dgram(&[0x00, 0x01, 0x45]).is_none());
        // Empty payload after context ID
        assert!(unwrap_h3_dgram(&[0x00, 0x00]).is_none());
        // Truncated 4-byte and 8-byte varints
        assert!(decode_varint(&[0x80, 0x01, 0x02]).is_none());
        assert!(decode_varint(&[0xC0, 0x01, 0x02, 0x03, 0x04]).is_none());
        // Large >1500B payload roundtrip
        let big = vec![0xAB; 2048];
        let framed_big = wrap_h3_dgram(16_384, &big);
        let (fid_big, dec_big) = unwrap_h3_dgram(&framed_big).unwrap();
        assert_eq!(fid_big, 16_384);
        assert_eq!(dec_big, big.as_slice());
    }

    #[test]
    fn datagram_targeted_bit_and_length_mutations() {
        let ip_pkt = b"\x45\x00\x00\x1c\x00\x01\x00\x00\x40\x11\x00\x00\xac\x10\x00\x02\x01\x01\x01\x01";
        let valid = wrap_h3_dgram(0, ip_pkt);

        // Mutate Context ID (byte 1) from 0x00 to 0x01 -> must reject
        let mut bad_ctx = valid.clone();
        bad_ctx[1] = 0x01;
        assert!(unwrap_h3_dgram(&bad_ctx).is_none());

        // Mutate flow_id (byte 0) from 0 to 4 (stream_id instead of stream_id/4) -> mismatch
        let mut wrong_flow = valid.clone();
        wrong_flow[0] = 0x04;
        let (fid, _) = unwrap_h3_dgram(&wrong_flow).unwrap();
        assert_ne!(fid, 0);

        // Truncate at every prefix length 0..2 -> must return None without panic
        for trunc in 0..=2 {
            assert!(unwrap_h3_dgram(&valid[..trunc]).is_none());
        }
    }
}
