/// Standard RFC 9484 Context ID for raw IP packets.
pub const IP_CONTEXT_ID: u8 = 0x00;

/// Prepends the RFC 9484 `IP_CONTEXT_ID` (`0x00`) to a raw IP packet for H3 datagram transmission.
pub fn wrap_context_only(ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ip_packet.len());
    out.push(IP_CONTEXT_ID);
    out.extend_from_slice(ip_packet);
    out
}

/// Strips the leading `IP_CONTEXT_ID` (`0x00`) from an inbound datagram payload, returning `None` if invalid or empty.
#[allow(dead_code)]
pub fn unwrap_context_only(payload: &[u8]) -> Option<&[u8]> {
    let (&ctx_id, rest) = payload.split_first()?;
    if ctx_id != IP_CONTEXT_ID || rest.is_empty() {
        return None;
    }
    Some(rest)
}
