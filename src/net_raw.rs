use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const IP_PROTO_ICMPV4: u8 = 1;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;
const IPV4_MIN_HDR_LEN: usize = 20;
const IPV6_HDR_LEN: usize = 40;
const UDP_HDR_LEN: usize = 8;
const ICMP_HDR_LEN: usize = 8;

/// A zero-copy view of a parsed UDP-over-IPv4/IPv6 packet.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedUdp<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

/// Computes the standard RFC 1071 16-bit one's-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(0, data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    sum
}

fn finalize_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_transport_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = ones_complement_sum(sum, &src.octets());
    sum = ones_complement_sum(sum, &dst.octets());
    sum += u32::from(proto);
    sum += segment.len() as u32;
    sum = ones_complement_sum(sum, segment);
    finalize_checksum(sum)
}

fn ipv6_transport_checksum(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = ones_complement_sum(sum, &src.octets());
    sum = ones_complement_sum(sum, &dst.octets());
    sum += segment.len() as u32;
    sum += u32::from(proto);
    sum = ones_complement_sum(sum, segment);
    finalize_checksum(sum)
}

/// Builds a raw IPv4 + UDP packet with valid IPv4 header and UDP checksums.
pub fn build_udp_ipv4(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    let total_len = (IPV4_MIN_HDR_LEN + UDP_HDR_LEN + payload.len()) as u16;
    let mut pkt = vec![0u8; usize::from(total_len)];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64;
    pkt[9] = IP_PROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HDR_LEN]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let udp = &mut pkt[IPV4_MIN_HDR_LEN..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);

    let mut udp_csum = ipv4_transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, udp);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

/// Builds a raw IPv6 + UDP packet with a valid RFC 8200 UDP checksum.
pub fn build_udp_ipv6(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (UDP_HDR_LEN + payload.len()) as u16;
    let mut pkt = vec![0u8; IPV6_HDR_LEN + usize::from(udp_len)];

    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
    pkt[6] = IP_PROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    let udp = &mut pkt[IPV6_HDR_LEN..];
    udp[0..2].copy_from_slice(&src_port.to_be_bytes());
    udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);

    let mut udp_csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, udp);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    udp[6..8].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

/// Builds a raw IPv4 or IPv6 UDP packet matching `src` and `dst` address families.
pub fn build_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            Ok(build_udp_ipv4(*s.ip(), s.port(), *d.ip(), d.port(), payload))
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            Ok(build_udp_ipv6(*s.ip(), s.port(), *d.ip(), d.port(), payload))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mismatched IP versions for UDP packet ({src} -> {dst})"),
        )),
    }
}

/// Parses a raw IPv4 or IPv6 packet and extracts its UDP endpoints and payload.
pub fn parse_udp_packet(ip_pkt: &[u8]) -> Option<ParsedUdp<'_>> {
    let version = ip_pkt.first()? >> 4;
    match version {
        4 => {
            if ip_pkt.len() < IPV4_MIN_HDR_LEN + UDP_HDR_LEN {
                return None;
            }
            let ihl = usize::from(ip_pkt[0] & 0x0F) * 4;
            if ihl < IPV4_MIN_HDR_LEN || ip_pkt.len() < ihl + UDP_HDR_LEN {
                return None;
            }
            if ip_pkt[9] != IP_PROTO_UDP {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]));
            let bound = total_len.min(ip_pkt.len());
            if bound < ihl + UDP_HDR_LEN {
                return None;
            }
            let src_ip = Ipv4Addr::new(ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]);
            let dst_ip = Ipv4Addr::new(ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]);
            let udp = &ip_pkt[ihl..bound];
            let sport = u16::from_be_bytes([udp[0], udp[1]]);
            let dport = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < UDP_HDR_LEN || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdp {
                src: SocketAddr::new(IpAddr::V4(src_ip), sport),
                dst: SocketAddr::new(IpAddr::V4(dst_ip), dport),
                payload: &udp[UDP_HDR_LEN..udp_len],
            })
        }
        6 => {
            if ip_pkt.len() < IPV6_HDR_LEN + UDP_HDR_LEN || ip_pkt[6] != IP_PROTO_UDP {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]));
            let bound = (IPV6_HDR_LEN + payload_len).min(ip_pkt.len());
            if bound < IPV6_HDR_LEN + UDP_HDR_LEN {
                return None;
            }
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&ip_pkt[8..24]);
            dst_octets.copy_from_slice(&ip_pkt[24..40]);
            let udp = &ip_pkt[IPV6_HDR_LEN..bound];
            let sport = u16::from_be_bytes([udp[0], udp[1]]);
            let dport = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < UDP_HDR_LEN || udp_len > udp.len() {
                return None;
            }
            Some(ParsedUdp {
                src: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_octets)), sport),
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst_octets)), dport),
                payload: &udp[UDP_HDR_LEN..udp_len],
            })
        }
        _ => None,
    }
}

/// Builds a raw IPv4 ICMP Echo Request packet with valid IPv4 and ICMP checksums.
pub fn build_icmpv4_echo(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (IPV4_MIN_HDR_LEN + ICMP_HDR_LEN + payload.len()) as u16;
    let mut pkt = vec![0u8; usize::from(total_len)];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_ICMPV4;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HDR_LEN]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut pkt[IPV4_MIN_HDR_LEN..];
    icmp[0] = 8; // Echo Request
    icmp[1] = 0;
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&seq.to_be_bytes());
    icmp[8..].copy_from_slice(payload);

    let icmp_csum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

/// Builds an ICMPv4 Fragmentation Needed (Type 3, Code 4) packet for PMTU clamping.
pub fn build_icmpv4_too_large(orig_ip: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if orig_ip.len() < IPV4_MIN_HDR_LEN || (orig_ip[0] >> 4) != 4 {
        return None;
    }
    let orig_ihl = usize::from(orig_ip[0] & 0x0F) * 4;
    if orig_ihl < IPV4_MIN_HDR_LEN || orig_ip.len() < orig_ihl {
        return None;
    }
    let orig_src = Ipv4Addr::new(orig_ip[12], orig_ip[13], orig_ip[14], orig_ip[15]);
    let orig_dst = Ipv4Addr::new(orig_ip[16], orig_ip[17], orig_ip[18], orig_ip[19]);
    let quote_len = orig_ip.len().min(orig_ihl + 8);
    let total_len = (IPV4_MIN_HDR_LEN + ICMP_HDR_LEN + quote_len) as u16;

    let mut pkt = vec![0u8; usize::from(total_len)];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IP_PROTO_ICMPV4;
    pkt[12..16].copy_from_slice(&orig_dst.octets());
    pkt[16..20].copy_from_slice(&orig_src.octets());
    let ip_csum = internet_checksum(&pkt[..IPV4_MIN_HDR_LEN]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut pkt[IPV4_MIN_HDR_LEN..];
    icmp[0] = 3; // Destination Unreachable
    icmp[1] = 4; // Fragmentation Needed
    icmp[6..8].copy_from_slice(&mtu.to_be_bytes());
    icmp[8..].copy_from_slice(&orig_ip[..quote_len]);
    let icmp_csum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

/// Builds an ICMPv6 Packet Too Big (Type 2, Code 0) packet for PMTU clamping.
pub fn build_icmpv6_too_large(orig_ip: &[u8], mtu: u16) -> Option<Vec<u8>> {
    if orig_ip.len() < IPV6_HDR_LEN || (orig_ip[0] >> 4) != 6 {
        return None;
    }
    let mut orig_src = [0u8; 16];
    let mut orig_dst = [0u8; 16];
    orig_src.copy_from_slice(&orig_ip[8..24]);
    orig_dst.copy_from_slice(&orig_ip[24..40]);
    let src_v6 = Ipv6Addr::from(orig_dst);
    let dst_v6 = Ipv6Addr::from(orig_src);

    let max_quote = 1280usize.saturating_sub(IPV6_HDR_LEN + ICMP_HDR_LEN);
    let quote_len = orig_ip.len().min(max_quote);
    let payload_len = (ICMP_HDR_LEN + quote_len) as u16;

    let mut pkt = vec![0u8; IPV6_HDR_LEN + usize::from(payload_len)];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = IP_PROTO_ICMPV6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());

    let icmp = &mut pkt[IPV6_HDR_LEN..];
    icmp[0] = 2; // Packet Too Big
    icmp[1] = 0;
    icmp[4..8].copy_from_slice(&u32::from(mtu).to_be_bytes());
    icmp[8..].copy_from_slice(&orig_ip[..quote_len]);
    let icmp_csum = ipv6_transport_checksum(src_v6, dst_v6, IP_PROTO_ICMPV6, icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_ipv4_roundtrip_and_checksum() {
        let src: SocketAddr = "172.16.0.2:54321".parse().unwrap();
        let dst: SocketAddr = "162.159.192.8:2408".parse().unwrap();
        let payload = b"hello-warp-raw";

        let pkt = build_udp_packet(src, dst, payload).unwrap();
        assert_eq!(internet_checksum(&pkt[..20]), 0);

        let parsed = parse_udp_packet(&pkt).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn udp_ipv6_roundtrip_and_checksum() {
        let src: SocketAddr = "[2606:4700:110::2]:50000".parse().unwrap();
        let dst: SocketAddr = "[2606:4700:d0::1]:2408".parse().unwrap();
        let payload = b"\xc1\x00\x00\x00test";

        let pkt = build_udp_packet(src, dst, payload).unwrap();
        let parsed = parse_udp_packet(&pkt).unwrap();
        assert_eq!(parsed.src, src);
        assert_eq!(parsed.dst, dst);
        assert_eq!(parsed.payload, payload);
    }

    #[test]
    fn icmpv4_echo_and_too_large_valid() {
        let echo = build_icmpv4_echo(
            Ipv4Addr::new(172, 16, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            0x1234,
            1,
            b"warp-lite",
        );
        assert_eq!(internet_checksum(&echo[..20]), 0);
        assert_eq!(internet_checksum(&echo[20..]), 0);

        let too_big = build_icmpv4_too_large(&echo, 1280).unwrap();
        assert_eq!(internet_checksum(&too_big[..20]), 0);
        assert_eq!(internet_checksum(&too_big[20..]), 0);
        assert_eq!(u16::from_be_bytes([too_big[26], too_big[27]]), 1280);
    }
}
