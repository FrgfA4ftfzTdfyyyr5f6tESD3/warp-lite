use crate::net_raw;

/// Composes an ICMP "Packet Too Big" or "Fragmentation Needed" packet for an oversized IP packet.
pub fn compose_icmp_too_large(original: &[u8], mtu: u16) -> Option<Vec<u8>> {
    match original.first()? >> 4 {
        4 => net_raw::build_icmpv4_too_large(original, mtu),
        6 => net_raw::build_icmpv6_too_large(original, mtu),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4_HEADER_LEN: usize = 20;
    const IPV6_HEADER_LEN: usize = 40;
    const ICMP_HEADER_LEN: usize = 8;
    const MAX_ICMPV6_PAYLOAD_LEN: usize = 1232;

    fn make_ipv4_packet(total_len: usize, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let payload_len = total_len.saturating_sub(IPV4_HEADER_LEN);
        if payload_len >= 8 {
            net_raw::build_udp_ipv4(
                std::net::Ipv4Addr::from(src),
                1234,
                std::net::Ipv4Addr::from(dst),
                5678,
                &vec![0u8; payload_len - 8],
            )
        } else {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&src);
            pkt[16..20].copy_from_slice(&dst);
            pkt
        }
    }

    fn make_ipv6_packet(total_len: usize, src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let payload_len = total_len.saturating_sub(IPV6_HEADER_LEN);
        if payload_len >= 8 {
            net_raw::build_udp_ipv6(
                std::net::Ipv6Addr::from(src),
                1234,
                std::net::Ipv6Addr::from(dst),
                5678,
                &vec![0u8; payload_len - 8],
            )
        } else {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src);
            pkt[24..40].copy_from_slice(&dst);
            pkt
        }
    }

    #[test]
    fn icmpv4_too_large_small_mtu() {
        let original = make_ipv4_packet(576, [10, 0, 0, 1], [10, 0, 0, 2]);
        let resp = compose_icmp_too_large(&original, 512).expect("should produce ICMP");

        assert_eq!(resp[0] >> 4, 4, "IPv4 response");
        assert_eq!(resp[9], 1, "protocol = ICMP");
        assert_eq!(&resp[12..16], &[10, 0, 0, 2], "src = original dst");
        assert_eq!(&resp[16..20], &[10, 0, 0, 1], "dst = original src");

        let icmp = &resp[IPV4_HEADER_LEN..];
        assert_eq!(icmp[0], 3);
        assert_eq!(icmp[1], 4);
        let mtu_val = u16::from_be_bytes([icmp[6], icmp[7]]);
        assert_eq!(mtu_val, 512);
    }

    #[test]
    fn icmpv4_too_large_big_mtu() {
        let original = make_ipv4_packet(9000, [192, 168, 1, 1], [8, 8, 8, 8]);
        let resp = compose_icmp_too_large(&original, 1280).expect("should produce ICMP");

        let icmp = &resp[IPV4_HEADER_LEN..];
        let mtu_val = u16::from_be_bytes([icmp[6], icmp[7]]);
        assert_eq!(mtu_val, 1280);
        assert_eq!(icmp.len() - ICMP_HEADER_LEN, IPV4_HEADER_LEN + 8);
    }

    #[test]
    fn icmpv4_minimum_header_only() {
        let original = make_ipv4_packet(20, [1, 2, 3, 4], [5, 6, 7, 8]);
        let resp = compose_icmp_too_large(&original, 576).expect("should produce ICMP");

        let icmp = &resp[IPV4_HEADER_LEN..];
        assert_eq!(icmp.len() - ICMP_HEADER_LEN, 20);
    }

    #[test]
    fn icmpv4_too_short_returns_none() {
        let buf = vec![0x45; 10];
        assert!(compose_icmp_too_large(&buf, 1280).is_none());
    }

    #[test]
    fn icmpv6_too_large_small_mtu() {
        let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let original = make_ipv6_packet(1500, src, dst);
        let resp = compose_icmp_too_large(&original, 1280).expect("should produce ICMPv6");

        assert_eq!(resp[0] >> 4, 6, "IPv6 response");
        assert_eq!(resp[6], 58, "next header = ICMPv6");
        assert_eq!(&resp[8..24], &dst, "src = original dst");
        assert_eq!(&resp[24..40], &src, "dst = original src");

        let icmp = &resp[IPV6_HEADER_LEN..];
        assert_eq!(icmp[0], 2);
        assert_eq!(icmp[1], 0, "code = 0");
        let mtu_val = u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]);
        assert_eq!(mtu_val, 1280);
    }

    #[test]
    fn icmpv6_too_large_big_packet() {
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let original = make_ipv6_packet(9000, src, dst);
        let resp = compose_icmp_too_large(&original, 1500).expect("should produce ICMPv6");

        let icmp = &resp[IPV6_HEADER_LEN..];
        assert_eq!(icmp.len() - ICMP_HEADER_LEN, MAX_ICMPV6_PAYLOAD_LEN);

        let mtu_val = u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]);
        assert_eq!(mtu_val, 1500);
    }

    #[test]
    fn icmpv6_minimum_header_only() {
        let src = [0; 16];
        let dst = [1; 16];
        let original = make_ipv6_packet(40, src, dst);
        let resp = compose_icmp_too_large(&original, 1280).expect("should produce ICMPv6");

        let icmp = &resp[IPV6_HEADER_LEN..];
        assert_eq!(icmp.len() - ICMP_HEADER_LEN, 40);
    }

    #[test]
    fn icmpv6_too_short_returns_none() {
        let buf = vec![0x60; 20];
        assert!(compose_icmp_too_large(&buf, 1280).is_none());
    }

    #[test]
    fn empty_packet_returns_none() {
        assert!(compose_icmp_too_large(&[], 1280).is_none());
    }

    #[test]
    fn unknown_version_returns_none() {
        let buf = vec![0x30; 40];
        assert!(compose_icmp_too_large(&buf, 1280).is_none());
    }

    #[test]
    fn icmpv4_checksum_validates() {
        let original = make_ipv4_packet(1500, [172, 16, 0, 1], [1, 1, 1, 1]);
        let resp = compose_icmp_too_large(&original, 1280).unwrap();

        let mut ip_sum: u32 = (0..IPV4_HEADER_LEN)
            .step_by(2)
            .map(|i| u32::from(u16::from_be_bytes([resp[i], resp[i + 1]])))
            .sum();
        while ip_sum >> 16 != 0 {
            ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16);
        }
        assert_eq!(ip_sum as u16, 0xFFFF, "IP header checksum should validate");

        let icmp = &resp[IPV4_HEADER_LEN..];
        let mut icmp_sum: u32 = 0;
        let mut i = 0;
        while i < icmp.len() {
            let word = if i + 1 < icmp.len() {
                u16::from_be_bytes([icmp[i], icmp[i + 1]])
            } else {
                u16::from_be_bytes([icmp[i], 0])
            };
            icmp_sum += u32::from(word);
            i += 2;
        }
        while icmp_sum >> 16 != 0 {
            icmp_sum = (icmp_sum & 0xFFFF) + (icmp_sum >> 16);
        }
        assert_eq!(icmp_sum as u16, 0xFFFF, "ICMP checksum should validate");
    }
}
