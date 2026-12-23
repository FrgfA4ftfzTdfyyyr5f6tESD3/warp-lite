use etherparse::{Ipv4Header, Ipv4HeaderSlice, Ipv6Header, Ipv6HeaderSlice};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PacketError {
    #[error("empty packet")]
    Empty,
    #[error("unknown IP version: {0}")]
    UnknownVersion(u8),
    #[error("packet too short for IPv{version} header (got {len} bytes)")]
    TooShort { version: u8, len: usize },
    #[error("TTL/hop limit too small: {0}")]
    TtlExpired(u8),
}

/// Validates an outgoing IP packet, decrements its TTL or hop limit in-place, and updates the IPv4 header checksum.
pub fn prepare_outgoing(buf: &mut [u8]) -> Result<u8, PacketError> {
    let Some(&first) = buf.first() else {
        return Err(PacketError::Empty);
    };

    match first >> 4 {
        4 => {
            let (mut hdr, _) = Ipv4Header::from_slice(buf).map_err(|_| PacketError::TooShort {
                version: 4,
                len: buf.len(),
            })?;
            if hdr.time_to_live <= 1 {
                return Err(PacketError::TtlExpired(hdr.time_to_live));
            }
            hdr.time_to_live -= 1;
            hdr.header_checksum = hdr.calc_header_checksum();
            let hdr_len = hdr.header_len();
            hdr.write(&mut &mut buf[..hdr_len])
                .map_err(|_| PacketError::TooShort {
                    version: 4,
                    len: buf.len(),
                })?;
            Ok(4)
        }
        6 => {
            let (mut hdr, _) = Ipv6Header::from_slice(buf).map_err(|_| PacketError::TooShort {
                version: 6,
                len: buf.len(),
            })?;
            if hdr.hop_limit <= 1 {
                return Err(PacketError::TtlExpired(hdr.hop_limit));
            }
            hdr.hop_limit -= 1;
            hdr.write(&mut &mut buf[..Ipv6Header::LEN])
                .map_err(|_| PacketError::TooShort {
                    version: 6,
                    len: buf.len(),
                })?;
            Ok(6)
        }
        v => Err(PacketError::UnknownVersion(v)),
    }
}

/// Validates the version and minimum header length of an incoming IP packet.
#[allow(dead_code)]
pub fn validate_incoming(buf: &[u8]) -> Result<u8, PacketError> {
    let Some(&first) = buf.first() else {
        return Err(PacketError::Empty);
    };

    match first >> 4 {
        4 => {
            Ipv4HeaderSlice::from_slice(buf).map_err(|_| PacketError::TooShort {
                version: 4,
                len: buf.len(),
            })?;
            Ok(4)
        }
        6 => {
            Ipv6HeaderSlice::from_slice(buf).map_err(|_| PacketError::TooShort {
                version: 6,
                len: buf.len(),
            })?;
            Ok(6)
        }
        v => Err(PacketError::UnknownVersion(v)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::IpNumber;

    #[test]
    fn test_ipv4_checksum() {
        let mut hdr = Ipv4Header {
            source: [10, 0, 0, 1],
            destination: [10, 0, 0, 2],
            time_to_live: 64,
            protocol: IpNumber::TCP,
            ..Default::default()
        };
        hdr.header_checksum = hdr.calc_header_checksum();
        let bytes = hdr.to_bytes();

        let mut v: u32 = (0..20)
            .step_by(2)
            .map(|i| u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]])))
            .sum();
        while v >> 16 != 0 {
            v = (v & 0xFFFF) + (v >> 16);
        }
        assert_eq!(v as u16, 0xFFFF);
    }

    #[test]
    fn test_prepare_outgoing_ipv4() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[8] = 64;
        assert!(prepare_outgoing(&mut pkt).is_ok());
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn test_prepare_outgoing_ipv6() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[7] = 64;
        assert!(prepare_outgoing(&mut pkt).is_ok());
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn test_ttl_expired() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[8] = 1;
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::TtlExpired(1))
        ));
    }

    #[test]
    fn test_ttl_zero() {
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[8] = 0;
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::TtlExpired(0))
        ));
    }

    #[test]
    fn test_empty_packet() {
        let mut pkt = vec![];
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::Empty)
        ));
    }

    #[test]
    fn test_unknown_version() {
        let mut pkt = vec![0x30; 40];
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::UnknownVersion(3))
        ));
    }

    #[test]
    fn test_ipv4_too_short() {
        let mut pkt = vec![0x45; 10];
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::TooShort {
                version: 4,
                len: 10
            })
        ));
    }

    #[test]
    fn test_ipv6_too_short() {
        let mut pkt = vec![0x60; 20];
        assert!(matches!(
            prepare_outgoing(&mut pkt),
            Err(PacketError::TooShort {
                version: 6,
                len: 20
            })
        ));
    }

    fn make_ipv4(total_len: usize) -> Vec<u8> {
        assert!(total_len >= 20);
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt
    }

    fn make_ipv6(total_len: usize) -> Vec<u8> {
        assert!(total_len >= 40);
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x60;
        let payload_len = (total_len - 40) as u16;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt
    }

    #[test]
    fn test_ipv4_small_mtu_packet() {
        let mut pkt = make_ipv4(68);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 4);
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn test_ipv4_576_mtu_packet() {
        let mut pkt = make_ipv4(576);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 4);
        assert_eq!(pkt[8], 63);
        let mut sum: u32 = (0..20)
            .step_by(2)
            .map(|i| u32::from(u16::from_be_bytes([pkt[i], pkt[i + 1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xFFFF);
    }

    #[test]
    fn test_ipv4_1280_mtu_packet() {
        let mut pkt = make_ipv4(1280);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 4);
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn test_ipv4_1500_mtu_packet() {
        let mut pkt = make_ipv4(1500);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 4);
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn test_ipv4_9000_jumbo_mtu_packet() {
        let mut pkt = make_ipv4(9000);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 4);
        assert_eq!(pkt[8], 63);
    }

    #[test]
    fn test_ipv6_1280_minimum_mtu() {
        let mut pkt = make_ipv6(1280);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 6);
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn test_ipv6_1500_mtu_packet() {
        let mut pkt = make_ipv6(1500);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 6);
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn test_ipv6_9000_jumbo_mtu_packet() {
        let mut pkt = make_ipv6(9000);
        assert_eq!(prepare_outgoing(&mut pkt).unwrap(), 6);
        assert_eq!(pkt[7], 63);
    }

    #[test]
    fn test_validate_incoming_ipv4_various_sizes() {
        for size in [20, 68, 576, 1280, 1500, 9000] {
            let pkt = make_ipv4(size);
            assert_eq!(validate_incoming(&pkt).unwrap(), 4, "size={size}");
        }
    }

    #[test]
    fn test_validate_incoming_ipv6_various_sizes() {
        for size in [40, 1280, 1500, 9000] {
            let pkt = make_ipv6(size);
            assert_eq!(validate_incoming(&pkt).unwrap(), 6, "size={size}");
        }
    }

    #[test]
    fn test_ipv4_checksum_stability_across_ttl_decrements() {
        let mut pkt = make_ipv4(1500);
        pkt[8] = 255;
        for expected_ttl in (0..255).rev() {
            if expected_ttl == 0 {
                assert!(prepare_outgoing(&mut pkt).is_err());
                break;
            }
            assert!(prepare_outgoing(&mut pkt).is_ok());
            assert_eq!(pkt[8], expected_ttl);
            let mut sum: u32 = (0..20)
                .step_by(2)
                .map(|i| u32::from(u16::from_be_bytes([pkt[i], pkt[i + 1]])))
                .sum();
            while sum >> 16 != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            assert_eq!(sum as u16, 0xFFFF, "checksum invalid at ttl={expected_ttl}");
        }
    }
}
