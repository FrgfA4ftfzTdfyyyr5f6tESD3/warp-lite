use crate::net_raw;
use std::fmt;

#[derive(Debug)]
pub enum PacketError {
    Empty,
    UnknownVersion(u8),
    TooShort { version: u8, len: usize },
    TtlExpired(u8),
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "empty packet"),
            Self::UnknownVersion(v) => write!(f, "unknown IP version: {v}"),
            Self::TooShort { version, len } => {
                write!(f, "packet too short for IPv{version} header (got {len} bytes)")
            }
            Self::TtlExpired(ttl) => write!(f, "TTL/hop limit too small: {ttl}"),
        }
    }
}

impl std::error::Error for PacketError {}

/// Validates an outgoing IP packet, decrements its TTL or hop limit in-place, and updates the IPv4 header checksum.
pub fn prepare_outgoing(buf: &mut [u8]) -> Result<u8, PacketError> {
    let Some(&first) = buf.first() else {
        return Err(PacketError::Empty);
    };

    match first >> 4 {
        4 => {
            if buf.len() < 20 {
                return Err(PacketError::TooShort {
                    version: 4,
                    len: buf.len(),
                });
            }
            let ihl = usize::from(buf[0] & 0x0F) * 4;
            if ihl < 20 || buf.len() < ihl {
                return Err(PacketError::TooShort {
                    version: 4,
                    len: buf.len(),
                });
            }
            if buf[8] <= 1 {
                return Err(PacketError::TtlExpired(buf[8]));
            }
            buf[8] -= 1;
            buf[10..12].fill(0);
            let csum = net_raw::internet_checksum(&buf[..ihl]);
            buf[10..12].copy_from_slice(&csum.to_be_bytes());
            Ok(4)
        }
        6 => {
            if buf.len() < 40 {
                return Err(PacketError::TooShort {
                    version: 6,
                    len: buf.len(),
                });
            }
            if buf[7] <= 1 {
                return Err(PacketError::TtlExpired(buf[7]));
            }
            buf[7] -= 1;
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
            if buf.len() < 20 || usize::from(buf[0] & 0x0F) * 4 < 20 {
                return Err(PacketError::TooShort {
                    version: 4,
                    len: buf.len(),
                });
            }
            Ok(4)
        }
        6 => {
            if buf.len() < 40 {
                return Err(PacketError::TooShort {
                    version: 6,
                    len: buf.len(),
                });
            }
            Ok(6)
        }
        v => Err(PacketError::UnknownVersion(v)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_checksum() {
        let mut bytes = [0u8; 20];
        bytes[0] = 0x45;
        bytes[8] = 64;
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let csum = net_raw::internet_checksum(&bytes);
        bytes[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(net_raw::internet_checksum(&bytes), 0);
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
