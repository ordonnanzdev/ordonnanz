//! SOCKS5 address format, shared by every protocol that carries a target.
//!
//! One encoder means Shadowsocks 2022, Trojan and VLESS cannot disagree about how a domain,
//! an IPv4 address or an IPv6 address is written.

use ordonnanz_core::{Host, Target};

/// Why an address could not be parsed.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum AddressError {
    /// The buffer ended in the middle of an address.
    #[error("address is truncated")]
    Truncated,
    /// The address type byte is not 1, 3 or 4.
    #[error("unknown address type {0}")]
    UnknownType(u8),
    /// A domain name was longer than the one-byte length can express.
    #[error("domain name is longer than 255 bytes")]
    DomainTooLong,
}

/// Write a target in SOCKS5 format: ATYP, address, port.
///
/// # Errors
///
/// Returns [`AddressError::DomainTooLong`] for a name longer than 255 bytes.
pub fn encode(target: &Target) -> Result<Vec<u8>, AddressError> {
    let mut bytes = encode_host(&target.host)?;
    bytes.extend_from_slice(&target.port.to_be_bytes());
    Ok(bytes)
}

fn encode_host(host: &Host) -> Result<Vec<u8>, AddressError> {
    let mut bytes = Vec::with_capacity(1 + 1 + 255);
    match host {
        Host::Ipv4(address) => {
            bytes.push(1);
            bytes.extend_from_slice(&address.octets());
        }
        Host::Domain(name) => {
            let name = name.as_bytes();
            if name.len() > 255 {
                return Err(AddressError::DomainTooLong);
            }
            bytes.push(3);
            bytes.push(name.len() as u8);
            bytes.extend_from_slice(name);
        }
        Host::Ipv6(address) => {
            bytes.push(4);
            bytes.extend_from_slice(&address.octets());
        }
    }
    Ok(bytes)
}

/// Read a target in SOCKS5 format, returning it with the number of bytes consumed.
///
/// # Errors
///
/// Returns [`AddressError`] when the buffer is truncated or the type is unknown.
pub fn decode(bytes: &[u8]) -> Result<(Target, usize), AddressError> {
    let (host, consumed) = decode_host(bytes)?;
    let port_bytes = bytes
        .get(consumed..consumed + 2)
        .ok_or(AddressError::Truncated)?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    Ok((Target::new(host, port), consumed + 2))
}

fn decode_host(bytes: &[u8]) -> Result<(Host, usize), AddressError> {
    let address_type = *bytes.first().ok_or(AddressError::Truncated)?;
    match address_type {
        1 => {
            let octets = bytes.get(1..5).ok_or(AddressError::Truncated)?;
            let mut address = [0_u8; 4];
            address.copy_from_slice(octets);
            Ok((Host::Ipv4(address.into()), 5))
        }
        3 => {
            let length = usize::from(*bytes.get(1).ok_or(AddressError::Truncated)?);
            let name = bytes.get(2..2 + length).ok_or(AddressError::Truncated)?;
            let name = std::str::from_utf8(name)
                .map_err(|_| AddressError::Truncated)?
                .to_string();
            Ok((Host::Domain(name), 2 + length))
        }
        4 => {
            let octets = bytes.get(1..17).ok_or(AddressError::Truncated)?;
            let mut address = [0_u8; 16];
            address.copy_from_slice(octets);
            Ok((Host::Ipv6(address.into()), 17))
        }
        other => Err(AddressError::UnknownType(other)),
    }
}

/// Write a target in VLESS order: port first, then the VLESS address.
///
/// VLESS uses its own address type codes (1 = IPv4, 2 = domain, 3 = IPv6), which differ
/// from SOCKS5 for domains and IPv6.
///
/// # Errors
///
/// Returns [`AddressError::DomainTooLong`] for a name longer than 255 bytes.
pub fn encode_port_then_address(target: &Target) -> Result<Vec<u8>, AddressError> {
    let mut bytes = target.port.to_be_bytes().to_vec();
    match &target.host {
        Host::Ipv4(address) => {
            bytes.push(1);
            bytes.extend_from_slice(&address.octets());
        }
        Host::Domain(name) => {
            let name = name.as_bytes();
            if name.len() > 255 {
                return Err(AddressError::DomainTooLong);
            }
            bytes.push(2);
            bytes.push(name.len() as u8);
            bytes.extend_from_slice(name);
        }
        Host::Ipv6(address) => {
            bytes.push(3);
            bytes.extend_from_slice(&address.octets());
        }
    }
    Ok(bytes)
}

/// Read a target in VLESS order (port, then the VLESS address).
///
/// # Errors
///
/// Returns [`AddressError`] when the buffer is truncated or the type is unknown.
pub fn decode_port_then_address(bytes: &[u8]) -> Result<(Target, usize), AddressError> {
    let port_bytes = bytes.get(0..2).ok_or(AddressError::Truncated)?;
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    let after_port = bytes.get(2..).ok_or(AddressError::Truncated)?;
    let address_type = *after_port.first().ok_or(AddressError::Truncated)?;
    let (host, consumed) = match address_type {
        1 => {
            let octets = after_port.get(1..5).ok_or(AddressError::Truncated)?;
            let mut address = [0_u8; 4];
            address.copy_from_slice(octets);
            (Host::Ipv4(address.into()), 5)
        }
        2 => {
            let length = usize::from(*after_port.get(1).ok_or(AddressError::Truncated)?);
            let name = after_port
                .get(2..2 + length)
                .ok_or(AddressError::Truncated)?;
            let name = std::str::from_utf8(name)
                .map_err(|_| AddressError::Truncated)?
                .to_string();
            (Host::Domain(name), 2 + length)
        }
        3 => {
            let octets = after_port.get(1..17).ok_or(AddressError::Truncated)?;
            let mut address = [0_u8; 16];
            address.copy_from_slice(octets);
            (Host::Ipv6(address.into()), 17)
        }
        other => return Err(AddressError::UnknownType(other)),
    };
    Ok((Target::new(host, port), 2 + consumed))
}
#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(target: Target) {
        let encoded = encode(&target).expect("target encodes");
        let (decoded, consumed) = decode(&encoded).expect("target decodes");
        assert_eq!(decoded, target);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn addresses_round_trip_in_all_three_families() {
        round_trip(Target::new(Host::Domain("example.com".to_string()), 443));
        round_trip(Target::new(
            Host::Ipv4("192.0.2.10".parse().expect("fixture address")),
            1080,
        ));
        round_trip(Target::new(
            Host::Ipv6("2001:db8::1".parse().expect("fixture address")),
            53,
        ));
    }

    #[test]
    fn layout_matches_socks5() {
        let target = Target::new(Host::Domain("a.example".to_string()), 0x1234);
        let bytes = encode(&target).expect("target encodes");
        assert_eq!(bytes[0], 3);
        assert_eq!(bytes[1], 9);
        assert_eq!(&bytes[2..11], b"a.example");
        assert_eq!(&bytes[11..13], &[0x12, 0x34]);
    }

    #[test]
    fn truncated_and_unknown_addresses_are_refused() {
        assert_eq!(decode(&[]), Err(AddressError::Truncated));
        assert_eq!(decode(&[9, 1, 2]), Err(AddressError::UnknownType(9)));
        assert_eq!(decode(&[1, 10, 0]), Err(AddressError::Truncated));
        assert_eq!(decode(&[3, 5, b'a']), Err(AddressError::Truncated));
    }

    #[test]
    fn a_domain_that_does_not_fit_the_length_byte_is_refused() {
        let target = Target::new(Host::Domain("a".repeat(256)), 443);
        assert_eq!(encode(&target), Err(AddressError::DomainTooLong));
    }

    #[test]
    fn port_then_address_round_trips_every_host_kind() {
        for target in [
            Target::new(Host::Domain("example.com".to_string()), 443),
            Target::new(Host::Ipv4("203.0.113.9".parse().expect("ip")), 80),
            Target::new(Host::Ipv6("2001:db8::1".parse().expect("ip")), 8443),
        ] {
            let encoded = encode_port_then_address(&target).expect("encodes");
            assert_eq!(&encoded[..2], &target.port.to_be_bytes());
            let expected_type = match &target.host {
                Host::Ipv4(_) => 1,
                Host::Domain(_) => 2,
                Host::Ipv6(_) => 3,
            };
            assert_eq!(encoded[2], expected_type);
            let (decoded, consumed) = decode_port_then_address(&encoded).expect("decodes");
            assert_eq!(decoded, target);
            assert_eq!(consumed, encoded.len());
        }
        assert_eq!(
            encode_port_then_address(&Target::new(Host::Domain("x".repeat(256)), 1)),
            Err(AddressError::DomainTooLong)
        );
        assert_eq!(
            decode_port_then_address(&[0, 53, 9]),
            Err(AddressError::UnknownType(9))
        );
        assert_eq!(decode_port_then_address(&[0]), Err(AddressError::Truncated));
    }
}
