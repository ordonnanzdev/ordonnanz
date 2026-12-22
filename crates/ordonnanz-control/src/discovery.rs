//! Resolver discovery from local network configuration (`D-02`).
//!
//! Discovery reads only data the caller supplies (DHCP option 6 payloads, DHCPv6 DNS
//! option 23 payloads, IPv6 RDNSS option 25 payloads, `resolv.conf` text and PTR/known-list
//! answers) and normalizes addresses before recording them in `local_observation` with
//! source and timestamp. Nothing here performs network I/O or reads the process environment.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// Where a discovered resolver address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiscoverySource {
    /// IPv4 DHCP option 6 (recorded as `local`, the catalog's local-network source).
    Dhcp4,
    /// IPv6 router-advertisement RDNSS option 25.
    Rdnss,
    /// DHCPv6 DNS servers option 23.
    Dhcp6,
    /// Reverse PTR lookup observation.
    Ptr,
    /// `resolv.conf` or another local file/list.
    Local,
    /// Active probe observation.
    Probe,
}

impl DiscoverySource {
    /// Storage value accepted by the `local_observation` check constraint.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dhcp4 | Self::Local => "local",
            Self::Rdnss => "rdnss",
            Self::Dhcp6 => "dhcpv6",
            Self::Ptr => "ptr",
            Self::Probe => "probe",
        }
    }
}

/// Why discovery data could not be parsed or recorded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// A DHCP option was truncated or declared an invalid length.
    #[error("malformed {kind}: {reason}")]
    Malformed {
        /// Input kind.
        kind: &'static str,
        /// What is wrong.
        reason: String,
    },
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
}

impl From<rusqlite::Error> for DiscoveryError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

/// Parse DHCPv4 option 6 from a full DHCP/DHCPv4 options blob (starting at magic cookie or
/// the options section). Returns addresses in wire order without duplicates.
///
/// # Errors
///
/// Returns [`DiscoveryError::Malformed`] for truncated options or a non-multiple-of-four
/// option 6 length.
pub fn parse_dhcp_option6(payload: &[u8]) -> Result<Vec<Ipv4Addr>, DiscoveryError> {
    let options = if payload.len() >= 240 {
        payload.get(240..).unwrap_or_default()
    } else {
        payload
    };
    let mut addresses = Vec::new();
    let mut cursor = 0_usize;
    while cursor < options.len() {
        let code = options[cursor];
        cursor += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            break;
        }
        let Some(length) = options.get(cursor).copied() else {
            return Err(DiscoveryError::Malformed {
                kind: "DHCPv4 options",
                reason: "missing option length".to_string(),
            });
        };
        cursor += 1;
        let end = cursor + usize::from(length);
        let Some(value) = options.get(cursor..end) else {
            return Err(DiscoveryError::Malformed {
                kind: "DHCPv4 options",
                reason: format!("option {code} is truncated"),
            });
        };
        if code == 6 {
            if !length.is_multiple_of(4) {
                return Err(DiscoveryError::Malformed {
                    kind: "DHCPv4 option 6",
                    reason: format!("length {length} is not a multiple of four"),
                });
            }
            for chunk in value.chunks_exact(4) {
                let address = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        cursor = end;
    }
    Ok(addresses)
}

/// Parse DHCPv6 DNS servers (option 23) or RDNSS (option 25) from an option payload.
///
/// The DHCPv6 option pair is encoded as two-byte code, two-byte length, then value.
///
/// # Errors
///
/// Returns [`DiscoveryError::Malformed`] for truncated options or a non-16-byte-multiple
/// address list.
pub fn parse_dhcpv6_option(
    payload: &[u8],
    wanted_code: u16,
) -> Result<Vec<Ipv6Addr>, DiscoveryError> {
    let kind = if wanted_code == 23 {
        "DHCPv6 option 23"
    } else {
        "DHCPv6 RDNSS option 25"
    };
    let mut addresses = Vec::new();
    let mut cursor = 0_usize;
    while cursor < payload.len() {
        let Some(code_bytes) = payload.get(cursor..cursor + 2) else {
            return Err(DiscoveryError::Malformed {
                kind,
                reason: "truncated option code".to_string(),
            });
        };
        let code = u16::from_be_bytes([code_bytes[0], code_bytes[1]]);
        cursor += 2;
        let Some(length_bytes) = payload.get(cursor..cursor + 2) else {
            return Err(DiscoveryError::Malformed {
                kind,
                reason: "truncated option length".to_string(),
            });
        };
        let length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
        cursor += 2;
        let end = cursor + length;
        let Some(value) = payload.get(cursor..end) else {
            return Err(DiscoveryError::Malformed {
                kind,
                reason: format!("option {code} is truncated"),
            });
        };
        if code == wanted_code {
            let data = if code == 23 && length.is_multiple_of(16) {
                value
            } else if code == 25 && length >= 22 {
                // RDNSS: 4 reserved, 4 lifetime, then one or more 16-byte addresses.
                &value[8..]
            } else if code == 25 {
                return Err(DiscoveryError::Malformed {
                    kind,
                    reason: format!("RDNSS length {length} is too short"),
                });
            } else {
                return Err(DiscoveryError::Malformed {
                    kind,
                    reason: format!("length {length} is not a multiple of sixteen"),
                });
            };
            if !data.len().is_multiple_of(16) {
                return Err(DiscoveryError::Malformed {
                    kind,
                    reason: "address list is not a multiple of sixteen".to_string(),
                });
            }
            for chunk in data.chunks_exact(16) {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(chunk);
                let address = Ipv6Addr::from(octets);
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
        }
        cursor = end;
    }
    Ok(addresses)
}

/// Parse `resolv.conf` text, returning nameserver addresses in file order.
///
/// # Errors
///
/// Returns [`DiscoveryError::Malformed`] when a `nameserver` line does not contain a valid
/// IP literal.
pub fn parse_resolv_conf(text: &str) -> Result<Vec<IpAddr>, DiscoveryError> {
    let mut addresses = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        let Some(keyword) = fields.next() else {
            continue;
        };
        if !keyword.eq_ignore_ascii_case("nameserver") {
            continue;
        }
        let Some(value) = fields.next() else {
            return Err(DiscoveryError::Malformed {
                kind: "resolv.conf",
                reason: format!("line {} has no nameserver address", index + 1),
            });
        };
        let address: IpAddr = value.parse().map_err(|_| DiscoveryError::Malformed {
            kind: "resolv.conf",
            reason: format!("line {}: `{value}` is not an IP address", index + 1),
        })?;
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Normalize a discovered address list, preserving first-seen order and dropping duplicates.
pub fn normalize(addresses: &[IpAddr]) -> Vec<IpAddr> {
    let mut normalized = Vec::with_capacity(addresses.len());
    for address in addresses {
        if !normalized.contains(address) {
            normalized.push(*address);
        }
    }
    normalized
}

/// A normalized discovered resolver ready to record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryRecord {
    /// Resolver address.
    pub ip: IpAddr,
    /// Optional ASN attached by the discovery source.
    #[serde(default)]
    pub asn: Option<i64>,
    /// Transport protocol label (`udp53` by default).
    #[serde(default = "default_proto")]
    pub proto: String,
    /// Observation source.
    pub source: DiscoverySource,
    /// Observation timestamp (ISO 8601 or caller-owned deterministic string).
    pub seen_at: String,
}

fn default_proto() -> String {
    "udp53".to_string()
}

/// Record normalized observations into `local_observation`, ignoring exact duplicates.
///
/// # Errors
///
/// Returns [`DiscoveryError`] for malformed records or SQLite failures.
pub fn record_observations(
    connection: &Connection,
    records: &[DiscoveryRecord],
) -> Result<usize, DiscoveryError> {
    let mut inserted = 0_usize;
    for record in records {
        if record.ip.is_unspecified() || record.ip.is_multicast() {
            return Err(DiscoveryError::Malformed {
                kind: "discovery record",
                reason: format!("{} is not a usable resolver address", record.ip),
            });
        }
        if record.proto.trim().is_empty() || record.seen_at.trim().is_empty() {
            return Err(DiscoveryError::Malformed {
                kind: "discovery record",
                reason: "proto and seen_at must not be empty".to_string(),
            });
        }
        let changed = connection.execute(
            "INSERT OR IGNORE INTO local_observation (ip, asn, proto, seen_at, source)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                record.ip.to_string(),
                record.asn,
                record.proto,
                record.seen_at,
                record.source.as_str()
            ],
        )?;
        inserted += changed;
    }
    Ok(inserted)
}

/// One stored local observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationRow {
    /// Observed resolver address.
    pub ip: String,
    /// Optional ASN supplied by discovery.
    pub asn: Option<i64>,
    /// Storage source value.
    pub source: String,
    /// Observation timestamp.
    pub seen_at: String,
}

/// Query recorded observations for one address ordered by `seen_at`.
///
/// # Errors
///
/// Returns SQLite errors.
pub fn observations_for(
    connection: &Connection,
    ip: &str,
) -> Result<Vec<ObservationRow>, DiscoveryError> {
    let mut statement = connection.prepare(
        "SELECT ip, asn, source, seen_at FROM local_observation WHERE ip = ?1 ORDER BY seen_at, source",
    )?;
    let rows = statement
        .query_map([ip], |row| {
            Ok(ObservationRow {
                ip: row.get(0)?,
                asn: row.get(1)?,
                source: row.get(2)?,
                seen_at: row.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        dhcp4_options_hex: String,
        dhcpv6_option23_hex: String,
        dhcpv6_option25_hex: String,
        resolv_conf: String,
        expected_v4: Vec<String>,
        expected_v6_dhcp: Vec<String>,
        expected_v6_rdnss: Vec<String>,
        expected_resolv: Vec<String>,
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| {
                let high = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let low = (pair[1] as char).to_digit(16).expect("hex") as u8;
                (high << 4) | low
            })
            .collect()
    }

    #[test]
    fn discovery_fixture_parses_and_records_observations() {
        let raw = include_str!("../../../tests/fixtures/dns/discovery.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture");
        let v4 = parse_dhcp_option6(&hex_bytes(&fixture.dhcp4_options_hex)).expect("v4");
        assert_eq!(
            v4.iter().map(ToString::to_string).collect::<Vec<_>>(),
            fixture.expected_v4
        );
        let v6_dhcp =
            parse_dhcpv6_option(&hex_bytes(&fixture.dhcpv6_option23_hex), 23).expect("v6");
        assert_eq!(
            v6_dhcp.iter().map(ToString::to_string).collect::<Vec<_>>(),
            fixture.expected_v6_dhcp
        );
        let v6_rdnss =
            parse_dhcpv6_option(&hex_bytes(&fixture.dhcpv6_option25_hex), 25).expect("rdnss");
        assert_eq!(
            v6_rdnss.iter().map(ToString::to_string).collect::<Vec<_>>(),
            fixture.expected_v6_rdnss
        );
        let resolv = parse_resolv_conf(&fixture.resolv_conf).expect("resolv");
        assert_eq!(
            resolv.iter().map(ToString::to_string).collect::<Vec<_>>(),
            fixture.expected_resolv
        );
        let combined: Vec<IpAddr> = v4
            .iter()
            .copied()
            .map(IpAddr::V4)
            .chain(v6_dhcp.iter().copied().map(IpAddr::V6))
            .chain(resolv.iter().copied())
            .chain(resolv.iter().copied())
            .collect();
        let normalized = normalize(&combined);
        assert_eq!(normalized.len(), combined.len() - resolv.len());

        let database = Database::open_in_memory().expect("migrates");
        let records: Vec<DiscoveryRecord> = [
            (IpAddr::V4(v4[0]), DiscoverySource::Dhcp4),
            (IpAddr::V6(v6_dhcp[0]), DiscoverySource::Dhcp6),
            (IpAddr::V6(v6_rdnss[0]), DiscoverySource::Rdnss),
            (resolv[0], DiscoverySource::Local),
        ]
        .into_iter()
        .map(|(ip, source)| DiscoveryRecord {
            ip,
            asn: None,
            proto: "udp53".to_string(),
            source,
            seen_at: "2026-12-14T00:00:00Z".to_string(),
        })
        .collect();
        assert_eq!(
            record_observations(database.connection(), &records).expect("records"),
            4
        );
        assert_eq!(
            record_observations(database.connection(), &records).expect("idempotent"),
            0
        );
        let rows = observations_for(database.connection(), &v4[0].to_string()).expect("query rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].source, "local");
        assert!(parse_dhcp_option6(&[6, 3, 1, 2, 3]).is_err());
        assert!(parse_resolv_conf("nameserver not-an-ip\n").is_err());
        assert!(
            record_observations(
                database.connection(),
                &[DiscoveryRecord {
                    ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    asn: None,
                    proto: "udp53".to_string(),
                    source: DiscoverySource::Local,
                    seen_at: "t".to_string(),
                }]
            )
            .is_err()
        );
    }
}
