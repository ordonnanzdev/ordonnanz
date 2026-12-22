//! A destination an outbound dials: a host and a port.
//!
//! The type exists in `core` because a codec receives a target and never a routing policy;
//! the address family decides how the target is encoded on the wire.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The host part of a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    /// A domain name, at most 255 bytes on the wire.
    Domain(String),
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
}

impl Host {
    /// The host rendered for logs.
    pub fn as_text(&self) -> String {
        match self {
            Self::Domain(name) => name.clone(),
            Self::Ipv4(address) => address.to_string(),
            Self::Ipv6(address) => address.to_string(),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(name) => formatter.write_str(name),
            Self::Ipv4(address) => write!(formatter, "{address}"),
            Self::Ipv6(address) => write!(formatter, "{address}"),
        }
    }
}

/// A destination: how to reach it, not how to route it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Host to dial.
    pub host: Host,
    /// Port to dial.
    pub port: u16,
}

impl Target {
    /// Build a target.
    pub fn new(host: Host, port: u16) -> Self {
        Self { host, port }
    }

    /// Build a target from an IP address.
    pub fn from_ip(address: IpAddr, port: u16) -> Self {
        let host = match address {
            IpAddr::V4(address) => Host::Ipv4(address),
            IpAddr::V6(address) => Host::Ipv6(address),
        };
        Self { host, port }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ipv6(_) => write!(formatter, "[{}]:{}", self.host, self.port),
            _ => write!(formatter, "{}:{}", self.host, self.port),
        }
    }
}
