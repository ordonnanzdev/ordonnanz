//! Classify the security capabilities of a configured outbound before dialing.
//! A TLS or QUIC capability is not evidence that the peer negotiated a hybrid group.

use crate::model::{Outbound, OutboundKind};

/// Key establishment available on a configured egress path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchangeCapability {
    /// Native VLESS Encryption requires a hybrid exchange.
    Hybrid,
    /// The authenticated TLS handshake selects the group, possibly over QUIC.
    TlsNegotiable,
    /// Standard WireGuard uses X25519.
    ClassicalX25519,
    /// The protocol derives session keys from a long-lived shared secret.
    SymmetricOnly,
    /// The configured connection has no encrypted key exchange.
    Unencrypted,
    /// The configured option is unsupported or invalid.
    Unknown,
}

/// Mechanism that can authenticate the upstream peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAuthentication {
    /// A configured classical public key.
    ClassicalPublicKey,
    /// A configured ML-KEM public key confirmed by the protected handshake.
    MlKemKeyConfirmation,
    /// A shared secret confirms the peer.
    SymmetricSharedSecret,
    /// The TLS or REALITY handshake authenticates the peer.
    Tls,
    /// The connector has no cryptographic server authentication.
    None,
    /// The configuration cannot be classified.
    Unknown,
}

/// Configured key establishment and upstream peer authentication capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundPosture {
    /// Key establishment capability.
    pub key_exchange: KeyExchangeCapability,
    /// Upstream authentication mechanism.
    pub authentication: PeerAuthentication,
}

impl OutboundPosture {
    /// Whether this path can enforce the profile's hybrid exchange requirement.
    pub const fn supports_required_hybrid(self) -> bool {
        matches!(
            self.key_exchange,
            KeyExchangeCapability::Hybrid | KeyExchangeCapability::TlsNegotiable
        )
    }

    /// Warning for a known non-hybrid path. Negotiable paths must report their
    /// actual handshake outcome separately.
    pub const fn warning(self) -> Option<&'static str> {
        match self.key_exchange {
            KeyExchangeCapability::ClassicalX25519 => Some(
                "WireGuard uses classical X25519 key exchange. Choose a hybrid-capable outbound if you require hybrid key exchange.",
            ),
            KeyExchangeCapability::SymmetricOnly => Some(
                "This outbound uses a long-lived shared secret and does not perform hybrid key exchange.",
            ),
            KeyExchangeCapability::Unencrypted => Some(
                "This outbound has no encrypted key exchange. Ask your provider for a profile with authenticated hybrid encryption.",
            ),
            KeyExchangeCapability::Hybrid
            | KeyExchangeCapability::TlsNegotiable
            | KeyExchangeCapability::Unknown => None,
        }
    }
}

impl Outbound {
    /// Describe the configured protection. Successful negotiation must be
    /// observed separately before reporting a connection as hybrid.
    pub fn post_quantum_posture(&self) -> OutboundPosture {
        use KeyExchangeCapability as Kex;
        use PeerAuthentication as Auth;

        let (key_exchange, authentication) = match self.kind {
            OutboundKind::Wireguard => (Kex::ClassicalX25519, Auth::ClassicalPublicKey),
            OutboundKind::Vmess | OutboundKind::Shadowsocks => {
                (Kex::SymmetricOnly, Auth::SymmetricSharedSecret)
            }
            OutboundKind::Trojan
            | OutboundKind::Anytls
            | OutboundKind::Hysteria2
            | OutboundKind::Tuic => (Kex::TlsNegotiable, Auth::Tls),
            OutboundKind::Http if self.tls.is_some() => (Kex::TlsNegotiable, Auth::Tls),
            OutboundKind::Http | OutboundKind::Socks => (Kex::Unencrypted, Auth::None),
            OutboundKind::Vless => {
                match ordonnanz_core::vless_encryption::parse(self.encryption.as_deref()) {
                    Ok(Some(_)) if self.tls.is_some() => (Kex::Hybrid, Auth::Tls),
                    Ok(Some(key)) if key.as_bytes().len() == 32 => {
                        (Kex::Hybrid, Auth::ClassicalPublicKey)
                    }
                    Ok(Some(_)) => (Kex::Hybrid, Auth::MlKemKeyConfirmation),
                    Ok(None) if self.tls.is_some() => (Kex::TlsNegotiable, Auth::Tls),
                    Ok(None) => (Kex::Unencrypted, Auth::None),
                    Err(_) => (Kex::Unknown, Auth::Unknown),
                }
            }
        };
        OutboundPosture {
            key_exchange,
            authentication,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_protocol_has_an_explicit_configured_posture() {
        use KeyExchangeCapability as Kex;
        use PeerAuthentication as Auth;

        for (kind, key_exchange, authentication) in [
            ("wireguard", Kex::ClassicalX25519, Auth::ClassicalPublicKey),
            ("vless", Kex::Unencrypted, Auth::None),
            ("vmess", Kex::SymmetricOnly, Auth::SymmetricSharedSecret),
            ("trojan", Kex::TlsNegotiable, Auth::Tls),
            (
                "shadowsocks",
                Kex::SymmetricOnly,
                Auth::SymmetricSharedSecret,
            ),
            ("hysteria2", Kex::TlsNegotiable, Auth::Tls),
            ("tuic", Kex::TlsNegotiable, Auth::Tls),
            ("anytls", Kex::TlsNegotiable, Auth::Tls),
            ("socks", Kex::Unencrypted, Auth::None),
            ("http", Kex::Unencrypted, Auth::None),
        ] {
            let config: Outbound =
                serde_json::from_value(json!({"type": kind, "tag": "sample"})).unwrap();
            let posture = config.post_quantum_posture();
            assert_eq!(
                posture,
                OutboundPosture {
                    key_exchange,
                    authentication
                },
                "{kind}"
            );
            assert_eq!(
                posture.supports_required_hybrid(),
                key_exchange == Kex::TlsNegotiable,
                "{kind}"
            );
            assert_eq!(
                posture.warning().is_some(),
                key_exchange != Kex::TlsNegotiable,
                "{kind}"
            );
        }
    }

    #[test]
    fn authenticated_http_and_inner_vless_are_explicit_capabilities() {
        let config: Outbound = serde_json::from_value(json!({
            "type": "http", "tag": "sample", "tls": {"server_name": "example.invalid"}
        }))
        .unwrap();
        assert_eq!(
            config.post_quantum_posture().key_exchange,
            KeyExchangeCapability::TlsNegotiable
        );
        let config: Outbound = serde_json::from_value(json!({
            "type": "vless", "tag": "sample",
            "encryption": "mlkem768x25519plus.native.1rtt.CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        })).unwrap();
        assert_eq!(
            config.post_quantum_posture(),
            OutboundPosture {
                key_exchange: KeyExchangeCapability::Hybrid,
                authentication: PeerAuthentication::ClassicalPublicKey,
            }
        );
        assert!(config.post_quantum_posture().warning().is_none());
    }
}
