//! Convert observed outbound evidence to the public connection summary.
//! Unknown or mixed routes are never promoted to a hybrid connection.

use ordonnanz_client_core::{connector::OutboundConfig, outbound::TlsAuthentication};
use ordonnanz_control::daemon::{
    PostQuantumAuthentication as Authentication, PostQuantumKeyExchange as Exchange,
    PostQuantumPolicy, PostQuantumStatus,
};
use ordonnanz_transport::tls::handshake::TlsKeyExchange;

pub(crate) fn summarize<'a>(
    mut outbounds: impl Iterator<Item = &'a OutboundConfig>,
) -> Option<PostQuantumStatus> {
    let mut status = observe(outbounds.next()?);
    for outbound in outbounds {
        let next = observe(outbound);
        if status.key_exchange != next.key_exchange {
            status.key_exchange = Exchange::Unknown;
        }
        if status.authentication != next.authentication {
            status.authentication = Authentication::Unknown;
        }
        if status.protocol != next.protocol {
            status.protocol = None;
        }
        if status.downgraded != next.downgraded {
            status.downgraded = None;
        }
        if next.policy == PostQuantumPolicy::Require {
            status.policy = PostQuantumPolicy::Require;
        }
    }
    Some(status)
}

fn observe(outbound: &OutboundConfig) -> PostQuantumStatus {
    let kind = if outbound.kind() == "ss" {
        "shadowsocks"
    } else {
        outbound.kind()
    };
    let mut status = PostQuantumStatus {
        key_exchange: Exchange::Unknown,
        authentication: Authentication::Unknown,
        protocol: Some(kind.to_owned()),
        downgraded: None,
        policy: if outbound.requires_hybrid_key_exchange() {
            PostQuantumPolicy::Require
        } else {
            PostQuantumPolicy::Warn
        },
    };
    if let Some(tls) = outbound.tls().and_then(|tls| tls.latest_negotiation()) {
        let hybrid = tls.key_exchange == TlsKeyExchange::X25519MlKem768;
        status.key_exchange = if hybrid {
            Exchange::Hybrid
        } else {
            Exchange::Classical
        };
        status.authentication = match tls.authentication {
            TlsAuthentication::Classical => Authentication::Classical,
            TlsAuthentication::MlDsa65Certificate | TlsAuthentication::RealityPqv => {
                Authentication::PostQuantum
            }
        };
        status.downgraded = Some(!hybrid);
    }
    if !outbound.post_quantum().confirmed() {
        return status;
    }
    if matches!(kind, "vmess" | "shadowsocks") {
        status.key_exchange = if outbound.tls().is_some() {
            Exchange::Unknown
        } else {
            Exchange::SymmetricPsk
        };
        status.authentication = if outbound.tls().is_some() {
            Authentication::Unknown
        } else {
            Authentication::SymmetricPsk
        };
        return status;
    }
    let inner = outbound.as_vless().and_then(|config| {
        ordonnanz_core::vless_encryption::parse(config.encryption.as_deref())
            .ok()
            .flatten()
    });
    if let Some(key) = inner {
        let authentication = if key.as_bytes().len() == 32 {
            Authentication::Classical
        } else {
            Authentication::PostQuantum
        };
        if outbound.tls().is_none() {
            status.key_exchange = Exchange::Hybrid;
            status.authentication = authentication;
        } else {
            if status.key_exchange != Exchange::Hybrid {
                status.key_exchange = Exchange::Unknown;
            }
            if status.authentication != authentication {
                status.authentication = Authentication::Unknown;
            }
        }
    } else if outbound.tls().is_none() {
        status.key_exchange = Exchange::None;
        status.authentication = Authentication::None;
    }
    status
}
