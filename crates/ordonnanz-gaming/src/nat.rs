//! G-08 NAT and console mode: NAT classification, regression check, port checks and
//! UPnP/NAT-PMP/PCP guidance.

use serde::{Deserialize, Serialize};

/// NAT mapping behaviour (RFC 4787).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatMapping {
    /// Endpoint-independent mapping.
    EndpointIndependent,
    /// Address-dependent mapping.
    AddressDependent,
    /// Address-and-port-dependent mapping.
    AddressAndPortDependent,
}

/// NAT filtering behaviour (RFC 4787).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatFiltering {
    /// Endpoint-independent filtering.
    EndpointIndependent,
    /// Address-dependent filtering.
    AddressDependent,
    /// Address-and-port-dependent filtering.
    AddressAndPortDependent,
}

/// Simplified NAT type used for peer-hosted regression checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatType {
    /// Open (endpoint-independent mapping + filtering).
    Open,
    /// Moderate (one endpoint-independent side, or port-restricted).
    Moderate,
    /// Strict (address/port dependent mapping and filtering).
    Strict,
}

/// Complete NAT assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatAssessment {
    /// Mapping policy.
    pub mapping: NatMapping,
    /// Filtering policy.
    pub filtering: NatFiltering,
    /// Public address observed for this path, when known.
    #[serde(default)]
    pub public_address: Option<String>,
}

impl NatAssessment {
    /// Classify the NAT type from mapping/filtering policies.
    pub fn nat_type(&self) -> NatType {
        let mapping_independent = self.mapping == NatMapping::EndpointIndependent;
        let filtering_independent = self.filtering == NatFiltering::EndpointIndependent;
        if mapping_independent && filtering_independent {
            NatType::Open
        } else if mapping_independent || filtering_independent {
            NatType::Moderate
        } else {
            NatType::Strict
        }
    }

    /// Whether switching to this assessment regresses reachability relative to `previous`.
    pub fn is_regression_from(&self, previous: &Self) -> bool {
        self.nat_type() > previous.nat_type()
    }
}

/// One console/game port reachability check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortProbe {
    /// Port number.
    pub port: u16,
    /// Protocol (`udp` or `tcp`).
    pub protocol: String,
    /// Whether an unsolicited inbound packet reached the host.
    pub reachable: bool,
    /// Observed failure reason, when unreachable.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Suggested mapping mechanism.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    /// Protocol.
    pub protocol: String,
    /// Internal port.
    pub internal_port: u16,
    /// External port (same as internal by default).
    pub external_port: u16,
    /// Suggested mechanism (`upnp`, `nat_pmp`, `pcp` or `manual`).
    pub mechanism: String,
}

/// Console mode guidance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatGuidance {
    /// Whether every checked port is reachable without extra mapping.
    pub all_reachable: bool,
    /// Mapping recommendations for failed checks.
    pub mappings: Vec<PortMapping>,
    /// Human-readable guidance lines.
    pub advice: Vec<String>,
    /// Whether the console route needs the gateway/router path (no client TUN).
    pub router_required: bool,
}

/// Evaluate port probes and produce UPnP/NAT-PMP/PCP guidance.
pub fn guide_ports(probes: &[PortProbe]) -> NatGuidance {
    let mut mappings = Vec::new();
    let mut advice = Vec::new();
    let mut all_reachable = !probes.is_empty();
    for probe in probes {
        if probe.port == 0 {
            all_reachable = false;
            continue;
        }
        if probe.reachable {
            continue;
        }
        all_reachable = false;
        let protocol = match probe.protocol.to_ascii_lowercase().as_str() {
            "tcp" => "tcp".to_string(),
            _ => "udp".to_string(),
        };
        mappings.push(PortMapping {
            protocol: protocol.clone(),
            internal_port: probe.port,
            external_port: probe.port,
            mechanism: "nat_pmp".to_string(),
        });
        mappings.push(PortMapping {
            protocol: protocol.clone(),
            internal_port: probe.port,
            external_port: probe.port,
            mechanism: "upnp".to_string(),
        });
        mappings.push(PortMapping {
            protocol: protocol.clone(),
            internal_port: probe.port,
            external_port: probe.port,
            mechanism: "pcp".to_string(),
        });
        advice.push(format!(
            "forward {} {} to the console LAN address via NAT-PMP/UPnP, PCP or a manual rule",
            protocol, probe.port
        ));
        if let Some(reason) = &probe.reason {
            advice.push(format!("port {} check reported: {reason}", probe.port));
        }
    }
    if probes.is_empty() {
        advice.push(
            "no port checks supplied; run the console NAT check before claiming reachability"
                .to_string(),
        );
    } else if all_reachable {
        advice.push("all checked ports are reachable without extra mapping".to_string());
    }
    NatGuidance {
        all_reachable,
        mappings,
        advice,
        router_required: true,
    }
}
