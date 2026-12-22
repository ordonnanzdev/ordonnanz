//! The platform seam, and the fail-closed order of operations.
//!
//! A platform installs four things: a drop rule, routes, DNS capture and one narrow permit
//! for the server endpoint. The order is the safety property: the drop rule goes in before
//! any route is touched, and it stays installed through teardown, so a crash or a failed
//! apply leaves the machine closed rather than open.
//!
//! Invariants: no route mutation precedes the drop rule; exactly one permit exists; teardown
//! keeps the drop rule and removes the permit last.

use std::net::{IpAddr, SocketAddr};

/// An address family the tunnel must account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// How IPv6 is handled. There is deliberately no "auto": a family is either tunnelled,
/// blocked or translated, and the choice is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6Policy {
    /// Drop IPv6 traffic while the tunnel is up.
    Block,
    /// Carry IPv6 inside the tunnel.
    Tunnel,
    /// Translate where the platform supports it.
    Nat64,
}

impl Ipv6Policy {
    /// Parse the configuration spelling. `auto` is rejected on purpose.
    pub fn from_name(name: &str) -> Result<Self, PlatformError> {
        match name {
            "block" => Ok(Self::Block),
            "tunnel" => Ok(Self::Tunnel),
            "nat64" => Ok(Self::Nat64),
            other => Err(PlatformError::InvalidPolicy(other.to_string())),
        }
    }
}

/// What the engine asks the platform to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelPlan {
    /// Families to route into the tunnel.
    pub families: Vec<Family>,
    /// UDP/TCP ports to capture for DNS.
    pub dns_capture: Vec<u16>,
    /// The one endpoint that may leave outside the tunnel.
    pub server: SocketAddr,
    /// Chosen IPv6 policy.
    pub ipv6: Ipv6Policy,
}

/// One intentional exclusion from the tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    /// Prefix or application the exclusion covers.
    pub prefix: String,
    /// Who asked for it.
    pub owner: String,
    /// Why it exists.
    pub reason: String,
}

/// A snapshot of what the platform currently has installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformState {
    /// Families the platform must cover.
    pub enabled_families: Vec<Family>,
    /// Families with a default route into the tunnel.
    pub routed_families: Vec<Family>,
    /// Families the firewall blocks.
    pub blocked_families: Vec<Family>,
    /// Whether the drop rule is installed.
    pub drop_rule: bool,
    /// Whether the drop rule survives the core dying.
    pub drop_rule_persistent: bool,
    /// Ports captured for DNS.
    pub dns_capture: Vec<u16>,
    /// Resolver that answered the last probe.
    pub resolver: Option<IpAddr>,
    /// Whether the transport socket is protected from the tunnel.
    pub transport_protected: bool,
    /// Endpoints allowed outside the tunnel.
    pub permits: Vec<SocketAddr>,
    /// Intentional split-tunnel exclusions.
    pub exclusions: Vec<Exclusion>,
    /// Configured IPv6 policy.
    pub ipv6: Ipv6Policy,
    /// Whether automatic proxy discovery is overridden.
    pub proxy_override: bool,
    /// Tunnel MTU.
    pub mtu: u16,
    /// Address STUN observed.
    pub stun_observed: Option<IpAddr>,
    /// Address the tunnel egress reports.
    pub tunnel_egress: Option<IpAddr>,
    /// Egress address observed by the resolver-side DNS query canary.
    pub dns_query_exit: Option<IpAddr>,
    /// Egress address observed for the matching connection exit.
    pub connection_egress: Option<IpAddr>,
    /// Whether the 1400-byte canary completed.
    pub canary_verified: bool,
    /// Whether probe results reached the UI and the control plane.
    pub probes_reported: bool,
    /// Whether a failed probe escalated to the operator.
    pub escalated: bool,
}

impl Default for PlatformState {
    fn default() -> Self {
        Self {
            enabled_families: Vec::new(),
            routed_families: Vec::new(),
            blocked_families: Vec::new(),
            drop_rule: false,
            drop_rule_persistent: false,
            dns_capture: Vec::new(),
            resolver: None,
            transport_protected: false,
            permits: Vec::new(),
            exclusions: Vec::new(),
            ipv6: Ipv6Policy::Block,
            proxy_override: false,
            mtu: 1420,
            stun_observed: None,
            tunnel_egress: None,
            dns_query_exit: None,
            connection_egress: None,
            canary_verified: false,
            probes_reported: false,
            escalated: false,
        }
    }
}

/// Why a platform operation failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlatformError {
    /// The policy name is not one of the three.
    #[error("`{0}` is not an IPv6 policy; use block, tunnel or nat64")]
    InvalidPolicy(String),
    /// The platform refused an operation.
    #[error("platform refused: {0}")]
    Refused(String),
}

/// What a platform implementation must provide.
pub trait Platform {
    /// Install the drop rule. Idempotent.
    fn install_drop_rule(&mut self) -> Result<(), PlatformError>;
    /// Replace the routes this product owns.
    fn apply_routes(&mut self, plan: &TunnelPlan) -> Result<(), PlatformError>;
    /// Install DNS capture on the given ports.
    fn install_dns_capture(&mut self, ports: &[u16]) -> Result<(), PlatformError>;
    /// Allow exactly the server endpoint outside the tunnel.
    fn install_permit(&mut self, server: SocketAddr) -> Result<(), PlatformError>;
    /// Remove the routes this product owns. The drop rule stays installed.
    fn remove_routes(&mut self) -> Result<(), PlatformError>;
    /// Remove the server permit, last.
    fn remove_permit(&mut self) -> Result<(), PlatformError>;
    /// Observe the installed state.
    fn state(&self) -> &PlatformState;
}

/// Install everything in the only safe order.
///
/// # Errors
///
/// Stops at the first failing operation. The drop rule, once installed, is never rolled back
/// by this function: a partially applied tunnel is closed, not open.
pub fn bring_up<P: Platform>(platform: &mut P, plan: &TunnelPlan) -> Result<(), PlatformError> {
    platform.install_drop_rule()?;
    platform.apply_routes(plan)?;
    platform.install_dns_capture(&plan.dns_capture)?;
    platform.install_permit(plan.server)?;
    Ok(())
}

/// Tear down, keeping the machine closed.
///
/// # Errors
///
/// Stops at the first failing operation; the caller reports it and retries, it never
/// installs a permissive state to compensate.
pub fn tear_down<P: Platform>(platform: &mut P) -> Result<(), PlatformError> {
    platform.install_drop_rule()?;
    platform.remove_routes()?;
    platform.remove_permit()?;
    Ok(())
}

/// An in-memory platform that records the order of every operation.
#[derive(Debug, Default)]
pub struct MockPlatform {
    state: PlatformState,
    /// Operations, in the order the engine issued them.
    pub operations: Vec<&'static str>,
}

impl MockPlatform {
    /// Start from a given state.
    pub fn with_state(state: PlatformState) -> Self {
        Self {
            state,
            operations: Vec::new(),
        }
    }
}

impl Platform for MockPlatform {
    fn install_drop_rule(&mut self) -> Result<(), PlatformError> {
        self.operations.push("drop_rule");
        self.state.drop_rule = true;
        Ok(())
    }

    fn apply_routes(&mut self, plan: &TunnelPlan) -> Result<(), PlatformError> {
        self.operations.push("routes");
        self.state.enabled_families = plan.families.clone();
        self.state.routed_families = plan.families.clone();
        self.state.ipv6 = plan.ipv6;
        if plan.ipv6 == Ipv6Policy::Block {
            self.state.blocked_families = vec![Family::V6];
        }
        Ok(())
    }

    fn install_dns_capture(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        self.operations.push("dns_capture");
        self.state.dns_capture = ports.to_vec();
        Ok(())
    }

    fn install_permit(&mut self, server: SocketAddr) -> Result<(), PlatformError> {
        self.operations.push("permit");
        self.state.permits = vec![server];
        Ok(())
    }

    fn remove_routes(&mut self) -> Result<(), PlatformError> {
        self.operations.push("remove_routes");
        self.state.routed_families.clear();
        Ok(())
    }

    fn remove_permit(&mut self) -> Result<(), PlatformError> {
        self.operations.push("remove_permit");
        self.state.permits.clear();
        Ok(())
    }

    fn state(&self) -> &PlatformState {
        &self.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> TunnelPlan {
        TunnelPlan {
            families: vec![Family::V4, Family::V6],
            dns_capture: vec![53, 853],
            server: "203.0.113.9:443".parse().expect("fixture address"),
            ipv6: Ipv6Policy::Block,
        }
    }

    #[test]
    fn bring_up_installs_the_drop_rule_before_any_route() {
        let mut platform = MockPlatform::default();
        bring_up(&mut platform, &plan()).expect("brings up");
        assert_eq!(
            platform.operations,
            vec!["drop_rule", "routes", "dns_capture", "permit"]
        );
    }

    #[test]
    fn teardown_keeps_the_drop_rule_and_removes_the_permit_last() {
        let mut platform = MockPlatform::default();
        bring_up(&mut platform, &plan()).expect("brings up");
        tear_down(&mut platform).expect("tears down");
        assert_eq!(
            platform.operations,
            vec![
                "drop_rule",
                "routes",
                "dns_capture",
                "permit",
                "drop_rule",
                "remove_routes",
                "remove_permit"
            ]
        );
        let state = platform.state();
        assert!(state.drop_rule, "the machine stays closed");
        assert!(state.permits.is_empty());
        assert!(state.routed_families.is_empty());
    }

    #[test]
    fn a_blocked_ipv6_family_is_recorded_as_blocked() {
        let mut platform = MockPlatform::default();
        bring_up(&mut platform, &plan()).expect("brings up");
        assert_eq!(platform.state().blocked_families, vec![Family::V6]);
    }

    #[test]
    fn auto_ipv6_is_rejected() {
        assert!(matches!(
            Ipv6Policy::from_name("auto"),
            Err(PlatformError::InvalidPolicy(policy)) if policy == "auto"
        ));
        assert_eq!(Ipv6Policy::from_name("tunnel"), Ok(Ipv6Policy::Tunnel));
        assert_eq!(Ipv6Policy::from_name("nat64"), Ok(Ipv6Policy::Nat64));
        assert_eq!(Ipv6Policy::from_name("block"), Ok(Ipv6Policy::Block));
    }
}
