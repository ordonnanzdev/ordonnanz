//! The client engine: TUN flow path, profiles, probes and the platform trait.
//!
//! Invariants: no verified tunnel means no traffic; a failed validation leaves the running
//! snapshot untouched.

mod anytls_stream;
pub mod connector;
pub mod consistency;
pub mod datagrams;
pub mod dns_server;
pub mod domain_cache;
pub mod flows;
pub mod handoff;
mod hysteria_session;
pub mod leaks;
pub mod nat;
pub mod netstack;
pub mod observatory;
pub mod outbound;
mod post_quantum;
mod traffic;
pub use post_quantum::OutboundPostQuantum;
pub mod platform;
pub mod probes;
pub mod profiles;
mod quic_flow;
mod relay_stream;
mod shadowsocks_stream;
pub mod snapshot;
pub mod splice;
pub mod subscriptions;
mod tuic_session;
pub mod tun;
mod vmess_stream;

pub use consistency::{
    ExpectedTriple, QueryEvidence, QueryVerdict, RunVerdict, check_exit_parity, check_query,
    evaluate_run, render_run,
};
pub use datagrams::{DatagramHalves, DatagramReceiver, DatagramSender, DatagramTerminator};
pub use dns_server::{DNS_UPSTREAM_MARK, LocalResolver, spawn_local_resolver};
pub use flows::{Flow, FlowKey, FlowTable, Transport};
pub use leaks::{Invariant, Outcome, ProbeReport, ProbeResult, evaluate};
pub use nat::{NatKey, UdpNat};
pub use netstack::{
    FlowDialer, FlowObserver, FlowOutcome, FlowRouteInfo, FlowSummary, NetstackConfig,
    NetstackError, ProfileDialer, TcpTerminator, run_flow_loop, run_flow_loop_with_observer,
};
pub use outbound::{
    OutboundError, OutboundIo, RealityHelloConfig, TlsClientSettings, VlessOutboundConfig,
    XhttpSettings, connect_vless_outbound, resolve_server,
};
pub use platform::{
    Family, Ipv6Policy, MockPlatform, Platform, PlatformState, TunnelPlan, bring_up, tear_down,
};
pub use probes::{DnsObservation, StunObservation, canary_transfer, dns_query_a, stun_binding};
pub use profiles::{
    ActiveProfile, ENGINE, Profile, ProfileError, ProfileOrigin, ProfileOutbound, ProfileStore,
    ProfileTest,
};
pub use snapshot::{Runtime, RuntimeSnapshot};
pub use splice::{CloseReason, CompletedFlow, carry_flow};
pub use subscriptions::{
    Provider, ProviderReply, ReconcileReport, SubscriptionError, SubscriptionGroup, parse_feed,
};
pub use tun::{BoxFuture, MockTun, MockTunHandle, TunDevice};
