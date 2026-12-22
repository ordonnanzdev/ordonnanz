//! The server engine: inbounds, users, quotas, accounting and server-side routing.
//!
//! Invariants: every authenticated byte is attributable to one user and one inbound.

pub mod engine;

pub use engine::{
    ClientCounters, ClientLimits, Credential, DirectDialer, InboundConfig, InboundSecurity, Meter,
    OutboundDialFuture, OutboundDialer, OutboundRegistry, Protocol, RunningInbound,
    TrafficCallback, start, start_secure,
};
