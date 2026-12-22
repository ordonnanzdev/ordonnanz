//! Shared flow-observation value types for spans and the live connection API.
//!
//! Invariants: these types carry only metadata and classification. They never carry packet
//! payloads, credentials, HTTP paths or process command lines.

use serde::{Deserialize, Serialize};

/// Routing outcome classification for one flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDecision {
    /// The flow ended before a route decision could be observed.
    #[default]
    Unknown,
    /// A route decision has not been reported yet.
    Pending,
    /// The `direct` outbound was selected.
    Direct,
    /// Any routed outbound other than `direct` or `reject` was selected.
    Proxy,
    /// The `reject` outbound was selected.
    Block,
}

/// Best-effort app attribution state for a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowAttribution {
    /// A concrete process identity was resolved.
    Resolved,
    /// The process lookup has not completed yet.
    Pending,
    /// The process could not be identified.
    #[default]
    Unknown,
    /// This platform does not provide process attribution.
    Unsupported,
}

/// Capture path that admitted a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowIngress {
    /// The TUN device captured the flow.
    Tun,
    /// The local mixed proxy listener admitted the flow.
    LocalProxy,
}

/// Whether a flow record is still open or has ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowState {
    /// The flow is open.
    #[default]
    Active,
    /// The flow has ended and remains in the bounded recent view.
    Closed,
}

/// Best-effort application identity resolved from a client-side socket tuple.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FlowAppView {
    /// Human-readable application or executable basename.
    pub name: String,
    /// Full executable path, when the OS exposes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    /// macOS bundle identifier or equivalent package identifier, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    /// Process identifier at observation time, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}
