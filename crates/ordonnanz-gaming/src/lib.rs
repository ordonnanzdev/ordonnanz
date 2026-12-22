//! Gaming mode layer: profile schema, endpoint discovery, measurement, path scoring,
//! QoS/MTU planning, bounded background pause and evidence-gated claims.
//!
//! Invariants: the crate performs no hidden I/O except through injected command runners,
//! never turns missing measurements into zeros, and refuses any improvement claim without
//! a sealed and verified evidence bundle.

pub mod catalog;
pub mod discovery;
pub mod evidence;
pub mod measure;
pub mod modes;
pub mod nat;
pub mod pause;
pub mod profile;
pub mod qos;
pub mod select;

pub use discovery::{
    DiscoveredEndpoint, EndpointClass, Observation, discover_endpoints, game_route_endpoints,
};
pub use evidence::{
    Claim, ClaimError, ControlEvidence, Evaluation, EvidenceBundle, RollbackReport,
    RollbackTargets, Verdict, WindowEvidence, evaluate_bundle, publish_claim, rollback,
};
pub use measure::{MeasuredPath, MeasurementWindow, ProbeTrace, Stats, measure_trace};
pub use modes::{
    Diagnostic, DiagnosticInput, DiagnosticTerm, ExpertSetting, SimpleModePlan, diagnose,
    simple_mode_plan,
};
pub use nat::{
    NatAssessment, NatFiltering, NatGuidance, NatMapping, NatType, PortMapping, PortProbe,
    guide_ports,
};
pub use pause::{
    BackgroundControl, BackgroundError, Caps, LinuxBackground, MacosBackground, MemoryTokenStore,
    PauseRunner, RestoreToken, SystemPauseRunner, TokenStore, WindowsBackground, begin_pause,
    recover_pending, restore_if_due, restore_pause,
};
pub use profile::{
    ClaimsProfile, Disqualify, Dscp, EndpointSources, GameMode, GameProfile, GamingProfile,
    Hysteresis, JitterKind, LoadedConfig, MarkScope, MatchRule, MeasureConfig, MtuConfig, MtuMode,
    PathsConfig, PauseConfig, PauseTarget, ProbeConfig, ProbeProtocol, ProfileError, QosConfig,
    QueueKind, ScheduleSlot, SelectionProfile, SourceConfig, Weekday, Weights, parse_profile,
};
pub use qos::{QosPlan, plan_qos};
pub use select::{
    Candidate, MIN_ELIGIBLE_SAMPLES, RankedCandidate, SelectionTracker, normalise, rank_candidates,
    score_candidate, should_switch,
};
