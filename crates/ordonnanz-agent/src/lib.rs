//! The MCP server and knowledge-base client used by agentic configuration (`A-01`, `A-02`).
//!
//! Invariants: the agent is a client of the control API, never a privileged embedder, and it
//! cannot claim success without an evidence bundle. Tool arguments are validated against
//! explicit JSON schemas before reaching the implementation, mutating `profile.apply` calls
//! need a host-minted confirmation token bound to the plan's config hash, and every tool
//! failure uses a machine-readable error code.

use std::io::{self, BufRead, Write};
use std::sync::Arc;
#[cfg(any(test, not(target_os = "android")))]
use std::time::{SystemTime, UNIX_EPOCH};

use ordonnanz_config::{Diagnostic, Severity, check_str};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

mod http;
pub use http::{HttpToken, handle_http_request, serve_http};

pub mod evaluation;
pub mod selection;

pub use evaluation::{EvaluationReport, ScenarioResult, contract_satisfied, run_evaluation};
pub use selection::{
    DeviceClass, FilteredCandidate, PathObservation, ProtocolProfile, RankedCandidate,
    SelectionInput, SelectionRequirements, SelectionResult, SelectionWeights, ThreatModel,
    default_catalog, select, select_with_catalog,
};

/// MCP protocol version answered for `initialize`.
pub const PROTOCOL_VERSION: &str = "2025-06-18";
/// Server name reported in `initialize`.
pub const SERVER_NAME: &str = "ordonnanz";
/// Server version reported in `initialize`.
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// A failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{code}: {message}")]
pub struct AgentError {
    /// Stable code such as `EINVAL`, `ECONFIG`, `EPRIV` or `EIO`.
    pub code: String,
    /// Human-readable message (never secrets).
    pub message: String,
}

impl AgentError {
    /// Build an error.
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }

    /// Invalid tool arguments.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("EINVAL", message)
    }

    /// Invalid configuration document.
    pub fn config(message: impl Into<String>) -> Self {
        Self::new("ECONFIG", message)
    }

    /// Missing or invalid confirmation token.
    pub fn denied(message: impl Into<String>) -> Self {
        Self::new("EPRIV", message)
    }

    /// Missing plan or object.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("ENOENT", message)
    }

    /// Backend operation failed.
    pub fn backend(message: impl Into<String>) -> Self {
        Self::new("EIO", message)
    }

    /// JSON-RPC numeric code mapped from the stable code.
    pub fn rpc_code(&self) -> i64 {
        match self.code.as_str() {
            "EINVAL" => -32602,
            _ => -32000,
        }
    }
}

/// One validation diagnostic exposed by a tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticView {
    /// Stable diagnostic code (for example `ORD3105`).
    pub code: String,
    /// `error`, `warning`, `info` or `hint`.
    pub severity: String,
    /// JSON Pointer.
    pub pointer: String,
    /// One-line message.
    pub message: String,
    /// Optional explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<&Diagnostic> for DiagnosticView {
    fn from(diagnostic: &Diagnostic) -> Self {
        Self {
            code: diagnostic.code.as_str().to_string(),
            severity: match diagnostic.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "info",
                Severity::Hint => "hint",
            }
            .to_string(),
            pointer: diagnostic.pointer.clone(),
            message: diagnostic.message.clone(),
            detail: diagnostic.detail.clone(),
        }
    }
}

/// A machine-readable validation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResult {
    /// Whether the document has no error diagnostics.
    pub valid: bool,
    /// Diagnostics in deterministic order.
    pub diagnostics: Vec<DiagnosticView>,
    /// Number of leak-related diagnostics (`ORD5xxx`), the estimated leak exposure.
    pub leak_exposure: usize,
}

/// The deterministic plan produced by `profile.plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// Stable plan id derived from the config hash and request context.
    pub id: String,
    /// SHA-256 of the canonical JSON config text, hex encoded.
    pub config_hash: String,
    /// Validation result for the config.
    pub validation: ValidationResult,
    /// Ordered steps the agent/host should perform.
    pub steps: Vec<String>,
    /// Whether a host confirmation token is required before apply.
    pub requires_confirmation: bool,
    /// Requested conditions echoed for auditability.
    pub conditions: Vec<String>,
    /// Requested server id echoed for auditability.
    pub server_id: Option<String>,
}

/// A host-minted confirmation token bound to one plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    /// Random 256-bit hex token.
    pub confirmation_token: String,
    /// Plan the token authorizes.
    pub plan_id: String,
    /// Config hash the token is bound to.
    pub config_hash: String,
}

/// One evidence check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCheck {
    /// Suite name (`leak`, `dns`, `throughput`, `latency`).
    pub suite: String,
    /// Check name.
    pub name: String,
    /// Whether it passed.
    pub ok: bool,
    /// Observation detail.
    pub detail: String,
}

/// An evidence bundle returned by `verify.run` or attached to `profile.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// Stable evidence id.
    pub id: String,
    /// Unix seconds when created.
    pub created_at: i64,
    /// Config hash the evidence belongs to, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    /// Suites requested for this verification.
    pub suite: Vec<String>,
    /// Individual checks.
    pub checks: Vec<EvidenceCheck>,
    /// Required suites with no passing check.
    #[serde(default)]
    pub missing_suites: Vec<String>,
    /// Contract suites missing from the bundle (always leak, dns, throughput, latency).
    #[serde(default)]
    pub missing_contract_suites: Vec<String>,
    /// Whether every requested suite has at least one check and every check passed.
    pub verified: bool,
    /// Whether the full verification contract (all four suites + config hash) passed.
    #[serde(default)]
    pub contract_complete: bool,
    /// Alias kept to make "no success without evidence" explicit.
    pub passed: bool,
}

/// `verify.run` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyRequest {
    /// Suites to verify; defaults to `["leak", "dns"]`.
    #[serde(default)]
    pub suite: Vec<String>,
    /// Probe timeout in seconds.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional plan/config hash the evidence must bind to.
    #[serde(default)]
    pub config_hash: Option<String>,
}

/// Result of applying a configuration through the control API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyResult {
    /// Generation after apply.
    pub generation: u64,
    /// Whether the configuration was applied.
    pub applied: bool,
    /// Diagnostics from the control API.
    pub diagnostics: Vec<DiagnosticView>,
}

/// The control/config backend behind the MCP tools.
pub trait AgentBackend: Send + Sync {
    /// Apply a validated JSON configuration document.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] when the control API is unavailable or refuses the apply.
    fn apply_config(&self, config: &str, dry_run: bool) -> Result<ApplyResult, AgentError>;
    /// Run verification probes and return an evidence bundle.
    ///
    /// # Errors
    ///
    /// Returns [`AgentError`] when probing cannot run.
    fn verify(&self, request: &VerifyRequest) -> Result<EvidenceBundle, AgentError>;
}

/// The real backend: validation/planning use `ordonnanz-config`, apply/verify use the daemon
/// control socket through `ordonnanz-control::daemon::DaemonClient`.
#[cfg(not(target_os = "android"))]
pub struct ControlApiBackend {
    socket: std::path::PathBuf,
}

#[cfg(not(target_os = "android"))]
impl ControlApiBackend {
    /// Build a backend that talks to the daemon control socket at `socket`.
    pub fn new(socket: impl Into<std::path::PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }
}

#[cfg(not(target_os = "android"))]
impl AgentBackend for ControlApiBackend {
    fn apply_config(&self, config: &str, dry_run: bool) -> Result<ApplyResult, AgentError> {
        use ordonnanz_control::daemon::{ApplyRequest, DaemonClient};
        let value: Value =
            serde_json::from_str(config).map_err(|error| AgentError::config(error.to_string()))?;
        let client = DaemonClient::new(self.socket.clone());
        let response = client
            .apply(&ApplyRequest {
                config: value,
                dry_run,
            })
            .map_err(map_daemon_error)?;
        let diagnostics = response
            .diagnostics
            .iter()
            .map(|diagnostic| DiagnosticView {
                code: diagnostic.code.clone(),
                severity: diagnostic.severity.clone(),
                pointer: diagnostic.pointer.clone(),
                message: diagnostic.message.clone(),
                detail: diagnostic.detail.clone(),
            })
            .collect();
        if !response.valid {
            return Err(AgentError::config("control API rejected the configuration"));
        }
        Ok(ApplyResult {
            generation: response.generation,
            applied: response.applied,
            diagnostics,
        })
    }

    fn verify(&self, request: &VerifyRequest) -> Result<EvidenceBundle, AgentError> {
        use ordonnanz_control::daemon::{DaemonClient, ProbeRequest};
        let client = DaemonClient::new(self.socket.clone());
        let probes = client
            .probe(&ProbeRequest {
                timeout_secs: request.timeout_secs.or(Some(3)),
            })
            .map_err(map_daemon_error)?;
        let checks: Vec<EvidenceCheck> = probes
            .probes
            .into_iter()
            .map(|probe| EvidenceCheck {
                suite: request
                    .suite
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "leak".to_string()),
                name: probe.name,
                ok: probe.ok,
                detail: probe.detail,
            })
            .collect();
        let suite = if request.suite.is_empty() {
            vec!["leak".to_string(), "dns".to_string()]
        } else {
            request.suite.clone()
        };
        Ok(finalize_bundle(
            now_seconds(),
            request.config_hash.clone(),
            suite,
            checks,
        ))
    }
}

#[cfg(not(target_os = "android"))]
fn map_daemon_error(error: ordonnanz_control::daemon::DaemonClientError) -> AgentError {
    use ordonnanz_control::daemon::DaemonClientError;
    match error {
        DaemonClientError::Unavailable(message) => AgentError::backend(message),
        DaemonClientError::Protocol(message) => AgentError::backend(message),
        DaemonClientError::Api(api) => {
            let code = if api.code == "ECONFIG" {
                "ECONFIG"
            } else if api.code == "EPRIV" {
                "EPRIV"
            } else {
                "EIO"
            };
            AgentError::new(code, api.message)
        }
    }
}

#[cfg(any(test, not(target_os = "android")))]
fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn finalize_bundle(
    created_at: i64,
    config_hash: Option<String>,
    suite: Vec<String>,
    checks: Vec<EvidenceCheck>,
) -> EvidenceBundle {
    let missing_suites: Vec<String> = suite
        .iter()
        .filter(|required| {
            !checks
                .iter()
                .any(|check| check.suite == **required && check.ok)
        })
        .cloned()
        .collect();
    let verified = !checks.is_empty()
        && missing_suites.is_empty()
        && checks.iter().all(|check| check.ok)
        && config_hash.is_some();
    let contract_suites = ["leak", "dns", "throughput", "latency"];
    let missing_contract_suites: Vec<String> = contract_suites
        .iter()
        .filter(|required| {
            !checks
                .iter()
                .any(|check| check.suite == **required && check.ok)
        })
        .map(|required| (*required).to_string())
        .collect();
    let contract_complete = config_hash.is_some()
        && missing_contract_suites.is_empty()
        && checks.iter().all(|check| check.ok)
        && !checks.is_empty();
    let id_seed = format!(
        "{}:{}:{}:{}",
        created_at,
        config_hash.as_deref().unwrap_or(""),
        suite.join(","),
        checks.len()
    );
    let digest = Sha256::digest(id_seed.as_bytes());
    let id = format!("ev-{}", hex_prefix(&digest, 8));
    EvidenceBundle {
        id,
        created_at,
        config_hash,
        suite,
        checks,
        missing_suites,
        missing_contract_suites,
        verified,
        contract_complete,
        passed: verified,
    }
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct PendingPlan {
    config_text: String,
    config_hash: String,
    valid: bool,
}

/// Stateful MCP server over one or more transports.
pub struct McpServer {
    backend: Arc<dyn AgentBackend>,
    plans: std::collections::BTreeMap<String, PendingPlan>,
    confirmations: std::collections::BTreeMap<String, Confirmation>,
}

impl McpServer {
    /// Build a server backed by `backend`.
    pub fn new(backend: Arc<dyn AgentBackend>) -> Self {
        Self {
            backend,
            plans: std::collections::BTreeMap::new(),
            confirmations: std::collections::BTreeMap::new(),
        }
    }

    /// The JSON schemas advertised by `tools/list`.
    pub fn tool_definitions() -> Value {
        json!([
            {
                "name": "profile.plan",
                "description": "Validate a configuration and produce a deterministic plan without touching state. A host confirmation token is required before apply.",
                "inputSchema": {
                    "type": "object",
                    "required": ["config"],
                    "additionalProperties": false,
                    "properties": {
                        "config": { "type": ["object", "string"], "description": "Canonical JSON or JSONC configuration document" },
                        "conditions": { "type": "array", "items": { "type": "string" }, "default": [] },
                        "server_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "profile.validate",
                "description": "Validate a configuration or a previously planned profile and report diagnostics plus estimated leak exposure.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "config": { "type": ["object", "string"] },
                        "plan_id": { "type": "string" }
                    },
                    "oneOf": [
                        { "required": ["config"] },
                        { "required": ["plan_id"] }
                    ]
                }
            },
            {
                "name": "profile.apply",
                "description": "Apply a planned configuration. Requires a confirmation token minted by the host for the exact plan and config hash.",
                "inputSchema": {
                    "type": "object",
                    "required": ["plan_id", "confirmation_token"],
                    "additionalProperties": false,
                    "properties": {
                        "plan_id": { "type": "string" },
                        "confirmation_token": { "type": "string" },
                        "evidence_required": { "type": "boolean", "default": true },
                        "dry_run": { "type": "boolean", "default": false }
                    }
                }
            },
            {
                "name": "verify.run",
                "description": "Run verification suites and return an evidence bundle. A session is never claimed verified without passing checks for every requested suite and a bound config hash.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "suite": { "type": "array", "items": { "type": "string", "enum": ["leak", "dns", "throughput", "latency"] }, "default": ["leak", "dns"] },
                        "timeout_secs": { "type": "integer", "minimum": 1 },
                        "plan_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "protocol.select",
                "description": "Rank available server protocols locally using observed network conditions. Supply only usable server endpoints by protocol ID. No keys, probes or connection changes.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["server_supports", "udp_permitted"],
                    "properties": {
                        "server_supports": { "type": "array", "minItems": 1, "maxItems": 32, "items": { "type": "string" } },
                        "udp_permitted": { "type": "boolean" },
                        "port_443_only": { "type": "boolean" },
                        "rtt_ms": { "type": "integer", "minimum": 0, "maximum": u32::MAX },
                        "loss_percent": { "type": "integer", "minimum": 0, "maximum": 100 }
                    }
                }
            }
        ])
    }

    /// Handle one JSON-RPC request line/value; notifications return `None`.
    ///
    /// # Errors
    ///
    /// Returns a JSON-RPC error object for malformed messages; tool failures are encoded as
    /// MCP tool results with `isError` and a machine-readable error payload.
    pub fn handle(&mut self, request: &Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return id.map(|id| rpc_error(id, -32600, "invalid request", None));
        };
        let params = request.get("params").cloned().unwrap_or(Value::Null);
        if method.starts_with("notifications/") {
            return None;
        }
        let response = match method {
            "initialize" => Ok(json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {}, "resources": {} },
                "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION }
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": Self::tool_definitions() })),
            "tools/call" => self.call_tool(&params),
            "resources/list" => Ok(json!({ "resources": [] })),
            "prompts/list" => Ok(json!({ "prompts": [] })),
            "ordonnanz/confirmPlan" => self.confirm_plan(&params),
            _ => Err(AgentError::new(
                "ENOENT",
                format!("unknown method `{method}`"),
            )),
        };
        let id = id.unwrap_or(Value::Null);
        match response {
            Ok(result) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
            Err(error) => Some(rpc_error(
                id,
                error.rpc_code(),
                &error.message,
                Some(json!({ "code": error.code })),
            )),
        }
    }

    fn confirm_plan(&mut self, params: &Value) -> Result<Value, AgentError> {
        let plan_id = params
            .get("plan_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::invalid("`plan_id` is required"))?;
        let plan = self
            .plans
            .get(plan_id)
            .ok_or_else(|| AgentError::not_found(format!("plan `{plan_id}` does not exist")))?;
        if !plan.valid {
            return Err(AgentError::config("cannot confirm an invalid plan"));
        }
        let mut token_bytes = [0_u8; 32];
        getrandom::fill(&mut token_bytes)
            .map_err(|_| AgentError::backend("cannot generate a confirmation token"))?;
        let confirmation = Confirmation {
            confirmation_token: hex_bytes(&token_bytes),
            plan_id: plan_id.to_string(),
            config_hash: plan.config_hash.clone(),
        };
        self.confirmations.insert(
            confirmation.confirmation_token.clone(),
            confirmation.clone(),
        );
        serde_json::to_value(confirmation).map_err(|error| AgentError::backend(error.to_string()))
    }

    fn call_tool(&mut self, params: &Value) -> Result<Value, AgentError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::invalid("tool `name` is required"))?;
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let result = match name {
            "protocol.select" => selection::recommend(&arguments),
            "profile.plan" => self.tool_plan(&arguments),
            "profile.validate" => self.tool_validate(&arguments),
            "profile.apply" => self.tool_apply(&arguments),
            "verify.run" => self.tool_verify(&arguments),
            other => Err(AgentError::new("ENOENT", format!("unknown tool `{other}`"))),
        };
        Ok(match result {
            Ok(structured) => tool_success(structured),
            Err(error) => tool_error(error),
        })
    }

    fn parse_config_input(value: &Value) -> Result<(Value, String), AgentError> {
        match value {
            Value::String(text) => {
                let checked = check_str(text);
                let config = match checked.config.as_ref() {
                    Some(validated) => {
                        serde_json::to_value(validated.config()).map_err(|error| {
                            AgentError::config(format!("cannot encode validated config: {error}"))
                        })?
                    }
                    None => Value::Null,
                };
                Ok((config, text.to_string()))
            }
            Value::Object(_) => {
                let text = serde_json::to_string_pretty(value)
                    .map_err(|error| AgentError::config(error.to_string()))?;
                Ok((value.clone(), text))
            }
            _ => Err(AgentError::invalid("`config` must be an object or string")),
        }
    }

    fn validate_text(text: &str) -> ValidationResult {
        let checked = check_str(text);
        let diagnostics: Vec<DiagnosticView> = checked
            .diagnostics
            .iter()
            .map(DiagnosticView::from)
            .collect();
        let leak_exposure = diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.code.starts_with("ORD5"))
            .count();
        ValidationResult {
            valid: !checked.has_errors(),
            diagnostics,
            leak_exposure,
        }
    }

    fn tool_plan(&mut self, arguments: &Value) -> Result<Value, AgentError> {
        let config_input = arguments
            .get("config")
            .ok_or_else(|| AgentError::invalid("`config` is required"))?;
        let (config_value, mut config_text) = Self::parse_config_input(config_input)?;
        if !config_text.trim_start().starts_with('{') {
            config_text = serde_json::to_string_pretty(&config_value)
                .map_err(|error| AgentError::config(error.to_string()))?;
        }
        let validation = Self::validate_text(&config_text);
        let digest = Sha256::digest(config_text.as_bytes());
        let config_hash = hex_bytes(&digest);
        let conditions: Vec<String> = arguments
            .get("conditions")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let server_id = arguments
            .get("server_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let id_seed = format!(
            "{}:{}:{}",
            config_hash,
            conditions.join(","),
            server_id.as_deref().unwrap_or("")
        );
        let id_digest = Sha256::digest(id_seed.as_bytes());
        let plan = Plan {
            id: format!("plan-{}", hex_prefix(&id_digest, 8)),
            config_hash: config_hash.clone(),
            validation,
            steps: vec![
                "validate".to_string(),
                "confirm".to_string(),
                "stage".to_string(),
                "apply".to_string(),
                "verify".to_string(),
            ],
            requires_confirmation: true,
            conditions,
            server_id,
        };
        self.plans.insert(
            plan.id.clone(),
            PendingPlan {
                config_text,
                config_hash,
                valid: plan.validation.valid,
            },
        );
        serde_json::to_value(plan).map_err(|error| AgentError::backend(error.to_string()))
    }

    fn tool_validate(&mut self, arguments: &Value) -> Result<Value, AgentError> {
        let validation = if let Some(plan_id) = arguments.get("plan_id").and_then(Value::as_str) {
            let plan = self
                .plans
                .get(plan_id)
                .ok_or_else(|| AgentError::not_found(format!("plan `{plan_id}` does not exist")))?;
            Self::validate_text(&plan.config_text)
        } else if let Some(config) = arguments.get("config") {
            let (_, text) = Self::parse_config_input(config)?;
            Self::validate_text(&text)
        } else {
            return Err(AgentError::invalid("`config` or `plan_id` is required"));
        };
        serde_json::to_value(validation).map_err(|error| AgentError::backend(error.to_string()))
    }

    fn tool_apply(&mut self, arguments: &Value) -> Result<Value, AgentError> {
        let plan_id = arguments
            .get("plan_id")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::invalid("`plan_id` is required"))?;
        let token = arguments
            .get("confirmation_token")
            .and_then(Value::as_str)
            .ok_or_else(|| AgentError::invalid("`confirmation_token` is required"))?;
        let evidence_required = arguments
            .get("evidence_required")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let dry_run = arguments
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let plan = self
            .plans
            .get(plan_id)
            .ok_or_else(|| AgentError::not_found(format!("plan `{plan_id}` does not exist")))?;
        let confirmation = self
            .confirmations
            .get(token)
            .ok_or_else(|| AgentError::denied("unknown confirmation token"))?;
        if confirmation.plan_id != plan_id || confirmation.config_hash != plan.config_hash {
            return Err(AgentError::denied(
                "confirmation token is bound to a different plan or config hash",
            ));
        }
        if !plan.valid {
            return Err(AgentError::config("cannot apply an invalid plan"));
        }
        let config_text = plan.config_text.clone();
        let config_hash = plan.config_hash.clone();
        self.confirmations.remove(token);
        let applied = self.backend.apply_config(&config_text, dry_run)?;
        let evidence = if evidence_required {
            let request = VerifyRequest {
                suite: vec![
                    "leak".to_string(),
                    "dns".to_string(),
                    "throughput".to_string(),
                    "latency".to_string(),
                ],
                timeout_secs: None,
                config_hash: Some(config_hash.clone()),
            };
            let mut bundle = self.backend.verify(&request)?;
            bundle.config_hash = Some(config_hash.clone());
            let finalized = finalize_bundle(
                bundle.created_at,
                bundle.config_hash.clone(),
                bundle.suite.clone(),
                bundle.checks.clone(),
            );
            Some(finalized)
        } else {
            None
        };
        let verified = evidence.as_ref().is_some_and(|bundle| bundle.verified);
        let contract_complete = evidence
            .as_ref()
            .is_some_and(|bundle| bundle.contract_complete);
        let claimed_success = applied.applied && !dry_run && contract_complete;
        Ok(json!({
            "generation_id": applied.generation,
            "applied": applied.applied,
            "dry_run": dry_run,
            "diagnostics": applied.diagnostics,
            "evidence": evidence,
            "verified": verified,
            "contract_complete": contract_complete,
            "claimed_success": claimed_success,
        }))
    }

    fn tool_verify(&mut self, arguments: &Value) -> Result<Value, AgentError> {
        let suite: Vec<String> = match arguments.get("suite") {
            Some(Value::Array(items)) => {
                let mut suites = Vec::new();
                for item in items {
                    let Some(name) = item.as_str() else {
                        return Err(AgentError::invalid("suite entries must be strings"));
                    };
                    if !matches!(name, "leak" | "dns" | "throughput" | "latency") {
                        return Err(AgentError::invalid(format!("unknown suite `{name}`")));
                    }
                    suites.push(name.to_string());
                }
                if suites.is_empty() {
                    vec!["leak".to_string(), "dns".to_string()]
                } else {
                    suites
                }
            }
            Some(_) => return Err(AgentError::invalid("`suite` must be an array")),
            None => vec!["leak".to_string(), "dns".to_string()],
        };
        let config_hash = if let Some(plan_id) = arguments.get("plan_id").and_then(Value::as_str) {
            let plan = self
                .plans
                .get(plan_id)
                .ok_or_else(|| AgentError::not_found(format!("plan `{plan_id}` does not exist")))?;
            Some(plan.config_hash.clone())
        } else {
            None
        };
        let request = VerifyRequest {
            suite,
            timeout_secs: arguments.get("timeout_secs").and_then(Value::as_u64),
            config_hash,
        };
        let mut bundle = self.backend.verify(&request)?;
        bundle = finalize_bundle(
            bundle.created_at,
            request.config_hash.clone(),
            request.suite.clone(),
            bundle.checks,
        );
        serde_json::to_value(bundle).map_err(|error| AgentError::backend(error.to_string()))
    }
}

fn tool_success(structured: Value) -> Value {
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": false
    })
}

fn tool_error(error: AgentError) -> Value {
    let structured = json!({ "error": error });
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": true
    })
}

fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

/// Serve NDJSON JSON-RPC over stdio until EOF.
///
/// # Errors
///
/// Returns an I/O error when reading or writing the transport fails.
pub fn serve_stdio<R: BufRead, W: Write>(
    server: &mut McpServer,
    mut input: R,
    output: &mut W,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = input.read_line(&mut line)?;
        if read == 0 {
            return Ok(());
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => server.handle(&request),
            Err(error) => Some(rpc_error(
                Value::Null,
                -32700,
                &format!("parse error: {error}"),
                None,
            )),
        };
        if let Some(response) = response {
            serde_json::to_writer(&mut *output, &response)
                .map_err(|error| io::Error::other(error.to_string()))?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = include_str!("../../../tests/fixtures/configs/valid/minimal.json");
    const FIXTURE: &str = include_str!("../../../tests/fixtures/agentic/mcp-tools.json");

    struct MockBackend {
        generation: u64,
        evidence_ok: bool,
    }

    impl AgentBackend for MockBackend {
        fn apply_config(&self, _config: &str, _dry_run: bool) -> Result<ApplyResult, AgentError> {
            Ok(ApplyResult {
                generation: self.generation,
                applied: true,
                diagnostics: Vec::new(),
            })
        }
        fn verify(&self, request: &VerifyRequest) -> Result<EvidenceBundle, AgentError> {
            let checks = if self.evidence_ok {
                request
                    .suite
                    .iter()
                    .map(|suite| EvidenceCheck {
                        suite: suite.clone(),
                        name: format!("{suite}-invariants"),
                        ok: true,
                        detail: "all invariants passed".to_string(),
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Ok(finalize_bundle(
                now_seconds(),
                request.config_hash.clone(),
                request.suite.clone(),
                checks,
            ))
        }
    }

    fn server(evidence_ok: bool) -> McpServer {
        McpServer::new(Arc::new(MockBackend {
            generation: 7,
            evidence_ok,
        }))
    }

    fn tool_call(server: &mut McpServer, name: &str, arguments: Value) -> Value {
        server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .expect("response")
            .get("result")
            .cloned()
            .expect("result")
    }

    #[test]
    fn tool_schema_matches_the_pinned_fixture_and_has_required_fields() {
        let mut server = server(true);
        let response = server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            }))
            .expect("response");
        let tools = response["result"]["tools"].clone();
        let fixture: Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        assert_eq!(tools, fixture["tools"]);
        let names: Vec<&str> = tools
            .as_array()
            .expect("tools array")
            .iter()
            .map(|tool| tool["name"].as_str().expect("name"))
            .collect();
        assert_eq!(
            names,
            vec![
                "profile.plan",
                "profile.validate",
                "profile.apply",
                "verify.run",
                "protocol.select"
            ]
        );
        for tool in tools.as_array().expect("tools") {
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        assert!(
            tools[2]["inputSchema"]["required"]
                .as_array()
                .expect("required")
                .iter()
                .any(|field| field == "confirmation_token")
        );
        let initialize = server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {}
            }))
            .expect("initialize");
        assert_eq!(initialize["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(initialize["result"]["serverInfo"]["name"], SERVER_NAME);
        assert!(
            server
                .handle(&json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }))
                .is_none()
        );
    }

    #[test]
    fn plan_validate_confirm_apply_verify_flow_requires_evidence_and_token() {
        let mut server = server(true);
        let plan = tool_call(&mut server, "profile.plan", json!({"config": VALID}));
        assert_eq!(plan["isError"], false);
        let plan_body = &plan["structuredContent"];
        assert_eq!(plan_body["validation"]["valid"], true, "{plan_body}");
        let plan_id = plan_body["id"].as_str().expect("plan id");
        let hash = plan_body["config_hash"].as_str().expect("hash");
        assert_eq!(hash.len(), 64);

        let validate = tool_call(&mut server, "profile.validate", json!({"plan_id": plan_id}));
        assert_eq!(validate["structuredContent"]["valid"], true);
        assert_eq!(validate["structuredContent"]["leak_exposure"], 0);

        let denied = tool_call(
            &mut server,
            "profile.apply",
            json!({
                "plan_id": plan_id,
                "confirmation_token": "not-a-token",
                "evidence_required": true
            }),
        );
        assert_eq!(denied["isError"], true);
        assert_eq!(denied["structuredContent"]["error"]["code"], "EPRIV");

        let confirmation = server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "ordonnanz/confirmPlan",
                "params": { "plan_id": plan_id }
            }))
            .expect("confirmation")
            .get("result")
            .cloned()
            .expect("result");
        assert_eq!(confirmation["config_hash"], hash);
        let token = confirmation["confirmation_token"].as_str().expect("token");

        let applied = tool_call(
            &mut server,
            "profile.apply",
            json!({
                "plan_id": plan_id,
                "confirmation_token": token,
                "evidence_required": true
            }),
        );
        assert_eq!(applied["isError"], false, "{applied}");
        let body = &applied["structuredContent"];
        assert_eq!(body["generation_id"], 7);
        assert_eq!(body["verified"], true);
        assert_eq!(body["claimed_success"], true);
        assert_eq!(body["evidence"]["passed"], true);
        assert_eq!(body["evidence"]["config_hash"], hash);

        let replay = tool_call(
            &mut server,
            "profile.apply",
            json!({"plan_id":plan_id,"confirmation_token":token}),
        );
        assert_eq!(replay["isError"], true);
        let verify = tool_call(
            &mut server,
            "verify.run",
            json!({"suite": ["leak", "dns"], "plan_id": plan_id}),
        );
        assert_eq!(verify["structuredContent"]["verified"], true);
        assert_eq!(verify["structuredContent"]["passed"], true);
    }

    #[test]
    fn apply_without_passing_evidence_never_claims_success() {
        let mut server = server(false);
        let plan = tool_call(&mut server, "profile.plan", json!({"config": VALID}));
        let plan_id = plan["structuredContent"]["id"].as_str().expect("plan id");
        let confirmation = server
            .handle(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "ordonnanz/confirmPlan",
                "params": { "plan_id": plan_id }
            }))
            .expect("confirmation")
            .get("result")
            .cloned()
            .expect("result");
        let token = confirmation["confirmation_token"].as_str().expect("token");
        let applied = tool_call(
            &mut server,
            "profile.apply",
            json!({
                "plan_id": plan_id,
                "confirmation_token": token,
                "evidence_required": true
            }),
        );
        assert_eq!(applied["isError"], false);
        let body = &applied["structuredContent"];
        assert_eq!(body["applied"], true);
        assert_eq!(body["verified"], false);
        assert_eq!(body["claimed_success"], false);
        assert_eq!(body["evidence"]["passed"], false);
        assert!(
            body["evidence"]["missing_suites"]
                .as_array()
                .expect("missing")
                .iter()
                .any(|suite| suite == "leak")
        );
    }

    #[test]
    fn invalid_configs_report_diagnostics_and_stdio_ndjson_framing_works() {
        let mut server = server(true);
        let validation = tool_call(
            &mut server,
            "profile.validate",
            json!({"config": {"config_version": 999}}),
        );
        assert_eq!(validation["isError"], false);
        assert_eq!(validation["structuredContent"]["valid"], false);
        assert!(
            !validation["structuredContent"]["diagnostics"]
                .as_array()
                .expect("diagnostics")
                .is_empty()
        );

        let mut input = Vec::new();
        input.extend_from_slice(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n",
        );
        input
            .extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
        input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n");
        input.extend_from_slice(b"{not json}\n");
        let mut output = Vec::new();
        serve_stdio(&mut server, std::io::Cursor::new(input), &mut output).expect("stdio");
        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 3, "notifications emit no response line");
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(
            lines[1]["result"]["tools"].as_array().expect("tools").len(),
            5
        );
        assert_eq!(lines[2]["error"]["code"], -32700);

        let mut http_server = self::server(true);
        let (status, body) = handle_http_request(
            "POST",
            "/mcp",
            b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\"}",
            &mut http_server,
        );
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).expect("http json");
        assert_eq!(parsed["id"], 9);
        let (status, _) = handle_http_request("GET", "/mcp", b"", &mut http_server);
        assert_eq!(status, 405);
        let (status, _) = handle_http_request("POST", "/other", b"{}", &mut http_server);
        assert_eq!(status, 404);
        let (status, _) = handle_http_request("POST", "/mcp", b"{bad", &mut http_server);
        assert_eq!(status, 400);
    }

    #[test]
    fn local_selection_requires_known_capabilities_and_never_accepts_keys() {
        let mut server = server(true);
        let mut args = json!({"server_supports":["proto.wireguard","proto.vless.xhttp"],"udp_permitted":false});
        let reply = tool_call(&mut server, "protocol.select", args.clone());
        assert_eq!(
            reply["structuredContent"]["ranked"][0]["protocol"],
            "proto.vless.xhttp"
        );
        assert_eq!(
            reply["structuredContent"]["ranked"]
                .as_array()
                .expect("ranked")
                .len(),
            1
        );
        args["server_supports"] = json!(["proto.wireguard"]);
        assert_eq!(
            tool_call(&mut server, "protocol.select", args.clone())["isError"],
            true
        );
        args["udp_permitted"] = json!(true);
        assert_eq!(
            tool_call(&mut server, "protocol.select", args.clone())["structuredContent"]["ranked"]
                [0]["protocol"],
            "proto.wireguard"
        );
        args["api_key"] = json!("private-test-key");
        let rejected = tool_call(&mut server, "protocol.select", args);
        assert_eq!(rejected["isError"], true);
        assert!(!rejected.to_string().contains("private-test-key"));
        assert_eq!(
            tool_call(
                &mut server,
                "protocol.select",
                json!({"server_supports":[],"udp_permitted":true})
            )["isError"],
            true
        );
    }
}
