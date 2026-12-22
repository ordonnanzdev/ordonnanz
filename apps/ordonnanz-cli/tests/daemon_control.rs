#![cfg(not(target_os = "android"))]
#![allow(clippy::expect_used)]
//! CLI integration tests against the daemon control socket API.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ordonnanz_control::daemon::EXIT_NOPERM;
use ordonnanz_control::daemon::{
    ApplyRequest, ApplyResponse, DaemonBackend, DaemonError, DiagnosticView, DnsFlushResponse,
    DnsStatusResponse, DownRequest, EventEntry, LogEntry, OutboundTlsStatus, ProbeRequest,
    ProbeResponse, ProfileView, RouteResolveQuery, RouteResolveResponse, StatusResponse,
    TlsKeyExchangeStatus, UpRequest, serve_control_socket,
};

#[derive(Default)]
struct MockState {
    profile: Option<String>,
    generation: u64,
    applied: Option<serde_json::Value>,
}

struct MockBackend {
    state: Mutex<MockState>,
}

impl DaemonBackend for MockBackend {
    fn status(&self) -> Result<StatusResponse, DaemonError> {
        let state = self.state.lock().expect("state lock");
        Ok(StatusResponse {
            state: if state.profile.is_some() {
                "active"
            } else {
                "idle"
            }
            .to_string(),
            profile: state.profile.clone(),
            generation: state.generation,
            tls_negotiations: state.profile.as_ref().map_or_else(Vec::new, |_| {
                vec![OutboundTlsStatus {
                    outbound: "proxy".to_string(),
                    key_exchange: TlsKeyExchangeStatus::Classical,
                    reality_pqv_verified: false,
                }]
            }),
            ..StatusResponse::default()
        })
    }

    fn up(&self, request: UpRequest) -> Result<StatusResponse, DaemonError> {
        match request.profile.as_deref() {
            Some("denied") => {
                return Err(DaemonError::new(
                    "EPRIV",
                    "peer refused",
                    Some("run as the owner"),
                    EXIT_NOPERM,
                ));
            }
            Some("missing") => {
                return Err(DaemonError::not_found("profile `missing` does not exist"));
            }
            Some("broken") => return Err(DaemonError::config("profile `broken` is invalid")),
            Some(name) => {
                let mut state = self.state.lock().expect("state lock");
                state.profile = Some(name.to_string());
                state.generation = 1;
            }
            None => return Err(DaemonError::invalid("profile is required")),
        }
        self.status()
    }

    fn down(&self, _request: DownRequest) -> Result<StatusResponse, DaemonError> {
        let mut state = self.state.lock().expect("state lock");
        state.profile = None;
        state.generation = 0;
        Ok(StatusResponse {
            state: "idle".to_string(),
            last_exit_reason: Some("down requested".to_string()),
            ..StatusResponse::default()
        })
    }

    fn apply(&self, request: ApplyRequest) -> Result<ApplyResponse, DaemonError> {
        let raw = serde_json::to_string(&request.config)
            .map_err(|error| DaemonError::invalid(error.to_string()))?;
        let checked = ordonnanz_config::check_str(&raw);
        let diagnostics: Vec<DiagnosticView> = checked
            .diagnostics
            .iter()
            .map(|diagnostic| DiagnosticView {
                code: diagnostic.code.as_str().to_string(),
                severity: diagnostic.severity.as_str().to_string(),
                pointer: diagnostic.pointer.clone(),
                message: diagnostic.message.clone(),
                detail: diagnostic.detail.clone(),
            })
            .collect();
        let valid = !checked.has_errors();
        let mut state = self.state.lock().expect("state lock");
        let diff = if state.applied.is_some() {
            vec!["changed".to_string()]
        } else {
            vec!["initial configuration".to_string()]
        };
        let applied = valid && !request.dry_run;
        if applied {
            state.generation += 1;
            state.applied = Some(request.config);
        }
        Ok(ApplyResponse {
            valid,
            dry_run: request.dry_run,
            applied,
            generation: state.generation,
            diagnostics,
            diff,
        })
    }

    fn profiles(&self) -> Result<Vec<ProfileView>, DaemonError> {
        let active = self.state.lock().expect("state lock").profile.clone();
        Ok(vec![ProfileView {
            name: "work".to_string(),
            path: "/tmp/work.ordn".to_string(),
            group: "local".to_string(),
            active: active.as_deref() == Some("work"),
            valid: true,
            outbound: Some("mock".to_string()),
            error: None,
        }])
    }

    fn resolve_route(&self, query: RouteResolveQuery) -> Result<RouteResolveResponse, DaemonError> {
        Ok(RouteResolveResponse {
            target: query.target,
            network: query.network,
            port: query.port,
            outbound: "proxy".to_string(),
            rule: Some(0),
            stage: "domain".to_string(),
            generation: 1,
        })
    }

    fn resolve_route_trace(
        &self,
        query: RouteResolveQuery,
    ) -> Result<ordonnanz_control::daemon::RouteTraceResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::RouteTraceResponse {
            target: query.target,
            network: query.network,
            port: query.port,
            generation: 1,
            matches: Vec::new(),
            outbound: "proxy".to_string(),
            balancer: None,
            rule: Some(0),
            stage: "domain".to_string(),
            final_answer: false,
            candidates: 1,
            rules_checked: 1,
        })
    }
    fn dns_query(
        &self,
        request: ordonnanz_control::daemon::DnsQueryRequest,
    ) -> Result<ordonnanz_control::daemon::DnsQueryResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::DnsQueryResponse {
            name: request.name,
            qtype: request.qtype.unwrap_or_else(|| "A".to_string()),
            status: "ok".to_string(),
            answers: vec!["192.0.2.1".to_string()],
            source: Some("upstream".to_string()),
            server: Some("test".to_string()),
            detail: None,
            cache_entries: 1,
            route_outbound: Some("proxy".to_string()),
            route_rule: None,
            route_stage: Some("final".to_string()),
            resolver_address: Some("udp://192.0.2.53:53".to_string()),
            resolver_path: Some("tunnel".to_string()),
            latency_ms: 3,
        })
    }
    fn dns_status(&self) -> Result<DnsStatusResponse, DaemonError> {
        Ok(DnsStatusResponse {
            mode: "captured-local".to_string(),
            servers: Vec::new(),
            final_server: None,
            cache_entries: 0,
            generation: 1,
            udp_dns_available: true,
            encrypted_dns_fallback: false,
            remote_preference: "auto".to_string(),
            local_preference: "system".to_string(),
            resolver_options: Vec::new(),
            local_server: None,
            remote_server: None,
            rules: Vec::new(),
        })
    }

    fn dns_flush(&self) -> Result<DnsFlushResponse, DaemonError> {
        Ok(DnsFlushResponse { entries_dropped: 0 })
    }

    fn probe(&self, request: ProbeRequest) -> Result<ProbeResponse, DaemonError> {
        Ok(ProbeResponse {
            timeout_secs: request.timeout_secs.unwrap_or(3),
            probes: Vec::new(),
        })
    }

    fn logs(&self, _follow: bool, _since: Option<usize>) -> Result<Vec<LogEntry>, DaemonError> {
        Ok(vec![LogEntry {
            at: 1,
            level: "info".to_string(),
            message: "ready".to_string(),
        }])
    }

    fn events(&self) -> Result<Vec<EventEntry>, DaemonError> {
        Ok(vec![EventEntry {
            at: 1,
            kind: "up".to_string(),
            detail: "profile=work".to_string(),
        }])
    }
    fn profile_groups(
        &self,
    ) -> Result<ordonnanz_control::daemon::ProfileGroupsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ProfileGroupsResponse { groups: Vec::new() })
    }
    fn create_profile_group(
        &self,
        _request: ordonnanz_control::daemon::ProfileGroupRequest,
    ) -> Result<ordonnanz_control::daemon::ProfileGroupsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ProfileGroupsResponse { groups: Vec::new() })
    }
    fn assign_profile_group(
        &self,
        profile: &str,
        request: ordonnanz_control::daemon::ProfileGroupRequest,
    ) -> Result<ProfileView, DaemonError> {
        Ok(ProfileView {
            name: profile.to_string(),
            path: format!("/tmp/{profile}.ordn"),
            group: request.name,
            active: false,
            valid: true,
            outbound: Some("mock".to_string()),
            error: None,
        })
    }
    fn import_profile(
        &self,
        request: ordonnanz_control::daemon::ImportRequest,
    ) -> Result<ordonnanz_control::daemon::ImportResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ImportResponse {
            valid: true,
            name: request.name.or(Some("imported".to_string())),
            path: Some("/tmp/imported.ordn".to_string()),
            tag: Some("mock".to_string()),
            diagnostics: Vec::new(),
            losses: Vec::new(),
        })
    }
    fn check_profile_source(
        &self,
        request: ordonnanz_control::daemon::CheckRequest,
    ) -> Result<ordonnanz_control::daemon::CheckResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::CheckResponse {
            valid: !request.source.is_empty(),
            diagnostics: Vec::new(),
        })
    }
    fn update_profile(
        &self,
        name: &str,
        request: ordonnanz_control::daemon::UpdateProfileRequest,
    ) -> Result<ordonnanz_control::daemon::ImportResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ImportResponse {
            valid: !request.source.is_empty(),
            name: Some(name.to_string()),
            path: Some("/tmp/profile.ordn".to_string()),
            tag: Some("proxy".to_string()),
            diagnostics: Vec::new(),
            losses: Vec::new(),
        })
    }
    fn format_profile_source(
        &self,
        request: ordonnanz_control::daemon::FormatProfileRequest,
    ) -> Result<ordonnanz_control::daemon::FormatProfileResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::FormatProfileResponse {
            formatted: request.source,
            changed: false,
        })
    }
    fn export_profile(
        &self,
        name: &str,
        format: &str,
    ) -> Result<ordonnanz_control::daemon::ExportResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ExportResponse {
            name: name.to_string(),
            format: format.to_string(),
            content: String::new(),
        })
    }
    fn subscriptions(
        &self,
    ) -> Result<ordonnanz_control::daemon::SubscriptionListResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SubscriptionListResponse {
            subscriptions: Vec::new(),
        })
    }
    fn create_subscription(
        &self,
        request: ordonnanz_control::daemon::CreateSubscriptionRequest,
    ) -> Result<ordonnanz_control::daemon::SubscriptionView, DaemonError> {
        Ok(ordonnanz_control::daemon::SubscriptionView {
            name: request.name,
            url_hash: "sha256:00".to_string(),
            interval_secs: 3600,
            enabled: true,
            allow_private: false,
            filters: request.filters,
            status: "never_updated".to_string(),
            last_checked_at: None,
            last_revision: 0,
            profile_count: 0,
            profile_ids: Vec::new(),
            last_error: None,
        })
    }
    fn update_subscription(
        &self,
        name: &str,
        _request: ordonnanz_control::daemon::UpdateSubscriptionRequest,
    ) -> Result<ordonnanz_control::daemon::SubscriptionView, DaemonError> {
        Ok(ordonnanz_control::daemon::SubscriptionView {
            name: name.to_string(),
            url_hash: "sha256:00".to_string(),
            interval_secs: 3600,
            enabled: true,
            allow_private: false,
            filters: Default::default(),
            status: "never_updated".to_string(),
            last_checked_at: None,
            last_revision: 0,
            profile_count: 0,
            profile_ids: Vec::new(),
            last_error: None,
        })
    }
    fn delete_subscription(
        &self,
        _name: &str,
    ) -> Result<ordonnanz_control::daemon::SubscriptionListResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SubscriptionListResponse {
            subscriptions: Vec::new(),
        })
    }
    fn update_subscription_now(
        &self,
        _name: &str,
    ) -> Result<ordonnanz_control::daemon::SubscriptionUpdateResponse, DaemonError> {
        Err(DaemonError::new("ENOTSUP", "not used", None, 1))
    }
    fn cancel_subscription_update(
        &self,
        _name: &str,
    ) -> Result<ordonnanz_control::daemon::SubscriptionCancelResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SubscriptionCancelResponse { cancelled: false })
    }
    fn settings(&self) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsResponse {
            settings: ordonnanz_control::daemon::SettingsDocument::default(),
            capabilities: Vec::new(),
        })
    }
    fn update_settings(
        &self,
        settings: ordonnanz_control::daemon::SettingsDocument,
    ) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsResponse {
            settings,
            capabilities: Vec::new(),
        })
    }
    fn reset_settings(&self) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsResponse {
            settings: ordonnanz_control::daemon::SettingsDocument::default(),
            capabilities: Vec::new(),
        })
    }
    fn backup_settings(
        &self,
        _include_secrets: bool,
    ) -> Result<ordonnanz_control::daemon::SettingsBackup, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsBackup::default())
    }
    fn restore_settings(
        &self,
        backup: ordonnanz_control::daemon::SettingsBackup,
    ) -> Result<ordonnanz_control::daemon::SettingsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsResponse {
            settings: backup.settings,
            capabilities: Vec::new(),
        })
    }
    fn settings_capabilities(
        &self,
    ) -> Result<ordonnanz_control::daemon::SettingsCapabilitiesResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::SettingsCapabilitiesResponse {
            capabilities: Vec::new(),
        })
    }
    fn traffic(&self) -> Result<ordonnanz_control::daemon::TrafficSnapshot, DaemonError> {
        Ok(ordonnanz_control::daemon::TrafficSnapshot {
            at: 1,
            bytes_up: 0,
            bytes_down: 0,
            session_bytes_up: 0,
            session_bytes_down: 0,
            active_connections: 0,
        })
    }
    fn connections(&self) -> Result<ordonnanz_control::daemon::ConnectionsResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ConnectionsResponse {
            connections: Vec::new(),
            total: 0,
            generation: 1,
            recent: Vec::new(),
            summary: Default::default(),
            apps: Vec::new(),
        })
    }
    fn tests(&self) -> Result<ordonnanz_control::daemon::TestListResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::TestListResponse {
            jobs: Vec::new(),
            concurrency: 4,
        })
    }
    fn create_test(
        &self,
        request: ordonnanz_control::daemon::TestRequest,
    ) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
        Ok(ordonnanz_control::daemon::TestJobView {
            id: 1,
            kind: request.kind,
            status: "queued".to_string(),
            created_at: 1,
            started_at: None,
            finished_at: None,
            result: None,
            error: None,
        })
    }
    fn test_job(&self, id: u64) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
        Ok(ordonnanz_control::daemon::TestJobView {
            id,
            kind: "url".to_string(),
            status: "unknown".to_string(),
            created_at: 1,
            started_at: None,
            finished_at: None,
            result: None,
            error: Some("no active tunnel outbound".to_string()),
        })
    }
    fn cancel_test(&self, id: u64) -> Result<ordonnanz_control::daemon::TestJobView, DaemonError> {
        Ok(ordonnanz_control::daemon::TestJobView {
            id,
            kind: "url".to_string(),
            status: "cancelled".to_string(),
            created_at: 1,
            started_at: None,
            finished_at: Some(1),
            result: None,
            error: Some("cancelled".to_string()),
        })
    }
    fn proxy_status(&self) -> Result<ordonnanz_control::daemon::ProxyStatusResponse, DaemonError> {
        Ok(ordonnanz_control::daemon::ProxyStatusResponse {
            running: false,
            mode: "tun".to_string(),
            bind: None,
            port: None,
            protocols: vec!["http".to_string(), "socks5".to_string()],
            detail: "not running".to_string(),
        })
    }
}

fn test_endpoint(name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(ordonnanz_control::daemon::windows_pipe_path(Some(
            &format!("cli-test-{}-{name}", std::process::id()),
        )))
    }
    #[cfg(not(windows))]
    {
        std::env::temp_dir().join(format!(
            "ordonnanz-cli-control-{}-{name}.sock",
            std::process::id()
        ))
    }
}

#[allow(clippy::expect_used)]
fn start_server(name: &str) -> (PathBuf, PathBuf) {
    let directory = std::env::temp_dir().join(format!(
        "ordonnanz-cli-control-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("temp dir");
    let socket = test_endpoint(name);
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(&socket);
    let backend = Arc::new(MockBackend {
        state: Mutex::new(MockState::default()),
    }) as Arc<dyn DaemonBackend>;
    let thread_socket = socket.clone();
    std::thread::spawn(move || {
        let _ = serve_control_socket(&thread_socket, backend);
    });
    for _ in 0..100 {
        #[cfg(windows)]
        if ordonnanz_control::daemon::control_endpoint_available(&socket) {
            break;
        }
        #[cfg(not(windows))]
        if socket.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    (directory, socket)
}

#[allow(clippy::expect_used)]
fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .args(args)
        .output()
        .expect("CLI runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
#[allow(clippy::expect_used)]
fn cli_commands_drive_the_daemon_control_socket_and_map_exit_codes() {
    let (directory, socket) = start_server("commands");
    let socket_text = socket.to_string_lossy().into_owned();

    let status = run_cli(&["status", "--socket", &socket_text, "--json"]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&status)).expect("status json");
    assert_eq!(parsed["state"], "idle");

    let up = run_cli(&["up", "work", "--socket", &socket_text, "--json"]);
    assert_eq!(up.status.code(), Some(0), "{}", stderr(&up));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&up)).expect("up json");
    assert_eq!(parsed["state"], "active");
    assert_eq!(parsed["profile"], "work");
    let status = run_cli(&["status", "--socket", &socket_text]);
    assert_eq!(status.status.code(), Some(0), "{}", stderr(&status));
    assert!(stdout(&status).contains("no post-quantum key exchange"));
    assert_eq!(parsed["tls_negotiations"][0]["key_exchange"], "classical");
    assert_eq!(parsed["tls_negotiations"][0]["reality_pqv_verified"], false);

    let denied = run_cli(&["up", "denied", "--socket", &socket_text, "--json"]);
    assert_eq!(denied.status.code(), Some(77), "{}", stderr(&denied));
    assert!(stderr(&denied).contains("EPRIV"), "{}", stderr(&denied));

    let missing = run_cli(&["up", "missing", "--socket", &socket_text, "--json"]);
    assert_eq!(missing.status.code(), Some(1), "{}", stderr(&missing));
    assert!(stderr(&missing).contains("ENOENT"));

    let broken = run_cli(&["up", "broken", "--socket", &socket_text, "--json"]);
    assert_eq!(broken.status.code(), Some(78), "{}", stderr(&broken));
    assert!(stderr(&broken).contains("ECONFIG"));

    let profiles = run_cli(&["profile", "list", "--socket", &socket_text, "--json"]);
    assert_eq!(profiles.status.code(), Some(0), "{}", stderr(&profiles));
    assert!(stdout(&profiles).contains("\"name\": \"work\""));
    assert!(stdout(&profiles).contains("\"active\": true"));

    let route = run_cli(&[
        "route",
        "test",
        "example.com",
        "--socket",
        &socket_text,
        "--json",
    ]);
    assert_eq!(route.status.code(), Some(0), "{}", stderr(&route));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&route)).expect("route json");
    assert_eq!(parsed["outbound"], "proxy");
    assert_eq!(parsed["rule"], 0);

    let dns_status = run_cli(&["dns", "status", "--socket", &socket_text, "--json"]);
    assert_eq!(dns_status.status.code(), Some(0), "{}", stderr(&dns_status));
    assert!(stdout(&dns_status).contains("\"mode\": \"captured-local\""));
    let dns_flush = run_cli(&["dns", "flush", "--socket", &socket_text, "--json"]);
    assert_eq!(dns_flush.status.code(), Some(0), "{}", stderr(&dns_flush));
    assert!(stdout(&dns_flush).contains("\"entries_dropped\": 0"));

    let probe = run_cli(&[
        "probe",
        "--socket",
        &socket_text,
        "--timeout-secs",
        "5",
        "--json",
    ]);
    assert_eq!(probe.status.code(), Some(0), "{}", stderr(&probe));
    assert!(stdout(&probe).contains("\"timeout_secs\": 5"));

    let logs = run_cli(&["logs", "--socket", &socket_text]);
    assert_eq!(logs.status.code(), Some(0), "{}", stderr(&logs));
    let entry: serde_json::Value = serde_json::from_str(stdout(&logs).trim()).expect("log json");
    assert_eq!(entry["message"], "ready");
    let events = run_cli(&["events", "--socket", &socket_text]);
    assert_eq!(events.status.code(), Some(0), "{}", stderr(&events));
    assert!(stdout(&events).contains("\"kind\":\"up\""));

    let valid_path = directory.join("valid.ordn");
    std::fs::write(
        &valid_path,
        include_str!("../../../tests/fixtures/configs/valid/minimal.json"),
    )
    .expect("writes valid config");
    let apply = run_cli(&[
        "apply",
        &valid_path.to_string_lossy(),
        "--socket",
        &socket_text,
        "--json",
    ]);
    assert_eq!(apply.status.code(), Some(0), "{}", stderr(&apply));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&apply)).expect("apply json");
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["applied"], true);
    assert_eq!(parsed["generation"], 2);

    let dry = run_cli(&[
        "apply",
        &valid_path.to_string_lossy(),
        "--socket",
        &socket_text,
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry.status.code(), Some(0), "{}", stderr(&dry));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&dry)).expect("dry json");
    assert_eq!(parsed["dry_run"], true);
    assert_eq!(parsed["applied"], false);
    assert_eq!(parsed["generation"], 2);

    let invalid_path = directory.join("invalid.ordn");
    std::fs::write(&invalid_path, r#"{"config_version": 999}"#).expect("writes invalid");
    let invalid = run_cli(&[
        "apply",
        &invalid_path.to_string_lossy(),
        "--socket",
        &socket_text,
        "--json",
    ]);
    assert_eq!(invalid.status.code(), Some(78), "{}", stderr(&invalid));
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout(&invalid)).expect("invalid apply still renders JSON");
    assert_eq!(parsed["valid"], false);

    let syntax_path = directory.join("syntax.ordn");
    std::fs::write(&syntax_path, "{ not json").expect("writes syntax");
    let syntax = run_cli(&[
        "apply",
        &syntax_path.to_string_lossy(),
        "--socket",
        &socket_text,
    ]);
    assert_eq!(syntax.status.code(), Some(78), "{}", stderr(&syntax));
    assert!(stderr(&syntax).contains("invalid JSON"));

    let tui_json = run_cli(&["tui", "--socket", &socket_text, "--once", "--json"]);
    assert_eq!(tui_json.status.code(), Some(0), "{}", stderr(&tui_json));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&tui_json)).expect("tui json");
    assert_eq!(parsed["status"]["state"], "active");
    assert_eq!(parsed["status"]["profile"], "work");
    assert_eq!(parsed["profiles"][0]["name"], "work");
    assert_eq!(parsed["dns"]["mode"], "captured-local");

    let tui_human = run_cli(&["tui", "--socket", &socket_text, "--once"]);
    assert_eq!(tui_human.status.code(), Some(0), "{}", stderr(&tui_human));
    assert!(stdout(&tui_human).contains("ordonnanz tui"));
    assert!(stdout(&tui_human).contains("profiles:"));
    assert!(stdout(&tui_human).contains("dns: captured-local"));

    for (shell, needle) in [
        ("bash", "_ordonnanz()"),
        ("zsh", "#compdef ordonnanz"),
        ("fish", "complete -c ordonnanz"),
    ] {
        let output = run_cli(&["completions", shell]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            stdout(&output).contains(needle),
            "completion for {shell} lacks {needle}"
        );
    }

    let down = run_cli(&["down", "--socket", &socket_text, "--json"]);
    assert_eq!(down.status.code(), Some(0), "{}", stderr(&down));
    let parsed: serde_json::Value = serde_json::from_str(&stdout(&down)).expect("down json");
    assert_eq!(parsed["state"], "idle");

    let unavailable_socket = test_endpoint("absent");
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(&unavailable_socket);
    let unavailable = run_cli(&["status", "--socket", &unavailable_socket.to_string_lossy()]);
    assert_eq!(
        unavailable.status.code(),
        Some(69),
        "{}",
        stderr(&unavailable)
    );
    assert!(stderr(&unavailable).contains("daemon unavailable"));

    let _ = Path::new(&directory);
    #[cfg(not(windows))]
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_dir_all(&directory);
}
