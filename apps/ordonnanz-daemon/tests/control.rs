//! End-to-end: `ordonnanzd serve` owns the control socket, rejects unknown profiles,
//! switches profiles, resolves routes, applies configuration and reports logs/events.
#![cfg(unix)]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ordonnanz_control::daemon::{
    ApplyRequest, DaemonClient, DaemonClientError, DnsPreferencesRequest, DownRequest,
    ProbeRequest, SettingsBackupDocument, SettingsBackupRequest, SettingsRestoreRequest, UpRequest,
};

fn profile_text(rule_direct: bool) -> String {
    let rules = if rule_direct {
        r#","rules":[{"outbound":"direct","domain_suffix":[".local.example"]}]"#
    } else {
        ""
    };
    format!(
        r#"{{
          "config_version": 1,
          "outbounds": [
            {{
              "type": "vless",
              "tag": "mock",
              "server": "127.0.0.1",
              "server_port": 9,
              "uuid": "00112233-4455-6677-8899-aabbccddeeff",
              "encryption": "none"
            }}
          ],
          "dns": {{
            "servers": [{{ "tag": "test", "address": "udp://127.0.0.1:53" }}],
            "final": "test"
          }},
          "route": {{ "final": "mock"{rules} }}
        }}"#
    )
}

struct Fixture {
    child: Child,
    directory: PathBuf,
    socket: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn start_daemon(name: &str) -> Fixture {
    let directory =
        std::env::temp_dir().join(format!("ordonnanzd-control-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    std::fs::write(profiles.join("work.ordn"), profile_text(true)).expect("work profile");
    std::fs::write(profiles.join("bad.ordn"), "{ invalid").expect("bad profile");
    std::fs::write(profiles.join("notes.txt"), "ignored").expect("ignored file");
    let state = directory.join("state");
    let socket = directory.join("control.sock");
    let child = spawn_serve(&profiles, &state, &socket);
    Fixture {
        child,
        directory,
        socket,
    }
}

fn spawn_serve(profiles: &Path, state: &Path, socket: &Path) -> Child {
    let child = Command::new(env!("CARGO_BIN_EXE_ordonnanzd"))
        .args([
            "serve",
            "--socket",
            &socket.to_string_lossy(),
            "--profiles-dir",
            &profiles.to_string_lossy(),
            "--state-dir",
            &state.to_string_lossy(),
            "--no-os-proxy",
            "--watch-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("daemon starts");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(socket.exists(), "control socket is created");
    child
}

#[test]
fn post_quantum_defaults_and_individual_tips_persist_and_restore() {
    use ordonnanz_control::daemon::{PostQuantumPolicy, SecurityTipUpdate, SettingsBackup};
    const CONNECTION: &str = "connection.post_quantum_key_exchange";
    const PROFILES: &str = "profiles.post_quantum_key_exchange";
    const OUTBOUNDS: &str = "outbounds.post_quantum_key_exchange";
    const FUTURE: &str = "future.post_quantum_key_exchange";

    let mut fixture = start_daemon("pq");
    let client = DaemonClient::new(fixture.socket.clone());
    let response = client.settings().expect("settings");
    for key in [
        "security.post_quantum_kex",
        "security.post_quantum_auth",
        "security.vless_encryption",
        "security.quic_pq_kex",
    ] {
        assert!(
            response
                .capabilities
                .iter()
                .any(|entry| entry.key == key && entry.supported)
        );
    }
    let mut legacy: SettingsBackup = serde_json::from_value(serde_json::json!({
        "schema_version": 1, "settings": { "schema_version": 1 }
    }))
    .expect("old backup");
    assert!(legacy.settings.security.is_none());

    let tip = |id: &str, dismissed| SecurityTipUpdate {
        id: id.into(),
        dismissed,
    };
    client
        .update_security_tip(&tip(CONNECTION, true))
        .expect("hide connection guide");
    let response = client
        .update_security_tip(&tip(PROFILES, true))
        .expect("hide profile guide");
    let security = response.settings.security.clone().expect("preferences");
    assert_eq!(
        security.dismissed_tips,
        [CONNECTION.into(), PROFILES.into()].into()
    );
    let mut settings = response.settings;
    settings.security = Some(security);
    settings
        .security
        .as_mut()
        .expect("security")
        .post_quantum_policy = PostQuantumPolicy::Require;
    client
        .update_settings(&settings)
        .expect("require hybrid by default");

    let backup = client
        .export_settings_backup(&SettingsBackupRequest {
            sections: vec!["security".into()],
            ..Default::default()
        })
        .expect("security backup");
    let SettingsBackupDocument::Plain(mut backup) = backup else {
        panic!("plain backup")
    };
    backup
        .settings
        .security
        .as_mut()
        .expect("security")
        .dismissed_tips
        .insert(FUTURE.into());
    client
        .restore_settings(&backup)
        .expect("restore new security section");

    let response = client
        .update_security_tip(&tip(CONNECTION, false))
        .expect("restore one guide");
    let effective = response.settings.security.expect("preferences");
    assert!(!effective.dismissed_tips.contains(CONNECTION));
    assert!(!effective.dismissed_tips.contains(OUTBOUNDS));
    assert!(effective.dismissed_tips.contains(PROFILES));
    assert!(effective.dismissed_tips.contains(FUTURE));
    assert_eq!(effective.post_quantum_policy, PostQuantumPolicy::Require);

    let profiles = fixture.directory.join("profiles");
    let state = fixture.directory.join("state");
    let mut profile: serde_json::Value = serde_json::from_str(&profile_text(true)).unwrap();
    profile["security"] = serde_json::json!({"post_quantum_policy": "warn"});
    std::fs::write(profiles.join("work.ordn"), profile.to_string()).expect("explicit Warn profile");
    let error = client
        .up(&UpRequest {
            profile: Some("work".into()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect_err("Require in Settings wins over Warn");
    assert!(error.to_string().contains("ORD3111"), "{error}");

    legacy.sections.clear();
    let response = client
        .restore_settings(&legacy)
        .expect("restore old whole backup");
    assert_eq!(response.settings.security, Some(effective.clone()));
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    fixture.child = spawn_serve(&profiles, &state, &fixture.socket);
    assert_eq!(
        client
            .settings()
            .expect("restart settings")
            .settings
            .security,
        Some(effective)
    );
    let reset = client
        .reset_settings()
        .expect("reset settings")
        .settings
        .security
        .expect("security defaults");
    assert!(reset.dismissed_tips.is_empty());
    assert_eq!(reset.post_quantum_policy, PostQuantumPolicy::Warn);
}

#[test]
fn served_daemon_exits_when_watched_stdin_closes_and_keep_detaches() {
    use std::io::Write as _;

    let mut closed = start_daemon("parent-eof");
    drop(closed.child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(5);
    let exit = loop {
        match closed.child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => panic!("daemon did not exit when its watched stdin closed"),
            Err(error) => panic!("wait for daemon exit failed: {error}"),
        }
    };
    assert!(
        exit.success(),
        "parent-pipe cleanup must exit cleanly: {exit}"
    );
    assert!(
        !closed.socket.exists(),
        "parent-pipe cleanup must remove the control socket"
    );

    let mut detached = start_daemon("parent-keep");
    {
        let stdin = detached.child.stdin.as_mut().expect("piped stdin");
        stdin.write_all(b"keep\n").expect("write keep");
        stdin.flush().expect("flush keep");
    }
    drop(detached.child.stdin.take());
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        detached.child.try_wait().expect("wait").is_none(),
        "keep detaches the daemon from its parent pipe"
    );
    assert!(
        std::os::unix::net::UnixStream::connect(&detached.socket).is_ok(),
        "detached daemon keeps serving its control socket"
    );
    let _ = detached.child.kill();
    let _ = detached.child.wait();
    let _ = std::fs::remove_dir_all(&detached.directory);
}

fn assert_api_error<T: std::fmt::Debug>(
    result: Result<T, DaemonClientError>,
    code: &str,
    exit: i32,
) {
    let error = result.expect_err("request must fail");
    assert_eq!(error.exit_code(), exit, "{error:?}");
    match error {
        DaemonClientError::Api(api) => assert_eq!(api.code, code, "{api:?}"),
        other => panic!("expected API error, got {other:?}"),
    }
}

#[test]
fn served_control_socket_handles_lifecycle_routes_config_and_logs() {
    let fixture = start_daemon("main");
    let mode = std::fs::metadata(&fixture.socket)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "control socket is owner-only");
    let client = DaemonClient::new(fixture.socket.clone());

    let status = client.status().expect("status");
    assert_eq!(status.state, "idle");
    assert_eq!(status.generation, 0);

    let profiles = client.profiles().expect("profiles");
    assert_eq!(profiles.len(), 2, "only profile extensions are listed");
    assert_eq!(profiles[0].name, "bad");
    assert!(!profiles[0].valid);
    assert_eq!(profiles[1].name, "work");
    assert!(profiles[1].valid);
    assert_eq!(profiles[1].outbound.as_deref(), Some("mock"));
    assert!(profiles.iter().all(|profile| !profile.active));

    assert_api_error(
        client.up(&UpRequest {
            profile: Some("missing".to_string()),
            wait: None,
            ..UpRequest::default()
        }),
        "ENOENT",
        1,
    );
    assert_api_error(
        client.up(&UpRequest {
            profile: Some("bad".to_string()),
            wait: None,
            ..UpRequest::default()
        }),
        "ECONFIG",
        78,
    );
    assert_api_error(client.resolve_route("example.com", "tcp", 443), "ENOENT", 1);

    // A single profile can be selected without naming it.
    let up = client
        .up(&UpRequest {
            profile: None,
            wait: None,
            ..UpRequest::default()
        })
        .expect_err("two profiles require a name");
    assert_eq!(up.exit_code(), 64);

    let active = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    assert_eq!(active.state, "active");
    assert_eq!(active.profile.as_deref(), Some("work"));
    assert_eq!(active.generation, 1);
    assert_eq!(active.resolver.as_deref(), Some("captured-local"));

    let profiles = client.profiles().expect("profiles");
    assert!(
        profiles
            .iter()
            .find(|profile| profile.name == "work")
            .expect("work")
            .active
    );

    let direct = client
        .resolve_route("cdn.local.example", "tcp", 443)
        .expect("route");
    assert_eq!(direct.outbound, "direct");
    // The default private-direct policy occupies rule zero.
    assert_eq!(direct.rule, Some(1));
    assert_eq!(direct.stage, "domain");
    assert_eq!(direct.generation, 1);
    let final_route = client
        .resolve_route("example.com", "udp", 8443)
        .expect("route");
    assert_eq!(final_route.outbound, "mock");
    assert_eq!(final_route.rule, None);
    assert_eq!(final_route.stage, "final");
    assert_eq!(final_route.network, "udp");
    assert_eq!(final_route.port, 8443);

    let dns = client.dns_status().expect("dns");
    assert_eq!(dns.mode, "captured-local");
    assert_eq!(
        dns.servers.first().map(|server| server.tag.as_str()),
        Some("test")
    );
    let encrypted_servers = ordonnanz_dns::public_encrypted_dns_servers();
    assert_eq!(dns.servers.len(), 1 + encrypted_servers.len());
    for (actual, expected) in dns.servers.iter().skip(1).zip(encrypted_servers) {
        assert_eq!(actual.tag, expected.tag);
        assert_eq!(actual.address, expected.address);
        assert_eq!(actual.path, "tunnel");
    }
    assert_eq!(dns.final_server.as_deref(), Some("test"));
    assert_eq!(dns.generation, 1);
    assert!(dns.udp_dns_available);
    assert!(!dns.encrypted_dns_fallback);
    assert_eq!(client.dns_flush().expect("flush").entries_dropped, 0);

    let probe = client
        .probe(&ProbeRequest {
            timeout_secs: Some(5),
        })
        .expect("probe");
    assert_eq!(probe.timeout_secs, 5);
    assert!(probe.probes.is_empty());

    let valid: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/valid/minimal.json"
    ))
    .expect("fixture JSON");
    let dry = client
        .apply(&ApplyRequest {
            config: valid.clone(),
            dry_run: true,
        })
        .expect("apply dry");
    assert!(dry.valid, "{:?}", dry.diagnostics);
    assert!(!dry.applied);
    assert_eq!(dry.generation, 0);
    assert_eq!(dry.diff, vec!["initial configuration".to_string()]);

    let applied = client
        .apply(&ApplyRequest {
            config: valid.clone(),
            dry_run: false,
        })
        .expect("apply");
    assert!(applied.valid && applied.applied);
    assert_eq!(applied.generation, 1);

    let mut changed = valid;
    changed["log"]["level"] = serde_json::Value::String("debug".to_string());
    let changed_result = client
        .apply(&ApplyRequest {
            config: changed,
            dry_run: false,
        })
        .expect("apply changed");
    assert_eq!(changed_result.generation, 2);
    assert!(
        changed_result
            .diff
            .iter()
            .any(|line| line == "log: changed"),
        "{:?}",
        changed_result.diff
    );

    let invalid = client
        .apply(&ApplyRequest {
            config: serde_json::json!({"config_version": 999}),
            dry_run: false,
        })
        .expect("invalid apply returns a validation result");
    assert!(!invalid.valid);
    assert!(!invalid.applied);
    assert_eq!(invalid.generation, 2);
    assert!(!invalid.diagnostics.is_empty());

    let logs = client.logs(false, None).expect("logs");
    assert!(
        logs.iter()
            .any(|entry| entry.message.contains("profile `work` activated"))
    );
    assert!(
        logs.iter()
            .any(|entry| entry.message.contains("configuration applied"))
    );
    let rendered_logs = serde_json::to_string(&logs).expect("logs json");
    assert!(
        !rendered_logs.contains("00112233"),
        "logs never carry profile credentials: {rendered_logs}"
    );
    assert_eq!(
        client.logs(false, Some(logs.len())).expect("since").len(),
        0
    );

    let events = client.events().expect("events");
    assert!(events.iter().any(|event| event.kind == "up"));
    assert!(events.iter().any(|event| event.kind == "apply"));

    let cleared_logs = client.clear_logs().expect("clear logs");
    assert_eq!(cleared_logs.entries_cleared, logs.len());
    assert!(
        client
            .logs(false, None)
            .expect("logs after clear")
            .is_empty()
    );
    let cleared_events = client.clear_events().expect("clear events");
    assert_eq!(cleared_events.entries_cleared, events.len());
    assert!(client.events().expect("events after clear").is_empty());
    let routing = client.routing_logs(None).expect("routing logs");
    let cleared_routing = client.clear_routing_logs().expect("clear routing logs");
    assert_eq!(cleared_routing.entries_cleared, routing.len());
    assert!(
        client
            .routing_logs(None)
            .expect("routing logs after clear")
            .is_empty()
    );
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture.directory.join("state/daemon-state.json"))
            .expect("persisted state"),
    )
    .expect("state json");
    assert_eq!(persisted["logs"], serde_json::json!([]));
    assert_eq!(persisted["events"], serde_json::json!([]));
    assert_eq!(persisted["routing_logs"], serde_json::json!([]));

    let down = client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down");
    assert_eq!(down.state, "idle");
    assert_eq!(down.generation, 0);
    assert_eq!(down.last_exit_reason.as_deref(), Some("forced down"));
    assert_api_error(client.resolve_route("example.com", "tcp", 443), "ENOENT", 1);

    let socket = Path::new(&fixture.socket);
    assert!(socket.exists());
}

#[test]
fn rapid_cancel_and_parent_exit_leave_the_next_session_idle() {
    let mut fixture = start_daemon("rapid");
    let profiles = fixture.directory.join("profiles");
    let state = fixture.directory.join("state");
    std::fs::write(profiles.join("other.ordn"), profile_text(false)).expect("other profile");
    let client = DaemonClient::new(fixture.socket.clone());
    for name in ["work", "other"].into_iter().cycle().take(20) {
        let start = client
            .up(&UpRequest {
                profile: Some(name.to_string()),
                wait: Some(false),
                ..UpRequest::default()
            })
            .expect("start");
        assert_eq!(start.state, "starting");
        assert_eq!(start.profile.as_deref(), Some(name));
        let stopped = client
            .down(&DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .expect("cancel");
        assert_eq!(stopped.state, "idle");
        assert!(stopped.profile.is_none());
        assert_eq!(client.status().expect("status").generation, 0);
    }
    client
        .up(&UpRequest {
            profile: Some("work".into()),
            wait: Some(false),
            ..UpRequest::default()
        })
        .expect("start before parent exit");
    drop(fixture.child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(5);
    while fixture.child.try_wait().expect("parent exit").is_none() {
        assert!(Instant::now() < deadline, "managed core did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!fixture.socket.exists());
    fixture.child = spawn_serve(&profiles, &state, &fixture.socket);
    let restarted = client.status().expect("status after parent loss");
    assert_eq!(restarted.state, "idle");
    assert!(restarted.profile.is_none());
    assert!(
        !client
            .profiles()
            .expect("profiles")
            .iter()
            .any(|profile| profile.active)
    );
}

#[test]
fn served_daemon_nonblocking_up_reports_starting_and_completes_in_background() {
    let fixture = start_daemon("asyncup");
    let client = DaemonClient::new(fixture.socket.clone());

    let starting = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(false),
            ..UpRequest::default()
        })
        .expect("background up accepted");
    assert_eq!(starting.state, "starting");
    assert_eq!(starting.profile.as_deref(), Some("work"));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = client.status().expect("status while activating");
        if status.state == "active" {
            assert_eq!(status.profile.as_deref(), Some("work"));
            assert_eq!(status.generation, 1);
            assert_eq!(status.resolver.as_deref(), Some("captured-local"));
            break;
        }
        assert_ne!(status.state, "error", "{status:?}");
        assert!(
            Instant::now() < deadline,
            "background up did not finish: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    assert!(
        client
            .logs(false, None)
            .expect("connection logs")
            .iter()
            .any(|entry| {
                entry.message.starts_with("connection startup: ")
                    && entry.message.ends_with(" ms, next=active")
            }),
        "the completed startup step is available through the control API"
    );

    assert_api_error(
        client.up(&UpRequest {
            profile: Some("missing".to_string()),
            wait: Some(false),
            ..UpRequest::default()
        }),
        "ENOENT",
        1,
    );
    assert_eq!(client.status().expect("still active").state, "active");

    let down = client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down after background up");
    assert_eq!(down.state, "idle");
}

#[test]
fn served_daemon_persists_and_recovers_profiles_runtime_events_metrics_and_subscriptions() {
    let directory =
        std::env::temp_dir().join(format!("ordonnanzd-control-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    let state = directory.join("state");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    std::fs::create_dir_all(&state).expect("state dir");
    std::fs::write(profiles.join("work.ordn"), profile_text(true)).expect("profile");
    let subscription_fixture = r#"[
      {
        "name": "provider-a",
        "url_hash": "sha256:provider",
        "etag": "\"v1\"",
        "profiles": [
          {
            "id": "sub-1",
            "group": "provider-a",
            "type": "trojan",
            "engine": "ordonnanz",
            "outbound": { "server": "a.example.net", "port": 443, "password": "synthetic-secret" },
            "chain": [],
            "revision": 1,
            "updated_at": "2026-12-14T09:12:00Z",
            "origin": { "kind": "manual" }
          }
        ]
      }
    ]"#;
    std::fs::write(state.join("subscriptions.json"), subscription_fixture).expect("seed");
    let socket = directory.join("control.sock");
    let mut child = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let active = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    assert_eq!(active.state, "active");
    let warning = client.events().expect("security events");
    assert!(warning.iter().any(|event| event.kind == "security_warning"
        && event.detail.contains("no encrypted key exchange")));

    let valid: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/valid/minimal.json"
    ))
    .expect("fixture JSON");
    let applied = client
        .apply(&ApplyRequest {
            config: valid.clone(),
            dry_run: false,
        })
        .expect("apply");
    assert_eq!(applied.generation, 1);
    let _ = child.kill();
    let _ = child.wait();

    let state_path = state.join("daemon-state.json");
    let mode = std::fs::metadata(&state_path)
        .expect("state metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "persisted daemon state is owner-only");
    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).expect("state file"))
            .expect("state json");
    assert_eq!(persisted["schema"], 1);
    assert_eq!(persisted["status"]["state"], "active");
    assert_eq!(persisted["status"]["profile"], "work");
    assert_eq!(persisted["status"]["generation"], 1);
    assert_eq!(persisted["profiles"]["current"]["id"], "work");
    assert!(
        persisted["profiles"]["current"]["revision"]
            .as_u64()
            .expect("revision")
            >= 2
    );
    assert_eq!(persisted["subscription_groups"][0]["name"], "provider-a");
    assert_eq!(
        persisted["subscription_groups"][0]["profiles"][0]["id"],
        "sub-1"
    );
    assert_eq!(persisted["config_generation"], 1);
    assert_eq!(persisted["applied_config"]["log"]["level"], "info");
    let records = persisted["event_log"]["records"]
        .as_array()
        .expect("event records");
    assert!(records.iter().any(|record| record["ev"] == "state"));
    let metrics = persisted["metrics"].as_array().expect("metrics");
    assert!(metrics.iter().any(|sample| sample["name"]
        == "ordennanz_daemon_state_transitions_total"
        && sample["value"].as_u64().is_some_and(|value| value >= 2)));
    assert!(
        metrics
            .iter()
            .any(|sample| sample["name"] == "ordennanz_daemon_profiles")
    );
    let rendered_state = serde_json::to_string(&persisted).expect("render");
    assert!(rendered_state.contains("work"));
    assert!(
        persisted["logs"]
            .as_array()
            .expect("logs")
            .iter()
            .any(|entry| {
                entry["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("profile `work` activated"))
            })
    );

    // Restart: runtime, profile store pointer, logs, events, metrics and subscription seed survive.
    let mut restarted = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let recovered = client.status().expect("status after restart");
    assert_eq!(recovered.state, "active");
    assert_eq!(recovered.profile.as_deref(), Some("work"));
    assert_eq!(recovered.generation, 1);
    assert_eq!(recovered.resolver.as_deref(), Some("captured-local"));
    let route = client
        .resolve_route("cdn.local.example", "tcp", 443)
        .expect("route after recovery");
    assert_eq!(route.outbound, "direct");
    assert_eq!(route.generation, 1);
    assert_eq!(client.dns_status().expect("dns").mode, "captured-local");
    let logs = client.logs(false, None).expect("logs after restart");
    assert!(
        logs.iter()
            .any(|entry| entry.message.contains("profile `work` activated"))
    );
    assert!(
        logs.iter()
            .any(|entry| entry.message.contains("recovered active profile"))
    );
    let events = client.events().expect("events after restart");
    assert!(events.iter().any(|event| event.kind == "up"));
    assert!(events.iter().any(|event| event.kind == "apply"));
    let second_apply = client
        .apply(&ApplyRequest {
            config: valid,
            dry_run: false,
        })
        .expect("apply after restart");
    assert_eq!(second_apply.generation, 2, "config generation persisted");

    // Down clears the active pointer and persists the idle status + exit reason.
    let down = client
        .down(&DownRequest {
            force: None,
            reconcile: None,
        })
        .expect("down");
    assert_eq!(down.state, "idle");
    assert_eq!(down.profile, None);
    let _ = restarted.kill();
    let _ = restarted.wait();
    let persisted: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&state_path).expect("state file"))
            .expect("state json");
    assert_eq!(persisted["status"]["state"], "idle");
    assert_eq!(persisted["status"]["last_exit_reason"], "down requested");
    assert!(persisted["profiles"]["current"].is_null());

    let mut idle_restart = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let idle = client.status().expect("idle status after restart");
    assert_eq!(idle.state, "idle");
    assert_eq!(idle.profile, None);
    assert_eq!(idle.last_exit_reason.as_deref(), Some("down requested"));
    assert!(
        client
            .profiles()
            .expect("profiles")
            .iter()
            .all(|profile| !profile.active)
    );
    let _ = idle_restart.kill();
    let _ = idle_restart.wait();
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn corrupt_state_and_missing_recovery_profile_fail_closed_with_backups() {
    let directory = std::env::temp_dir().join(format!(
        "ordonnanzd-control-recovery-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    let state = directory.join("state");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    std::fs::create_dir_all(&state).expect("state dir");
    let state_path = state.join("daemon-state.json");
    std::fs::write(&state_path, "{ not json").expect("corrupt state");
    let socket = directory.join("control.sock");
    let mut child = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let status = client.status().expect("status");
    assert_eq!(status.state, "idle");
    assert!(
        status
            .last_exit_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("corrupt daemon state")),
        "{status:?}"
    );
    let backup = state.join("daemon-state.corrupt.json");
    assert_eq!(
        std::fs::read_to_string(&backup).expect("backup"),
        "{ not json"
    );
    assert!(
        client
            .logs(false, None)
            .expect("logs")
            .iter()
            .any(|entry| entry.message.contains("corrupt daemon state"))
    );
    let _ = child.kill();
    let _ = child.wait();

    // Recovery of an active profile whose file disappeared must not claim active.
    std::fs::write(profiles.join("work.ordn"), profile_text(true)).expect("profile");
    let mut child = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let _ = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: None,
            ..UpRequest::default()
        })
        .expect("up");
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_file(profiles.join("work.ordn")).expect("remove profile");
    let mut child = spawn_serve(&profiles, &state, &socket);
    let client = DaemonClient::new(socket.clone());
    let failed = client.status().expect("status");
    assert_eq!(failed.state, "error");
    assert_eq!(failed.generation, 0);
    assert!(
        failed
            .last_exit_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("recovery failed")),
        "{failed:?}"
    );
    assert_api_error(client.resolve_route("example.com", "tcp", 443), "ENOENT", 1);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn profile_drafts_can_be_grouped_deleted_and_backed_up() {
    use ordonnanz_control::daemon::{
        CheckRequest, ImportRequest, ProfileGroupRequest, TestRequest,
    };

    let fixture = start_daemon("profile-drafts");
    let client = DaemonClient::new(fixture.socket.clone());
    let link = "socks5://example.invalid:1080#Office%20Proxy";
    let preview = client
        .preview_profile_link(&CheckRequest {
            source: link.into(),
        })
        .expect("preview");
    assert_eq!(preview.name, "Office Proxy");
    assert!(
        !client
            .profiles()
            .expect("profiles")
            .iter()
            .any(|profile| profile.name == "Office_Proxy")
    );
    client
        .create_profile_group(&ProfileGroupRequest {
            name: "office".into(),
        })
        .expect("group");
    let imported = client
        .import_profile(&ImportRequest {
            source: preview.source,
            name: Some(preview.name),
            group: Some("office".into()),
        })
        .expect("import");
    assert!(imported.valid);
    let name = imported.name.expect("name");
    assert!(
        client
            .profiles()
            .expect("profiles")
            .iter()
            .any(|profile| profile.name == name && profile.group == "office")
    );
    client
        .assign_profile_group(
            &name,
            &ProfileGroupRequest {
                name: "local".into(),
            },
        )
        .expect("move draft");
    assert!(
        client
            .profiles()
            .expect("profiles")
            .iter()
            .any(|profile| profile.name == name && profile.group == "local")
    );
    client.delete_profile(&name).expect("delete");
    assert_api_error(client.delete_profile(&name), "ENOENT", 1);

    for (name, outbound) in [
        (
            "encrypted-tuic",
            serde_json::json!({
                "type": "tuic", "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                "password": "fixture"
            }),
        ),
        (
            "encrypted-hy2",
            serde_json::json!({"type": "hysteria2", "password": "fixture"}),
        ),
        (
            "encrypted-vmess",
            serde_json::json!({
                "type": "vmess", "uuid": "00112233-4455-6677-8899-aabbccddeeff"
            }),
        ),
        (
            "encrypted-trojan",
            serde_json::json!({"type": "trojan", "password": "fixture"}),
        ),
        (
            "encrypted-anytls",
            serde_json::json!({"type": "anytls", "password": "fixture"}),
        ),
        (
            "encrypted-ss",
            serde_json::json!({
                "type": "shadowsocks", "method": "2022-blake3-aes-128-gcm",
                "password": "BwcHBwcHBwcHBwcHBwcHBw=="
            }),
        ),
    ] {
        let mut outbound = outbound;
        outbound["tag"] = "proxy".into();
        outbound["server"] = "example.invalid".into();
        outbound["server_port"] = 443.into();
        let import = client
            .import_profile(&ImportRequest {
                source: serde_json::json!({
                    "config_version": 1,
                    "outbounds": [outbound],
                    "route": {"final": "proxy"}
                })
                .to_string(),
                name: Some(name.into()),
                group: Some("office".into()),
            })
            .expect("import encrypted proxy document");
        assert!(import.valid, "invalid profile for {name}");
        assert!(
            client
                .profiles()
                .expect("profiles")
                .iter()
                .any(|entry| { entry.name == name && entry.group == "office" && entry.valid })
        );
    }

    let mut settings = client.settings().expect("settings").settings;
    let columns = vec![
        "group".to_string(),
        "profile".to_string(),
        "actions".to_string(),
    ];
    settings.appearance.profile_columns.clone_from(&columns);
    client.update_settings(&settings).expect("save columns");
    let backup = client.backup_settings().expect("portable backup");
    assert_eq!(backup.settings.appearance.profile_columns, columns);
    settings.appearance.profile_columns.clear();
    client.update_settings(&settings).expect("clear columns");
    let restored = client.restore_settings(&backup).expect("restore");
    assert_eq!(restored.settings.appearance.profile_columns, columns);

    let before = client.status().expect("idle");
    for (kind, url) in [
        ("ping", None),
        ("dns", Some("udp://127.0.0.1:53")),
        ("tcp_download", None),
        ("udp_upload", None),
    ] {
        let job = client
            .create_test(&TestRequest {
                profile: Some("work".into()),
                kind: kind.into(),
                url: url.map(str::to_string),
                timeout_secs: Some(1),
                ..Default::default()
            })
            .expect("queue named test");
        let done = wait_test_terminal(&client, job.id);
        assert!(matches!(done.status.as_str(), "pass" | "fail" | "unknown"));
    }
    assert_eq!(client.status().expect("untouched"), before);
}

#[test]
fn served_daemon_imports_checks_exports_profiles_groups_and_losses() {
    let fixture = start_daemon("profiles-api");
    let client = DaemonClient::new(fixture.socket.clone());

    let groups = client.profile_groups().expect("groups");
    assert!(groups.groups.iter().any(|group| group.name == "local"));
    let created = client
        .create_profile_group(&ordonnanz_control::daemon::ProfileGroupRequest {
            name: "work-group".to_string(),
        })
        .expect("create group");
    assert!(
        created
            .groups
            .iter()
            .any(|group| group.name == "work-group" && group.count == 0)
    );
    let invalid_group = client
        .create_profile_group(&ordonnanz_control::daemon::ProfileGroupRequest {
            name: "  ".to_string(),
        })
        .expect_err("blank group");
    assert_eq!(invalid_group.exit_code(), 64);

    let assigned = client
        .assign_profile_group(
            "work",
            &ordonnanz_control::daemon::ProfileGroupRequest {
                name: "work-group".to_string(),
            },
        )
        .expect("assign group");
    assert_eq!(assigned.name, "work");
    assert_eq!(assigned.group, "work-group");
    let profiles = client.profiles().expect("profiles");
    assert_eq!(
        profiles
            .iter()
            .find(|profile| profile.name == "work")
            .expect("work profile")
            .group,
        "work-group"
    );
    assert!(
        client
            .profile_groups()
            .expect("groups after assign")
            .groups
            .iter()
            .any(|group| group.name == "work-group" && group.count == 1)
    );

    let valid: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/valid/minimal.json"
    ))
    .expect("fixture JSON");
    let checked = client
        .check_profile_source(&ordonnanz_control::daemon::CheckRequest {
            source: valid.to_string(),
        })
        .expect("check valid");
    assert!(checked.valid);
    let broken = client
        .check_profile_source(&ordonnanz_control::daemon::CheckRequest {
            source: "{ not json".to_string(),
        })
        .expect("check broken returns diagnostics");
    assert!(!broken.valid);
    assert!(!broken.diagnostics.is_empty());

    let invalid_import = client
        .import_profile(&ordonnanz_control::daemon::ImportRequest {
            source: "{ not json".to_string(),
            name: Some("broken-import".to_string()),
            group: None,
        })
        .expect("invalid import reports diagnostics");
    assert!(!invalid_import.valid);
    assert!(invalid_import.path.is_none());
    assert!(!invalid_import.diagnostics.is_empty());

    let link = "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?type=xhttp&security=reality&sni=dl.google.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=c5e6c93c&spx=%2F&pqv=synthetic-pq-verification-value&flow=&encryption=none&path=%2F&mode=auto&x_padding_bytes=100-1000&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#ignored";
    let imported = client
        .import_profile(&ordonnanz_control::daemon::ImportRequest {
            source: link.to_string(),
            name: Some("imported-profile".to_string()),
            group: None,
        })
        .expect("import link");
    assert!(imported.valid, "{:?}", imported.diagnostics);
    assert_eq!(imported.name.as_deref(), Some("imported-profile"));
    assert!(imported.path.is_some());
    assert_eq!(imported.tag.as_deref(), Some("ignored"));
    assert!(
        imported.losses.iter().any(|loss| loss.pointer == "?extra"),
        "{:?}",
        imported.losses
    );

    let conflict = client
        .import_profile(&ordonnanz_control::daemon::ImportRequest {
            source: link.to_string(),
            name: Some("imported-profile".to_string()),
            group: None,
        })
        .expect_err("duplicate import refused");
    assert_api_error(Err::<(), _>(conflict), "ECONFLICT", 1);

    let exported_link = client
        .export_profile("imported-profile", "link")
        .expect("export link");
    assert_eq!(exported_link.format, "link");
    assert!(exported_link.content.starts_with("vless://"));
    let exported_config = client
        .export_profile("imported-profile", "config")
        .expect("export config");
    assert!(exported_config.content.contains("config_version"));
    assert_api_error(client.export_profile("missing", "link"), "ENOENT", 1);
    assert_api_error(
        client.export_profile("imported-profile", "yaml"),
        "EINVAL",
        64,
    );

    let logs = client.logs(false, None).expect("logs");
    let rendered = serde_json::to_string(&logs).expect("logs json");
    assert!(
        !rendered.contains("00112233-4455-6677-8899-aabbccddeeff"),
        "import logs must not carry the share-link credential"
    );
    assert!(
        client
            .events()
            .expect("events")
            .iter()
            .any(|event| event.kind == "import")
    );
}

#[derive(Default)]
struct FeedServerState {
    body: String,
    etag: String,
    not_modified: bool,
    slow: bool,
    paths: std::collections::BTreeMap<String, String>,
}

struct FeedServer {
    port: u16,
    state: std::sync::Arc<std::sync::Mutex<FeedServerState>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FeedServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_feed_server(initial_body: &str) -> FeedServer {
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind feed server");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let port = listener.local_addr().expect("local addr").port();
    let state = Arc::new(std::sync::Mutex::new(FeedServerState {
        body: initial_body.to_string(),
        etag: "\"v1\"".to_string(),
        ..FeedServerState::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let thread_state = Arc::clone(&state);
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        while !thread_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 512];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(read) => {
                                request.extend_from_slice(&buffer[..read]);
                                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let path = text
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let etag_header = text
                        .lines()
                        .find(|line| line.to_ascii_lowercase().starts_with("if-none-match:"))
                        .map(|line| line.split_once(':').map_or("", |(_, value)| value.trim()))
                        .map(str::to_string);
                    let (body, etag, not_modified, slow) = {
                        let state = thread_state.lock().expect("state lock");
                        if let Some(request_path) = path.split('?').next() {
                            if request_path == "/slow" {
                                (String::new(), "\"slow\"".to_string(), false, true)
                            } else if let Some(body) = state.paths.get(request_path) {
                                (body.clone(), state.etag.clone(), false, false)
                            } else {
                                (
                                    state.body.clone(),
                                    state.etag.clone(),
                                    state.not_modified,
                                    state.slow,
                                )
                            }
                        } else {
                            (String::new(), String::new(), false, false)
                        }
                    };
                    if slow {
                        std::thread::sleep(Duration::from_millis(600));
                    }
                    let response = if not_modified
                        && etag_header.as_deref() == Some(etag.as_str())
                        && !slow
                    {
                        "HTTP/1.1 304 Not Modified\r\nETag: ".to_string()
                            + &etag
                            + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    FeedServer {
        port,
        state,
        stop,
        thread: Some(thread),
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(ALPHABET[usize::from(a >> 2)]));
        out.push(char::from(
            ALPHABET[usize::from(((a & 0x03) << 4) | (b >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[usize::from(((b & 0x0f) << 2) | (c >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[usize::from(c & 0x3f)]));
        } else {
            out.push('=');
        }
    }
    out
}

fn feed_body(entries: &[(&str, &str)]) -> String {
    let profiles: Vec<serde_json::Value> = entries
        .iter()
        .map(|(id, server)| {
            serde_json::json!({
                "id": id,
                "group": "provider-a",
                "type": "trojan",
                "engine": "ordonnanz",
                "outbound": { "server": server, "port": 443, "password": "synthetic-password" },
                "chain": [],
                "revision": 1,
                "updated_at": "2026-12-14T09:12:00Z",
                "origin": { "kind": "manual" }
            })
        })
        .collect();
    serde_json::json!({ "profiles": profiles }).to_string()
}

#[test]
fn served_daemon_manages_subscriptions_filters_304_errors_and_cancellation() {
    let server = start_feed_server(&feed_body(&[
        ("p-01", "a.example.net"),
        ("skip-1", "b.example.net"),
        ("p-02", "c.example.net"),
    ]));
    let fixture = start_daemon("subs");
    let client = DaemonClient::new(fixture.socket.clone());
    let token = "synthetic-token-placeholder";
    let url = format!("http://127.0.0.1:{}/feed?token={token}", server.port);
    let created = client
        .create_subscription(&ordonnanz_control::daemon::CreateSubscriptionRequest {
            name: "provider".to_string(),
            url: url.clone(),
            interval_secs: Some(120),
            enabled: Some(true),
            allow_private: Some(true),
            filters: ordonnanz_control::daemon::SubscriptionFilters {
                include: Vec::new(),
                exclude: vec!["skip".to_string()],
                protocols: vec!["trojan".to_string()],
            },
        })
        .expect("create subscription");
    assert_eq!(created.name, "provider");
    assert!(created.url_hash.starts_with("sha256:"));
    assert_eq!(created.interval_secs, 120);
    assert_eq!(created.filters.exclude, vec!["skip".to_string()]);
    assert_eq!(created.status, "never_updated");

    let invalid_interval = client
        .update_subscription(
            "provider",
            &ordonnanz_control::daemon::UpdateSubscriptionRequest {
                interval_secs: Some(5),
                ..Default::default()
            },
        )
        .expect_err("interval below floor");
    assert_eq!(invalid_interval.exit_code(), 64);

    let updated = client
        .update_subscription_now("provider")
        .expect("first update");
    assert!(updated.changed, "{updated:?}");
    assert_eq!(updated.added, vec!["p-01".to_string(), "p-02".to_string()]);
    assert_eq!(updated.subscription.status, "updated");
    assert_eq!(updated.subscription.profile_count, 2);
    assert_eq!(
        updated.subscription.profile_ids,
        vec!["p-01".to_string(), "p-02".to_string()]
    );
    assert_eq!(updated.subscription.last_revision, 1);
    assert_eq!(
        updated.subscription.filters.exclude,
        vec!["skip".to_string()]
    );

    {
        let mut state = server.state.lock().expect("state");
        state.not_modified = true;
    }
    let unchanged = client
        .update_subscription_now("provider")
        .expect("304 update");
    assert!(!unchanged.changed);
    assert_eq!(unchanged.subscription.status, "unchanged");
    assert_eq!(unchanged.subscription.last_revision, 1);
    assert_eq!(
        unchanged.subscription.profile_ids,
        vec!["p-01".to_string(), "p-02".to_string()]
    );

    {
        let mut state = server.state.lock().expect("state");
        state.not_modified = false;
        state.body = "{ not a feed".to_string();
        state.etag = "\"v2\"".to_string();
    }
    let malformed = client
        .update_subscription_now("provider")
        .expect("malformed update reports error");
    assert!(!malformed.changed);
    assert_eq!(malformed.subscription.status, "error");
    assert!(malformed.subscription.last_error.is_some());
    assert_eq!(
        malformed.subscription.profile_ids,
        vec!["p-01".to_string(), "p-02".to_string()],
        "malformed response preserves previous profiles"
    );

    {
        let mut state = server.state.lock().expect("state");
        state.body = feed_body(&[("p-02", "changed.example.net"), ("p-03", "d.example.net")]);
        state.etag = "\"v3\"".to_string();
    }
    let changed = client
        .update_subscription_now("provider")
        .expect("second valid update");
    assert!(changed.changed);
    assert_eq!(changed.added, vec!["p-03".to_string()]);
    assert_eq!(changed.updated, vec!["p-02".to_string()]);
    assert_eq!(changed.removed, vec!["p-01".to_string()]);
    assert_eq!(changed.subscription.last_revision, 2);

    let settings = client
        .update_subscription(
            "provider",
            &ordonnanz_control::daemon::UpdateSubscriptionRequest {
                interval_secs: Some(300),
                enabled: Some(false),
                allow_private: Some(true),
                filters: Some(ordonnanz_control::daemon::SubscriptionFilters {
                    include: vec!["p-*".to_string()],
                    exclude: Vec::new(),
                    protocols: vec!["trojan".to_string()],
                }),
                url: None,
            },
        )
        .expect("settings update");
    assert_eq!(settings.interval_secs, 300);
    assert!(!settings.enabled);
    assert_eq!(settings.filters.include, vec!["p-*".to_string()]);

    let blocked = client
        .create_subscription(&ordonnanz_control::daemon::CreateSubscriptionRequest {
            name: "blocked".to_string(),
            url: format!("http://127.0.0.1:{}/feed", server.port),
            interval_secs: None,
            enabled: None,
            allow_private: Some(false),
            filters: ordonnanz_control::daemon::SubscriptionFilters::default(),
        })
        .expect("create blocked subscription");
    assert!(!blocked.allow_private);
    let blocked_update = client
        .update_subscription_now("blocked")
        .expect("blocked update reports error");
    assert_eq!(blocked_update.subscription.status, "error");
    assert!(
        blocked_update
            .subscription
            .last_error
            .as_deref()
            .is_some_and(|error| error.contains("private or local")),
        "{:?}",
        blocked_update.subscription.last_error
    );

    let slow = client
        .create_subscription(&ordonnanz_control::daemon::CreateSubscriptionRequest {
            name: "slow".to_string(),
            url: format!("http://127.0.0.1:{}/slow", server.port),
            interval_secs: None,
            enabled: None,
            allow_private: Some(true),
            filters: ordonnanz_control::daemon::SubscriptionFilters::default(),
        })
        .expect("create slow subscription");
    assert_eq!(slow.name, "slow");
    let cancel_client = client.clone();
    let updater = std::thread::spawn(move || cancel_client.update_subscription_now("slow"));
    std::thread::sleep(Duration::from_millis(120));
    let cancel = client
        .cancel_subscription_update("slow")
        .expect("cancel request");
    assert!(cancel.cancelled);
    let cancelled = updater
        .join()
        .expect("updater thread")
        .expect("cancelled update");
    assert_eq!(cancelled.subscription.status, "cancelled");
    assert!(!cancelled.changed);

    let listed = client.subscriptions().expect("list subscriptions");
    assert_eq!(listed.subscriptions.len(), 3);
    let serialized_list = serde_json::to_string(&listed).expect("serialize subscriptions");
    assert!(!serialized_list.contains(token), "list never returns URL");
    let serialized_logs =
        serde_json::to_string(&client.logs(false, None).expect("logs")).expect("serialize logs");
    assert!(!serialized_logs.contains(token), "logs never contain URL");
    let serialized_events =
        serde_json::to_string(&client.events().expect("events")).expect("serialize events");
    assert!(
        !serialized_events.contains(token),
        "events never contain URL"
    );
    assert!(!serialized_logs.contains("synthetic-password"));
    for subscription in &listed.subscriptions {
        assert!(
            !subscription
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains(token)
        );
    }

    let after_delete = client.delete_subscription("provider").expect("delete");
    assert!(
        after_delete
            .subscriptions
            .iter()
            .all(|subscription| subscription.name != "provider")
    );
    assert_api_error(client.delete_subscription("missing"), "ENOENT", 1);
}

#[test]
fn served_daemon_imports_base64_share_links_into_subscription_group_profiles() {
    let fixture_json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/share-links/vless-reality-xhttp.json"
    ))
    .expect("share-link fixture");
    let first_link = fixture_json["link"]
        .as_str()
        .expect("fixture link")
        .to_string();
    let second_link = first_link.replace("#goal-profile", "#second-node");
    let vision_link = "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?security=reality&sni=dl.google.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=c5e6c93c&spx=%2F&flow=xtls-rprx-vision&encryption=none&type=tcp#vision-node";
    let body = base64_encode(format!("{first_link}\n{second_link}\n{vision_link}\n").as_bytes());
    let server = start_feed_server(&body);
    let fixture = start_daemon("sublinks");
    let client = DaemonClient::new(fixture.socket.clone());
    let url = format!("http://127.0.0.1:{}/wave?token=synthetic", server.port);
    let created = client
        .create_subscription(&ordonnanz_control::daemon::CreateSubscriptionRequest {
            name: "wave".to_string(),
            url,
            interval_secs: None,
            enabled: Some(true),
            allow_private: Some(true),
            filters: ordonnanz_control::daemon::SubscriptionFilters::default(),
        })
        .expect("create subscription");
    assert_eq!(created.status, "never_updated");
    let empty_groups = client.profile_groups().expect("groups before update");
    assert!(
        empty_groups
            .groups
            .iter()
            .any(|group| group.name == "wave" && group.count == 0 && group.subscription_managed),
        "{empty_groups:?}"
    );

    let updated = client
        .update_subscription_now("wave")
        .expect("first subscription update");
    assert!(updated.changed, "{updated:?}");
    assert_eq!(updated.subscription.status, "updated");
    assert_eq!(updated.subscription.profile_count, 3);
    assert_eq!(
        updated.subscription.profile_ids,
        vec![
            "goal-profile".to_string(),
            "second-node".to_string(),
            "vision-node".to_string()
        ]
    );
    let groups = client.profile_groups().expect("groups after update");
    assert!(
        groups
            .groups
            .iter()
            .any(|group| group.name == "wave" && group.count == 3),
        "{groups:?}"
    );
    let profiles = client.profiles().expect("profiles");
    let wave_profiles: Vec<_> = profiles
        .iter()
        .filter(|profile| profile.group == "wave")
        .collect();
    assert_eq!(wave_profiles.len(), 3, "{profiles:?}");
    for profile in &wave_profiles {
        assert!(profile.valid, "{profile:?}");
        assert!(
            profile.path.contains("subscription-profiles"),
            "{profile:?}"
        );
        assert!(Path::new(&profile.path).exists(), "{profile:?}");
        assert!(profile.outbound.is_some(), "{profile:?}");
    }

    use ordonnanz_control::daemon::{ImportRequest, ProfileGroupRequest};
    for (profile, group) in [("goal-profile", "local"), ("work", "wave")] {
        assert_api_error(
            client.assign_profile_group(profile, &ProfileGroupRequest { name: group.into() }),
            "EINVAL",
            64,
        );
    }
    let source = client
        .export_profile("goal-profile", "config")
        .expect("copy source")
        .content;
    assert_api_error(
        client.import_profile(&ImportRequest {
            source: source.clone(),
            name: Some("blocked-copy".into()),
            group: Some("wave".into()),
        }),
        "EINVAL",
        64,
    );
    client
        .create_profile_group(&ProfileGroupRequest {
            name: "copies".into(),
        })
        .expect("local copies group");
    let copied = client
        .import_profile(&ImportRequest {
            source,
            name: Some("goal-copy".into()),
            group: Some("copies".into()),
        })
        .expect("copy to local group");
    assert!(copied.valid);
    let profiles = client.profiles().expect("profiles after copy");
    for (name, group) in [("goal-copy", "copies"), ("goal-profile", "wave")] {
        assert!(
            profiles
                .iter()
                .any(|profile| profile.name == name && profile.group == group)
        );
    }
    assert!(
        !profiles
            .iter()
            .any(|profile| profile.name == "blocked-copy")
    );

    let mut settings = client.settings().expect("settings").settings;
    settings.connection.proxy_port = 24_000 + (std::process::id() % 10_000) as u16;
    let _ = client.update_settings(&settings).expect("test proxy port");
    let active = client
        .up(&UpRequest {
            profile: Some("vision-node".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("vision subscription profile starts");
    assert_eq!(active.state, "active");
    assert_eq!(active.profile.as_deref(), Some("vision-node"));
    let down = client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("subscription profile disconnects");
    assert_eq!(down.state, "idle");

    let after_delete = client
        .delete_subscription("wave")
        .expect("delete subscription");
    assert!(
        after_delete
            .subscriptions
            .iter()
            .all(|subscription| subscription.name != "wave")
    );
    let profiles = client.profiles().expect("profiles after delete");
    assert!(profiles.iter().all(|profile| profile.group != "wave"));
    let groups = client.profile_groups().expect("groups after delete");
    assert!(groups.groups.iter().all(|group| group.name != "wave"));
}

#[test]
fn served_daemon_resolves_and_applies_bypass_profiles_and_network_map() {
    let server = start_feed_server("placeholder");
    {
        let mut state = server.state.lock().expect("state");
        state.body = serde_json::json!({
            "name": "Local Bypass",
            "default_outbound": "proxy",
            "rules": [
                { "action": "hijack-dns", "protocol": "dns" },
                { "action": "route", "ip_is_private": true, "outbound": "direct" },
                {
                    "action": "route",
                    "outbound": "direct",
                    "rule_set": [format!("http://127.0.0.1:{}/rules.json", server.port)]
                }
            ]
        })
        .to_string();
        state.paths.insert(
            "/rules.json".to_string(),
            r#"{"rules":[{"domain_suffix":["example.ir"]},{"ip_cidr":["5.22.0.0/16"]}]}"#
                .to_string(),
        );
    }
    let fixture = start_daemon("bypass");
    let client = DaemonClient::new(fixture.socket.clone());
    let catalog = client.bypass_catalog().expect("bypass catalog");
    assert!(
        catalog
            .presets
            .iter()
            .any(|preset| preset.id == "bypass-iran" && preset.name == "Bypass Iran"),
        "{catalog:?}"
    );
    let resolved = client
        .resolve_bypass(&ordonnanz_control::daemon::BypassResolveRequest {
            preset: None,
            source: Some(format!("http://127.0.0.1:{}/profile", server.port)),
            base_config: None,
            apply: Some(true),
            allow_private: Some(true),
        })
        .expect("resolves bypass profile");
    assert_eq!(resolved.name, "Local Bypass");
    assert!(resolved.valid, "{resolved:?}");
    assert!(resolved.applied);
    assert_eq!(resolved.generation, 1);
    assert_eq!(resolved.rule_count, 2);
    assert_eq!(resolved.rule_set_count, 1);
    assert_eq!(resolved.skipped_rules, 1);
    let rules = resolved.config["route"]["rules"]
        .as_array()
        .expect("route rules");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0]["outbound"], "direct");
    let private_cidrs = rules[0]["ip_cidr"].as_array().expect("private cidrs");
    assert!(private_cidrs.iter().any(|cidr| cidr == "10.0.0.0/8"));
    assert_eq!(rules[1]["outbound"], "direct");
    let geosites = rules[1]["geosite"].as_array().expect("geosite refs");
    assert!(geosites.iter().any(|tag| tag == "rules"));
    let geoips = rules[1]["geoip"].as_array().expect("geoip refs");
    assert!(geoips.iter().any(|tag| tag == "rules"));
    assert_eq!(resolved.config["route"]["final"], "proxy");

    let started = client
        .start_bypass_job(&ordonnanz_control::daemon::BypassResolveRequest {
            preset: None,
            source: Some(format!("http://127.0.0.1:{}/profile", server.port)),
            base_config: None,
            apply: Some(false),
            allow_private: Some(true),
        })
        .expect("start bypass job");
    assert_eq!(started.status, "running");
    let mut job = started;
    for _ in 0..200 {
        if job.status != "running" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        job = client.bypass_job(job.id).expect("poll bypass job");
    }
    assert_eq!(job.status, "completed", "{job:?}");
    assert_eq!(job.progress, 100);
    assert!(job.downloaded_files >= 1);
    assert!(job.downloaded_bytes > 0);
    assert!(job.result.is_some_and(|result| result.valid));
    assert_api_error(client.bypass_job(999_999), "ENOENT", 1);

    let mut apply_job = client
        .start_bypass_job(&ordonnanz_control::daemon::BypassResolveRequest {
            preset: None,
            source: Some(format!("http://127.0.0.1:{}/profile", server.port)),
            base_config: None,
            apply: Some(true),
            allow_private: Some(true),
        })
        .expect("start apply bypass job");
    for _ in 0..200 {
        if apply_job.status != "running" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        apply_job = client.bypass_job(apply_job.id).expect("poll apply job");
    }
    assert_eq!(apply_job.status, "completed", "{apply_job:?}");
    let applied = apply_job.result.expect("applied result");
    assert!(applied.valid && applied.applied, "{applied:?}");
    assert_eq!(applied.generation, 2);
    assert_eq!(apply_job.progress, 100);

    let mut failed_job = client
        .start_bypass_job(&ordonnanz_control::daemon::BypassResolveRequest {
            preset: Some("no-such-bypass-preset".to_string()),
            source: None,
            base_config: None,
            apply: Some(false),
            allow_private: Some(false),
        })
        .expect("start failing bypass job");
    for _ in 0..200 {
        if failed_job.status != "running" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        failed_job = client.bypass_job(failed_job.id).expect("poll failed job");
    }
    assert_eq!(failed_job.status, "error", "{failed_job:?}");
    assert!(failed_job.error.is_some(), "{failed_job:?}");
    assert!(failed_job.result.is_none(), "{failed_job:?}");

    let map = client.network_map().expect("network map");
    assert_eq!(
        map.platform,
        if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            "windows"
        }
    );
    assert!(map.generated_at > 0);
    for app in &map.detected_apps {
        assert!(!app.id.is_empty(), "{app:?}");
        assert!(!app.name.is_empty(), "{app:?}");
        assert!(!app.kind.is_empty(), "{app:?}");
        assert!(!app.sources.is_empty(), "{app:?}");
        assert!(!app.evidence.is_empty(), "{app:?}");
        if app.running {
            assert!(!app.pids.is_empty(), "{app:?}");
        }
    }
    for conflict in &map.conflicts {
        assert!(!conflict.summary.is_empty(), "{conflict:?}");
        if let Some(app_id) = &conflict.app_id {
            assert!(
                map.detected_apps.iter().any(|app| &app.id == app_id),
                "{conflict:?}"
            );
        }
    }
    for orphan in &map.orphans {
        assert!(!orphan.kind.is_empty(), "{orphan:?}");
        assert!(!orphan.target.is_empty(), "{orphan:?}");
        assert!(!orphan.reason.is_empty(), "{orphan:?}");
        assert!(
            matches!(orphan.status.as_str(), "removable" | "protected" | "manual"),
            "{orphan:?}"
        );
        if orphan.kind == "process" {
            assert!(orphan.pid.is_some(), "{orphan:?}");
        }
    }
    let sources = client.import_sources().expect("import sources");
    for source in &sources.sources {
        assert!(!source.id.is_empty(), "{source:?}");
        assert!(!source.name.is_empty(), "{source:?}");
        assert!(!source.path.is_empty(), "{source:?}");
        for profile in &source.profiles {
            assert!(!profile.id.is_empty(), "{profile:?}");
            assert!(!profile.kind.is_empty(), "{profile:?}");
            assert!(!profile.detail.is_empty(), "{profile:?}");
        }
    }
    assert_api_error(
        client.import_from_client(&ordonnanz_control::daemon::ImportFromClientRequest {
            source_id: "does-not-exist".to_string(),
            profile_ids: Vec::new(),
            delete_source: false,
        }),
        "EIMPORT",
        1,
    );
}

#[test]
fn served_daemon_bypass_apply_reloads_active_routes_and_restores_them() {
    let server = start_feed_server("placeholder");
    {
        let mut state = server.state.lock().expect("state");
        state.body = serde_json::json!({
            "name": "Runtime Bypass",
            "default_outbound": "proxy",
            "rules": [
                { "action": "route", "ip_is_private": true, "outbound": "direct" },
                {
                    "action": "route",
                    "outbound": "direct",
                    "rule_set": [format!("http://127.0.0.1:{}/rules.json", server.port)]
                }
            ]
        })
        .to_string();
        state.paths.insert(
            "/rules.json".to_string(),
            r#"{"rules":[{"domain_suffix":["example.ir"]},{"ip_cidr":["5.22.0.0/16"]}]}"#
                .to_string(),
        );
    }
    let mut fixture = start_daemon("bypass-runtime");
    let client = DaemonClient::new(fixture.socket.clone());
    let active = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    assert_eq!(active.state, "active");
    let before = client
        .resolve_route("www.example.ir", "tcp", 443)
        .expect("route before bypass");
    assert_eq!(before.outbound, "mock");

    let started = client
        .start_bypass_job(&ordonnanz_control::daemon::BypassResolveRequest {
            preset: None,
            source: Some(format!("http://127.0.0.1:{}/profile", server.port)),
            base_config: None,
            apply: Some(true),
            allow_private: Some(true),
        })
        .expect("start bypass job");
    let mut job = started;
    for _ in 0..400 {
        if job.status != "running" {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        job = client.bypass_job(job.id).expect("poll bypass job");
    }
    assert_eq!(job.status, "completed", "{job:?}");
    let result = job.result.expect("bypass result");
    assert!(result.valid && result.applied, "{result:?}");

    let after = client
        .resolve_route("www.example.ir", "tcp", 443)
        .expect("route after bypass");
    assert_eq!(after.outbound, "direct", "{after:?}");
    assert!(after.generation > before.generation);
    let ip_route = client
        .resolve_route("5.22.0.1", "tcp", 443)
        .expect("ip route");
    assert_eq!(ip_route.outbound, "direct", "{ip_route:?}");
    let final_route = client
        .resolve_route("example.com", "tcp", 443)
        .expect("final route");
    assert_eq!(final_route.outbound, "mock", "{final_route:?}");
    let status = client.status().expect("status");
    assert_eq!(status.state, "active");
    assert_eq!(status.profile.as_deref(), Some("work"));
    assert!(status.generation > before.generation);

    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture.directory.join("state").join("daemon-state.json"))
            .expect("state file"),
    )
    .expect("state json");
    assert!(
        persisted
            .get("bypass_route")
            .is_some_and(|value| !value.is_null()),
        "bypass route overlay persisted"
    );
    assert!(
        fixture
            .directory
            .join("state")
            .join("rule-sets")
            .join("index.json")
            .exists(),
        "rule-set cache persisted"
    );

    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    let _ = std::fs::remove_file(&fixture.socket);
    fixture.child = spawn_serve(
        &fixture.directory.join("profiles"),
        &fixture.directory.join("state"),
        &fixture.socket,
    );
    let client = DaemonClient::new(fixture.socket.clone());
    let recovered_status = client.status().expect("recovered status");
    assert_eq!(recovered_status.state, "active");
    let recovered = client
        .resolve_route("www.example.ir", "tcp", 443)
        .expect("recovered route");
    assert_eq!(recovered.outbound, "direct", "{recovered:?}");

    client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down");
    let up_again = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up again");
    assert_eq!(up_again.state, "active");
    let after_reconnect = client
        .resolve_route("www.example.ir", "tcp", 443)
        .expect("route after reconnect");
    assert_eq!(after_reconnect.outbound, "direct", "{after_reconnect:?}");
}

#[test]
fn served_daemon_updates_and_restores_legacy_navigation_shortcuts() {
    let fixture = start_daemon("shortcut-order");
    let client = DaemonClient::new(fixture.socket.clone());
    let mut legacy = client.settings().expect("settings").settings;
    for (index, id) in [
        "connection",
        "profiles",
        "logs",
        "connections",
        "testing",
        "routing",
        "routing-system",
        "route-tester",
        "dns",
        "core",
    ]
    .into_iter()
    .enumerate()
    {
        legacy.shortcuts.bindings.insert(
            format!("desktop.nav.{id}"),
            format!("alt+{}", (index + 1) % 10),
        );
    }
    let saved = client
        .update_settings(&legacy)
        .expect("save legacy preset")
        .settings;
    assert_eq!(saved.shortcuts.bindings["desktop.nav.connections"], "alt+3");
    assert_eq!(saved.shortcuts.bindings["desktop.nav.logs"], "alt+8");
    assert!(!saved.shortcuts.bindings.contains_key("desktop.nav.dns"));
    let mut backup = client.backup_settings().expect("export settings");
    backup.settings = legacy;
    let restored = client
        .restore_settings(&backup)
        .expect("restore old preset")
        .settings;
    assert_eq!(restored.shortcuts, saved.shortcuts);
    assert_eq!(
        client.settings().expect("read settings").settings.shortcuts,
        saved.shortcuts
    );
}

#[test]
fn served_daemon_persists_validates_backs_up_and_restores_typed_settings() {
    let mut fixture = start_daemon("settings");
    let client = DaemonClient::new(fixture.socket.clone());
    let initial = client.settings().expect("initial settings");
    assert_eq!(initial.settings.schema_version, 1);
    assert_eq!(initial.settings.appearance.theme_pack, "daylight");
    assert_eq!(initial.settings.connection.mtu, 1420);
    assert_eq!(initial.settings.connection.proxy_port, 2090);
    assert!(
        !initial
            .settings
            .connection
            .linux_networkmanager_connectivity_workaround,
        "the optional Linux NetworkManager workaround must be off by default"
    );
    assert!(!initial.settings.window.keep_core_running_in_background);
    assert!(initial.settings.window.auto_reconnect);
    assert_eq!(initial.settings.subscriptions.interval_secs, 3600);
    assert_eq!(initial.settings.native_surfaces.target_profile, "");
    assert!(initial.settings.native_surfaces.allow_actions);
    assert!(initial.settings.native_surfaces.show_profile_name);
    assert_eq!(initial.settings.native_surfaces.refresh_minutes, 15);
    assert_eq!(initial.settings.native_surfaces.widget_icon, "app");
    assert!(initial.settings.shortcuts.enabled);
    assert!(initial.settings.shortcuts.show_hints);
    assert!(initial.settings.shortcuts.vim_keys);
    assert!(
        initial.settings.shortcuts.bindings.is_empty(),
        "settings start without overrides so each OS uses its own shortcut defaults"
    );
    let system_proxy = initial
        .capabilities
        .iter()
        .find(|capability| capability.key == "connection.system_proxy")
        .expect("system proxy capability is reported");
    if cfg!(target_os = "macos") {
        assert!(system_proxy.supported);
        assert!(system_proxy.detail.contains("networksetup"));
    } else if cfg!(target_os = "linux") {
        if system_proxy.supported {
            assert!(
                system_proxy.detail.contains("GNOME") || system_proxy.detail.contains("KDE"),
                "Linux system proxy must report its runtime-detected backend: {}",
                system_proxy.detail
            );
        } else {
            assert!(
                system_proxy.detail.contains("local-proxy")
                    || system_proxy.detail.contains("runtime-detected")
                    || system_proxy.detail.contains("gsettings")
                    || system_proxy.detail.contains("kwriteconfig"),
                "unsupported Linux system proxy detail must be actionable: {}",
                system_proxy.detail
            );
        }
    } else if cfg!(target_os = "windows") {
        if system_proxy.supported {
            assert!(
                system_proxy.detail.contains("WinINET"),
                "Windows system proxy must report its WinINET backend: {}",
                system_proxy.detail
            );
        } else {
            assert!(
                system_proxy.detail.contains("local-proxy")
                    || system_proxy.detail.contains("machine-wide")
                    || system_proxy.detail.contains("policy"),
                "unsupported Windows system proxy detail must be actionable: {}",
                system_proxy.detail
            );
        }
    } else {
        assert!(!system_proxy.supported);
    }
    assert!(
        initial
            .capabilities
            .iter()
            .any(|capability| capability.key == "integrations.remote_bind"
                && !capability.supported)
    );
    assert!(
        initial
            .capabilities
            .iter()
            .any(|capability| capability.key == "connection.native_vpn" && !capability.supported),
        "native macOS VPN capability requires the provider IPC or XPC transport"
    );
    let linux_profile = initial
        .capabilities
        .iter()
        .find(|capability| capability.key == "connection.linux_profile")
        .expect("Linux app-managed profile capability is reported");
    assert!(!linux_profile.supported);
    assert!(
        linux_profile.detail.contains("NetworkManager")
            || linux_profile.detail.contains("only available on Linux"),
        "Linux profile capability must explain app-managed/NetworkManager scope: {}",
        linux_profile.detail
    );
    if cfg!(target_os = "linux") {
        for key in [
            "connection.linux_helper",
            "connection.linux_tools",
            "connection.linux_init",
            "connection.linux_dns",
        ] {
            assert!(
                initial
                    .capabilities
                    .iter()
                    .any(|capability| capability.key == key),
                "missing Linux capability {key}"
            );
        }
        let helper = initial
            .capabilities
            .iter()
            .find(|capability| capability.key == "connection.linux_helper")
            .expect("linux helper capability");
        assert!(
            !helper.supported,
            "no helper socket was passed to this daemon"
        );
        assert!(helper.detail.contains("not configured"));
        let tools = initial
            .capabilities
            .iter()
            .find(|capability| capability.key == "connection.linux_tools")
            .expect("linux tools capability");
        assert!(tools.detail.contains("ip"));
        assert!(tools.detail.contains("nft"));
        let init = initial
            .capabilities
            .iter()
            .find(|capability| capability.key == "connection.linux_init")
            .expect("linux init capability");
        assert!(
            init.detail.contains("systemd")
                || init.detail.contains("OpenRC")
                || init.detail.contains("No supported init system")
        );
        assert!(init.detail.contains("no GUI autostart toggle"));
        let dns = initial
            .capabilities
            .iter()
            .find(|capability| capability.key == "connection.linux_dns")
            .expect("linux dns capability");
        assert!(dns.detail.contains("systemd-resolved"));
        assert!(dns.detail.contains("resolvconf"));
        assert!(dns.detail.contains("10.0.0.1"));
    } else {
        assert!(
            initial
                .capabilities
                .iter()
                .all(|capability| !capability.key.starts_with("connection.linux_helper"))
        );
    }
    for capability in &initial.capabilities {
        assert!(
            !capability
                .detail
                .contains("00112233-4455-6677-8899-aabbccddeeff"),
            "capability detail must not expose profile credentials: {}",
            capability.detail
        );
    }
    let mut native_without_transport = initial.settings.clone();
    native_without_transport.connection.mode = "native".to_string();
    assert_api_error(
        client.update_settings(&native_without_transport),
        "EINVAL",
        64,
    );

    let mut desired = initial.settings.clone();
    desired.appearance.theme_pack = "midnight".to_string();
    desired.appearance.appearance = "dark".to_string();
    desired.appearance.accent = "blue".to_string();
    desired.appearance.density = "compact".to_string();
    desired.appearance.motion = "reduced".to_string();
    desired.appearance.transparency = true;
    desired.appearance.font_size = 16;
    desired.appearance.font_family = "sans".to_string();
    desired.locale.language = "en".to_string();
    desired.locale.direction = "rtl".to_string();
    desired.window.close_to_tray = false;
    desired.window.start_minimized = true;
    desired.window.keep_core_running_in_background = true;
    desired.window.auto_reconnect = false;
    desired.connection.mode = "system-proxy".to_string();
    desired.connection.proxy_port = 2081;
    desired.connection.allow_lan = true;
    desired.connection.mtu = 1380;
    desired.connection.tun_tcp_buffer_kib = 32;
    desired.connection.tun_tcp_queue_chunks = 8;
    desired.connection.tun_poll_interval_ms = 20;
    desired.connection.tun_stream_buffer_mib = 8;
    desired.connection.tun_adaptive_jitter = false;
    desired.connection.tun_priority = serde_json::from_str(
        r#"{"order":"upload_download_playback","strength":"equal","normal_interval":1}"#,
    )
    .unwrap();
    desired.connection.ipv6_policy = "block".to_string();
    desired
        .connection
        .linux_networkmanager_connectivity_workaround = true;
    desired.testing.url = "http://127.0.0.1:9/health".to_string();
    desired.testing.timeout_secs = 5;
    desired.testing.concurrency = 2;
    desired.testing.service_checks = vec!["dns".to_string(), "canary".to_string()];
    desired.subscriptions.interval_secs = 1800;
    desired.subscriptions.hwid = "synthetic-hwid-placeholder".to_string();
    desired.subscriptions.custom_params.insert(
        "token".to_string(),
        "synthetic-param-placeholder".to_string(),
    );
    desired.logging.level = "debug".to_string();
    desired.logging.hide_lines = "flood|noise".to_string();
    desired.logging.max_lines = 2500;
    desired.integrations.api_port = 8788;
    desired.integrations.api_path = "/control".to_string();
    desired.updates.auto_check = false;
    desired.updates.channel = "beta".to_string();
    desired.native_surfaces.target_profile = "work".to_string();
    desired.native_surfaces.allow_actions = false;
    desired.native_surfaces.show_profile_name = false;
    desired.native_surfaces.refresh_minutes = 30;
    desired.native_surfaces.widget_icon = "custom".to_string();
    desired.shortcuts.show_hints = false;
    desired.shortcuts.vim_keys = false;
    desired
        .shortcuts
        .bindings
        .insert("desktop.help".to_string(), "f3".to_string());
    desired
        .shortcuts
        .bindings
        .insert("page.connection.demo".to_string(), "ctrl+alt+k".to_string());
    desired
        .shortcuts
        .bindings
        .insert("page.logs.demo".to_string(), "ctrl+alt+k".to_string());

    let saved = client.update_settings(&desired).expect("save settings");
    assert_eq!(saved.settings, desired);
    assert!(
        !serde_json::to_string(&client.logs(false, None).expect("logs"))
            .expect("logs json")
            .contains("synthetic-hwid-placeholder")
    );
    assert!(
        !serde_json::to_string(&client.events().expect("events"))
            .expect("events json")
            .contains("synthetic-param-placeholder")
    );

    let backup = client.backup_settings().expect("backup settings");
    assert_eq!(backup.schema_version, 1);
    assert!(!backup.include_secrets);
    assert!(backup.exported_at.is_some());
    assert_eq!(backup.settings.appearance.theme_pack, "midnight");
    assert_eq!(backup.settings.connection, desired.connection);
    assert!(!backup.settings.shortcuts.show_hints);
    assert!(!backup.settings.shortcuts.vim_keys);
    assert_eq!(
        backup
            .settings
            .shortcuts
            .bindings
            .get("desktop.help")
            .map(String::as_str),
        Some("f3")
    );
    assert_eq!(
        backup
            .settings
            .shortcuts
            .bindings
            .get("page.connection.demo")
            .map(String::as_str),
        Some("ctrl+alt+k")
    );
    assert!(backup.settings.subscriptions.hwid.is_empty());
    assert!(backup.settings.subscriptions.custom_params.is_empty());
    let rendered_backup = serde_json::to_string(&backup).expect("backup json");
    assert!(!rendered_backup.contains("synthetic-hwid-placeholder"));
    assert!(!rendered_backup.contains("synthetic-param-placeholder"));

    let mut invalid = desired.clone();
    invalid.appearance.font_size = 99;
    let error = client.update_settings(&invalid).expect_err("font size");
    assert_api_error(Err::<(), _>(error), "EINVAL", 64);
    let mut remote = desired.clone();
    remote.integrations.remote_bind = true;
    assert_api_error(client.update_settings(&remote), "EINVAL", 64);
    let mut bad_refresh = desired.clone();
    bad_refresh.native_surfaces.refresh_minutes = 4;
    assert_api_error(client.update_settings(&bad_refresh), "EINVAL", 64);
    let mut bad_target = desired.clone();
    bad_target.native_surfaces.target_profile = "bad\nname".to_string();
    assert_api_error(client.update_settings(&bad_target), "EINVAL", 64);
    let mut bad_icon = desired.clone();
    bad_icon.native_surfaces.widget_icon = "unknown".to_string();
    assert_api_error(client.update_settings(&bad_icon), "EINVAL", 64);
    let mut bad_chord = desired.clone();
    bad_chord
        .shortcuts
        .bindings
        .insert("desktop.help".to_string(), "Ctrl+K".to_string());
    assert_api_error(client.update_settings(&bad_chord), "EINVAL", 64);
    let mut duplicate_chord = desired.clone();
    duplicate_chord
        .shortcuts
        .bindings
        .insert("desktop.nav.core".to_string(), "f3".to_string());
    assert_api_error(client.update_settings(&duplicate_chord), "EINVAL", 64);
    let mut duplicate_default = desired.clone();
    duplicate_default
        .shortcuts
        .bindings
        .insert("desktop.nav.core".to_string(), "f2".to_string());
    assert_api_error(client.update_settings(&duplicate_default), "EINVAL", 64);
    assert_eq!(
        client.settings().expect("unchanged settings").settings,
        desired
    );

    let mut bad_backup = backup.clone();
    bad_backup.schema_version = 2;
    assert_api_error(client.restore_settings(&bad_backup), "EINVAL", 64);
    let mut bad_settings = backup.clone();
    bad_settings.settings.connection.proxy_port = 80;
    assert_api_error(client.restore_settings(&bad_settings), "EINVAL", 64);
    assert_eq!(
        client.settings().expect("still unchanged").settings,
        desired
    );

    let mut restore = backup.clone();
    restore.settings.appearance.theme_pack = "frost".to_string();
    restore.settings.connection.mtu = 1400;
    let restored = client.restore_settings(&restore).expect("restore");
    assert_eq!(restored.settings.appearance.theme_pack, "frost");
    assert_eq!(restored.settings.connection.mtu, 1400);
    assert_eq!(
        restored.settings.subscriptions.hwid, "synthetic-hwid-placeholder",
        "restore preserves local secrets omitted by backup"
    );
    assert_eq!(
        restored
            .settings
            .subscriptions
            .custom_params
            .get("token")
            .map(String::as_str),
        Some("synthetic-param-placeholder")
    );

    let reset = client.reset_settings().expect("reset settings");
    assert_eq!(
        reset.settings,
        ordonnanz_control::daemon::SettingsDocument::default()
    );
    assert!(reset.settings.window.auto_reconnect);
    assert!(reset.settings.subscriptions.hwid.is_empty());

    let mut persisted = ordonnanz_control::daemon::SettingsDocument::default();
    persisted.appearance.theme_pack = "high-contrast".to_string();
    persisted.logging.max_lines = 333;
    client
        .update_settings(&persisted)
        .expect("save before restart");
    let profiles = fixture.directory.join("profiles");
    let state = fixture.directory.join("state");
    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    let mut child = spawn_serve(&profiles, &state, &fixture.socket);
    let restarted = DaemonClient::new(fixture.socket.clone());
    let after_restart = restarted.settings().expect("settings after restart");
    assert_eq!(
        after_restart.settings.appearance.theme_pack,
        "high-contrast"
    );
    assert_eq!(after_restart.settings.logging.max_lines, 333);
    let capabilities = restarted
        .settings_capabilities()
        .expect("capabilities endpoint");
    assert!(!capabilities.capabilities.is_empty());
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn served_daemon_exports_selective_and_encrypted_settings_backups() {
    let fixture = start_daemon("backup-crypto");
    let client = DaemonClient::new(fixture.socket.clone());
    let mut initial = client.settings().expect("initial settings").settings;
    initial.appearance.theme_pack = "midnight".to_string();
    initial.logging.max_lines = 333;
    initial.connection.proxy_port = 2091;
    initial.subscriptions.hwid = "secret-hwid-value".to_string();
    initial
        .subscriptions
        .custom_params
        .insert("token".to_string(), "secret-param-value".to_string());
    client.update_settings(&initial).expect("save settings");

    let request = SettingsBackupRequest {
        sections: vec!["appearance".to_string(), "logging".to_string()],
        passphrase: Some("correct horse battery staple".to_string()),
        include_secrets: false,
    };
    assert!(!format!("{request:?}").contains("correct horse"));
    let document = client
        .export_settings_backup(&request)
        .expect("encrypted selective backup");
    let SettingsBackupDocument::Encrypted(encrypted) = &document else {
        panic!("expected encrypted backup");
    };
    assert_eq!(encrypted.schema_version, 2);
    assert_eq!(encrypted.kdf, "pbkdf2-hmac-sha256");
    assert_eq!(encrypted.algorithm, "chacha20-poly1305");
    let rendered = serde_json::to_string(&document).expect("encrypted json");
    assert!(!rendered.contains("correct horse battery staple"));
    assert!(!rendered.contains("midnight"));
    assert!(!rendered.contains("secret-hwid-value"));
    assert!(!rendered.contains("secret-param-value"));
    assert!(!format!("{request:?}").contains("correct horse"));

    let weak = client
        .export_settings_backup(&SettingsBackupRequest {
            sections: Vec::new(),
            passphrase: Some("short".to_string()),
            include_secrets: false,
        })
        .expect_err("weak passphrase");
    assert_api_error(Err::<(), _>(weak), "EINVAL", 64);
    let unknown_section = client
        .export_settings_backup(&SettingsBackupRequest {
            sections: vec!["not-a-section".to_string()],
            passphrase: None,
            include_secrets: false,
        })
        .expect_err("unknown section");
    assert_api_error(Err::<(), _>(unknown_section), "EINVAL", 64);

    let mut later = initial.clone();
    later.appearance.theme_pack = "daylight".to_string();
    later.logging.max_lines = 5000;
    later.connection.proxy_port = 2092;
    client.update_settings(&later).expect("save later settings");

    let wrong = client
        .restore_settings_document(&SettingsRestoreRequest {
            backup: document.clone(),
            passphrase: Some("wrong passphrase".to_string()),
        })
        .expect_err("wrong passphrase");
    match wrong {
        DaemonClientError::Api(error) => {
            assert_eq!(error.code, "EINVAL");
            assert!(!error.message.contains("wrong passphrase"));
        }
        other => panic!("expected API error, got {other:?}"),
    }
    let missing = client
        .restore_settings_document(&SettingsRestoreRequest {
            backup: document.clone(),
            passphrase: None,
        })
        .expect_err("missing passphrase");
    assert_api_error(Err::<(), _>(missing), "EINVAL", 64);
    assert_eq!(
        client
            .settings()
            .expect("unchanged after failures")
            .settings,
        later
    );

    let restored = client
        .restore_settings_document(&SettingsRestoreRequest {
            backup: document,
            passphrase: Some("correct horse battery staple".to_string()),
        })
        .expect("decrypts and restores");
    assert_eq!(restored.settings.appearance.theme_pack, "midnight");
    assert_eq!(restored.settings.logging.max_lines, 333);
    assert_eq!(
        restored.settings.connection.proxy_port, 2092,
        "sections excluded from the backup keep current values"
    );
    assert_eq!(restored.settings.subscriptions.hwid, "secret-hwid-value");
    assert_eq!(
        restored
            .settings
            .subscriptions
            .custom_params
            .get("token")
            .map(String::as_str),
        Some("secret-param-value")
    );

    let plain = client
        .export_settings_backup(&SettingsBackupRequest {
            sections: vec!["appearance".to_string(), "logging".to_string()],
            passphrase: None,
            include_secrets: false,
        })
        .expect("plain selective backup");
    let SettingsBackupDocument::Plain(plain) = plain else {
        panic!("expected plain backup");
    };
    assert_eq!(plain.schema_version, 1);
    assert_eq!(plain.sections, vec!["appearance", "logging"]);
    assert_eq!(plain.settings.appearance.theme_pack, "midnight");
    assert_eq!(plain.settings.connection.proxy_port, 2090);
    assert!(plain.settings.subscriptions.hwid.is_empty());
    let restored_plain = client
        .restore_settings_document(&SettingsRestoreRequest {
            backup: SettingsBackupDocument::Plain(plain),
            passphrase: None,
        })
        .expect("plain selective restore");
    assert_eq!(restored_plain.settings.appearance.theme_pack, "midnight");
    assert_eq!(restored_plain.settings.logging.max_lines, 333);
    assert_eq!(restored_plain.settings.connection.proxy_port, 2092);
    assert_eq!(
        restored_plain.settings.subscriptions.hwid, "secret-hwid-value",
        "backups without secrets preserve current local secrets"
    );

    let included = client
        .export_settings_backup(&SettingsBackupRequest {
            sections: vec!["subscriptions".to_string()],
            passphrase: None,
            include_secrets: true,
        })
        .expect("plain backup including secrets");
    let SettingsBackupDocument::Plain(included) = included else {
        panic!("expected plain backup with secrets");
    };
    assert!(included.include_secrets);
    assert_eq!(included.settings.subscriptions.hwid, "secret-hwid-value");
    assert_eq!(
        included
            .settings
            .subscriptions
            .custom_params
            .get("token")
            .map(String::as_str),
        Some("secret-param-value")
    );
    let mut changed = client.settings().expect("settings").settings;
    changed.subscriptions.hwid = "changed-hwid".to_string();
    changed
        .subscriptions
        .custom_params
        .insert("token".to_string(), "changed-param".to_string());
    client
        .update_settings(&changed)
        .expect("save changed secrets");
    let restored_included = client
        .restore_settings_document(&SettingsRestoreRequest {
            backup: SettingsBackupDocument::Plain(included),
            passphrase: None,
        })
        .expect("restores included secrets");
    assert_eq!(
        restored_included.settings.subscriptions.hwid,
        "secret-hwid-value"
    );
    assert_eq!(
        restored_included
            .settings
            .subscriptions
            .custom_params
            .get("token")
            .map(String::as_str),
        Some("secret-param-value")
    );

    let logs = serde_json::to_string(&client.logs(false, None).expect("logs")).expect("logs json");
    let events = serde_json::to_string(&client.events().expect("events")).expect("events json");
    for secret in [
        "correct horse battery staple",
        "wrong passphrase",
        "secret-hwid-value",
        "secret-param-value",
    ] {
        assert!(!logs.contains(secret), "logs never contain backup secrets");
        assert!(
            !events.contains(secret),
            "events never contain backup secrets"
        );
    }
}

#[test]
fn served_daemon_persists_routing_config_across_restart() {
    let mut fixture = start_daemon("routing-config");
    let client = DaemonClient::new(fixture.socket.clone());
    let empty = client.routing_config().expect("initial routing config");
    assert!(empty.config.is_none());
    assert_eq!(empty.generation, 0);
    let config: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/configs/valid/minimal.json"
    ))
    .expect("fixture JSON");
    let applied = client
        .apply(&ApplyRequest {
            config: config.clone(),
            dry_run: false,
        })
        .expect("apply routing config");
    assert!(applied.valid && applied.applied);
    let saved = client.routing_config().expect("routing config after apply");
    assert_eq!(saved.config.as_ref(), Some(&config));
    assert_eq!(saved.generation, 1);

    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    let _ = std::fs::remove_file(&fixture.socket);
    fixture.child = spawn_serve(
        &fixture.directory.join("profiles"),
        &fixture.directory.join("state"),
        &fixture.socket,
    );
    let client = DaemonClient::new(fixture.socket.clone());
    let restored = client
        .routing_config()
        .expect("routing config after restart");
    assert_eq!(restored.config.as_ref(), Some(&config));
    assert_eq!(restored.generation, 1);
}

#[test]
fn served_daemon_remembers_last_connected_profile_across_restart() {
    let mut fixture = start_daemon("last-profile");
    let client = DaemonClient::new(fixture.socket.clone());
    assert_eq!(client.status().expect("initial status").last_profile, None);
    let active = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up work");
    assert_eq!(active.state, "active");
    assert_eq!(active.last_profile.as_deref(), Some("work"));
    let down = client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down");
    assert_eq!(down.profile, None);
    assert_eq!(down.last_profile.as_deref(), Some("work"));

    let _ = fixture.child.kill();
    let _ = fixture.child.wait();
    let _ = std::fs::remove_file(&fixture.socket);
    fixture.child = spawn_serve(
        &fixture.directory.join("profiles"),
        &fixture.directory.join("state"),
        &fixture.socket,
    );
    let client = DaemonClient::new(fixture.socket.clone());
    let after_restart = client.status().expect("status after restart");
    assert_eq!(after_restart.state, "idle");
    assert_eq!(after_restart.last_profile.as_deref(), Some("work"));
    let up_default = client
        .up(&UpRequest {
            profile: None,
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up without profile uses remembered last profile");
    assert_eq!(up_default.profile.as_deref(), Some("work"));
    assert_eq!(up_default.state, "active");
}

#[test]
fn served_daemon_reports_storage_and_component_monitoring() {
    let fixture = start_daemon("monitoring");
    let client = DaemonClient::new(fixture.socket.clone());
    let monitoring = client.system_monitoring().expect("system monitoring");
    assert_eq!(
        monitoring.platform,
        if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "unknown"
        }
    );
    assert!(monitoring.generated_at > 0);
    assert_eq!(
        monitoring.storage.profiles_dir,
        fixture.directory.join("profiles").display().to_string()
    );
    assert_eq!(
        monitoring.storage.state_dir,
        fixture.directory.join("state").display().to_string()
    );
    let profile_path = fixture.directory.join("profiles").join("work.ordn");
    let profile_bytes = std::fs::metadata(&profile_path)
        .expect("profile metadata")
        .len();
    let profile_file = monitoring
        .storage
        .files
        .iter()
        .find(|file| file.path == profile_path.display().to_string())
        .expect("work profile listed");
    assert_eq!(profile_file.category, "profile");
    assert_eq!(profile_file.bytes, profile_bytes);
    assert!(profile_file.modified_at.is_some());
    assert!(monitoring.storage.config_files >= 1);
    assert!(monitoring.storage.config_bytes >= profile_bytes);
    assert!(
        monitoring
            .storage
            .locations
            .iter()
            .any(|location| location.category == "profiles" && location.bytes >= profile_bytes)
    );
    assert!(
        monitoring
            .storage
            .locations
            .iter()
            .any(|location| location.category == "daemon-state" && location.exists)
    );
    let daemon_pid = fixture.child.id();
    let process = monitoring
        .processes
        .iter()
        .find(|process| process.pid == daemon_pid)
        .expect("daemon process monitored");
    assert_eq!(process.role, "daemon");
    assert!(process.name.contains("ordonnanzd"), "{process:?}");
    assert!(process.executable.contains("ordonnanzd"), "{process:?}");
    assert!(process.memory_bytes > 0, "{process:?}");
    if cfg!(target_os = "macos") {
        assert!(
            process.virtual_memory_bytes.is_none(),
            "macOS reserved virtual guards are omitted instead of shown as usage: {process:?}"
        );
    } else {
        assert!(
            process.virtual_memory_bytes.is_some_and(|bytes| bytes > 0),
            "{process:?}"
        );
    }
    assert!(process.cpu_percent.is_finite());
    assert!(
        monitoring
            .processes
            .iter()
            .all(|process| process.role != "daemon" || process.pid > 0)
    );
    assert!(
        !monitoring.notes.is_empty(),
        "unavailable GPU/disk notes are explicit"
    );
}

#[test]
fn served_daemon_streams_status_logs_events_traffic_and_connections() {
    let fixture = start_daemon("strm");
    let client = DaemonClient::new(fixture.socket.clone());

    let active = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    assert_eq!(active.state, "active");

    let mut status_stream = client.stream_status(20, Some(2)).expect("status stream");
    let first: ordonnanz_control::daemon::StatusResponse = status_stream
        .next_json()
        .expect("status frame")
        .expect("frame");
    let second: ordonnanz_control::daemon::StatusResponse = status_stream
        .next_json()
        .expect("status frame")
        .expect("frame");
    assert_eq!(first.state, "active");
    assert_eq!(second.profile.as_deref(), Some("work"));
    assert!(
        status_stream
            .next_json::<serde_json::Value>()
            .expect("end")
            .is_none()
    );

    // Live status observes a state change made after the stream opened.
    let mut live_status = client
        .stream_status(20, Some(20))
        .expect("live status stream");
    let action_client = client.clone();
    let actor = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let _ = action_client.down(&DownRequest {
            force: Some(true),
            reconcile: None,
        });
    });
    let mut saw_idle = false;
    for _ in 0..19 {
        let frame: ordonnanz_control::daemon::StatusResponse =
            live_status.next_json().expect("live frame").expect("frame");
        if frame.state == "idle" {
            saw_idle = true;
            break;
        }
    }
    actor.join().expect("actor thread");
    assert!(saw_idle, "status stream should observe down transition");

    // Logs stream emits entries written after it opened.
    let log_cursor = client.logs(false, None).expect("logs").len();
    let mut log_stream = client
        .stream_logs(Some(log_cursor), true, 20, Some(4))
        .expect("log stream");
    let log_client = client.clone();
    let log_actor = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let _ = log_client.up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        });
        let _ = log_client.down(&DownRequest {
            force: Some(true),
            reconcile: None,
        });
    });
    let mut messages = Vec::new();
    for _ in 0..4 {
        let Some(log) = log_stream
            .next_json::<ordonnanz_control::daemon::LogEntry>()
            .expect("log frame")
        else {
            break;
        };
        let activated = log.message.contains("profile `work` activated");
        messages.push(log.message);
        if activated {
            break;
        }
    }
    log_actor.join().expect("log actor");
    assert!(
        messages
            .iter()
            .any(|message| message.contains("profile `work` activated")),
        "{messages:?}"
    );

    // Events stream emits state-change entries with a since cursor.
    let event_cursor = client.events().expect("events").len();
    let mut event_stream = client
        .stream_events(Some(event_cursor), true, 20, Some(2))
        .expect("event stream");
    let event_client = client.clone();
    let event_actor = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(80));
        let _ = event_client.down(&DownRequest {
            force: None,
            reconcile: None,
        });
        let _ = event_client.up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        });
    });
    let first_event: ordonnanz_control::daemon::EventEntry = event_stream
        .next_json()
        .expect("event frame")
        .expect("event frame");
    let second_event: ordonnanz_control::daemon::EventEntry = event_stream
        .next_json()
        .expect("event frame")
        .expect("event frame");
    event_actor.join().expect("event actor");
    assert_ne!(first_event.at, 0);
    assert_ne!(second_event.kind, "");

    // Logs replay mode returns existing entries and closes.
    let all_logs = client.logs(false, None).expect("all logs");
    let mut replay_logs = client
        .stream_logs(Some(0), false, 20, None)
        .expect("replay log stream");
    let mut replayed = 0_usize;
    while replay_logs
        .next_json::<ordonnanz_control::daemon::LogEntry>()
        .expect("replay frame")
        .is_some()
    {
        replayed += 1;
        if replayed > all_logs.len() {
            break;
        }
    }
    assert_eq!(replayed, all_logs.len());

    let snapshot = client.traffic().expect("traffic snapshot");
    assert_eq!(snapshot.bytes_up, 0);
    assert_eq!(snapshot.active_connections, 0);
    assert!(snapshot.at > 0);
    let connections = client.connections().expect("connections");
    assert_eq!(connections.total, 0);
    assert!(connections.connections.is_empty());

    let mut traffic_stream = client.stream_traffic(20, Some(3)).expect("traffic stream");
    for _ in 0..3 {
        let sample: ordonnanz_control::daemon::TrafficSample = traffic_stream
            .next_json()
            .expect("traffic frame")
            .expect("traffic frame");
        assert_eq!(sample.bytes_up, 0);
        assert_eq!(sample.active_connections, 0);
        assert!(sample.at > 0);
    }
    assert!(
        traffic_stream
            .next_json::<serde_json::Value>()
            .expect("traffic end")
            .is_none()
    );

    let mut connection_stream = client
        .stream_connections(20, Some(2))
        .expect("connections stream");
    for _ in 0..2 {
        let frame: ordonnanz_control::daemon::ConnectionsResponse = connection_stream
            .next_json()
            .expect("connections frame")
            .expect("connections frame");
        assert_eq!(frame.total, 0);
        assert!(frame.connections.is_empty());
    }

    let invalid_interval = client
        .open_stream("/v1/stream/status?interval_ms=1")
        .expect_err("interval too small");
    assert!(matches!(
        invalid_interval,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));
    let zero_limit = client
        .open_stream("/v1/stream/status?limit=0")
        .expect_err("zero limit");
    assert!(matches!(
        zero_limit,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));
}

struct HangingServer {
    port: u16,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for HangingServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn start_hanging_server() -> HangingServer {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind hanging server");
    listener
        .set_nonblocking(true)
        .expect("nonblocking hanging server");
    let port = listener.local_addr().expect("local addr").port();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        while !thread_stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(900));
                        drop(stream);
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    HangingServer {
        port,
        stop,
        thread: Some(thread),
    }
}

fn wait_test_terminal(client: &DaemonClient, id: u64) -> ordonnanz_control::daemon::TestJobView {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let job = client.test_job(id).expect("test job");
        if !matches!(job.status.as_str(), "queued" | "running") {
            return job;
        }
        assert!(
            Instant::now() < deadline,
            "test job did not finish: {job:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn profile_url_test_dials_http_and_socks_upstreams() {
    use ordonnanz_control::daemon::{ImportRequest, TestRequest};
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    let fixture = start_daemon("socks-http");
    let client = DaemonClient::new(fixture.socket.clone());
    let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("local proxy port");
    let proxy = proxy_listener.local_addr().expect("local proxy address");
    drop(proxy_listener);
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "local-proxy".into();
    settings.connection.proxy_port = proxy.port();
    client
        .update_settings(&settings)
        .expect("configure local proxy");
    for kind in ["http", "socks5"] {
        let idle = client.status().expect("idle");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("local upstream");
        let port = listener.local_addr().expect("upstream address").port();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (socket, _) = listener.accept().expect("profile connects to upstream");
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .expect("timeout");
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                if kind == "http" {
                    socket.read_line(&mut line).expect("CONNECT request");
                    assert_eq!(line, "CONNECT check.invalid:80 HTTP/1.1\r\n");
                    loop {
                        line.clear();
                        assert!(socket.read_line(&mut line).expect("CONNECT header") > 0);
                        if line == "\r\n" {
                            break;
                        }
                    }
                    socket
                        .get_mut()
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .expect("CONNECT response");
                } else {
                    let mut greeting = [0; 3];
                    socket.read_exact(&mut greeting).expect("SOCKS greeting");
                    assert_eq!(greeting, [5, 1, 0]);
                    socket.get_mut().write_all(&[5, 0]).expect("method");
                    let mut request = [0; 5];
                    socket.read_exact(&mut request).expect("SOCKS request");
                    assert_eq!(request, [5, 1, 0, 3, 13]);
                    let mut endpoint = [0; 15];
                    socket.read_exact(&mut endpoint).expect("SOCKS destination");
                    assert_eq!(&endpoint[..13], b"check.invalid");
                    socket
                        .get_mut()
                        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                        .expect("SOCKS response");
                }
                line.clear();
                socket.read_line(&mut line).expect("HTTP request");
                assert_eq!(line, "GET /status HTTP/1.1\r\n");
                loop {
                    line.clear();
                    assert!(socket.read_line(&mut line).expect("HTTP header") > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                socket
                    .get_mut()
                    .write_all(b"HTTP/1.1 204 Example\r\nContent-Length: 0\r\n\r\n")
                    .expect("HTTP response");
            }
        });
        let saved = client
            .import_profile(&ImportRequest {
                source: format!("{kind}://127.0.0.1:{port}"),
                name: Some(kind.into()),
                group: None,
            })
            .expect("import proxy");
        assert!(saved.valid);
        assert!(
            client
                .profiles()
                .expect("profiles")
                .iter()
                .any(|profile| profile.name == kind && profile.valid)
        );
        let queued = client
            .create_test(&TestRequest {
                profile: Some(kind.into()),
                url: Some("http://check.invalid/status".into()),
                timeout_secs: Some(3),
                ..Default::default()
            })
            .expect("test");
        let result = wait_test_terminal(&client, queued.id);
        assert_eq!(result.status, "pass", "{result:?}");
        assert_eq!(result.result.expect("measurements").status_code, Some(204));
        assert_eq!(client.status().expect("test leaves the session idle"), idle);
        let active = client
            .up(&UpRequest {
                profile: Some(kind.into()),
                wait: Some(true),
                ..UpRequest::default()
            })
            .expect("connect profile");
        assert_eq!(active.state, "active");
        let socket = std::net::TcpStream::connect(proxy).expect("desktop local proxy");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let mut socket = BufReader::new(socket);
        socket
            .get_mut()
            .write_all(b"CONNECT check.invalid:80 HTTP/1.1\r\nHost: check.invalid:80\r\n\r\n")
            .expect("local CONNECT");
        let mut line = String::new();
        socket.read_line(&mut line).expect("local CONNECT response");
        assert!(line.starts_with("HTTP/1.1 200"));
        loop {
            line.clear();
            assert!(socket.read_line(&mut line).expect("local CONNECT headers") > 0);
            if line == "\r\n" {
                break;
            }
        }
        socket
            .get_mut()
            .write_all(b"GET /status HTTP/1.1\r\nHost: check.invalid\r\n\r\n")
            .expect("tunneled request");
        line.clear();
        socket.read_line(&mut line).expect("tunneled response");
        assert!(line.starts_with("HTTP/1.1 204"));
        server.join().expect("upstream completed");
        client
            .down(&DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .expect("disconnect profile");
    }
}

#[test]
fn profile_url_test_uses_the_named_outbound_before_and_after_connecting() {
    use ordonnanz_control::daemon::TestRequest;
    use ordonnanz_protocols::vless::{Addons, Request, Response};
    use std::io::{Read as _, Write as _};

    let fixture = start_daemon("url-profile");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind profile");
    let port = listener.local_addr().expect("address").port();
    let profile =
        profile_text(false).replace("\"server_port\": 9", &format!("\"server_port\": {port}"));
    std::fs::write(fixture.directory.join("profiles/selected.ordn"), profile).expect("profile");
    let client = DaemonClient::new(fixture.socket.clone());
    let server = std::thread::spawn(move || {
        for code in [204, 503] {
            let (mut stream, _) = listener.accept().expect("profile dial");
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            let mut data = Vec::new();
            while !data.ends_with(b"\r\n\r\n") {
                assert!(data.len() < 4096);
                let mut byte = [0];
                stream.read_exact(&mut byte).expect("request");
                data.push(byte[0]);
            }
            let (header, offset) = Request::decode(&data).expect("VLESS header");
            assert_eq!(
                header.target,
                Some(ordonnanz_core::Target::new(
                    ordonnanz_core::Host::Domain("check.invalid".into()),
                    8080
                ))
            );
            assert!(
                data[offset..]
                    .starts_with(b"GET /probe?q=1 HTTP/1.1\r\nHost: check.invalid:8080\r\n")
            );
            let mut response = Response {
                version: header.version,
                addons: Addons::none(),
            }
            .encode()
            .expect("response");
            response.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
            response.extend_from_slice(
                format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n").as_bytes(),
            );
            stream.write_all(&response).expect("reply");
        }
        let (mut stream, _) = listener.accept().expect("HTTPS profile dial");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let mut data = Vec::new();
        loop {
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).expect("TLS request");
            assert!(n > 0 && data.len() < 8192);
            data.extend_from_slice(&chunk[..n]);
            if let Ok((header, offset)) = Request::decode(&data) {
                if data.len() == offset {
                    continue;
                }
                assert_eq!(data[offset], 0x16, "HTTPS must start a TLS handshake");
                let mut reply = Response {
                    version: header.version,
                    addons: Addons::none(),
                }
                .encode()
                .expect("header");
                reply.extend_from_slice(b"HTTP/1.1 204 Fake\r\n\r\n");
                stream.write_all(&reply).expect("plaintext reply");
                break;
            }
        }
    });
    let check = |profile: &str| {
        let job = client
            .create_test(&TestRequest {
                profile: Some(profile.into()),
                url: Some("http://check.invalid:8080/probe?q=1#fragment".into()),
                timeout_secs: Some(3),
                ..Default::default()
            })
            .expect("queue");
        wait_test_terminal(&client, job.id)
    };
    let before = client.status().expect("idle");
    let first = check("selected");
    assert_eq!(first.status, "pass", "{first:?}");
    let result = first.result.expect("measurements");
    assert_eq!(result.status_code, Some(204));
    assert!(result.connect_ms.is_some() && result.latency_ms >= result.connect_ms);
    assert_eq!(client.status().expect("unchanged"), before);
    let active = client
        .up(&UpRequest {
            profile: Some("selected".into()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    assert_ne!(check("missing").status, "pass");
    let second = check("selected");
    assert_eq!(second.status, "fail");
    assert_eq!(second.result.expect("response").status_code, Some(503));
    assert_eq!(
        client.status().expect("active").generation,
        active.generation
    );
    let https = client
        .create_test(&TestRequest {
            profile: Some("selected".into()),
            url: Some("https://check.invalid/".into()),
            timeout_secs: Some(4),
            ..Default::default()
        })
        .expect("HTTPS");
    let refused = wait_test_terminal(&client, https.id);
    assert_eq!(refused.status, "fail");
    let detail = refused.result.expect("TLS failure");
    assert!(detail.connect_ms.is_some() && detail.status_code.is_none());
    assert!(detail.detail.contains("HTTPS"));
    server.join().expect("server");
}

#[test]
fn served_daemon_runs_validates_and_cancels_network_test_jobs() {
    let fixture = start_daemon("tst");
    let client = DaemonClient::new(fixture.socket.clone());
    let initial = client.tests().expect("tests");
    assert!(initial.jobs.is_empty());
    assert_eq!(initial.concurrency, 4);

    let invalid_kind = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            kind: "bogus".to_string(),
            ..Default::default()
        })
        .expect_err("invalid kind");
    assert_api_error(Err::<(), _>(invalid_kind), "EINVAL", 64);
    let invalid_url = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            kind: "url".to_string(),
            url: Some("ftp://example.com/file".to_string()),
            ..Default::default()
        })
        .expect_err("invalid url");
    assert_api_error(Err::<(), _>(invalid_url), "EINVAL", 64);
    let invalid_timeout = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            kind: "url".to_string(),
            timeout_secs: Some(0),
            ..Default::default()
        })
        .expect_err("invalid timeout");
    assert_api_error(Err::<(), _>(invalid_timeout), "EINVAL", 64);

    let token = "synthetic-test-token";
    let url_job = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            network_path: None,
            kind: "url".to_string(),
            url: Some(format!("http://example.com/check?token={token}")),
            timeout_secs: Some(5),
            services: Vec::new(),
            profile: None,
        })
        .expect("queue url test");
    assert_eq!(url_job.status, "queued");
    let finished = wait_test_terminal(&client, url_job.id);
    assert_eq!(finished.status, "unknown");
    assert!(
        finished
            .error
            .as_deref()
            .is_some_and(|error| error.contains("no active tunnel outbound")),
        "{finished:?}"
    );

    let speed = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            kind: "speed".to_string(),
            ..Default::default()
        })
        .expect("queue speed test");
    let speed_done = wait_test_terminal(&client, speed.id);
    assert_eq!(speed_done.status, "unknown");

    let invalid_udp = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            kind: "udp_download".to_string(),
            url: Some("http://example.com/".to_string()),
            ..Default::default()
        })
        .expect_err("invalid udp endpoint");
    assert_api_error(Err::<(), _>(invalid_udp), "EINVAL", 64);
    for (kind, url) in [
        ("url", Some("https://example.com/".to_string())),
        ("ping", Some("https://example.com/".to_string())),
        ("tcp_download", None),
        ("tcp_upload", None),
        ("udp_download", Some("udp://127.0.0.1:9".to_string())),
        ("udp_upload", Some("udp://127.0.0.1:9".to_string())),
        ("dns", None),
    ] {
        let job = client
            .create_test(&ordonnanz_control::daemon::TestRequest {
                kind: kind.to_string(),
                url,
                ..Default::default()
            })
            .unwrap_or_else(|error| panic!("queue {kind}: {error:?}"));
        let done = wait_test_terminal(&client, job.id);
        assert_eq!(done.status, "unknown", "{kind}: {done:?}");
        assert!(
            done.error
                .as_deref()
                .is_some_and(|error| error.contains("no active tunnel")),
            "{kind}: {done:?}"
        );
    }

    let services = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            network_path: None,
            kind: "services".to_string(),
            services: vec!["dns".to_string(), "canary".to_string()],
            ..Default::default()
        })
        .expect("queue services test");
    let services_done = wait_test_terminal(&client, services.id);
    assert_eq!(services_done.status, "unknown");
    let result = services_done.result.expect("service results");
    assert_eq!(result.service_results.len(), 2);
    assert!(
        result
            .service_results
            .iter()
            .all(|check| check.status == "unknown")
    );

    assert_api_error(client.test_job(999), "ENOENT", 1);
    assert_api_error(client.cancel_test(999), "ENOENT", 1);
    let bad_id = client
        .request_raw("GET", "/v1/tests/not-a-number", None)
        .expect_err("bad id");
    assert!(matches!(
        bad_id,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));

    // Running test cancellation against a profile whose VLESS server never replies.
    let hanging = start_hanging_server();
    let profile = format!(
        r#"{{
          "config_version": 1,
          "outbounds": [
            {{
              "type": "vless",
              "tag": "hang",
              "server": "127.0.0.1",
              "server_port": {},
              "uuid": "00112233-4455-6677-8899-aabbccddeeff",
              "encryption": "none"
            }}
          ],
          "dns": {{
            "servers": [{{ "tag": "test", "address": "udp://127.0.0.1:53" }}],
            "final": "test"
          }},
          "route": {{ "final": "hang" }}
        }}"#,
        hanging.port
    );
    std::fs::write(
        fixture.directory.join("profiles").join("hang.ordn"),
        profile,
    )
    .expect("write hanging profile");
    let up = client
        .up(&UpRequest {
            profile: Some("hang".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("activate hanging profile");
    assert_eq!(up.state, "active");

    let running = client
        .create_test(&ordonnanz_control::daemon::TestRequest {
            network_path: None,
            kind: "url".to_string(),
            url: Some("http://127.0.0.1:9/".to_string()),
            timeout_secs: Some(30),
            services: Vec::new(),
            profile: None,
        })
        .expect("queue hanging test");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let job = client.test_job(running.id).expect("job");
        if job.status == "running" {
            break;
        }
        assert!(Instant::now() < deadline, "job never started: {job:?}");
        std::thread::sleep(Duration::from_millis(15));
    }
    let cancelled = client.cancel_test(running.id).expect("cancel running test");
    assert_eq!(cancelled.status, "cancelled");
    assert_eq!(
        client.test_job(running.id).expect("job").status,
        "cancelled"
    );
    let listed = client.tests().expect("listed tests");
    assert!(listed.jobs.iter().any(|job| job.id == running.id));
    let logs = serde_json::to_string(&client.logs(false, None).expect("logs")).expect("json");
    assert!(!logs.contains(token));
    let events = serde_json::to_string(&client.events().expect("events")).expect("json");
    assert!(!events.contains(token));
}

#[test]
fn served_daemon_traces_routes_and_queries_the_dns_pipeline() {
    let fixture = start_daemon("net");
    let client = DaemonClient::new(fixture.socket.clone());
    assert_api_error(
        client.resolve_route_trace("example.com", "tcp", 443),
        "ENOENT",
        1,
    );
    assert_api_error(
        client.dns_query(&ordonnanz_control::daemon::DnsQueryRequest {
            name: "example.com".to_string(),
            qtype: None,
        }),
        "ENOENT",
        1,
    );

    let initial_dns = client.dns_status().expect("initial DNS status");
    assert_eq!(initial_dns.remote_preference, "auto");
    assert_eq!(initial_dns.local_preference, "system");
    assert!(
        initial_dns
            .resolver_options
            .iter()
            .any(|option| option.scope == "remote" && option.id == "cloudflare-doh")
    );
    assert!(
        initial_dns
            .resolver_options
            .iter()
            .any(|option| option.scope == "local" && option.id == "system")
    );
    let unknown_preference = client
        .set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("not-a-resolver".to_string()),
            local: None,
        })
        .expect_err("unknown preset refused");
    assert!(matches!(
        unknown_preference,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));
    let selected = client
        .set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("cloudflare-doh".to_string()),
            local: Some("quad9-udp".to_string()),
        })
        .expect("save DNS preferences");
    assert_eq!(selected.remote_preference, "cloudflare-doh");
    assert_eq!(selected.local_preference, "quad9-udp");
    let restored = client
        .set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("auto".to_string()),
            local: Some("system".to_string()),
        })
        .expect("restore default DNS preferences");
    assert_eq!(restored.remote_preference, "auto");
    assert_eq!(restored.local_preference, "system");

    client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("activate work");

    let trace = client
        .resolve_route_trace("cdn.local.example", "tcp", 443)
        .expect("trace direct rule");
    assert_eq!(trace.generation, 1);
    assert_eq!(trace.outbound, "direct");
    // The default private-direct policy occupies rule zero.
    assert_eq!(trace.rule, Some(1));
    assert_eq!(trace.stage, "domain");
    assert!(!trace.final_answer);
    assert!(trace.candidates >= 1);
    assert!(trace.rules_checked >= 1);
    assert!(
        trace.matches.iter().any(|matched| matched.rule == 1
            && matched.outbound == "direct"
            && matched.stage == "domain"
            && matched.result == "hit"),
        "{trace:?}"
    );

    let final_trace = client
        .resolve_route_trace("example.com", "udp", 8443)
        .expect("trace final");
    assert_eq!(final_trace.outbound, "mock");
    assert_eq!(final_trace.rule, None);
    assert_eq!(final_trace.stage, "final");
    assert!(final_trace.final_answer);
    assert_eq!(final_trace.network, "udp");
    assert_eq!(final_trace.port, 8443);

    let invalid_network = client
        .resolve_route_trace("example.com", "icmp", 443)
        .expect_err("invalid network");
    assert!(matches!(
        invalid_network,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));

    let blocked = client
        .dns_query(&ordonnanz_control::daemon::DnsQueryRequest {
            name: "ad.doubleclick.net".to_string(),
            qtype: Some("A".to_string()),
        })
        .expect("blocked query");
    assert_eq!(blocked.status, "blocked", "{blocked:?}");
    assert!(blocked.answers.is_empty());
    assert_eq!(blocked.qtype, "A");
    assert_eq!(blocked.resolver_path.as_deref(), Some("blocked"));
    assert!(blocked.route_outbound.is_some());
    assert!(blocked.route_stage.is_some());
    let routing = client.routing_logs(None).expect("routing logs");
    assert!(
        routing.iter().any(|entry| {
            entry.category == "dns"
                && entry.level == "warn"
                && entry
                    .message
                    .contains("dns: A ad.doubleclick.net blocked by policy")
        }),
        "{routing:?}"
    );
    assert!(
        routing
            .iter()
            .any(|entry| { entry.category == "router" && entry.message.contains("connected") }),
        "{routing:?}"
    );

    let invalid_qtype = client
        .dns_query(&ordonnanz_control::daemon::DnsQueryRequest {
            name: "example.com".to_string(),
            qtype: Some("MX".to_string()),
        })
        .expect_err("invalid qtype");
    assert!(matches!(
        invalid_qtype,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));
    let empty_name = client
        .dns_query(&ordonnanz_control::daemon::DnsQueryRequest {
            name: String::new(),
            qtype: None,
        })
        .expect_err("empty name");
    assert!(matches!(
        empty_name,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));

    let status = client.dns_status().expect("dns status");
    assert_eq!(status.mode, "captured-local");
    assert_eq!(status.remote_preference, "auto");
    assert_eq!(status.local_preference, "system");
    assert!(!status.servers.is_empty());
    assert!(status.servers.iter().all(|server| !server.path.is_empty()));
    let flush = client.dns_flush().expect("dns flush");
    assert_eq!(flush.entries_dropped, status.cache_entries);

    let reapplied = client
        .set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("cloudflare-doh".to_string()),
            local: Some("quad9-udp".to_string()),
        })
        .expect("apply DNS preferences while active");
    assert_eq!(reapplied.remote_preference, "cloudflare-doh");
    assert_eq!(reapplied.local_preference, "quad9-udp");
    assert_eq!(reapplied.mode, "captured-local");
    assert_eq!(reapplied.remote_server.as_deref(), Some("remote-selected"));
    assert_eq!(reapplied.local_server.as_deref(), Some("local"));
    assert_eq!(reapplied.final_server.as_deref(), Some("remote-selected"));
    let remote = reapplied
        .servers
        .iter()
        .find(|server| server.tag == "remote-selected")
        .expect("explicit remote resolver");
    assert_eq!(remote.address, "https://cloudflare-dns.com/dns-query");
    assert_eq!(remote.path, "tunnel");
    let local = reapplied
        .servers
        .iter()
        .find(|server| server.tag == "local")
        .expect("explicit local resolver");
    assert_eq!(local.address, "udp://9.9.9.9:53");
    assert_eq!(local.path, "local");

    assert_api_error(
        client.set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("https://resolver.example/dns-query".to_string()),
            local: Some("tls://resolver.example".to_string()),
        }),
        "EINVAL",
        64,
    );
    assert_eq!(
        client
            .dns_status()
            .expect("failed edit left preferences intact")
            .remote_preference,
        "cloudflare-doh"
    );
    let custom = client
        .set_dns_preferences(&DnsPreferencesRequest {
            remote: Some("https://resolver.example/dns-query".to_string()),
            local: Some("192.0.2.53".to_string()),
        })
        .expect("apply custom resolvers while active");
    assert_eq!(
        custom.remote_preference,
        "https://resolver.example/dns-query"
    );
    assert_eq!(custom.local_preference, "udp://192.0.2.53:53");
    assert!(
        custom
            .servers
            .iter()
            .any(|server| server.tag == "remote-selected"
                && server.address == custom.remote_preference
                && server.path == "tunnel")
    );
    assert!(custom.servers.iter().any(|server| server.tag == "local"
        && server.address == custom.local_preference
        && server.path == "local"));
}

#[test]
fn served_daemon_tunnel_lifecycle_fails_closed_without_a_reachable_helper() {
    let directory = std::env::temp_dir().join(format!("ordonnanzd-tun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    let state = directory.join("state");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    std::fs::write(profiles.join("work.ordn"), profile_text(true)).expect("profile");
    let socket = directory.join("control.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ordonnanzd"))
        .args([
            "serve",
            "--socket",
            &socket.to_string_lossy(),
            "--profiles-dir",
            &profiles.to_string_lossy(),
            "--state-dir",
            &state.to_string_lossy(),
            "--helper-socket",
            &directory.join("missing-helper.sock").to_string_lossy(),
            "--probe-dns",
            "127.0.0.1:53",
            "--probe-stun",
            "127.0.0.1:3478",
            "--probe-canary",
            "127.0.0.1:4242",
            "--watch-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("daemon starts");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let client = DaemonClient::new(socket.clone());
    if cfg!(target_os = "linux") {
        let settings = client.settings().expect("settings with helper socket");
        let helper = settings
            .capabilities
            .iter()
            .find(|capability| capability.key == "connection.linux_helper")
            .expect("linux helper capability");
        assert!(helper.supported, "helper socket is configured");
        assert!(
            helper.detail.contains("authorized-uids"),
            "configured helper detail explains remembered authorization: {}",
            helper.detail
        );
    }
    let error = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect_err("helper unavailable");
    match error {
        DaemonClientError::Api(api) => {
            assert_eq!(api.code, "ETUNNEL", "{api:?}");
            assert!(!api.message.contains("00112233"));
            if cfg!(target_os = "linux") {
                assert_eq!(api.exit, 3);
            } else if cfg!(target_os = "macos") {
                assert_eq!(api.exit, 3);
                assert!(api.message.contains("cannot connect to helper"), "{api:?}");
            } else {
                assert_eq!(api.exit, 4);
                assert!(api.message.contains("Linux helper"));
            }
        }
        other => panic!("expected API error, got {other:?}"),
    }
    let status = client.status().expect("status");
    assert_eq!(status.state, "error");
    assert!(
        status
            .last_exit_reason
            .as_deref()
            .is_some_and(|reason| !reason.contains("00112233")),
        "{status:?}"
    );
    assert!(
        client
            .logs(false, None)
            .expect("logs")
            .iter()
            .any(|entry| entry.level == "error" && entry.message.contains("failed to start"))
    );
    let down = client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down");
    assert_eq!(down.state, "idle");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn served_daemon_runs_local_mixed_proxy_in_system_proxy_mode() {
    use std::io::{Read as _, Write as _};

    let fixture = start_daemon("prxy");
    let client = DaemonClient::new(fixture.socket.clone());
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);

    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "system-proxy".to_string();
    settings.connection.proxy_port = port;
    settings.connection.allow_lan = false;
    client
        .update_settings(&settings)
        .expect("enable system-proxy");
    let before = client.proxy_status().expect("proxy status before up");
    assert!(!before.running);
    assert_eq!(before.mode, "system-proxy");
    assert!(before.detail.contains("connect a profile"));

    client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up");
    let running = client.proxy_status().expect("proxy status");
    assert!(running.running);
    assert_eq!(running.mode, "system-proxy");
    assert_eq!(running.port, Some(port));
    assert_eq!(
        running.bind.as_deref(),
        Some(format!("127.0.0.1:{port}").as_str())
    );
    assert!(running.protocols.contains(&"http".to_string()));
    assert!(running.protocols.contains(&"socks5".to_string()));

    let proxy = format!("127.0.0.1:{port}");
    let mut socks = std::net::TcpStream::connect(&proxy).expect("connect socks");
    socks
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    socks
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    socks.write_all(&[5, 1, 0]).expect("socks greeting");
    let mut choice = [0_u8; 2];
    socks.read_exact(&mut choice).expect("socks choice");
    assert_eq!(choice, [5, 0]);
    socks
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 9])
        .expect("socks connect");
    let mut reply = [0_u8; 10];
    socks.read_exact(&mut reply).expect("socks reply");
    assert_eq!(reply[0], 5);
    assert_ne!(reply[1], 0, "dead VLESS server must fail the SOCKS connect");
    drop(socks);
    let routing = client.routing_logs(None).expect("routing logs");
    assert!(
        routing.iter().any(|entry| {
            entry.category == "router" && entry.message.contains("router: starting profile `work`")
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "router" && entry.message.contains("router: profile `work` connected")
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "inbound"
                && entry
                    .message
                    .contains("inbound/mixed[mixed-in]: inbound connection from 127.0.0.1:")
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "inbound"
                && entry
                    .message
                    .contains("inbound/mixed[mixed-in]: inbound connection to 127.0.0.1:9")
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "outbound"
                && entry.level == "error"
                && entry
                    .message
                    .contains("outbound/vless[active]: outbound connection to 127.0.0.1:9 failed")
        }),
        "{routing:?}"
    );
    assert!(
        routing
            .iter()
            .all(|entry| !entry.message.contains("00112233")),
        "routing logs never carry credentials: {routing:?}"
    );
    let app_logs = client.logs(false, None).expect("app logs");
    assert!(
        app_logs
            .iter()
            .all(|entry| !entry.message.contains("inbound/mixed[mixed-in]")),
        "routing logs stay separate from app/core logs: {app_logs:?}"
    );

    let mut http = std::net::TcpStream::connect(&proxy).expect("connect http proxy");
    http.set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    http.set_write_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    http.write_all(b"CONNECT 127.0.0.1:9 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .expect("CONNECT");
    let mut response = Vec::new();
    let mut chunk = [0_u8; 128];
    while !response.ends_with(b"\r\n\r\n") {
        match http.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
            Err(_) => break,
        }
    }
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 502"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    drop(http);

    settings.connection.mode = "local-proxy".to_string();
    client
        .update_settings(&settings)
        .expect("proxy-only mode change");
    let local = client.proxy_status().expect("proxy status local");
    assert!(local.running);
    assert_eq!(local.mode, "local-proxy");
    settings.connection.mode = "system-proxy".to_string();
    client
        .update_settings(&settings)
        .expect("system-proxy again");
    let restarted = client.proxy_status().expect("proxy restarted");
    assert!(restarted.running);
    assert_eq!(restarted.port, Some(port));

    let mut tun_attempt = settings.clone();
    tun_attempt.connection.mode = "tun".to_string();
    let refused = client
        .update_settings(&tun_attempt)
        .expect_err("active TUN participation change refused");
    assert_api_error(Err::<(), _>(refused), "EINVAL", 64);
    assert_eq!(
        client.proxy_status().expect("proxy mode unchanged").mode,
        "system-proxy"
    );

    let down = client
        .down(&DownRequest {
            force: None,
            reconcile: None,
        })
        .expect("down");
    assert_eq!(down.state, "idle");
    assert!(!client.proxy_status().expect("proxy status down").running);
    let routing = client.routing_logs(None).expect("routing logs after down");
    assert!(
        routing
            .iter()
            .any(|entry| entry.message.contains("router: session stopped")),
        "{routing:?}"
    );
    assert_eq!(
        client.routing_logs(Some(1)).expect("routing logs since"),
        routing[1..].to_vec()
    );
}

#[test]
fn served_daemon_counts_live_local_proxy_traffic_in_status_and_traffic() {
    use std::io::{Read as _, Write as _};

    let fixture = start_daemon("traffic");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("echo bind");
    let echo_port = listener.local_addr().expect("echo addr").port();
    let echo = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buffer = [0_u8; 64];
            if let Ok(read) = stream.read(&mut buffer) {
                let _ = stream.write_all(&buffer[..read]);
                let _ = stream.flush();
            }
        }
    });
    let direct_profile = profile_text(true).replace(
        r#""rules":[{"outbound":"direct","domain_suffix":[".local.example"]}]"#,
        r#""rules":[{"outbound":"direct","ip_cidr":["127.0.0.0/8"]}]"#,
    );
    std::fs::write(
        fixture.directory.join("profiles/direct.ordn"),
        direct_profile,
    )
    .expect("write direct profile");

    let client = DaemonClient::new(fixture.socket.clone());
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "system-proxy".to_string();
    settings.connection.proxy_port = port;
    client
        .update_settings(&settings)
        .expect("enable system-proxy");
    client
        .up(&UpRequest {
            profile: Some("direct".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up direct profile");

    let proxy = format!("127.0.0.1:{port}");
    let mut stream = std::net::TcpStream::connect(&proxy).expect("connect proxy");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream
        .write_all(
            format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes(),
        )
        .expect("CONNECT");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).expect("proxy head");
        head.push(byte[0]);
        assert!(head.len() < 2048, "proxy response head too large");
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    stream.write_all(b"ping").expect("write payload");
    let mut echoed = [0_u8; 4];
    stream.read_exact(&mut echoed).expect("read echo");
    assert_eq!(&echoed, b"ping");

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let status = client.status().expect("status");
        if status.bytes_up >= 4 && status.bytes_down >= 4 {
            let routes = status
                .session_bytes_by_decision
                .as_ref()
                .expect("route totals");
            assert!(
                routes.direct.up >= 4 && routes.direct.down >= 4,
                "{routes:?}"
            );
            assert_eq!(routes.proxy, Default::default());
            let pq = status
                .post_quantum
                .as_ref()
                .expect("active security status");
            assert_eq!(
                pq.key_exchange,
                ordonnanz_control::daemon::PostQuantumKeyExchange::Unknown
            );
            assert_eq!(
                pq.policy,
                ordonnanz_control::daemon::PostQuantumPolicy::Warn
            );
            let snapshot = client.traffic().expect("traffic");
            assert!(snapshot.bytes_up >= 4, "{snapshot:?}");
            assert!(snapshot.bytes_down >= 4, "{snapshot:?}");
            assert!(snapshot.session_bytes_up >= 4, "{snapshot:?}");
            assert!(snapshot.session_bytes_down >= 4, "{snapshot:?}");
            assert!(status.active_connections >= 1, "{status:?}");
            assert!(snapshot.active_connections >= 1, "{snapshot:?}");
            assert_eq!(snapshot.session_bytes_up, status.bytes_up);
            assert_eq!(snapshot.session_bytes_down, status.bytes_down);
            assert_eq!(snapshot.bytes_up, status.lifetime_bytes_up);
            assert_eq!(snapshot.bytes_down, status.lifetime_bytes_down);
            let usage = client.traffic_usage().expect("traffic usage");
            assert_eq!(usage.active_profile.as_deref(), Some("direct"));
            assert!(usage.session_bytes_up >= 4, "{usage:?}");
            assert!(usage.lifetime_bytes_up >= 4, "{usage:?}");
            assert_eq!(usage.lifetime_bytes_down, status.lifetime_bytes_down);
            let profile = usage
                .profiles
                .iter()
                .find(|entry| entry.profile == "direct")
                .expect("direct profile usage");
            assert!(profile.bytes_up >= 4, "{profile:?}");
            assert!(profile.bytes_down >= 4, "{profile:?}");
            assert_eq!(usage.current_month.len(), 7);
            let month = usage
                .months
                .iter()
                .find(|entry| entry.month == usage.current_month)
                .expect("current month usage");
            assert!(month.bytes_up >= 4, "{month:?}");
            assert!(month.bytes_down >= 4, "{month:?}");
            assert!(
                month
                    .profiles
                    .iter()
                    .any(|entry| entry.profile == "direct" && entry.bytes_down >= 4),
                "{month:?}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "status traffic did not update while active: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(stream);
    let _ = echo.join();
    client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down");
    let down_status = client.status().expect("status after down");
    assert!(down_status.post_quantum.is_none());
    let routes = down_status
        .session_bytes_by_decision
        .as_ref()
        .expect("last session route totals");
    assert!(
        routes.direct.up >= 4 && routes.direct.down >= 4,
        "{routes:?}"
    );
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture.directory.join("state/daemon-state.json"))
            .expect("persisted state"),
    )
    .expect("state json");
    assert!(
        persisted["traffic"]["lifetime_bytes_up"]
            .as_u64()
            .unwrap_or(0)
            >= 4,
        "{persisted}"
    );
    assert!(
        persisted["traffic"]["lifetime_bytes_down"]
            .as_u64()
            .unwrap_or(0)
            >= 4,
        "{persisted}"
    );
    assert!(
        persisted["traffic"]["by_profile"]["direct"]["bytes_up"]
            .as_u64()
            .unwrap_or(0)
            >= 4,
        "{persisted}"
    );
    assert!(
        persisted["traffic"]["monthly"]
            .as_object()
            .is_some_and(|months| !months.is_empty()),
        "{persisted}"
    );
    assert!(
        down_status.bytes_up >= 4,
        "last session totals stay visible"
    );

    let lifetime_up = down_status.lifetime_bytes_up;
    client
        .up(&UpRequest {
            profile: Some("direct".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("reconnect direct profile");
    let fresh = client.status().expect("fresh session status");
    assert_eq!(fresh.session_bytes_by_decision, Some(Default::default()));
    assert_eq!(fresh.bytes_up, 0, "session uploaded resets on each connect");
    assert_eq!(
        fresh.bytes_down, 0,
        "session downloaded resets on each connect"
    );
    assert!(
        fresh.lifetime_bytes_up >= lifetime_up,
        "lifetime traffic survives reconnects: {fresh:?}"
    );
    let fresh_usage = client.traffic_usage().expect("usage after reconnect");
    assert_eq!(fresh_usage.session_bytes_up, 0);
    assert_eq!(fresh_usage.lifetime_bytes_up, fresh.lifetime_bytes_up);
    assert_eq!(fresh_usage.profiles.len(), 1);
    client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("final down");
}

#[test]
fn served_daemon_supports_composite_connection_modes() {
    let fixture = start_daemon("modes");
    let client = DaemonClient::new(fixture.socket.clone());
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.proxy_port = port;

    let mut invalid = settings.clone();
    invalid.connection.mode = "magic".to_string();
    let refused = client
        .update_settings(&invalid)
        .expect_err("unknown mode rejected");
    assert_api_error(Err::<(), _>(refused), "EINVAL", 64);

    for (mode, expect_proxy, expect_os_proxy_marker) in [
        ("local-proxy", true, false),
        ("system-proxy", true, true),
        ("tun", false, false),
        ("tun+local-proxy", true, false),
        ("tun+system-proxy", true, true),
    ] {
        settings.connection.mode = mode.to_string();
        client
            .update_settings(&settings)
            .unwrap_or_else(|error| panic!("mode {mode}: {error:?}"));
        let up = client
            .up(&UpRequest {
                profile: Some("work".to_string()),
                wait: Some(true),
                ..UpRequest::default()
            })
            .unwrap_or_else(|error| panic!("up {mode}: {error:?}"));
        assert_eq!(up.state, "active", "mode {mode}");
        let proxy = client.proxy_status().expect("proxy status");
        assert_eq!(proxy.mode, mode);
        assert_eq!(proxy.running, expect_proxy, "mode {mode}: {proxy:?}");
        assert_eq!(proxy.port == Some(port), expect_proxy, "mode {mode}");
        if expect_proxy {
            assert!(
                proxy
                    .bind
                    .as_deref()
                    .is_some_and(|bind| bind.ends_with(&port.to_string()))
            );
        }
        let detail = proxy.detail.to_lowercase();
        if mode == "tun" {
            assert!(detail.contains("tun-only"), "{proxy:?}");
        }
        if !expect_os_proxy_marker && !expect_proxy {
            assert!(detail.contains("not enabled"), "{proxy:?}");
        }
        let down = client
            .down(&DownRequest {
                force: Some(true),
                reconcile: None,
            })
            .expect("down");
        assert_eq!(down.state, "idle", "mode {mode}");
    }
}

#[test]
fn served_daemon_formats_and_atomically_updates_profile_documents() {
    let fixture = start_daemon("prf");
    let client = DaemonClient::new(fixture.socket.clone());
    let compact = r#"{"config_version":1,"outbounds":[{"type":"vless","tag":"mock","server":"127.0.0.1","server_port":9,"uuid":"00112233-4455-6677-8899-aabbccddeeff","encryption":"none"}],"route":{"final":"mock"}}"#;
    let formatted = client
        .format_profile_source(&ordonnanz_control::daemon::FormatProfileRequest {
            source: compact.to_string(),
        })
        .expect("format profile");
    assert!(formatted.changed);
    assert!(formatted.formatted.contains("\n"));
    assert!(formatted.formatted.contains("\"config_version\": 1"));
    let already = client
        .format_profile_source(&ordonnanz_control::daemon::FormatProfileRequest {
            source: formatted.formatted.clone(),
        })
        .expect("format again");
    assert!(!already.changed);
    let bad_format = client
        .format_profile_source(&ordonnanz_control::daemon::FormatProfileRequest {
            source: "{ broken".to_string(),
        })
        .expect_err("invalid source");
    assert!(matches!(
        bad_format,
        DaemonClientError::Api(ref error) if error.code == "EINVAL"
    ));

    let profile_path = fixture.directory.join("profiles").join("work.ordn");
    let before = std::fs::read_to_string(&profile_path).expect("before");
    let invalid_update = client
        .update_profile(
            "work",
            &ordonnanz_control::daemon::UpdateProfileRequest {
                source: "{ broken".to_string(),
            },
        )
        .expect("invalid update returns diagnostics");
    assert!(!invalid_update.valid);
    assert!(!invalid_update.diagnostics.is_empty());
    assert_eq!(
        std::fs::read_to_string(&profile_path).expect("after invalid"),
        before,
        "invalid edits never overwrite the previous profile"
    );

    let updated_source = formatted
        .formatted
        .replace("\"server_port\": 9", "\"server_port\": 10");
    let updated = client
        .update_profile(
            "work",
            &ordonnanz_control::daemon::UpdateProfileRequest {
                source: updated_source,
            },
        )
        .expect("valid update");
    assert!(updated.valid);
    assert_eq!(updated.name.as_deref(), Some("work"));
    assert_eq!(updated.tag.as_deref(), Some("mock"));
    let after = std::fs::read_to_string(&profile_path).expect("after");
    assert!(after.contains("\"server_port\": 10"));
    assert_api_error(
        client.update_profile(
            "missing",
            &ordonnanz_control::daemon::UpdateProfileRequest {
                source: formatted.formatted,
            },
        ),
        "ENOENT",
        1,
    );
}

#[test]
fn served_daemon_serves_macos_network_extension_ipc_session_lifecycle() {
    use ordonnanz_control::daemon::{ProfileTestPath, TestRequest};
    use ordonnanz_platform::ne_ipc::{HEADER_LEN, MessageKind, decode_frame, encode_frame};
    use std::io::{Read as _, Write as _};

    let directory = std::env::temp_dir().join(format!("ordonnanzd-ne-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    let state = directory.join("state");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
        listener.local_addr().expect("closed port address").port()
    };
    let mut profile: serde_json::Value = serde_json::from_str(&profile_text(true)).unwrap();
    profile["outbounds"][0]["server_port"] = closed_port.into();
    std::fs::write(profiles.join("work.ordn"), profile.to_string()).expect("profile");
    let mut second = profile["outbounds"][0].clone();
    second["tag"] = "secondary".into();
    profile["outbounds"].as_array_mut().unwrap().push(second);
    profile["route"]["rules"].as_array_mut().unwrap().push(
        serde_json::json!({"outbound": "secondary", "domain_suffix": [".secondary.invalid"]}),
    );
    std::fs::write(profiles.join("routed.ordn"), profile.to_string()).expect("routed profile");
    let socket = directory.join("control.sock");
    let ne_socket = directory.join("ne.sock");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ordonnanzd"))
        .args([
            "serve",
            "--socket",
            &socket.to_string_lossy(),
            "--profiles-dir",
            &profiles.to_string_lossy(),
            "--state-dir",
            &state.to_string_lossy(),
            "--no-os-proxy",
            "--ne-socket",
            &ne_socket.to_string_lossy(),
            "--watch-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("daemon starts");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if socket.exists()
            && ne_socket.exists()
            && std::os::unix::net::UnixStream::connect(&socket).is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ne_socket.exists(), "NE IPC socket is created");
    let ne_mode = std::fs::metadata(&ne_socket)
        .expect("ne metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(ne_mode, 0o600, "NE IPC socket is owner-only");
    let client = DaemonClient::new(socket.clone());
    let capabilities = client.settings_capabilities().expect("capabilities");
    let tun = capabilities
        .capabilities
        .iter()
        .find(|capability| capability.key == "connection.tun")
        .expect("tun capability");
    assert!(
        !tun.supported,
        "daemon without --helper-socket must not claim TUN readiness on Linux/macOS: {}",
        tun.detail
    );
    let native_vpn = capabilities
        .capabilities
        .iter()
        .find(|capability| capability.key == "connection.native_vpn")
        .expect("native vpn capability");
    assert_eq!(native_vpn.supported, cfg!(target_os = "macos"));
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "native".to_string();
    client
        .update_settings(&settings)
        .expect("native mode requires the NE IPC socket and is accepted here");
    assert_api_error(
        client.up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        }),
        "ENOTSUP",
        4,
    );

    let read_frame = |stream: &mut std::os::unix::net::UnixStream| {
        let mut header = [0_u8; HEADER_LEN];
        stream.read_exact(&mut header).expect("header");
        let length = usize::from(u16::from_be_bytes([header[6], header[7]]));
        let mut bytes = header.to_vec();
        bytes.resize(HEADER_LEN + length, 0);
        stream
            .read_exact(&mut bytes[HEADER_LEN..])
            .expect("payload");
        decode_frame(&bytes).expect("frame").0
    };

    // Unknown profile returns an error frame and leaves the daemon idle.
    let mut bad = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect ne");
    bad.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    bad.write_all(&encode_frame(MessageKind::Start, 1, b"missing").expect("frame"))
        .expect("start");
    let error = read_frame(&mut bad);
    assert_eq!(error.kind, MessageKind::Error);
    assert!(!String::from_utf8_lossy(&error.payload).contains("00112233"));
    assert_eq!(bad.read(&mut [0_u8; 1]).expect("session EOF"), 0);
    drop(bad);
    assert_eq!(client.status().expect("status").state, "idle");

    let mut routed = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect ne");
    routed
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    routed
        .write_all(&encode_frame(MessageKind::Start, 1, b"routed").expect("frame"))
        .expect("start routed profile");
    let unsupported = read_frame(&mut routed);
    assert_eq!(unsupported.kind, MessageKind::Error);
    assert_eq!(
        unsupported.payload,
        b"this connection mode cannot activate the profile's outbound routing"
    );
    drop(routed);
    assert_eq!(client.status().expect("status").state, "idle");

    // A terminal error frame must release the one-session slot before it is sent, so a
    // caller can reconnect immediately without observing a stale busy rejection.
    for _ in 0..16 {
        let mut rejected = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect");
        rejected
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        rejected
            .write_all(&encode_frame(MessageKind::Start, 1, b"missing").expect("frame"))
            .expect("start missing");
        let error = read_frame(&mut rejected);
        assert_eq!(error.kind, MessageKind::Error);
        drop(rejected);

        let mut immediate = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect");
        immediate
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        immediate
            .write_all(&encode_frame(MessageKind::Status, 1, &[]).expect("status frame"))
            .expect("status frame");
        let error = read_frame(&mut immediate);
        assert_eq!(error.kind, MessageKind::Error);
        assert_eq!(
            error.payload, b"expected Start frame before packets",
            "immediate reconnect after a terminal error must acquire the released slot"
        );
        drop(immediate);
    }

    // A valid profile sends Ack, activates the daemon session and stops cleanly on Stop.
    let mut good = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect ne");
    good.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    good.write_all(&encode_frame(MessageKind::Start, 1, b"work").expect("frame"))
        .expect("start");
    let ack = read_frame(&mut good);
    assert_eq!(
        ack.kind,
        MessageKind::Ack,
        "{}",
        String::from_utf8_lossy(&ack.payload)
    );
    assert_eq!(
        std::str::from_utf8(&ack.payload).expect("ack server IP"),
        "127.0.0.1",
        "Ack carries the resolved outbound server IP for the excluded route"
    );
    assert_eq!(client.status().expect("status").state, "active");

    // Both URL entry points use the prepared exit, whose local port is intentionally closed.
    for (profile, network_path, expected) in [
        (
            Some("work".into()),
            Some(ProfileTestPath::Vpn),
            "Profile dial failed. Check the server and profile settings.",
        ),
        (
            None,
            None,
            "Profile dial failed. Check the server and profile settings.",
        ),
        (
            Some("work".into()),
            Some(ProfileTestPath::Direct),
            "Direct testing is unavailable in this connection mode.",
        ),
    ] {
        let job = client
            .create_test(&TestRequest {
                profile,
                network_path,
                kind: "url".into(),
                url: Some("http://check.native-test.invalid/".into()),
                timeout_secs: Some(2),
                ..TestRequest::default()
            })
            .expect("queue Native VPN test");
        let outcome = wait_test_terminal(&client, job.id);
        assert_eq!(outcome.error.as_deref(), Some(expected), "{outcome:?}");
        assert_eq!(client.status().unwrap().state, "active");
    }

    let dns_query = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    let mut udp_packet = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    udp_packet.extend_from_slice(&[10, 0, 0, 2]);
    udp_packet.extend_from_slice(&[10, 0, 0, 1]);
    udp_packet.extend_from_slice(&53000_u16.to_be_bytes());
    udp_packet.extend_from_slice(&53_u16.to_be_bytes());
    udp_packet.extend_from_slice(&((8 + dns_query.len()) as u16).to_be_bytes());
    udp_packet.extend_from_slice(&0_u16.to_be_bytes());
    udp_packet.extend_from_slice(&dns_query);
    let total = udp_packet.len() as u16;
    udp_packet[2..4].copy_from_slice(&total.to_be_bytes());
    good.write_all(&encode_frame(MessageKind::Packet, 2, &udp_packet).expect("dns frame"))
        .expect("dns query");
    let reply = read_frame(&mut good);
    assert_eq!(reply.kind, MessageKind::Packet);
    assert_eq!(reply.payload[0] >> 4, 4);
    assert_eq!(reply.payload[9], 17);
    assert_eq!(&reply.payload[12..16], &[10, 0, 0, 1]);
    assert_eq!(&reply.payload[16..20], &[10, 0, 0, 2]);
    let ihl = usize::from(reply.payload[0] & 0x0f) * 4;
    assert_eq!(
        u16::from_be_bytes([reply.payload[ihl], reply.payload[ihl + 1]]),
        53
    );
    assert_eq!(
        u16::from_be_bytes([reply.payload[ihl + 2], reply.payload[ihl + 3]]),
        53000
    );
    let dns_reply = &reply.payload[ihl + 8..];
    assert_eq!(&dns_reply[0..2], &[0x12, 0x34]);
    assert_eq!(dns_reply[2] & 0x80, 0x80);
    assert_eq!(dns_reply[3] & 0x0f, 1, "malformed DNS query gets FORMERR");

    let mut valid_query = vec![0x56, 0x78, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        valid_query.push(label.len() as u8);
        valid_query.extend_from_slice(label.as_bytes());
    }
    valid_query.push(0);
    valid_query.extend_from_slice(&1_u16.to_be_bytes());
    valid_query.extend_from_slice(&1_u16.to_be_bytes());
    let mut valid_packet = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    valid_packet.extend_from_slice(&[10, 0, 0, 2]);
    valid_packet.extend_from_slice(&[10, 0, 0, 1]);
    valid_packet.extend_from_slice(&53001_u16.to_be_bytes());
    valid_packet.extend_from_slice(&53_u16.to_be_bytes());
    valid_packet.extend_from_slice(&((8 + valid_query.len()) as u16).to_be_bytes());
    valid_packet.extend_from_slice(&0_u16.to_be_bytes());
    valid_packet.extend_from_slice(&valid_query);
    let total = valid_packet.len() as u16;
    valid_packet[2..4].copy_from_slice(&total.to_be_bytes());
    good.write_all(&encode_frame(MessageKind::Packet, 3, &valid_packet).expect("valid dns frame"))
        .expect("valid dns query");
    let valid_reply = read_frame(&mut good);
    assert_eq!(valid_reply.kind, MessageKind::Packet);
    let valid_ihl = usize::from(valid_reply.payload[0] & 0x0f) * 4;
    let valid_dns = &valid_reply.payload[valid_ihl + 8..];
    assert_eq!(&valid_dns[0..2], &[0x56, 0x78]);
    assert_eq!(valid_dns[2] & 0x80, 0x80);
    assert_eq!(
        valid_dns[3] & 0x0f,
        2,
        "unreachable upstream becomes SERVFAIL"
    );

    assert!(
        client.spans().expect("initial spans").is_empty(),
        "DNS interception does not create flow spans"
    );
    let trace_payload = b"PAYLOADCANARY";
    let mut trace_packet = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    trace_packet.extend_from_slice(&[10, 0, 0, 2]);
    trace_packet.extend_from_slice(&[203, 0, 113, 10]);
    trace_packet.extend_from_slice(&53002_u16.to_be_bytes());
    trace_packet.extend_from_slice(&443_u16.to_be_bytes());
    trace_packet.extend_from_slice(&((8 + trace_payload.len()) as u16).to_be_bytes());
    trace_packet.extend_from_slice(&0_u16.to_be_bytes());
    trace_packet.extend_from_slice(trace_payload);
    let total = trace_packet.len() as u16;
    trace_packet[2..4].copy_from_slice(&total.to_be_bytes());
    good.write_all(&encode_frame(MessageKind::Packet, 4, &trace_packet).expect("trace frame"))
        .expect("trace packet");
    let span_deadline = Instant::now() + Duration::from_secs(5);
    let spans = loop {
        let spans = client.spans().expect("spans");
        if spans.iter().any(|span| span.close_reason.is_some()) {
            break spans;
        }
        assert!(
            Instant::now() < span_deadline,
            "flow span was not closed through the daemon flow loop"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(spans.len(), 1);
    let span = &spans[0];
    assert_eq!(
        span.metadata.resolved_target.as_deref(),
        Some("203.0.113.10:443")
    );
    assert_eq!(span.close_reason.as_deref(), Some("error"));
    assert_eq!(span.bytes_up, 0);
    assert_eq!(span.bytes_down, 0);
    assert!(span.events.iter().any(|event| matches!(
        &event.event,
        ordonnanz_observe::SpanEvent::Dial { target } if target == "203.0.113.10:443"
    )));
    assert!(span.events.iter().any(|event| matches!(
        &event.event,
        ordonnanz_observe::SpanEvent::Close { reason } if reason == "error"
    )));
    assert!(
        !serde_json::to_string(&spans)
            .expect("spans json")
            .contains("PAYLOADCANARY"),
        "packet payloads never enter flow spans"
    );
    let connections = client.connections().expect("connections");
    assert_eq!(connections.total, 0);
    assert_eq!(connections.recent.len(), 1);
    let recent_flow = &connections.recent[0];
    assert_eq!(recent_flow.transport, "udp");
    assert_eq!(recent_flow.source, "10.0.0.2:53002");
    assert_eq!(recent_flow.destination, "203.0.113.10:443");
    assert_eq!(
        recent_flow.ingress,
        Some(ordonnanz_observe::FlowIngress::Tun)
    );
    assert_eq!(recent_flow.state, ordonnanz_observe::FlowState::Closed);
    // The proxy route is selected before the synthetic upstream refuses the dial.
    assert_eq!(recent_flow.decision, ordonnanz_observe::FlowDecision::Proxy);
    assert_eq!(recent_flow.outbound, "vless");
    assert_eq!(
        recent_flow.attribution,
        ordonnanz_observe::FlowAttribution::Unknown
    );
    assert_eq!(recent_flow.bytes_up, 0);
    assert_eq!(connections.summary.session.proxy, 1);
    assert_eq!(connections.summary.session.unknown, 0);
    assert_eq!(connections.summary.session.pending, 0);
    let routing = client.routing_logs(None).expect("routing logs");
    assert!(
        routing.iter().any(|entry| {
            entry.category == "dns" && entry.message.contains("dns: A example.com failed")
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "inbound"
                && entry.message.contains(
                    "inbound/tun[tun-in]: inbound connection from 10.0.0.2:53002 to 203.0.113.10:443",
                )
        }),
        "{routing:?}"
    );
    assert!(
        routing.iter().any(|entry| {
            entry.category == "outbound"
                && entry.level == "error"
                && entry.message.contains(
                    "outbound/vless[active]: outbound connection to 203.0.113.10:443 failed",
                )
        }),
        "{routing:?}"
    );
    assert!(
        routing
            .iter()
            .any(|entry| entry.category == "connection" && entry.level == "warn"),
        "{routing:?}"
    );
    assert!(
        !serde_json::to_string(&routing)
            .expect("routing logs json")
            .contains("PAYLOADCANARY"),
        "packet payloads never enter routing logs"
    );
    let mut span_stream = client.stream_spans(10, Some(1)).expect("spans stream");
    let snapshot: Vec<ordonnanz_observe::FlowSpan> = span_stream
        .next_json()
        .expect("read spans snapshot")
        .expect("one spans snapshot line");
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].flow_id, span.flow_id);

    good.write_all(&encode_frame(MessageKind::Stop, 5, &[]).expect("stop"))
        .expect("stop");
    assert_eq!(good.read(&mut [0_u8; 1]).expect("session EOF"), 0);
    drop(good);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = client.status().expect("status");
        if status.state == "idle" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "NE session did not tear down: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        client
            .logs(false, None)
            .expect("logs")
            .iter()
            .any(|entry| entry.message.contains("profile `work` activated"))
    );
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(state.join("daemon-state.json")).expect("daemon state"),
    )
    .expect("state JSON");
    let records = persisted["event_log"]["records"]
        .as_array()
        .expect("event log records");
    assert!(
        records
            .iter()
            .any(|record| record["ev"] == "daemon" && record["kind"] == "down"),
        "daemon events mirror into the monitoring EventLog: {records:?}"
    );

    // A control-API disconnect closes the provider socket and ends the NE session.
    let mut second = std::os::unix::net::UnixStream::connect(&ne_socket).expect("connect ne 2");
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    second
        .write_all(&encode_frame(MessageKind::Start, 1, b"work").expect("frame"))
        .expect("start 2");
    let ack2 = read_frame(&mut second);
    assert_eq!(ack2.kind, MessageKind::Ack);
    assert_eq!(client.status().expect("status").state, "active");
    client
        .down(&DownRequest {
            force: Some(true),
            reconcile: None,
        })
        .expect("down closes NE session");
    let mut eof = [0_u8; 1];
    let read = second.read(&mut eof).expect("read after down");
    assert_eq!(read, 0, "down closes the provider IPC socket");
    assert_eq!(client.status().expect("status").state, "idle");

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn served_daemon_sigterm_tears_down_active_session_and_removes_socket() {
    let mut fixture = start_daemon("sigterm");
    let client = DaemonClient::new(fixture.socket.clone());
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe port");
    let port = probe.local_addr().expect("probe addr").port();
    drop(probe);
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "local-proxy".to_string();
    settings.connection.proxy_port = port;
    client.update_settings(&settings).expect("set local-proxy");
    client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("up work");
    assert_eq!(client.status().expect("status").state, "active");
    let pid = fixture.child.id();
    let result = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .expect("send SIGTERM");
    assert!(result.success());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(_)) = fixture.child.try_wait() {
            break;
        }
        assert!(Instant::now() < deadline, "daemon did not exit on SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !fixture.socket.exists(),
        "control socket is removed on graceful shutdown"
    );
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(fixture.directory.join("state/daemon-state.json"))
            .expect("persisted state"),
    )
    .expect("state json");
    assert_eq!(
        persisted["status"]["state"], "idle",
        "graceful shutdown tears down the active session: {persisted}"
    );
}

#[test]
fn served_daemon_tests_outbound_server_reachability() {
    let fixture = start_daemon("outbound-test");
    let client = DaemonClient::new(fixture.socket.clone());

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind reachable server");
    let port = listener.local_addr().expect("listener address").port();
    let reachable = client
        .test_outbound(&ordonnanz_control::daemon::OutboundTestRequest {
            server: "127.0.0.1".to_string(),
            port,
            timeout_secs: Some(2),
        })
        .expect("reachable test");
    drop(listener);
    assert_eq!(reachable.status, "reachable");
    assert_eq!(reachable.server, "127.0.0.1");
    assert_eq!(reachable.port, port);
    assert!(reachable.latency_ms.is_some());
    assert!(reachable.detail.contains("TCP connection"));

    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve closed port");
    let closed_port = closed.local_addr().expect("closed address").port();
    drop(closed);
    let failed = client
        .test_outbound(&ordonnanz_control::daemon::OutboundTestRequest {
            server: "127.0.0.1".to_string(),
            port: closed_port,
            timeout_secs: Some(2),
        })
        .expect("failed test is a result, not an API error");
    assert_eq!(failed.status, "failed");
    assert!(failed.latency_ms.is_none());
    assert!(failed.detail.contains("failed"));

    assert_api_error(
        client.test_outbound(&ordonnanz_control::daemon::OutboundTestRequest {
            server: "http://127.0.0.1".to_string(),
            port: 443,
            timeout_secs: None,
        }),
        "EINVAL",
        64,
    );
    assert_api_error(
        client.test_outbound(&ordonnanz_control::daemon::OutboundTestRequest {
            server: "127.0.0.1".to_string(),
            port: 0,
            timeout_secs: None,
        }),
        "EINVAL",
        64,
    );
    assert_api_error(
        client.test_outbound(&ordonnanz_control::daemon::OutboundTestRequest {
            server: "127.0.0.1".to_string(),
            port: 443,
            timeout_secs: Some(0),
        }),
        "EINVAL",
        64,
    );
}

#[test]
fn connected_profile_tests_only_use_the_explicit_network_path() {
    use ordonnanz_control::daemon::{ImportRequest, ProfileTestPath, TestRequest};
    use std::io::{BufRead, BufReader, Write};

    let fixture = start_daemon("tpath");
    let client = DaemonClient::new(fixture.socket.clone());
    let proxy_port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("local proxy port")
        .local_addr()
        .expect("address")
        .port();
    let mut settings = client.settings().expect("settings").settings;
    settings.connection.mode = "local-proxy".into();
    settings.connection.proxy_port = proxy_port;
    client.update_settings(&settings).expect("proxy mode");

    let active = std::net::TcpListener::bind("127.0.0.1:0").expect("active VPN endpoint");
    let direct = std::net::TcpListener::bind("127.0.0.1:0").expect("direct test endpoint");
    let unavailable = std::net::TcpListener::bind("127.0.0.1:0").expect("unused test endpoint");
    let unavailable_address = unavailable.local_addr().unwrap().to_string();
    drop(unavailable);
    for (name, server) in [
        ("active", active.local_addr().unwrap().to_string()),
        ("direct-test", direct.local_addr().unwrap().to_string()),
        ("vpn-test", "nested.invalid:4242".to_string()),
        ("unavailable", unavailable_address),
    ] {
        let result = client
            .import_profile(&ImportRequest {
                source: format!("http://{server}"),
                name: Some(name.into()),
                group: None,
            })
            .expect("import");
        assert!(result.valid);
    }

    let read_connect = |socket: std::net::TcpStream, expected: &str| {
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).expect("CONNECT request");
        assert_eq!(line, expected);
        loop {
            line.clear();
            assert!(socket.read_line(&mut line).expect("CONNECT headers") > 0);
            if line == "\r\n" {
                break;
            }
        }
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .expect("CONNECT reply");
        socket
    };
    let reply_to_probe = |mut socket: BufReader<std::net::TcpStream>| {
        let mut line = String::new();
        socket.read_line(&mut line).expect("probe");
        assert_eq!(line, "GET /status HTTP/1.1\r\n");
        socket
            .get_mut()
            .write_all(b"HTTP/1.1 204 Test\r\nContent-Length: 0\r\n\r\n")
            .expect("probe reply");
    };
    let accept = |listener: std::net::TcpListener| {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Ok((socket, _)) => {
                    socket
                        .set_nonblocking(false)
                        .expect("blocking fixture stream");
                    break socket;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "test endpoint was not contacted");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("test endpoint accept failed: {error}"),
            }
        }
    };
    let direct_worker = std::thread::spawn(move || {
        reply_to_probe(read_connect(
            accept(direct),
            "CONNECT check.invalid:80 HTTP/1.1\r\n",
        ));
    });
    let vpn_worker = std::thread::spawn(move || {
        let outer = read_connect(
            accept(active.try_clone().unwrap()),
            "CONNECT nested.invalid:4242 HTTP/1.1\r\n",
        );
        assert!(outer.buffer().is_empty());
        reply_to_probe(read_connect(
            outer.into_inner(),
            "CONNECT check.invalid:80 HTTP/1.1\r\n",
        ));
        reply_to_probe(read_connect(
            accept(active),
            "CONNECT check.invalid:80 HTTP/1.1\r\n",
        ));
    });
    let request = |profile: &str, path| TestRequest {
        profile: Some(profile.into()),
        network_path: Some(path),
        url: Some("http://check.invalid/status".into()),
        timeout_secs: Some(3),
        ..TestRequest::default()
    };
    assert!(
        client
            .create_test(&request("vpn-test", ProfileTestPath::Vpn))
            .is_err()
    );
    let connected = client
        .up(&UpRequest {
            profile: Some("active".into()),
            wait: Some(true),
            ..UpRequest::default()
        })
        .expect("active");
    assert_eq!(connected.state, "active");
    for (profile, path) in [
        ("direct-test", ProfileTestPath::Direct),
        ("vpn-test", ProfileTestPath::Vpn),
        ("active", ProfileTestPath::Vpn),
    ] {
        let queued = client
            .create_test(&request(profile, path))
            .expect("queue explicit test");
        let result = wait_test_terminal(&client, queued.id);
        assert_eq!(result.status, "pass", "{result:?}");
        assert_eq!(result.result.unwrap().status_code, Some(204));
        assert_eq!(client.status().unwrap().profile.as_deref(), Some("active"));
    }
    let queued = client
        .create_test(&request("unavailable", ProfileTestPath::Direct))
        .expect("queue unreachable direct test");
    let result = wait_test_terminal(&client, queued.id);
    assert_eq!(result.status, "fail");
    assert_eq!(
        result.error.as_deref(),
        Some("Could not reach the profile server over direct internet.")
    );
    assert_eq!(client.status().unwrap().profile.as_deref(), Some("active"));
    direct_worker.join().unwrap();
    vpn_worker.join().unwrap();
}
