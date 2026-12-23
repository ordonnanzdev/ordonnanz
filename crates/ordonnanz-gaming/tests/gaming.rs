//! Integration tests for the gaming mode crate fixtures and injected pause backends.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ordonnanz_gaming::*;
use serde::Deserialize;

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/../../tests/fixtures/gaming/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("read {name}: {error}"))
}

#[test]
fn parses_jsonc_profile_fixture_and_preserves_strings() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile parses");
    assert!(profile.enabled);
    assert_eq!(profile.games.len(), 1);
    let game = &profile.games[0];
    assert_eq!(game.id, "cs2");
    assert_eq!(game.match_rule.steam_appid, Some(730));
    assert_eq!(
        game.endpoint_sources
            .dns
            .as_ref()
            .expect("dns")
            .usage
            .as_deref(),
        Some("label_only")
    );
    assert_eq!(game.qos.dscp.value(), 46);
    assert_eq!(game.schedule[0].to, "24:00");
    assert_eq!(profile.selection.hysteresis.windows, 3);

    let with_unicode = r#"{
        // comment with non-ASCII: café
        "enabled": false,
        "mode": "auto",
        "games": [{
            "id": "g", "name": "Counter-Strike™ // not a comment",
            "match": { "process": ["cs2//x"] },
            "endpoint_sources": { "client_observed": { "enabled": true } },
            "paths": { "candidates": ["direct"], "allow_split": true, "pin_during_session": true, "hop_penalty_ms": 0 },
            "measure": { "window_s": 120, "blocks": 1, "probe": { "protocol": "icmp", "ttl_max": 1, "rate_pps": 1 }, "loaded": { "enabled": false, "saturate_pct": 0, "duration_s": 0 }, "jitter": "rfc3550", "min_samples": 1 },
            "qos": { "dscp": "none", "mark_scope": "wan", "queue": "none" },
            "mtu": { "mode": "off", "probe_sizes": [1280], "cache": "1h" },
            "pause": { "targets": ["os_update"], "max_minutes": 15, "auto_restore": true, "security_exempt": true },
        }],
        "selection": { "weights": { "median": 1, "p95": 0, "loss": 0, "jitter": 0 }, "hysteresis": { "min_gain_ms": 0, "min_gain_pct": 0, "windows": 1, "cooldown_min": 0, "max_switches_per_hour": 0 }, "disqualify": { "loss_pct": 1, "mtu_blackhole": true, "nat_type_regression": true } },
        "claims": { "require_control_window": false, "control_drift_ratio": 0.5 },
    }"#;
    let profile = parse_profile(with_unicode).expect("unicode profile");
    assert_eq!(profile.games[0].name, "Counter-Strike™ // not a comment");
    assert_eq!(profile.games[0].match_rule.process[0], "cs2//x");
}

#[test]
fn rejects_invalid_profiles() {
    let base = fixture("profile.jsonc");
    let invalid_cases = [
        base.replace("\"security_exempt\": true", "\"security_exempt\": false"),
        base.replace("\"use\": \"label_only\"", "\"use\": \"match\""),
        base.replace(
            "\"candidates\": [\"direct\", \"exit:auto\", \"relay:auto\"]",
            "\"candidates\": []",
        ),
        base.replace("\"max_minutes\": 120", "\"max_minutes\": 5"),
        base.replace("\"to\": \"24:00\"", "\"to\": \"25:00\""),
        base.replace("\"median\": 0.45", "\"median\": -0.45"),
        base.replace(
            "\"control_drift_ratio\": 0.33",
            "\"control_drift_ratio\": 2.0",
        ),
        base.replace("\"ttl\": \"7d\"", "\"ttl\": \"week\""),
        base.replace("\"window_s\": 600", "\"window_s\": 10"),
        base.replace(
            "\"process\": [\"cs2\"]",
            "\"process\": [\"cs2\"], \"bogus\": 1",
        ),
        base.replace(
            "\"schema\": \"ordennanz.config/1\"",
            "\"schema\": \"ordennanz.config/9\"",
        ),
        base.replace("\"id\": \"cs2\"", "\"id\": \"\""),
    ];
    for case in invalid_cases {
        assert!(parse_profile(&case).is_err(), "expected rejection");
    }
    assert!(parse_profile("{").is_err());
    assert!(parse_profile("{\"x\": /* unterminated").is_err());
}

#[derive(Deserialize)]
struct TraceFixture {
    trace: ProbeTrace,
    expected: ExpectedMeasure,
}

#[derive(Deserialize)]
struct ExpectedMeasure {
    window: MeasurementWindow,
    idle: Stats,
    loaded: Stats,
    hop1_ms: Option<f64>,
    destination_ttl_ms: Option<f64>,
}

#[test]
fn measures_scripted_trace_like_fixture() {
    let fixture: TraceFixture =
        serde_json::from_str(&fixture("measurement.json")).expect("fixture");
    let measured = measure_trace(&fixture.trace).expect("measured");
    assert_eq!(measured.window, fixture.expected.window);
    assert_eq!(measured.idle, fixture.expected.idle);
    let loaded = measured.loaded.expect("loaded");
    assert_eq!(loaded, fixture.expected.loaded);
    assert_eq!(measured.hop1_ms, fixture.expected.hop1_ms);
    assert_eq!(
        measured.destination_ttl_ms,
        fixture.expected.destination_ttl_ms
    );

    let mut bad = fixture.trace.clone();
    bad.duration_s = 0;
    assert!(measure_trace(&bad).is_err());
    bad = fixture.trace.clone();
    bad.samples.clear();
    assert!(measure_trace(&bad).is_err());
    bad = fixture.trace.clone();
    bad.loaded_samples = Some(Vec::new());
    assert!(measure_trace(&bad).is_err());
}

#[derive(Deserialize)]
struct SelectionFixture {
    weights: Weights,
    disqualify: Disqualify,
    hop_penalty_ms: f64,
    candidates: Vec<Candidate>,
    expected_ranking: Vec<RankedCandidate>,
    expected_ineligible: Vec<String>,
    expected_hysteresis: Hysteresis,
}

#[test]
fn ranks_candidates_and_disqualifies_unfit_paths() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile");
    let fixture: SelectionFixture =
        serde_json::from_str(&fixture("selection.json")).expect("selection fixture");
    assert_eq!(profile.selection.hysteresis, fixture.expected_hysteresis);
    let selection = SelectionProfile {
        weights: fixture.weights.clone(),
        hysteresis: fixture.expected_hysteresis.clone(),
        disqualify: fixture.disqualify.clone(),
    };
    let ranking = rank_candidates(&fixture.candidates, &selection, fixture.hop_penalty_ms);
    assert_eq!(ranking.len(), fixture.expected_ranking.len());
    for (actual, expected) in ranking.iter().zip(&fixture.expected_ranking) {
        assert_eq!(actual.name, expected.name);
        assert!(
            (actual.score - expected.score).abs() < 1e-9,
            "{}",
            actual.name
        );
    }
    let ranked_names: Vec<&str> = ranking.iter().map(|item| item.name.as_str()).collect();
    for expected_out in &fixture.expected_ineligible {
        assert!(!ranked_names.contains(&expected_out.as_str()));
    }
}

#[test]
fn hysteresis_requires_sustained_gain_and_respects_cooldown_and_pin() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile");
    let hysteresis = &profile.selection.hysteresis;
    let stats = |median: f64| Stats {
        median_ms: median,
        p95_ms: median,
        loss_pct: 0.0,
        jitter_ms: 0.0,
        n: 300,
    };
    assert!(should_switch(
        &stats(45.0),
        &stats(35.0),
        hysteresis,
        3,
        3600,
        0
    ));
    assert!(!should_switch(
        &stats(45.0),
        &stats(43.0),
        hysteresis,
        3,
        3600,
        0
    ));
    assert!(!should_switch(
        &stats(45.0),
        &stats(35.0),
        hysteresis,
        2,
        3600,
        0
    ));
    assert!(!should_switch(
        &stats(45.0),
        &stats(35.0),
        hysteresis,
        3,
        100,
        0
    ));
    assert!(!should_switch(
        &stats(45.0),
        &stats(35.0),
        hysteresis,
        3,
        3600,
        2
    ));

    let mut tracker = SelectionTracker::new("direct");
    assert_eq!(
        tracker.observe(100, &stats(45.0), "relay:auto", &stats(35.0), hysteresis),
        None
    );
    assert_eq!(
        tracker.observe(101, &stats(45.0), "relay:auto", &stats(35.0), hysteresis),
        None
    );
    assert_eq!(
        tracker.observe(102, &stats(45.0), "relay:auto", &stats(35.0), hysteresis),
        Some("relay:auto".to_string())
    );

    // Cooldown blocks immediate switches even after three winning windows.
    for second in 150..153 {
        assert_eq!(
            tracker.observe(second, &stats(45.0), "exit:auto", &stats(35.0), hysteresis),
            None
        );
    }
    // Cooldown ends at 102 + 1800 = 1902; the sustained challenge switches then.
    assert_eq!(
        tracker.observe(1901, &stats(45.0), "exit:auto", &stats(35.0), hysteresis),
        None
    );
    assert_eq!(
        tracker.observe(1902, &stats(45.0), "exit:auto", &stats(35.0), hysteresis),
        Some("exit:auto".to_string())
    );
    // Third switch inside the hour is refused by the hourly cap (two switches retained).
    for second in 1950..1953 {
        assert_eq!(
            tracker.observe(second, &stats(45.0), "direct", &stats(35.0), hysteresis),
            None
        );
    }

    tracker.set_pinned(true);
    for second in 5000..5003 {
        assert_eq!(
            tracker.observe(second, &stats(45.0), "direct", &stats(35.0), hysteresis),
            None
        );
    }
}

#[derive(Deserialize)]
struct DiscoveryFixture {
    now: u64,
    default_ttl_s: u64,
    observations: Vec<Observation>,
    expected: Vec<DiscoveredEndpoint>,
    expected_route_eligible: Vec<String>,
}

#[test]
fn discovers_endpoints_with_source_policy_and_ttl() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile");
    let fixture: DiscoveryFixture =
        serde_json::from_str(&fixture("discovery.json")).expect("discovery fixture");
    let endpoints = discover_endpoints(
        &profile.games[0],
        &fixture.observations,
        fixture.now,
        fixture.default_ttl_s,
    );
    assert_eq!(endpoints, fixture.expected);
    let eligible: Vec<String> = game_route_endpoints(&endpoints)
        .iter()
        .map(|endpoint| endpoint.addr.to_string())
        .collect();
    assert_eq!(eligible, fixture.expected_route_eligible);
    assert!(!EndpointClass::DnsFront.is_game_route_eligible());
    assert!(!EndpointClass::SharedCdn.is_game_route_eligible());
}

#[test]
fn plans_qos_commands_and_rejects_bad_input() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile");
    let qos = &profile.games[0].qos;
    let plan = plan_qos("eth0", qos, &[27015, 27050]).expect("plan");
    assert_eq!(plan.dscp_value, 46);
    assert!(
        plan.nft_script
            .contains("udp dport { 27015, 27050 } ip dscp set ef")
    );
    assert_eq!(
        plan.qdisc_commands,
        vec![vec![
            "tc".to_string(),
            "qdisc".to_string(),
            "replace".to_string(),
            "dev".to_string(),
            "eth0".to_string(),
            "root".to_string(),
            "handle".to_string(),
            "1:".to_string(),
            "fq_codel".to_string(),
        ]]
    );
    assert!(plan.advice.contains("fq_codel"));

    assert!(plan_qos("bad iface", qos, &[27015]).is_err());
    assert!(plan_qos("eth0", qos, &[]).is_err());
    assert!(plan_qos("eth0", qos, &[0]).is_err());

    let mut cake = qos.clone();
    cake.queue = QueueKind::Cake;
    let cake_plan = plan_qos("eth0", &cake, &[27015]).expect("cake");
    assert!(cake_plan.qdisc_commands[0].contains(&"cake".to_string()));

    let mut none = qos.clone();
    none.dscp = Dscp::None;
    none.queue = QueueKind::None;
    let none_plan = plan_qos("eth0", &none, &[]).expect("none");
    assert_eq!(none_plan.dscp_value, 0);
    assert!(none_plan.nft_script.is_empty());
    assert!(none_plan.qdisc_commands.is_empty());
}

#[derive(Deserialize)]
struct NatFixture {
    assessments: Vec<NatCase>,
    probes: Vec<PortProbe>,
    expected_mappings: usize,
    expected_advice_contains: String,
}

#[derive(Deserialize)]
struct NatCase {
    mapping: NatMapping,
    filtering: NatFiltering,
    nat_type: NatType,
    regression: bool,
}

#[test]
fn classifies_nat_and_guides_console_ports() {
    let fixture: NatFixture = serde_json::from_str(&fixture("nat.json")).expect("nat fixture");
    let open = NatAssessment {
        mapping: NatMapping::EndpointIndependent,
        filtering: NatFiltering::EndpointIndependent,
        public_address: None,
    };
    for case in &fixture.assessments {
        let assessment = NatAssessment {
            mapping: case.mapping,
            filtering: case.filtering,
            public_address: None,
        };
        assert_eq!(assessment.nat_type(), case.nat_type);
        assert_eq!(assessment.is_regression_from(&open), case.regression);
    }
    let guidance = guide_ports(&fixture.probes);
    assert!(!guidance.all_reachable);
    assert_eq!(guidance.mappings.len(), fixture.expected_mappings);
    assert!(
        guidance
            .advice
            .iter()
            .any(|line| line.contains(&fixture.expected_advice_contains))
    );
    assert!(guidance.router_required);
    assert!(guide_ports(&[]).advice[0].contains("no port checks"));

    let reachable = guide_ports(&[PortProbe {
        port: 27015,
        protocol: "udp".to_string(),
        reachable: true,
        reason: None,
    }]);
    assert!(reachable.all_reachable);
    assert!(reachable.mappings.is_empty());
}

#[derive(Deserialize)]
struct ModeFixture {
    diagnostic_input: DiagnosticInput,
    expected: ModeExpectation,
}

#[derive(Deserialize)]
struct ModeExpectation {
    dominant: String,
    recommended_action: String,
    unmeasurable: Vec<String>,
}

#[test]
fn builds_simple_mode_plan_and_diagnostic_decomposition() {
    let profile = parse_profile(&fixture("profile.jsonc")).expect("profile");
    let plan = simple_mode_plan(&profile);
    assert!(plan.switch);
    assert_eq!(plan.mode, GameMode::Auto);
    assert!(plan.explanation.contains("evidence bundle"));
    assert!(
        plan.actions
            .iter()
            .any(|action| action == "offer_bounded_background_pause")
    );
    assert_eq!(plan.changed_count, 0);
    assert!(
        plan.expert_settings
            .iter()
            .any(|setting| setting.name == "selection.hysteresis.min_gain_ms" && !setting.changed)
    );

    let mut disabled = profile.clone();
    disabled.enabled = false;
    let off = simple_mode_plan(&disabled);
    assert!(!off.switch);
    assert!(off.actions.is_empty());
    assert!(off.explanation.contains("off"));

    let fixture: ModeFixture = serde_json::from_str(&fixture("modes.json")).expect("modes fixture");
    let diagnostic = diagnose(&fixture.diagnostic_input);
    assert_eq!(diagnostic.schema, "ordonnanz.diagnostic/1");
    assert_eq!(
        diagnostic.dominant.as_deref(),
        Some(fixture.expected.dominant.as_str())
    );
    assert_eq!(
        diagnostic.recommended_action,
        fixture.expected.recommended_action
    );
    for name in &fixture.expected.unmeasurable {
        let term = diagnostic
            .terms
            .iter()
            .find(|term| &term.name == name)
            .expect("term");
        assert!(!term.measurable);
        assert!(term.ms.is_none());
    }
    assert_eq!(diagnostic.verdict, "insufficient_data");
    assert!(diagnostic.evidence_bundle.is_none());
}

#[derive(Deserialize)]
struct EvidenceFixture {
    improved: EvidenceBundle,
    control_drift: EvidenceBundle,
    worse: EvidenceBundle,
    mixed: EvidenceBundle,
    insufficient: EvidenceBundle,
    missing_control: EvidenceBundle,
}

#[test]
fn evidence_gates_claims_and_rollback() {
    let fixture: EvidenceFixture =
        serde_json::from_str(&fixture("evidence.json")).expect("evidence fixture");
    assert_eq!(
        evaluate_bundle(&fixture.improved).verdict,
        Verdict::Improved
    );
    assert_eq!(
        evaluate_bundle(&fixture.control_drift).verdict,
        Verdict::NoMeasurableChange
    );
    assert_eq!(evaluate_bundle(&fixture.worse).verdict, Verdict::Worse);
    assert_eq!(
        evaluate_bundle(&fixture.mixed).verdict,
        Verdict::NoMeasurableChange
    );
    assert_eq!(
        evaluate_bundle(&fixture.insufficient).verdict,
        Verdict::InsufficientData
    );
    assert_eq!(
        evaluate_bundle(&fixture.missing_control).verdict,
        Verdict::InsufficientData
    );

    // Unsealed or missing bundle never yields a claim.
    assert!(matches!(
        publish_claim(None),
        Err(ClaimError::MissingBundle)
    ));
    assert!(matches!(
        publish_claim(Some(&fixture.improved)),
        Err(ClaimError::InvalidHash)
    ));

    let sealed = fixture.improved.clone().seal().expect("seal");
    assert!(sealed.verify_hash());
    let claim = publish_claim(Some(&sealed)).expect("claim");
    assert_eq!(claim.game_id, "cs2");
    assert!(claim.median_delta_ms > 0.0);
    assert_eq!(
        claim.evidence_hash,
        sealed.evidence_hash.clone().expect("hash")
    );

    let mut tampered = sealed.clone();
    tampered.intervention.stats.median_ms = 1.0;
    assert!(!tampered.verify_hash());
    assert!(matches!(
        publish_claim(Some(&tampered)),
        Err(ClaimError::InvalidHash)
    ));

    // A sealed non-improved bundle still cannot be claimed.
    let sealed_worse = fixture.worse.clone().seal().expect("seal worse");
    assert!(matches!(
        publish_claim(Some(&sealed_worse)),
        Err(ClaimError::NotImproved(Verdict::Worse))
    ));

    #[derive(Default)]
    struct Targets {
        routing: Vec<String>,
        background: Vec<RestoreToken>,
    }
    impl RollbackTargets for Targets {
        fn restore_routing(&mut self, snapshot_id: &str) -> Result<(), String> {
            self.routing.push(snapshot_id.to_string());
            Ok(())
        }
        fn restore_background(&mut self, token: &RestoreToken) -> Result<(), String> {
            self.background.push(token.clone());
            Ok(())
        }
    }
    let mut targets = Targets::default();
    let report = rollback(&sealed, &mut targets).expect("rollback");
    assert_eq!(report.routing_snapshot_id, "snap-1");
    assert!(report.background_restored);
    assert_eq!(targets.routing, vec!["snap-1".to_string()]);
    assert_eq!(targets.background.len(), 1);
}

struct ScriptedRunner {
    state: Arc<Mutex<RunnerState>>,
    fail_on: Option<&'static str>,
}

#[derive(Default)]
struct RunnerState {
    commands: Vec<(String, Vec<String>, Option<String>)>,
    windows_update: String,
    windows_do: String,
    windows_bits: String,
    macos_schedule_on: bool,
    linux_timers: Vec<String>,
    linux_auto_upgrades: String,
}

impl PauseRunner for ScriptedRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String, String> {
        let Ok(mut state) = self.state.lock() else {
            return Err("scripted runner lock poisoned".to_string());
        };
        state.commands.push((
            program.to_string(),
            args.to_vec(),
            stdin.map(ToString::to_string),
        ));
        let joined = format!("{program} {}", args.join(" "));
        if let Some(pattern) = self.fail_on {
            if joined.contains(pattern) {
                return Err(format!("scripted failure on {pattern}"));
            }
        }
        match program {
            "powershell" => {
                let script = args.last().cloned().unwrap_or_default();
                if script.contains("PauseUpdatesExpiryTime") && script.contains("New-ItemProperty")
                {
                    state.windows_update = script
                        .split("Value ")
                        .nth(1)
                        .and_then(|rest| rest.split(" -PropertyType").next())
                        .unwrap_or("")
                        .trim()
                        .trim_matches('\'')
                        .to_string();
                    Ok(String::new())
                } else if script.contains("Remove-ItemProperty")
                    && script.contains("PauseUpdatesExpiryTime")
                {
                    state.windows_update.clear();
                    Ok(String::new())
                } else if script.contains("PauseUpdatesExpiryTime") {
                    Ok(state.windows_update.clone())
                } else if script.contains("Remove-ItemProperty")
                    && script.contains("DODownloadMode")
                {
                    state.windows_do.clear();
                    Ok(String::new())
                } else if script.contains("New-ItemProperty") && script.contains("DODownloadMode") {
                    let value = script
                        .split("DODownloadMode -Value ")
                        .nth(1)
                        .and_then(|rest| rest.split_whitespace().next())
                        .unwrap_or("1");
                    state.windows_do = value.to_string();
                    Ok(String::new())
                } else if script.contains("DODownloadMode") {
                    Ok(state.windows_do.clone())
                } else if script.contains("Set-BitsTransfer") {
                    Ok(String::new())
                } else if script.contains("Get-BitsTransfer") {
                    Ok(state.windows_bits.clone())
                } else {
                    Err(format!("unexpected powershell script: {script}"))
                }
            }
            "softwareupdate" => {
                if args.iter().any(|arg| arg == "off") {
                    state.macos_schedule_on = false;
                    Ok(String::new())
                } else if args.iter().any(|arg| arg == "on") {
                    state.macos_schedule_on = true;
                    Ok(String::new())
                } else if state.macos_schedule_on {
                    Ok("Automatic check is on".to_string())
                } else {
                    Ok("Automatic check is off".to_string())
                }
            }
            "systemctl" => match args.first().map(String::as_str) {
                Some("is-active") => Ok(state.linux_timers.join("\n")),
                Some("stop") => {
                    if args
                        .iter()
                        .skip(1)
                        .any(|unit| unit.starts_with("apt-daily"))
                    {
                        for slot in &mut state.linux_timers {
                            *slot = "inactive".to_string();
                        }
                    }
                    Ok(String::new())
                }
                Some("start") => {
                    if args
                        .iter()
                        .skip(1)
                        .any(|unit| unit.starts_with("apt-daily"))
                    {
                        for slot in &mut state.linux_timers {
                            *slot = "active".to_string();
                        }
                    }
                    Ok(String::new())
                }
                _ => Ok(String::new()),
            },
            "cat" => Ok(state.linux_auto_upgrades.clone()),
            "tee" => {
                state.linux_auto_upgrades = stdin.unwrap_or("").to_string();
                Ok(String::new())
            }
            other => Err(format!("unexpected program {other}")),
        }
    }
}

fn new_linux_runner() -> (ScriptedRunner, Arc<Mutex<RunnerState>>) {
    let state = Arc::new(Mutex::new(RunnerState {
        linux_timers: vec!["active".to_string(), "active".to_string()],
        linux_auto_upgrades: "APT::Periodic::Update-Package-Lists \"1\";\n".to_string(),
        ..RunnerState::default()
    }));
    (
        ScriptedRunner {
            state: Arc::clone(&state),
            fail_on: None,
        },
        state,
    )
}

#[test]
fn macos_pause_snapshots_restores_and_expires_automatically() {
    let state = Arc::new(Mutex::new(RunnerState {
        macos_schedule_on: true,
        ..RunnerState::default()
    }));
    let runner = ScriptedRunner {
        state: Arc::clone(&state),
        fail_on: None,
    };
    let control = MacosBackground::with_runner(runner);
    let store = MemoryTokenStore::new();
    let token = begin_pause(&control, &store, &[PauseTarget::OsUpdate], 1_000, 60).expect("pause");
    assert_eq!(token.platform, "macos");
    assert_eq!(token.expires_at, 4_600);
    assert_eq!(
        token
            .snapshot
            .get("macos.update_schedule")
            .map(String::as_str),
        Some("on")
    );
    assert!(!state.lock().expect("lock").macos_schedule_on);
    assert_eq!(
        restore_if_due(&control, &store, 4_599).expect("early"),
        None
    );
    let restored = restore_if_due(&control, &store, 4_600)
        .expect("restore")
        .expect("token");
    assert!(restored.restored);
    assert!(state.lock().expect("lock").macos_schedule_on);
    assert_eq!(
        restore_if_due(&control, &store, 9_999).expect("idempotent"),
        None
    );
    assert!(begin_pause(&control, &store, &[PauseTarget::Updater], 1_000, 60).is_err());
    assert!(begin_pause(&control, &store, &[PauseTarget::OsUpdate], 1_000, 5).is_err());
}

#[test]
fn linux_pause_crash_recovers_previous_state() {
    let (runner, state) = new_linux_runner();
    let control = LinuxBackground::with_runner(runner);
    let store = MemoryTokenStore::new();
    let original = state.lock().expect("lock").linux_auto_upgrades.clone();
    let token = begin_pause(&control, &store, &[PauseTarget::OsUpdate], 0, 15).expect("pause");
    assert!(
        state
            .lock()
            .expect("lock")
            .linux_timers
            .iter()
            .all(|value| value == "inactive")
    );
    assert!(
        state
            .lock()
            .expect("lock")
            .linux_auto_upgrades
            .contains("Unattended-Upgrade \"1\"")
    );
    let recovered = recover_pending(&control, &store)
        .expect("recover")
        .expect("token");
    assert!(recovered.restored);
    assert_eq!(recovered.created_at, token.created_at);
    assert_eq!(state.lock().expect("lock").linux_auto_upgrades, original);
    assert!(
        state
            .lock()
            .expect("lock")
            .linux_timers
            .iter()
            .all(|value| value == "active")
    );
    assert!(
        recover_pending(&control, &store)
            .expect("idempotent")
            .is_none()
    );
    assert!(begin_pause(&control, &store, &[PauseTarget::Launcher], 0, 15).is_err());
}

// Companion test invoked in a separate console-subsystem process by the
// runner test below. A normal test launch may itself have a console.
#[cfg(windows)]
#[test]
fn windows_report_console_attachment() {
    // SAFETY: GetConsoleWindow has no preconditions and returns a borrowed window
    // handle that this test only checks for null without dereferencing it.
    let window = unsafe { windows_sys::Win32::System::Console::GetConsoleWindow() };
    println!("console window attached = {}", !window.is_null());
}

#[cfg(windows)]
#[test]
fn windows_background_command_has_no_console_and_returns_output() {
    let output = SystemPauseRunner
        .run(
            std::env::current_exe().unwrap().to_str().unwrap(),
            &[
                "--exact".into(),
                "windows_report_console_attachment".into(),
                "--nocapture".into(),
            ],
            None,
        )
        .unwrap();
    assert!(
        output.contains("console window attached = false"),
        "{output:?}"
    );
}

#[test]
fn windows_pause_failure_rolls_back_and_verifies_restore() {
    let state = Arc::new(Mutex::new(RunnerState {
        windows_update: "2026-12-20T00:00:00Z".to_string(),
        windows_do: "0".to_string(),
        windows_bits: "Normal".to_string(),
        ..RunnerState::default()
    }));
    let runner = ScriptedRunner {
        state: Arc::clone(&state),
        fail_on: Some("FromUnixTimeSeconds"),
    };
    let control = WindowsBackground::with_runner(runner);
    let store = MemoryTokenStore::new();
    let error =
        begin_pause(&control, &store, &[PauseTarget::OsUpdate], 0, 30).expect_err("pause fails");
    assert!(error.to_string().contains("scripted failure"));
    assert_eq!(
        state.lock().expect("lock").windows_update,
        "2026-12-20T00:00:00Z"
    );
    let saved = store
        .load()
        .expect("load")
        .expect("token saved before mutation");
    assert_eq!(saved.expires_at, 1_800);
    let pending = recover_pending(&control, &store)
        .expect("recover")
        .expect("token");
    assert!(pending.restored);
    assert!(control.verify(&pending).expect("verify"));

    // Successful updater pause and restore with read-back verification.
    let runner2 = ScriptedRunner {
        state: Arc::new(Mutex::new(RunnerState {
            windows_update: "2026-12-20T00:00:00Z".to_string(),
            windows_do: "0".to_string(),
            windows_bits: "Normal".to_string(),
            ..RunnerState::default()
        })),
        fail_on: None,
    };
    let control2 = WindowsBackground::with_runner(runner2);
    let store2 = MemoryTokenStore::new();
    let token = begin_pause(
        &control2,
        &store2,
        &[PauseTarget::OsUpdate, PauseTarget::Updater],
        0,
        30,
    )
    .expect("pause");
    assert_eq!(
        token
            .snapshot
            .get("windows.do_download_mode")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        token
            .snapshot
            .get("windows.bits_priority")
            .map(String::as_str),
        Some("Normal")
    );
    assert_eq!(
        token
            .snapshot
            .get("windows.update_pause")
            .map(String::as_str),
        Some("2026-12-20T00:00:00Z")
    );
    let restored = restore_pause(&control2, &store2, &token).expect("restore");
    assert!(restored.restored);
    assert!(control2.verify(&restored).expect("verify"));
    assert_eq!(store2.history().len(), 2);
}

#[derive(Deserialize)]
struct PauseFixture {
    windows_caps: u16,
    macos_caps: u16,
    linux_caps: u16,
    windows_expected: Vec<String>,
    macos_expected: Vec<String>,
    linux_expected: Vec<String>,
}

fn connected_caps(caps: Caps) -> BTreeMap<String, bool> {
    let names = [
        ("PAUSE_OS_UPDATE", Caps::PAUSE_OS_UPDATE),
        ("THROTTLE_UPDATER", Caps::THROTTLE_UPDATER),
        ("PAUSE_LAUNCHER", Caps::PAUSE_LAUNCHER),
        ("REQUIRES_ADMIN", Caps::REQUIRES_ADMIN),
        ("AUTO_RESTORE", Caps::AUTO_RESTORE),
        ("VERIFY_STATE", Caps::VERIFY_STATE),
        ("SECURITY_EXEMPT", Caps::SECURITY_EXEMPT),
    ];
    names
        .into_iter()
        .map(|(name, bit)| (name.to_string(), caps.contains(bit)))
        .collect()
}

#[test]
fn platform_capabilities_match_fixture() {
    let fixture: PauseFixture =
        serde_json::from_str(&fixture("pause.json")).expect("pause fixture");
    let windows = WindowsBackground::with_runner(SystemPauseRunner);
    let macos = MacosBackground::with_runner(SystemPauseRunner);
    let linux = LinuxBackground::with_runner(SystemPauseRunner);
    assert_eq!(windows.caps().bits(), fixture.windows_caps);
    assert_eq!(macos.caps().bits(), fixture.macos_caps);
    assert_eq!(linux.caps().bits(), fixture.linux_caps);
    assert_eq!(windows.platform(), "windows");
    assert_eq!(macos.platform(), "macos");
    assert_eq!(linux.platform(), "linux");
    for (caps, expected) in [
        (windows.caps(), &fixture.windows_expected),
        (macos.caps(), &fixture.macos_expected),
        (linux.caps(), &fixture.linux_expected),
    ] {
        let mut enabled: Vec<String> = connected_caps(caps)
            .into_iter()
            .filter_map(|(name, on)| on.then_some(name))
            .collect();
        let mut expected_sorted = expected.clone();
        enabled.sort();
        expected_sorted.sort();
        assert_eq!(enabled, expected_sorted);
    }
}
