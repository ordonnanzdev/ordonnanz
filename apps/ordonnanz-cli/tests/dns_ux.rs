//! `ordonnanz dns ...` and `ordonnanz route set` UX flows (D-08).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ordonnanz-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("temp dir: {error}"));
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("binary runs: {error}"))
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

#[test]
fn dns_list_reports_country_coverage_and_global_candidates() {
    let dir = temp_dir("list");
    let db = dir.join("control.db");
    let db_text = db.to_string_lossy().to_string();

    let json_output = run(&[
        "dns",
        "list",
        "--country",
        "cz",
        "--database",
        &db_text,
        "--json",
    ]);
    assert!(
        json_output.status.success(),
        "{}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let report = parse_json(&json_output);
    assert_eq!(report["country"], "CZ");
    assert_eq!(report["coverage"], "L1");
    let resolvers = report["resolvers"].as_array().expect("resolvers");
    assert_eq!(resolvers.len(), 4, "national + three global resolvers");
    assert!(
        resolvers
            .iter()
            .any(|resolver| resolver["id"] == "cz-nic-odvr")
    );
    assert!(
        resolvers
            .iter()
            .any(|resolver| resolver["id"] == "global-google")
    );
    let cz = resolvers
        .iter()
        .find(|resolver| resolver["id"] == "cz-nic-odvr")
        .expect("CZ resolver");
    assert_eq!(cz["role"], "national");
    assert_eq!(cz["source_url"], "https://www.nic.cz/odvr/");

    let human = run(&["dns", "list", "--country", "cz", "--database", &db_text]);
    assert!(human.status.success());
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(text.contains("CZ coverage: L1"), "{text}");
    assert!(text.contains("CZ.NIC"), "{text}");
    assert!(text.contains("ROLE"), "{text}");

    let unknown = run(&[
        "dns",
        "list",
        "--country",
        "xx",
        "--database",
        &db_text,
        "--json",
    ]);
    assert!(unknown.status.success());
    let report = parse_json(&unknown);
    assert_eq!(report["coverage"], "L0");
    assert_eq!(report["resolvers"].as_array().expect("resolvers").len(), 3);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_set_validates_catalog_and_bumps_the_epoch() {
    let dir = temp_dir("route");
    let db = dir.join("control.db");
    let db_text = db.to_string_lossy().to_string();

    let first = run(&[
        "route",
        "set",
        "--dest",
        "streaming",
        "--mode",
        "tunnel",
        "--exit",
        "CZ",
        "--resolver",
        "cz-nic-odvr",
        "--database",
        &db_text,
        "--json",
    ]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let report = parse_json(&first);
    assert_eq!(report["matcher"], "streaming");
    assert_eq!(report["mode"], "tunnel");
    assert_eq!(report["exit_country"], "CZ");
    assert_eq!(report["resolver_override"], "cz-nic-odvr");
    assert_eq!(report["epoch"], 1);
    assert!(
        report["note"]
            .as_str()
            .expect("note")
            .contains("live flows")
    );

    let second = run(&[
        "route",
        "set",
        "--dest",
        "national-service",
        "--mode",
        "direct",
        "--database",
        &db_text,
    ]);
    assert!(second.status.success());
    let text = String::from_utf8_lossy(&second.stdout);
    assert!(
        text.contains("policy updated: national-service -> direct; epoch 2"),
        "{text}"
    );

    let invalid_exit = run(&[
        "route",
        "set",
        "--dest",
        "streaming",
        "--mode",
        "tunnel",
        "--exit",
        "DE",
        "--database",
        &db_text,
    ]);
    assert_eq!(invalid_exit.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&invalid_exit.stderr).contains("not in the resolver catalog"),
        "{}",
        String::from_utf8_lossy(&invalid_exit.stderr)
    );

    let invalid_mode = run(&[
        "route",
        "set",
        "--dest",
        "streaming",
        "--mode",
        "proxy",
        "--database",
        &db_text,
    ]);
    assert_eq!(invalid_mode.status.code(), Some(64));
    let _ = std::fs::remove_dir_all(&dir);
}

fn start_dns_server(answer: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket =
        UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|error| panic!("dns server binds: {error}"));
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap_or_else(|error| panic!("timeout: {error}"));
    let address = socket
        .local_addr()
        .unwrap_or_else(|error| panic!("dns server address: {error}"));
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    thread::spawn(move || {
        let mut buffer = [0_u8; 512];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer) {
            if length < 12 {
                continue;
            }
            let mut cursor = 12;
            while cursor < length {
                let label = usize::from(buffer[cursor]);
                cursor += 1;
                if label == 0 {
                    break;
                }
                cursor += label;
            }
            let question_end = cursor + 4;
            if question_end > length {
                continue;
            }
            let mut response = Vec::with_capacity(64);
            response.extend_from_slice(&buffer[0..2]);
            response
                .extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            response.extend_from_slice(&buffer[12..question_end]);
            response.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            ]);
            response.extend_from_slice(&answer.octets());
            let _ = socket.send_to(&response, peer);
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    (address, hits)
}

#[test]
fn dns_test_measures_a_catalog_candidate_and_reports_exit_mismatch() {
    let dir = temp_dir("test");
    let db_path = dir.join("control.db");
    let (address, hits) = start_dns_server(Ipv4Addr::new(203, 0, 113, 77));
    let seed = format!(
        r#"{{
          "schema": 1,
          "bundle": {{ "version": 1, "generated_at": "2026-12-14" }},
          "countries": [{{ "iso": "ZZ", "name": "Zedland" }}, {{ "iso": "DE", "name": "Germany" }}],
          "resolvers": [
            {{
              "id": "zz-local",
              "role": "national",
              "country": "ZZ",
              "operator": "Zedland DNS",
              "source_url": "https://example.invalid/dns",
              "observed_at": "2026-12-14",
              "confidence": "high",
              "coverage": "L1",
              "endpoints": [
                {{ "ip": "127.0.0.1", "proto": "udp53", "port": {} }}
              ]
            }}
          ]
        }}"#,
        address.port()
    );
    {
        let database = ordonnanz_control::Database::open(&db_path).expect("opens database");
        ordonnanz_control::catalog::load_seed(database.connection(), &seed).expect("loads seed");
    }
    let db_text = db_path.to_string_lossy().to_string();

    let measured = run(&[
        "dns",
        "test",
        "--country",
        "zz",
        "--samples",
        "3",
        "--timeout-ms",
        "1000",
        "--database",
        &db_text,
        "--json",
    ]);
    assert!(
        measured.status.success(),
        "{}",
        String::from_utf8_lossy(&measured.stderr)
    );
    let report = parse_json(&measured);
    assert_eq!(report["candidates"], 1);
    assert_eq!(report["selected"], "zz-local");
    assert_eq!(report["fail_rate"].as_f64(), Some(0.0));
    assert_eq!(report["consistency"].as_f64(), Some(1.0));
    assert_eq!(report["switch"], "none");
    assert!(
        report["rtt_p95_ms"]
            .as_f64()
            .is_some_and(|value| value >= 0.0)
    );
    assert!(
        hits.load(Ordering::SeqCst) >= 3,
        "the probe reached the local resolver"
    );

    let mismatch = run(&[
        "dns",
        "test",
        "--country",
        "zz",
        "--exit",
        "DE",
        "--samples",
        "1",
        "--timeout-ms",
        "1000",
        "--database",
        &db_text,
        "--json",
    ]);
    assert_eq!(mismatch.status.code(), Some(1));
    let report = parse_json(&mismatch);
    assert_eq!(report["exit"], "DE");
    assert!(
        report["note"].as_str().expect("note").contains("differs"),
        "{report}"
    );

    // A resolver that never answers makes the command fail rather than pretending success.
    let silent = UdpSocket::bind("127.0.0.1:0").expect("silent port");
    let silent_port = silent.local_addr().expect("addr").port();
    drop(silent);
    let silent_seed = seed.replace(
        &format!("\"port\": {}", address.port()),
        &format!("\"port\": {silent_port}"),
    );
    let silent_db = dir.join("silent.db");
    {
        let database = ordonnanz_control::Database::open(&silent_db).expect("opens");
        ordonnanz_control::catalog::load_seed(database.connection(), &silent_seed)
            .expect("loads silent seed");
    }
    let failed = run(&[
        "dns",
        "test",
        "--country",
        "zz",
        "--samples",
        "1",
        "--timeout-ms",
        "100",
        "--database",
        &silent_db.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("no resolver candidate answered"),
        "{}",
        String::from_utf8_lossy(&failed.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn check_with_rule_sets_reports_freshness_diagnostics() {
    let root = format!("{}/../..", env!("CARGO_MANIFEST_DIR"));
    let profile = format!("{root}/tests/fixtures/configs/valid/minimal.json");
    let rulesets = format!("{root}/tests/fixtures/rulesets/freshness");
    let output = run(&[
        "check",
        &profile,
        "--rule-sets",
        &rulesets,
        "--as-of",
        "2026-12-15",
        "--max-age-days",
        "30",
        "--format",
        "json",
    ]);
    assert!(
        output.status.success(),
        "warnings do not fail check: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json(&output);
    let codes: Vec<String> = report["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .filter_map(|diagnostic| diagnostic["code"].as_str().map(str::to_string))
        .collect();
    for code in ["ORD4105", "ORD4106", "ORD4107"] {
        assert!(
            codes.contains(&code.to_string()),
            "missing {code}: {codes:?}"
        );
    }
    assert!(report["summary"]["warnings"].as_u64().unwrap_or(0) >= 3);
}
