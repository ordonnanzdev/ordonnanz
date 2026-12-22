//! `ordonnanz paths`: the XDG path table is derived from the environment and testable.

use std::process::{Command, Output};

use serde_json::Value;

#[path = "support/paths.rs"]
mod fixtures;
use fixtures::{fixture_path, fixture_value};

fn displayed(path: &Value) -> String {
    path.as_str()
        .unwrap_or_else(|| panic!("expected a path string"))
        .replace(std::path::MAIN_SEPARATOR, "/")
}

fn paths_with(envs: &[(&str, &str)], extra: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ordonnanz"));
    command.env_clear().arg("paths").args(extra);
    for (key, value) in envs {
        command.env(key, fixture_value(key, value));
    }
    command
        .output()
        .unwrap_or_else(|error| panic!("paths runs: {error}"))
}

fn json_paths(envs: &[(&str, &str)]) -> Value {
    let output = paths_with(envs, &["--format", "json"]);
    assert!(
        output.status.success(),
        "paths failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    match serde_json::from_slice(&output.stdout) {
        Ok(value) => value,
        Err(error) => panic!("paths prints one JSON document: {error}"),
    }
}

fn row<'a>(json: &'a Value, purpose: &str) -> &'a Value {
    let entries = match json["paths"].as_array() {
        Some(entries) => entries,
        None => panic!("paths array is missing"),
    };
    match entries.iter().find(|entry| entry["purpose"] == purpose) {
        Some(entry) => entry,
        None => panic!("missing row {purpose}"),
    }
}

#[test]
fn the_default_path_table_matches_the_specification() {
    let output = paths_with(&[("HOME", "/home/tester")], &[]);
    assert!(output.status.success());
    let human = String::from_utf8_lossy(&output.stdout);
    assert!(human.starts_with("PURPOSE"), "{human}");
    assert!(
        human
            .replace(std::path::MAIN_SEPARATOR, "/")
            .contains(&fixture_path("/home/tester/.config/ordonnanz/config.toml"))
    );

    let json = json_paths(&[("HOME", "/home/tester")]);
    let expected = [
        (
            "Config (user)",
            "/home/tester/.config/ordonnanz/config.toml",
            "0644",
        ),
        (
            "Config (vendor default)",
            "/etc/xdg/ordonnanz/config.toml",
            "0644",
        ),
        (
            "Profiles",
            "/home/tester/.config/ordonnanz/profiles",
            "0600",
        ),
        (
            "State, history, counters",
            "/home/tester/.local/state/ordonnanz",
            "0700",
        ),
        (
            "Keyring fallback",
            "/home/tester/.local/share/ordonnanz/keys",
            "0600",
        ),
        (
            "Cache (geo data, rule sets)",
            "/home/tester/.cache/ordonnanz",
            "0700",
        ),
        (
            "Control socket",
            "/home/tester/.local/state/ordonnanz/run/control.sock",
            "0600",
        ),
        (
            "Autostart entry",
            "/home/tester/.config/autostart/ordonnanz.desktop",
            "0644",
        ),
        ("System config", "/etc/ordonnanz/config.toml", "0644"),
        ("System state", "/var/lib/ordonnanz", "0700"),
    ];
    assert_eq!(json["paths"].as_array().map(Vec::len), Some(expected.len()));
    for (purpose, path, mode) in expected {
        let entry = row(&json, purpose);
        assert_eq!(
            displayed(&entry["path"]),
            fixture_path(path),
            "{purpose} path"
        );
        assert_eq!(entry["mode"], mode, "{purpose} mode");
    }
    assert_eq!(json["runtime_fallback"], true);
}

#[test]
fn custom_xdg_values_and_the_config_search_order_are_honoured() {
    let envs = [
        ("HOME", "/home/tester"),
        ("XDG_CONFIG_HOME", "/x/cfg"),
        ("XDG_DATA_HOME", "/x/data"),
        ("XDG_STATE_HOME", "/x/state"),
        ("XDG_CACHE_HOME", "/x/cache"),
        ("XDG_CONFIG_DIRS", "/opt/a:/opt/b"),
        ("XDG_RUNTIME_DIR", "/run/user/1000"),
        ("ORDONNANZ_CONFIG", "/custom/config.toml"),
    ];
    let json = json_paths(&envs);
    assert_eq!(
        displayed(&row(&json, "Config (user)")["path"]),
        fixture_path("/x/cfg/ordonnanz/config.toml")
    );
    assert_eq!(
        displayed(&row(&json, "Keyring fallback")["path"]),
        fixture_path("/x/data/ordonnanz/keys")
    );
    assert_eq!(
        displayed(&row(&json, "Control socket")["path"]),
        fixture_path("/run/user/1000/ordonnanz/control.sock")
    );
    assert_eq!(json["runtime_fallback"], false);
    let vendor: Vec<String> = json["paths"]
        .as_array()
        .expect("paths")
        .iter()
        .filter(|entry| entry["purpose"] == "Config (vendor default)")
        .map(|entry| displayed(&entry["path"]))
        .collect();
    assert_eq!(
        vendor,
        vec![
            fixture_path("/opt/a/ordonnanz/config.toml"),
            fixture_path("/opt/b/ordonnanz/config.toml")
        ]
    );
    assert_eq!(
        json["config_search"]
            .as_array()
            .expect("search paths")
            .iter()
            .map(displayed)
            .collect::<Vec<_>>(),
        vec![
            fixture_path("/custom/config.toml"),
            fixture_path("/x/cfg/ordonnanz/config.toml"),
            fixture_path("/opt/a/ordonnanz/config.toml"),
            fixture_path("/opt/b/ordonnanz/config.toml"),
            fixture_path("/etc/ordonnanz/config.toml"),
        ]
    );
}

#[test]
fn relative_xdg_values_fall_back_to_the_defaults() {
    let json = json_paths(&[
        ("HOME", "/home/tester"),
        ("XDG_CONFIG_HOME", "relative/cfg"),
        ("XDG_STATE_HOME", "relative/state"),
        ("XDG_RUNTIME_DIR", "relative/run"),
    ]);
    assert_eq!(
        displayed(&row(&json, "Config (user)")["path"]),
        fixture_path("/home/tester/.config/ordonnanz/config.toml")
    );
    assert_eq!(
        displayed(&row(&json, "Control socket")["path"]),
        fixture_path("/home/tester/.local/state/ordonnanz/run/control.sock")
    );
    assert_eq!(json["runtime_fallback"], true);
}

#[test]
fn a_missing_home_is_ex_config_and_sarif_is_usage() {
    let output = paths_with(&[], &[]);
    assert_eq!(output.status.code(), Some(78));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("HOME"), "{stderr}");

    let output = paths_with(&[("HOME", "/home/tester")], &["--format", "sarif"]);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("human or json"));
}
