//! `ordonnanz import <link>`: writes a profile that checks clean and routes through its
//! outbound in `explain`.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn fixture_link() -> String {
    let path = format!(
        "{}/../../tests/fixtures/share-links/vless-reality-xhttp.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) => panic!("read {path}: {error}"),
    };
    let value: Value = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(error) => panic!("fixture JSON: {error}"),
    };
    match value["link"].as_str() {
        Some(link) => link.to_string(),
        None => panic!("fixture has no link"),
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ordonnanz-import-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|error| panic!("temp dir: {error}"));
    dir
}

fn run(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ordonnanz"));
    command.env_clear().args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    match command.output() {
        Ok(output) => output,
        Err(error) => panic!("binary runs: {error}"),
    }
}

fn parse_json(output: &Output) -> Value {
    match serde_json::from_slice(&output.stdout) {
        Ok(value) => value,
        Err(error) => panic!(
            "stdout is not JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        ),
    }
}

#[test]
fn importing_the_goal_shaped_link_checks_clean_and_routes_through_the_outbound() {
    let dir = temp_dir("profile");
    let profile = dir.join("profile.ordn");
    let link = fixture_link();
    let output = run(
        &[
            "import",
            &link,
            "--output",
            &profile.to_string_lossy(),
            "--json",
        ],
        &[],
    );
    assert!(
        output.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json(&output);
    assert_eq!(report["tag"], "goal-profile");
    assert_eq!(report["losses"][0]["severity"], "ignored");
    assert_eq!(report["losses"][0]["pointer"], "?extra");
    assert!(profile.exists(), "profile was written");

    let on_disk: Value = match serde_json::from_str(
        &std::fs::read_to_string(&profile).unwrap_or_else(|error| panic!("read profile: {error}")),
    ) {
        Ok(value) => value,
        Err(error) => panic!("profile JSON: {error}"),
    };
    assert_eq!(on_disk["outbounds"][0]["type"], "vless");
    assert_eq!(on_disk["outbounds"][0]["server"], "example.net");
    assert_eq!(on_disk["outbounds"][0]["server_port"], 443);
    assert_eq!(
        on_disk["outbounds"][0]["tls"]["reality"]["short_id"],
        "c5e6c93c"
    );
    assert_eq!(on_disk["outbounds"][0]["transport"]["type"], "xhttp");
    assert_eq!(on_disk["route"]["final"], "goal-profile");

    let check = run(
        &["check", &profile.to_string_lossy(), "--format", "json"],
        &[],
    );
    assert!(
        check.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check.stdout)
    );
    let checked = parse_json(&check);
    assert_eq!(checked["summary"]["errors"], 0, "{checked}");
    assert_eq!(checked["summary"]["warnings"], 0, "{checked}");
    assert_eq!(checked["summary"]["infos"], 0, "{checked}");
    assert_eq!(checked["summary"]["hints"], 0, "{checked}");

    let explain = run(
        &[
            "explain",
            &profile.to_string_lossy(),
            "--domain",
            "canary.example",
        ],
        &[],
    );
    assert!(
        explain.status.success(),
        "explain failed: {}",
        String::from_utf8_lossy(&explain.stderr)
    );
    let report = parse_json(&explain);
    assert_eq!(report["decision"]["outbound"], "goal-profile");
    assert_eq!(report["decision"]["stage"], "final");
    assert_ne!(report["decision"]["outbound"], "direct");
    assert_eq!(report["trace"]["decision"]["outbound"], "goal-profile");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_default_output_goes_to_the_xdg_profiles_directory() {
    let dir = temp_dir("xdg");
    let config_home = dir.join("config");
    let link = fixture_link();
    let output = run(
        &["import", &link, "--json"],
        &[
            ("HOME", &dir.to_string_lossy()),
            ("XDG_CONFIG_HOME", &config_home.to_string_lossy()),
        ],
    );
    assert!(
        output.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_json(&output);
    let expected = config_home.join("ordonnanz/profiles/goal-profile.ordn");
    assert_eq!(
        PathBuf::from(report["path"].as_str().unwrap_or_default()),
        expected
    );
    assert!(expected.exists(), "default profile written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match std::fs::metadata(&expected) {
            Ok(metadata) => metadata.permissions().mode() & 0o777,
            Err(error) => panic!("metadata: {error}"),
        };
        assert_eq!(mode, 0o600, "profile credentials are owner-only");
    }

    // A human run prints the loss report next to the written path.
    let human = run(
        &[
            "import",
            &link,
            "--output",
            &dir.join("human.ordn").to_string_lossy(),
        ],
        &[],
    );
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(stdout.contains("wrote "), "{stdout}");
    assert!(stdout.contains("loss [ignored] ?extra"), "{stdout}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn socks5_link_writes_a_valid_profile() {
    let dir = temp_dir("socks5");
    let profile = dir.join("proxy.ordn");
    let path = profile.to_string_lossy();
    let output = run(
        &["import", "socks5://example.net:1080", "--output", &path],
        &[],
    );
    assert!(output.status.success());
    assert!(profile.is_file());
    assert!(run(&["check", &path], &[]).status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_links_are_refused_with_ex_config_and_write_nothing() {
    let dir = temp_dir("invalid");
    let profile = dir.join("bad.ordn");
    for (link, expected) in [
        ("vless://not-a-uuid@example.net:443", "invalid VLESS UUID"),
        (
            "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?security=xtls",
            "unsupported security",
        ),
        (
            "vless://00112233-4455-6677-8899-aabbccddeeff@example.net:443?security=reality&sni=example.net",
            "missing required parameter",
        ),
        (
            "unknown://example.net:1080",
            "unsupported share-link scheme",
        ),
    ] {
        let output = run(
            &["import", link, "--output", &profile.to_string_lossy()],
            &[],
        );
        assert_eq!(output.status.code(), Some(78), "link {link}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "stderr for {link}: {stderr}");
        assert!(!profile.exists(), "no profile written for {link}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
