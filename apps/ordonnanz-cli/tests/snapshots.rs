#![cfg(not(target_os = "android"))]
#![allow(clippy::expect_used)]
//! CLI command-tree snapshots and exit-code coverage (`X-04`).

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .args(args)
        .output()
        .expect("CLI runs")
}

#[test]
fn help_and_version_match_pinned_snapshots() {
    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&help.stdout),
        include_str!("../../../tests/fixtures/cli/help.txt")
    );

    let version = run(&["version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        include_str!("../../../tests/fixtures/cli/version.txt")
    );
}

#[test]
fn usage_errors_exit_64_and_runtime_failures_exit_1() {
    let unknown = run(&["--definitely-not-a-flag"]);
    assert_eq!(unknown.status.code(), Some(64));
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(
        stderr.contains("Usage:") || stderr.contains("unexpected argument"),
        "{stderr}"
    );

    let bad_shell = run(&["completions", "tcsh"]);
    assert_eq!(bad_shell.status.code(), Some(64));

    let missing_route_arg = run(&["route", "test"]);
    assert_eq!(missing_route_arg.status.code(), Some(64));

    let missing_file = run(&["check", "/definitely/not/a/profile.ordn"]);
    assert_eq!(
        missing_file.status.code(),
        Some(1),
        "runtime failure exit code"
    );
    let stderr = String::from_utf8_lossy(&missing_file.stderr);
    assert!(stderr.contains("cannot read"), "{stderr}");
}
