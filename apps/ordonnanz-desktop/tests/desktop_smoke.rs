#![allow(clippy::expect_used)]
//! End-to-end desktop host smoke: the binary starts headlessly and validates the UI contract.

use std::process::Command;

#[test]
fn desktop_binary_smoke_mode_exits_zero_and_reports_startup() {
    let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz-desktop"))
        .arg("--smoke")
        .output()
        .expect("desktop binary runs");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("smoke ok"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("secret"));
}

#[test]
fn desktop_ui_bundle_contract_contains_no_shell_or_remote_origins() {
    let capability = include_str!("../capabilities/default.json");
    assert!(capability.contains("core:default"));
    assert!(!capability.contains("shell:"));
    assert!(!capability.contains("http:"));
    let conf = include_str!("../tauri.conf.json");
    assert!(conf.contains("default-src 'self'"));
    assert!(conf.contains("connect-src ipc:"));
    assert!(!conf.contains("http://localhost:4180") || conf.contains("devUrl"));
    assert!(conf.contains("\"active\": true"));
}
