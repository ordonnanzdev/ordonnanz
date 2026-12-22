//! Connects to the shipped `ordonnanz-mcp` binary over stdio and HTTP.
#![cfg(all(unix, not(target_os = "android")))]
#![allow(clippy::expect_used)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn mcp_binary_answers_initialize_tools_and_validate_over_stdio() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"))
        .args(["--stdio", "--socket", "/tmp/ordonnanz-mcp-test.sock"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("mcp binary starts");
    let mut stdin = child.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
    )
    .expect("writes initialize");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )
    .expect("writes initialized");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})
    )
    .expect("writes tools/list");
    let valid = include_str!("../../../tests/fixtures/configs/valid/minimal.json");
    writeln!(
        stdin,
        "{}",
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"profile.validate","arguments":{"config":valid}}})
    )
    .expect("writes validate");
    drop(stdin);

    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut lines = Vec::new();
    while lines.len() < 3 {
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("reads line");
        if read == 0 {
            break;
        }
        lines.push(serde_json::from_str::<serde_json::Value>(line.trim()).expect("JSON line"));
    }
    let status = child.wait().expect("waits");
    assert_eq!(status.code(), Some(0));
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(
        lines[1]["result"]["tools"].as_array().expect("tools").len(),
        5
    );
    assert_eq!(lines[2]["result"]["structuredContent"]["valid"], true);
}

#[test]
fn mcp_binary_answers_http_post_mcp() {
    let token = "ab".repeat(32);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral");
    let address = listener.local_addr().expect("address");
    drop(listener);
    struct HttpProcess(std::process::Child);
    impl Drop for HttpProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let child = HttpProcess(
        Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"))
            .args([
                "--http",
                &address.to_string(),
                "--socket",
                "/tmp/ordonnanz-mcp-http-test.sock",
            ])
            .env("ORDONNANZ_MCP_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("mcp http starts"),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::net::TcpStream::connect(address).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "profile.validate", "arguments": {"config": {"config_version": 999}}}
    })
    .to_string();
    let request = |headers: &str, body: &str| {
        let mut stream = std::net::TcpStream::connect(address).expect("connects");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        write!(stream, "POST /mcp HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).expect("writes HTTP");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("reads HTTP");
        response
    };
    let auth = format!("Authorization: Bearer {token}\r\n");
    let missing = request("", &body);
    let wrong = request(
        &format!("Authorization: Bearer {}\r\n", "cd".repeat(32)),
        &body,
    );
    let origin = request(&format!("{auth}Origin: https://invalid.example\r\n"), &body);
    let duplicate = request(&format!("{auth}{auth}"), &body);
    let framing = request(&format!("{auth}Content-Length: 1\r\n"), &body);
    let selection = request(
        &auth,
        r#"{"id":1,"method":"tools/call","params":{"name":"protocol.select","arguments":{"server_supports":["proto.vless.xhttp"],"udp_permitted":false}}}"#,
    );
    let list = request(&auth, r#"{"id":1,"method":"tools/list"}"#);
    let confirm = request(&auth, r#"{"id":1,"method":"ordonnanz/confirmPlan"}"#);
    let apply = request(
        &auth,
        r#"{"id":1,"method":"tools/call","params":{"name":"profile.apply"}}"#,
    );
    let response = request(&auth, &body);
    drop(child);
    for rejected in [missing, wrong] {
        assert!(rejected.starts_with("HTTP/1.1 401"));
        assert!(!rejected.contains(&token));
    }
    for denied in [origin, confirm, apply] {
        assert!(denied.starts_with("HTTP/1.1 403"));
    }
    for malformed in [duplicate, framing] {
        assert!(malformed.starts_with("HTTP/1.1 400"));
    }
    assert!(selection.starts_with("HTTP/1.1 200") && selection.contains("proto.vless.xhttp"));
    assert!(list.contains("protocol.select") && !list.contains("profile.apply"));
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    let (_, body) = response.split_once("\r\n\r\n").expect("body");
    let parsed: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(parsed["id"], 7);
    assert_eq!(parsed["result"]["structuredContent"]["valid"], false);
}

#[test]
fn mcp_binary_runs_the_dry_run_evaluation_suite() {
    let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"))
        .arg("--eval")
        .output()
        .expect("eval runs");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("evaluation JSON");
    assert_eq!(report["total"], 8);
    assert_eq!(report["passed"], 8);
    assert_eq!(report["score_basis_points"], 10_000);
}

#[test]
fn mcp_binary_refuses_unauthenticated_non_loopback_http() {
    let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"))
        .args(["--http", "0.0.0.0:0"])
        .output()
        .expect("runs");
    assert_eq!(output.status.code(), Some(64));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("non-loopback"), "{stderr}");
    let output = Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"))
        .args(["--allow-remote", "--http", "0.0.0.0:0"])
        .output()
        .expect("runs");
    assert_eq!(output.status.code(), Some(64));
}

#[test]
fn http_requires_dedicated_token_before_binding() {
    for value in [None, Some("short"), Some("not-hex")] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ordonnanz-mcp"));
        cmd.env_remove("ORDONNANZ_MCP_TOKEN");
        if let Some(value) = value {
            cmd.env("ORDONNANZ_MCP_TOKEN", value);
        }
        let output = cmd.args(["--http", "127.0.0.1:0"]).output().expect("runs");
        assert_eq!(output.status.code(), Some(64));
        assert!(String::from_utf8_lossy(&output.stderr).contains("ORDONNANZ_MCP_TOKEN"));
    }
}
