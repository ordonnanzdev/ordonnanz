//! The language server is proved over the wire, not by calling its handlers: the test
//! starts the real binary, speaks framed JSON-RPC and reads the diagnostics an editor would
//! show.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};

fn frame(message: &serde_json::Value) -> Vec<u8> {
    let body = serde_json::to_vec(message).unwrap_or_default();
    let mut framed = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    framed.extend_from_slice(&body);
    framed
}

fn read_message(reader: &mut BufReader<ChildStdout>) -> Option<serde_json::Value> {
    let mut length = 0_usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Content-Length:") {
            length = value.trim().parse().ok()?;
        }
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn send_message(stdin: &mut ChildStdin, message: &Value) {
    if let Err(error) = stdin.write_all(&frame(message)) {
        panic!("the server reads its input: {error}");
    }
    if let Err(error) = stdin.flush() {
        panic!("the server reads its input: {error}");
    }
}

fn request_response(
    stdin: &mut ChildStdin,
    receiver: &mpsc::Receiver<Value>,
    id: u64,
    method: &str,
    params: Value,
) -> Value {
    send_message(
        stdin,
        &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    );
    loop {
        let message = match receiver.recv_timeout(Duration::from_secs(20)) {
            Ok(message) => message,
            Err(error) => panic!("the server answers the request: {error}"),
        };
        if message.get("id").and_then(Value::as_u64) == Some(id) {
            return message;
        }
    }
}

#[test]
fn the_language_server_publishes_diagnostics() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the ordonnanz binary starts");
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let stdout = child.stdout.take().expect("stdout is piped");

    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        while let Some(message) = read_message(&mut reader) {
            if message.get("method").and_then(serde_json::Value::as_str)
                == Some("textDocument/publishDiagnostics")
            {
                let _ = sender.send(message);
                return;
            }
        }
    });

    let document = "{\n  \"config_version\": 1,\n  \"outbounds\": [{ \"type\": \"vless\", \"tag\": \"proxy\" }],\n  \"route\": { \"rules\": [{ \"outbound\": \"ghost\" }], \"final\": \"proxy\" }\n}";
    let messages = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "processId": null, "rootUri": null, "capabilities": {} }
        }),
        json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": "file:///tmp/profile.ordn",
                    "languageId": "jsonc",
                    "version": 1,
                    "text": document
                }
            }
        }),
    ];

    for message in messages {
        stdin
            .write_all(&frame(&message))
            .expect("the server reads its input");
        stdin.flush().expect("the server reads its input");
    }

    let published = receiver
        .recv_timeout(Duration::from_secs(20))
        .expect("the server publishes diagnostics");
    let diagnostics = published["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics is an array");
    assert!(
        !diagnostics.is_empty(),
        "expected at least one diagnostic, got {published}"
    );
    assert_eq!(diagnostics[0]["code"], "ORD3105");
    assert_eq!(diagnostics[0]["source"], "ordonnanz");
    assert_eq!(
        diagnostics[0]["codeDescription"]["href"],
        "https://ordonnanz.dev/diagnostics/ORD3105"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn incremental_sync_symbols_tokens_and_pull_diagnostics_work_over_the_wire() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ordonnanz"))
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the ordonnanz binary starts");
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let stdout = child.stdout.take().expect("stdout is piped");
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        while let Some(message) = read_message(&mut reader) {
            if sender.send(message).is_err() {
                return;
            }
        }
    });

    let initialized = request_response(
        &mut stdin,
        &receiver,
        1,
        "initialize",
        json!({ "processId": null, "rootUri": null, "capabilities": {} }),
    );
    assert!(initialized.get("error").is_none(), "{initialized}");
    let capabilities = &initialized["result"]["capabilities"];
    assert_eq!(capabilities["textDocumentSync"]["change"], 2);
    assert_eq!(capabilities["documentSymbolProvider"], true);
    assert_eq!(
        capabilities["diagnosticProvider"]["identifier"],
        "ordonnanz"
    );
    let token_types = capabilities["semanticTokensProvider"]["legend"]["tokenTypes"]
        .as_array()
        .expect("semantic token legend");
    assert!(token_types.iter().any(|kind| kind == "property"));
    assert!(token_types.iter().any(|kind| kind == "comment"));

    send_message(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    );
    let uri = "file:///tmp/profile.ordn";
    let document = "{\n  \"config_version\": 1,\n  \"outbounds\": [{ \"type\": \"vless\", \"tag\": \"proxy\" }],\n  \"route\": { \"rules\": [], \"final\": \"ghost\" }\n}";
    send_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "jsonc",
                    "version": 1,
                    "text": document
                }
            }
        }),
    );

    let symbols = request_response(
        &mut stdin,
        &receiver,
        2,
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert!(symbols.get("error").is_none(), "{symbols}");
    let entries = symbols["result"].as_array().expect("document symbols");
    assert!(
        entries
            .iter()
            .any(|entry| entry["name"] == "config_version")
    );
    let route = entries
        .iter()
        .find(|entry| entry["name"] == "route")
        .expect("route symbol");
    assert!(
        route["children"]
            .as_array()
            .expect("route children")
            .iter()
            .any(|child| child["name"] == "final")
    );

    let tokens = request_response(
        &mut stdin,
        &receiver,
        3,
        "textDocument/semanticTokens/full",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert!(tokens.get("error").is_none(), "{tokens}");
    let data = tokens["result"]["data"].as_array().expect("token data");
    assert!(!data.is_empty());
    assert_eq!(data.len() % 5, 0);
    assert!(
        data.chunks(5).any(|chunk| chunk[3] == 0),
        "property tokens are present: {tokens}"
    );

    let initial_diagnostics = request_response(
        &mut stdin,
        &receiver,
        4,
        "textDocument/diagnostic",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert_eq!(initial_diagnostics["result"]["kind"], "full");
    let items = initial_diagnostics["result"]["items"]
        .as_array()
        .expect("pull diagnostic items");
    assert_eq!(items[0]["code"], "ORD3201");

    let route_line = document.lines().nth(3).expect("route line");
    let start = route_line.find("ghost").expect("ghost target") as u32;
    send_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": uri, "version": 2 },
                "contentChanges": [{
                    "range": {
                        "start": { "line": 3, "character": start },
                        "end": { "line": 3, "character": start + 5 }
                    },
                    "text": "proxy"
                }]
            }
        }),
    );
    let updated_diagnostics = request_response(
        &mut stdin,
        &receiver,
        5,
        "textDocument/diagnostic",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert!(
        updated_diagnostics["result"]["items"]
            .as_array()
            .expect("updated items")
            .is_empty(),
        "incremental change repaired the diagnostic: {updated_diagnostics}"
    );

    let _ = child.kill();
    let _ = child.wait();
}
