//! End-to-end: `ordonnanz-server serve` loads its routing policy through the control API,
//! swaps it into live inbounds atomically, rolls back invalid updates, and recovers the
//! stored policy on restart.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ordonnanz_control::{Database, Scope, auth, inbounds};
use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::trojan::{self, Command as TrojanCommand, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn free_port() -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn wait_for(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn http_request(port: u16, request: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

fn http_get(port: u16, path: &str, token: &str) -> std::io::Result<String> {
    http_request(
        port,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
}

fn http_put(port: u16, path: &str, token: &str, body: &str) -> std::io::Result<String> {
    http_request(
        port,
        &format!(
            "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn response_body(response: &str) -> &str {
    response.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

#[allow(clippy::expect_used)]
fn spawn_server(database_path: &std::path::Path, api_port: u16) -> Child {
    Command::new(env!("CARGO_BIN_EXE_ordonnanz-server"))
        .args([
            "serve",
            "--database",
            &database_path.to_string_lossy(),
            "--listen",
            &format!("127.0.0.1:{api_port}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("server starts")
}

#[allow(clippy::expect_used)]
async fn trojan_connect(inbound_port: u16, target: &Target) -> tokio::net::TcpStream {
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .expect("connects to the inbound");
    trojan::client_handshake(
        &mut client,
        "secret",
        &Request {
            command: TrojanCommand::Connect,
            target: target.clone(),
        },
    )
    .await
    .expect("handshake");
    client
}

#[allow(clippy::expect_used)]
async fn expect_rejected(inbound_port: u16, target: &Target) {
    let mut client = trojan_connect(inbound_port, target).await;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
        .await
        .expect("rejected connection closes promptly")
        .expect("reads");
    assert!(
        response.is_empty(),
        "a rejected flow is closed without an accept or payload"
    );
}

#[allow(clippy::expect_used)]
async fn expect_relayed(inbound_port: u16, target: &Target, payload: &[u8]) {
    let mut client = trojan_connect(inbound_port, target).await;
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accept");
    client.write_all(payload).await.expect("writes");
    client.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, payload);
}

fn reject_policy() -> &'static str {
    r#"{"rules":[{"action":{"kind":"reject"}}],"final_action":{"kind":"route","outbound":"direct"}}"#
}

fn direct_policy() -> &'static str {
    r#"{"rules":[],"final_action":{"kind":"route","outbound":"direct"}}"#
}

#[tokio::test(flavor = "multi_thread")]
async fn served_routing_policy_loads_swaps_rolls_back_and_recovers() {
    let directory =
        std::env::temp_dir().join(format!("ordonnanz-routing-serve-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("directory");
    let database_path = directory.join("control.db");
    let _ = std::fs::remove_file(&database_path);

    let inbound_port = free_port().expect("a free inbound port");
    let api_port = free_port().expect("a free API port");
    let token = {
        let database = Database::open(&database_path).expect("open");
        inbounds::create(
            database.connection(),
            "trojan-in",
            "trojan",
            Some("127.0.0.1"),
            Some(inbound_port),
            None,
            1,
        )
        .expect("inbound");
        inbounds::set_credential(
            database.connection(),
            "trojan-in",
            &ordonnanz_core::Secret::new(b"secret".to_vec()),
        )
        .expect("credential");
        let (_, token) = auth::create_token(
            database.connection(),
            "test",
            &[Scope::Read, Scope::Write],
            1,
        )
        .expect("token");
        token
    };

    let echo = TcpListener::bind("127.0.0.1:0").expect("echo binds");
    let echo_address = echo.local_addr().expect("echo address");
    std::thread::spawn(move || {
        for stream in echo.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buffer = Vec::new();
            if stream.read_to_end(&mut buffer).is_ok() {
                let _ = stream.write_all(&buffer);
            }
        }
    });
    let target = Target::new(
        Host::Ipv4(match echo_address.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => panic!("the echo is IPv4"),
        }),
        echo_address.port(),
    );

    let mut server = spawn_server(&database_path, api_port);
    assert!(wait_for(api_port), "the API listens");
    assert!(wait_for(inbound_port), "the inbound listens");

    // The default policy is generation 0 and routes direct.
    let initial = http_get(api_port, "/api/v1/routing", &token).expect("routing get");
    assert!(initial.starts_with("HTTP/1.1 200"), "initial: {initial}");
    assert!(
        response_body(&initial).contains("\"generation\":0"),
        "initial body: {initial}"
    );
    expect_relayed(inbound_port, &target, b"direct default").await;

    // A valid update compiles, bumps the generation and applies to live inbounds.
    let updated =
        http_put(api_port, "/api/v1/routing", &token, reject_policy()).expect("routing put");
    assert!(updated.starts_with("HTTP/1.1 200"), "update: {updated}");
    assert!(
        response_body(&updated).contains("\"generation\":1"),
        "update body: {updated}"
    );
    expect_rejected(inbound_port, &target).await;

    // An invalid policy is refused and leaves both storage and the live router on gen 1.
    let invalid = r#"{"rules":[{"action":{"kind":"egress","egress":"missing"}}],"final_action":{"kind":"route","outbound":"direct"}}"#;
    let refused = http_put(api_port, "/api/v1/routing", &token, invalid).expect("invalid put");
    assert!(refused.starts_with("HTTP/1.1 400"), "invalid: {refused}");
    assert!(
        response_body(&refused).contains("invalid_routing"),
        "invalid body: {refused}"
    );
    assert!(
        response_body(&refused).contains("missing"),
        "compile error names the missing egress: {refused}"
    );
    let after_invalid = http_get(api_port, "/api/v1/routing", &token).expect("routing get");
    assert!(
        response_body(&after_invalid).contains("\"generation\":1"),
        "generation unchanged: {after_invalid}"
    );
    expect_rejected(inbound_port, &target).await;

    // A later valid update swaps again and restores relay.
    let allowed =
        http_put(api_port, "/api/v1/routing", &token, direct_policy()).expect("direct put");
    assert!(allowed.starts_with("HTTP/1.1 200"), "allowed: {allowed}");
    assert!(
        response_body(&allowed).contains("\"generation\":2"),
        "allowed body: {allowed}"
    );
    expect_relayed(inbound_port, &target, b"restored").await;

    // Persist a rejecting policy, restart the server, and prove startup loads it.
    let persisted =
        http_put(api_port, "/api/v1/routing", &token, reject_policy()).expect("reject put");
    assert!(
        response_body(&persisted).contains("\"generation\":3"),
        "persisted body: {persisted}"
    );
    let _ = server.kill();
    let _ = server.wait();

    let mut restarted = spawn_server(&database_path, api_port);
    assert!(wait_for(api_port), "the restarted API listens");
    assert!(wait_for(inbound_port), "the restarted inbound listens");
    let loaded = http_get(api_port, "/api/v1/routing", &token).expect("routing get");
    assert!(
        response_body(&loaded).contains("\"generation\":3"),
        "stored generation survives restart: {loaded}"
    );
    expect_rejected(inbound_port, &target).await;

    let _ = restarted.kill();
    let _ = restarted.wait();
    let _ = std::fs::remove_dir_all(&directory);
}
