//! End-to-end: `ordonnanz-server serve` reads its inbound rows, listens, relays Trojan
//! traffic and reports the counters over the authenticated API.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ordonnanz_control::{
    Database, LinkFormat, LinkProtocol, Scope, auth, clients, inbounds, subscription,
};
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

fn http_get(port: u16, path: &str, token: &str) -> std::io::Result<String> {
    http_request(
        port,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
}

fn http_get_public(port: u16, path: &str) -> std::io::Result<String> {
    http_request(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

fn http_request(port: u16, request: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.write_all(request.as_bytes())?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_served_binary_relays_and_reports_stats() {
    let directory = std::env::temp_dir().join(format!("ordonnanz-serve-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("directory");
    let database_path = directory.join("control.db");
    let _ = std::fs::remove_file(&database_path);

    let inbound_port = free_port().expect("a free inbound port");
    let api_port = free_port().expect("a free API port");
    let (token, sub_id) = {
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
        let client = clients::create(
            database.connection(),
            "alice@example",
            1,
            &ordonnanz_core::Secret::new(b"client-password".to_vec()),
            1,
        )
        .expect("client");
        let (_, token) = auth::create_token(
            database.connection(),
            "test",
            &[Scope::Read, Scope::Write],
            1,
        )
        .expect("token");
        (token, client.sub_id)
    };

    // An echo target for the inbound to relay to.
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

    let mut server = Command::new(env!("CARGO_BIN_EXE_ordonnanz-server"))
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
        .expect("server starts");

    assert!(wait_for(api_port), "the API listens");
    assert!(wait_for(inbound_port), "the inbound listens");

    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", inbound_port))
        .await
        .expect("connects to the inbound");
    let target = Target::new(
        Host::Ipv4(match echo_address.ip() {
            std::net::IpAddr::V4(ip) => ip,
            std::net::IpAddr::V6(_) => panic!("the echo is IPv4"),
        }),
        echo_address.port(),
    );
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
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accept");

    client
        .write_all(b"through the served proxy")
        .await
        .expect("writes");
    client.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"through the served proxy");

    // The subscription feed is public, and the link it publishes must actually work.
    let feed = http_get_public(
        api_port,
        &format!("/sub/{sub_id}?format=plain&host=127.0.0.1"),
    )
    .expect("feed request");
    assert!(feed.starts_with("HTTP/1.1 200"), "feed status: {feed}");
    let body = feed
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("");
    let entries = subscription::parse_feed(LinkFormat::Plain, body).expect("parses the feed");
    assert_eq!(entries.len(), 1, "one link for the client: {feed}");
    let entry = &entries[0];
    assert_eq!(entry.host, "127.0.0.1");
    assert_eq!(entry.port, inbound_port);
    let password = match &entry.protocol {
        LinkProtocol::Trojan { password } => password.clone(),
        other => panic!("unexpected protocol: {other:?}"),
    };
    assert_eq!(password, "client-password");

    let mut client = tokio::net::TcpStream::connect((entry.host.as_str(), entry.port))
        .await
        .expect("connects through the advertised link");
    trojan::client_handshake(
        &mut client,
        &password,
        &Request {
            command: TrojanCommand::Connect,
            target: target.clone(),
        },
    )
    .await
    .expect("the subscription credential authenticates");
    trojan::client_expect_accept(&mut client)
        .await
        .expect("accept");
    client
        .write_all(b"via the subscription")
        .await
        .expect("writes");
    client.shutdown().await.expect("half-closes");
    let mut echoed = Vec::new();
    client.read_to_end(&mut echoed).await.expect("reads");
    assert_eq!(echoed, b"via the subscription");

    let stats = http_get(api_port, "/api/v1/stats", &token).expect("stats request");
    assert!(
        stats.contains("\"connections\":2"),
        "both connections are counted: {stats}"
    );
    assert!(stats.starts_with("HTTP/1.1 200"), "stats status: {stats}");
    assert!(
        stats.contains("\"tag\":\"trojan-in\""),
        "stats body: {stats}"
    );
    assert!(
        !stats.contains("\"bytes_up\":0"),
        "bytes are counted: {stats}"
    );

    let client_stats =
        http_get(api_port, "/api/v1/stats/clients", &token).expect("client stats request");
    assert!(
        client_stats.starts_with("HTTP/1.1 200"),
        "client stats status: {client_stats}"
    );
    assert!(
        client_stats.contains("\"email\":\"alice@example\""),
        "the client credential is attributed: {client_stats}"
    );
    assert!(
        client_stats.contains("\"inbound_tag\":\"trojan-in\""),
        "the client row names its inbound: {client_stats}"
    );
    assert!(
        !client_stats.contains("\"bytes_up\":0"),
        "the client's bytes are counted: {client_stats}"
    );

    // The scrape endpoint is public and counts the requests this test made.
    let metrics = http_get_public(api_port, "/metrics").expect("metrics request");
    assert!(
        metrics.starts_with("HTTP/1.1 200"),
        "metrics status: {metrics}"
    );
    assert!(
        metrics.contains("# TYPE ordonnanz_http_requests_total counter"),
        "metrics body: {metrics}"
    );
    assert!(
        metrics.contains(
            "ordonnanz_http_requests_total{method=\"GET\",path=\"/api/v1/stats\",status=\"200\"}"
        ),
        "metrics body: {metrics}"
    );

    // Usage recorded by the engine is persisted to the client row.
    let clients = http_get(api_port, "/api/v1/clients", &token).expect("clients request");
    assert!(
        clients.starts_with("HTTP/1.1 200"),
        "clients status: {clients}"
    );
    assert!(
        !clients.contains("\"used_bytes\":0"),
        "the client's usage is persisted: {clients}"
    );

    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&directory);
}
