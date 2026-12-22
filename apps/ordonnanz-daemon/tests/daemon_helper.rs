//! End-to-end: the daemon brings a tunnel up through the real helper, refuses to report
//! connected while invariants fail, and tears everything down again.

#![cfg(target_os = "linux")]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The helper owns one host-wide routing table and nftables table; tests in this binary
/// must not race each other for them.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn helper_binary(daemon: &Path) -> PathBuf {
    daemon.with_file_name("ordonnanz-helper")
}

fn wait_until<F: FnMut() -> bool>(mut condition: F, seconds: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn the_daemon_fails_closed_and_tidies_up() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let daemon = PathBuf::from(env!("CARGO_BIN_EXE_ordonnanzd"));
    let helper = helper_binary(&daemon);
    assert!(
        helper.exists(),
        "build the helper first: cargo build -p ordonnanz-helper"
    );

    let socket = std::env::temp_dir().join(format!("ordonnanzd-{}.sock", std::process::id()));
    let mut helper_process = Command::new(&helper)
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");

    assert!(
        wait_until(|| socket.exists(), 10),
        "the helper binds its socket"
    );

    let dns = ordonnanz_testkit::probe_servers::DnsServer::start(vec![std::net::Ipv4Addr::new(
        203, 0, 113, 53,
    )])
    .expect("dns server binds");
    let stun = ordonnanz_testkit::probe_servers::StunServer::start(
        "198.51.100.9:50000".parse().expect("fixture address"),
    )
    .expect("stun server binds");
    let canary = ordonnanz_testkit::probe_servers::CanaryServer::start().expect("canary binds");

    let interface = format!("ordnzd{}", std::process::id() % 10_000);
    let output = Command::new(&daemon)
        .args([
            "up",
            "--helper-socket",
            &socket.to_string_lossy(),
            "--interface",
            &interface,
            "--server",
            "203.0.113.9:443",
            "--mtu",
            "1420",
            "--probe-dns",
            &dns.address().to_string(),
            "--probe-stun",
            &stun.address().to_string(),
            "--probe-canary",
            &canary.address().to_string(),
        ])
        .output()
        .expect("the daemon runs");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(3),
        "the daemon must exit non-zero; stderr: {stderr}"
    );
    assert!(
        stderr.contains("not connected"),
        "the daemon names its state: {stderr}"
    );
    assert!(
        stderr.contains("LI-5"),
        "the failing invariant is named: {stderr}"
    );
    assert!(
        stderr.contains("failing invariants: LI-5"),
        "only transport protection still fails: {stderr}"
    );
    assert!(
        stdout.contains("proxy readback clean"),
        "LI-12 read back clean proxy configuration: {stdout}"
    );
    assert!(
        stderr.contains("inconclusive invariants: LI-11"),
        "egress cannot be compared without a tunnel: {stderr}"
    );
    assert!(
        !stderr.contains("inconclusive invariants: LI-4") && !stderr.contains("LI-13"),
        "the DNS and canary probes produced evidence: {stderr}"
    );
    assert!(
        stderr.contains("torn down"),
        "the daemon tears down: {stderr}"
    );

    assert!(
        helper_process.try_wait().expect("poll helper").is_none(),
        "the packaged helper keeps serving after a session shutdown"
    );
    let _ = helper_process.kill();
    let _ = helper_process.wait();

    let routes = Command::new("ip")
        .args(["route", "show", "table", "4242"])
        .output()
        .expect("reads the routing table");
    assert!(
        String::from_utf8_lossy(&routes.stdout).trim().is_empty(),
        "no split default route is left behind"
    );
    let rules = Command::new("ip")
        .args(["rule", "show"])
        .output()
        .expect("reads the rules");
    let rules = String::from_utf8_lossy(&rules.stdout).to_string();
    assert!(
        !rules.contains("fwmark 0x1092") && !rules.contains("fwmark 4242"),
        "no policy rules are left behind: {rules}"
    );

    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(!table.status.success(), "the guard table is gone");

    let _ = std::fs::remove_file(&socket);
}

fn start_mock_dns(
    answer: std::net::Ipv4Addr,
) -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let socket = UdpSocket::bind("127.0.0.1:0").expect("mock DNS binds");
    let address = socket.local_addr().expect("mock DNS address");
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 512];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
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
            response.extend_from_slice(&[0x81, 0x80]);
            response.extend_from_slice(&[0x00, 0x01]);
            response.extend_from_slice(&[0x00, 0x01]);
            response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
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

fn start_mock_vless() -> std::net::SocketAddr {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};

    fn resolve_target(target: &ordonnanz_core::Target) -> SocketAddr {
        use ordonnanz_core::Host;
        let (ip, port) = (target.host.clone(), target.port);
        let address = match ip {
            Host::Ipv4(value) => std::net::IpAddr::V4(value),
            Host::Ipv6(value) => std::net::IpAddr::V6(value),
            Host::Domain(name) => {
                use std::net::ToSocketAddrs;
                (name.as_str(), port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut addresses| addresses.next())
                    .map(|socket| socket.ip())
                    .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            }
        };
        SocketAddr::new(address, port)
    }

    fn handle(mut stream: TcpStream) {
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 4096];
        let (request, consumed) = loop {
            let read = match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(read) => read,
            };
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok((request, consumed)) = ordonnanz_protocols::vless::Request::decode(&buffer) {
                break (request, consumed);
            }
        };
        let response = ordonnanz_protocols::vless::Response {
            version: request.version,
            addons: ordonnanz_protocols::vless::Addons::none(),
        }
        .encode()
        .expect("encodes mock response header");
        if stream.write_all(&response).is_err() {
            return;
        }
        if request.command == ordonnanz_protocols::vless::Command::Udp {
            let Some(target) = request.target.as_ref() else {
                return;
            };
            let target = resolve_target(target);
            let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
                return;
            };
            let mut pending = buffer[consumed..].to_vec();
            let mut received = [0_u8; 65535];
            loop {
                while pending.len() >= 2 {
                    let length = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
                    if pending.len() < 2 + length {
                        break;
                    }
                    let payload = pending[2..2 + length].to_vec();
                    pending.drain(..2 + length);
                    if !target.ip().is_loopback() {
                        std::thread::sleep(std::time::Duration::from_secs(3));
                        return;
                    }
                    if socket.send_to(&payload, target).is_err() {
                        return;
                    }
                    if !socket
                        .set_read_timeout(Some(std::time::Duration::from_secs(8)))
                        .is_ok()
                    {
                        return;
                    }
                    let Ok((size, _)) = socket.recv_from(&mut received) else {
                        return;
                    };
                    let mut frame = Vec::with_capacity(2 + size);
                    frame.extend_from_slice(&(size as u16).to_be_bytes());
                    frame.extend_from_slice(&received[..size]);
                    if stream.write_all(&frame).is_err() {
                        return;
                    }
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(read) => pending.extend_from_slice(&chunk[..read]),
                }
            }
        }
        if consumed < buffer.len() && stream.write_all(&buffer[consumed..]).is_err() {
            return;
        }
        loop {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stream.write_all(&chunk[..read]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = stream.flush();
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("mock VLESS binds");
    let address = listener.local_addr().expect("mock address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => {
                    std::thread::spawn(move || handle(stream));
                }
                Err(_) => break,
            }
        }
    });
    address
}

#[test]
fn a_profile_runs_the_flow_loop_and_carries_the_canary_through_the_tunnel() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let daemon = PathBuf::from(env!("CARGO_BIN_EXE_ordonnanzd"));
    let helper = helper_binary(&daemon);
    assert!(
        helper.exists(),
        "build the helper first: cargo build -p ordonnanz-helper"
    );

    let socket = std::env::temp_dir().join(format!("ordonnanzd-flow-{}.sock", std::process::id()));
    let mut helper_process = Command::new(&helper)
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");
    assert!(
        wait_until(|| socket.exists(), 10),
        "the helper binds its socket"
    );

    let mock = start_mock_vless();
    let stun = ordonnanz_testkit::probe_servers::StunServer::start(
        "127.0.0.1:50000".parse().expect("stun address"),
    )
    .expect("stun server binds");
    let answer: std::net::Ipv4Addr = "203.0.113.55".parse().expect("fixture address");
    let (dns_upstream, dns_hits) = start_mock_dns(answer);
    let dir = std::env::temp_dir().join(format!("ordonnanzd-profile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let profile = dir.join("profile.ordn");
    let profile_text = format!(
        r#"{{
          "config_version": 1,
          "outbounds": [
            {{
              "type": "vless",
              "tag": "mock",
              "server": "127.0.0.1",
              "server_port": {},
              "uuid": "00112233-4455-6677-8899-aabbccddeeff",
              "encryption": "none"
            }}
          ],
          "dns": {{
            "servers": [
              {{
                "tag": "test",
                "address": "udp://{}"
              }}
            ],
            "final": "test"
          }},
          "route": {{ "final": "mock" }}
        }}"#,
        mock.port(),
        dns_upstream
    );
    std::fs::write(&profile, profile_text).expect("writes profile");

    let interface = format!("ordnzf{}", std::process::id() % 10_000);
    // 192.0.2.1 is only reachable through the split default route into the TUN, so a
    // successful echo proves the packet crossed the flow loop and the VLESS dialer.
    let output = Command::new(&daemon)
        .args([
            "up",
            "--profile",
            &profile.to_string_lossy(),
            "--helper-socket",
            &socket.to_string_lossy(),
            "--interface",
            &interface,
            "--server",
            &mock.to_string(),
            "--mtu",
            "1420",
            "--probe-dns",
            "192.0.2.53:53",
            "--probe-stun",
            &stun.address().to_string(),
            "--probe-canary",
            "192.0.2.1:4444",
            "--probe-timeout-secs",
            "4",
        ])
        .output()
        .expect("the daemon runs");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("canary echoed 1400 bytes"),
        "the canary crossed the flow loop; stdout: {stdout} stderr: {stderr}"
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "every invariant should pass; stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stdout.contains("stun observed 127.0.0.1:50000"),
        "the STUN probe ran inside the VLESS UDP association: {stdout}"
    );
    assert!(
        stdout.contains("connected; every leak invariant passed"),
        "the daemon reports connected only after all invariants pass: {stdout}"
    );
    assert!(
        stdout.contains("proxy readback clean"),
        "LI-12 read back clean proxy configuration: {stdout}"
    );
    assert!(
        !stderr.contains("LI-13"),
        "the canary evidence is not inconclusive: {stderr}"
    );
    assert!(
        !stderr.contains("LI-5"),
        "the marked transport is reported protected: {stderr}"
    );
    assert!(
        stdout.contains("dns answered by 192.0.2.53:53"),
        "captured DNS was redirected to the local resolver: stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        dns_hits.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the local resolver forwarded the query to the configured upstream"
    );
    assert!(
        !stderr.contains("inconclusive invariants: LI-4")
            && !stderr.contains("inconclusive invariants: LI-11, LI-4"),
        "the resolver identity probe produced evidence: {stderr}"
    );
    assert!(
        !stderr.contains("not connected"),
        "the successful run has no failure report: {stderr}"
    );

    assert!(
        helper_process.try_wait().expect("poll helper").is_none(),
        "the packaged helper keeps serving after a session shutdown"
    );
    let _ = helper_process.kill();
    let _ = helper_process.wait();
    let routes = Command::new("ip")
        .args(["route", "show", "table", "4242"])
        .output()
        .expect("reads the routing table");
    assert!(
        String::from_utf8_lossy(&routes.stdout).trim().is_empty(),
        "no split default route is left behind"
    );
    let rules = Command::new("ip")
        .args(["rule", "show"])
        .output()
        .expect("reads the rules");
    let rules = String::from_utf8_lossy(&rules.stdout).to_string();
    assert!(
        !rules.contains("fwmark 0x1092") && !rules.contains("fwmark 4242"),
        "no policy rules are left behind: {rules}"
    );
    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(!table.status.success(), "the guard table is gone");

    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn profile_file_hot_reload_swaps_and_rolls_back_live() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let daemon = PathBuf::from(env!("CARGO_BIN_EXE_ordonnanzd"));
    let helper = helper_binary(&daemon);
    assert!(
        helper.exists(),
        "build the helper first: cargo build -p ordonnanz-helper"
    );

    let socket =
        std::env::temp_dir().join(format!("ordonnanzd-reload-{}.sock", std::process::id()));
    let mut helper_process = Command::new(&helper)
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");
    assert!(
        wait_until(|| socket.exists(), 10),
        "the helper binds its socket"
    );

    let dir =
        std::env::temp_dir().join(format!("ordonnanzd-reload-profile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    let profile = dir.join("profile.ordn");
    let mock = start_mock_vless();
    let mock_port = mock.port();
    let profile_text = move |rule: bool| {
        let rules = if rule {
            r#","rules":[{"outbound":"direct","domain_suffix":[".local.example"]}]"#
        } else {
            ""
        };
        format!(
            r#"{{
              "config_version": 1,
              "outbounds": [
                {{
                  "type": "vless",
                  "tag": "mock",
                  "server": "127.0.0.1",
                  "server_port": {mock_port},
                  "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                  "encryption": "none"
                }}
              ],
              "dns": {{
                "servers": [{{ "tag": "test", "address": "udp://127.0.0.1:53" }}],
                "final": "test"
              }},
              "route": {{ "final": "mock"{rules} }}
            }}"#
        )
    };
    std::fs::write(&profile, profile_text(false)).expect("writes profile");

    let interface = format!("ordnzr{}", std::process::id() % 10_000);
    let child = Command::new(&daemon)
        .args([
            "up",
            "--profile",
            &profile.to_string_lossy(),
            "--helper-socket",
            &socket.to_string_lossy(),
            "--interface",
            &interface,
            "--mtu",
            "1420",
            "--probe-stun",
            "203.0.113.9:3478",
            "--probe-timeout-secs",
            "10",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the daemon runs");

    let profile_for_thread = profile.clone();
    let interface_for_thread = interface.clone();
    let writer = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let present = Command::new("ip")
                .args(["link", "show", &interface_for_thread])
                .output()
                .map(|output| output.status.success())
                .unwrap_or(false);
            if present {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(400));
        std::fs::write(&profile_for_thread, "{ invalid profile").expect("writes invalid");
        std::thread::sleep(Duration::from_millis(900));
        std::fs::write(&profile_for_thread, profile_text(true)).expect("writes valid update");
    });
    let output = child.wait_with_output().expect("waits for daemon");
    writer.join().expect("writer thread");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("profile reload failed; keeping runtime generation 1"),
        "invalid edit rolls back and keeps generation 1; stdout: {stdout} stderr: {stderr}"
    );
    assert!(
        stdout.contains("profile reloaded; runtime generation 2"),
        "valid edit swaps to generation 2; stdout: {stdout} stderr: {stderr}"
    );
    assert_eq!(output.status.code(), Some(3), "stderr: {stderr}");

    assert!(
        helper_process.try_wait().expect("poll helper").is_none(),
        "the packaged helper keeps serving after a session shutdown"
    );
    let _ = helper_process.kill();
    let _ = helper_process.wait();
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_dir_all(&dir);
}
