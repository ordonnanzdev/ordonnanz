//! End-to-end: the real helper binary, the real envelope, a real TUN descriptor received
//! over `SCM_RIGHTS`, a real route and nftables table, all inside the privileged Linux
//! container.

#![cfg(target_os = "linux")]

use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ordonnanz_ipc::{Envelope, RejectReason, Reply, Request, Response, Route};
use ordonnanz_platform::linux::helper_client;

/// The helper owns the host-wide routing table and nftables table; tests in this binary
/// that mutate them must not overlap.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!("ordonnanz-helper-{}.sock", std::process::id()))
}

fn wait_for_socket(path: &Path, helper: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        if let Ok(Some(_)) = helper.try_wait() {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

fn send(
    stream: &mut UnixStream,
    envelope: &Envelope,
) -> io::Result<(Reply, Option<std::os::fd::OwnedFd>)> {
    helper_client::request(stream, envelope)
}

#[test]
fn the_helper_passes_the_tun_descriptor_and_applies_routes_and_rules() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let socket = socket_path();
    let mut helper = Command::new(env!("CARGO_BIN_EXE_ordonnanz-helper"))
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");

    assert!(
        wait_for_socket(&socket, &mut helper),
        "the helper binds its socket"
    );
    // The socket is reachable for the SO_PEERCRED + polkit authorization step; the
    // containing directory is helper-owned and the helper rejects unauthorized peers.
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&socket)
        .expect("socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o666,
        "the helper socket is reachable for polkit authorization"
    );

    let mut stream = helper_client::connect(&socket.to_string_lossy()).expect("connects");

    let interface = format!("ordnzh{}", std::process::id() % 10_000);
    let (opened, descriptor) = send(
        &mut stream,
        &Envelope::new(
            1,
            Request::OpenTun {
                name: interface.clone(),
                mtu: 1420,
            },
        ),
    )
    .expect("open tun round trip");

    let descriptor = descriptor.expect("the tun reply carries a descriptor");
    let metadata = std::fs::metadata(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
        .expect("the received descriptor is open");
    assert!(
        metadata.file_type().is_char_device(),
        "the received descriptor is a character device"
    );

    match opened.response {
        Response::Tun(info) => {
            assert_eq!(info.name, interface);
            assert_eq!(info.mtu, 1420);
        }
        other => panic!("expected a tun reply, got {other:?}"),
    }

    let route = Route {
        destination: "10.99.0.0/16".to_string(),
        gateway: None,
        interface: interface.clone(),
        metric: 5000,
    };
    let (applied, no_descriptor) = send(
        &mut stream,
        &Envelope::new(
            2,
            Request::ApplyRoutes {
                routes: vec![route.clone()],
            },
        ),
    )
    .expect("apply routes round trip");
    assert_eq!(applied.response, Response::Ok);
    assert!(no_descriptor.is_none());

    let shown = Command::new("ip")
        .args(["route", "show", "table", "4242"])
        .output()
        .expect("reads the routing table");
    let shown = String::from_utf8_lossy(&shown.stdout).to_string();
    assert!(shown.contains(&interface), "route is installed: {shown}");
    let rules = Command::new("ip")
        .args(["rule", "show"])
        .output()
        .expect("reads the rules");
    let rules = String::from_utf8_lossy(&rules.stdout).to_string();
    assert!(
        rules.contains("fwmark 0x1092 lookup main") || rules.contains("fwmark 4242 lookup main"),
        "transport mark rule is installed: {rules}"
    );

    let (reconciled, _) = send(
        &mut stream,
        &Envelope::new(
            3,
            Request::Reconcile {
                routes: vec![route],
            },
        ),
    )
    .expect("reconcile round trip");
    assert_eq!(reconciled.response, Response::Ok);

    let (firewall, _) = send(
        &mut stream,
        &Envelope::new(
            4,
            Request::ApplyFirewall {
                rules: vec!["counter".to_string()],
                allowed_marks: vec![31],
            },
        ),
    )
    .expect("firewall round trip");
    assert_eq!(firewall.response, Response::Ok);

    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(table.status.success(), "the table exists");
    let text = String::from_utf8_lossy(&table.stdout).to_string();
    assert!(text.contains("chain output"), "ruleset: {text}");
    assert!(text.contains("policy drop"), "ruleset: {text}");

    let (captured, _) = send(
        &mut stream,
        &Envelope::new(
            5,
            Request::SetDnsCapture {
                enabled: true,
                redirect_port: None,
            },
        ),
    )
    .expect("capture round trip");
    assert_eq!(captured.response, Response::Ok);
    let with_capture = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    let with_capture = String::from_utf8_lossy(&with_capture.stdout).to_string();
    assert!(
        with_capture.contains("udp dport 53 drop"),
        "ruleset: {with_capture}"
    );
    assert!(
        with_capture.contains("tcp dport 853 drop"),
        "ruleset: {with_capture}"
    );

    // A request built for an older snapshot must be refused, not applied.
    let (stale, _) =
        send(&mut stream, &Envelope::new(4, Request::Shutdown)).expect("stale round trip");
    assert_eq!(
        stale.response,
        Response::Rejected {
            reason: RejectReason::StaleSnapshot {
                offered: 4,
                current: 5
            }
        }
    );

    let (redirected, _) = send(
        &mut stream,
        &Envelope::new(
            6,
            Request::SetDnsCapture {
                enabled: true,
                redirect_port: Some(5353),
            },
        ),
    )
    .expect("redirect capture round trip");
    assert_eq!(redirected.response, Response::Ok);
    let with_redirect = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    let with_redirect = String::from_utf8_lossy(&with_redirect.stdout).to_string();
    assert!(
        with_redirect.contains("chain dns_redirect"),
        "redirect chain: {with_redirect}"
    );
    assert!(
        with_redirect.contains("udp dport 53 dnat ip to 127.0.0.1:5353"),
        "redirect rule: {with_redirect}"
    );

    let (uncaptured, _) = send(
        &mut stream,
        &Envelope::new(
            7,
            Request::SetDnsCapture {
                enabled: false,
                redirect_port: None,
            },
        ),
    )
    .expect("capture disable round trip");
    assert_eq!(uncaptured.response, Response::Ok);
    let without_capture = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    let without_capture = String::from_utf8_lossy(&without_capture.stdout).to_string();
    assert!(
        !without_capture.contains("udp dport 53 drop"),
        "ruleset: {without_capture}"
    );
    assert!(
        !without_capture.contains("dns_redirect"),
        "redirect chain is removed: {without_capture}"
    );

    let (shutdown, _) =
        send(&mut stream, &Envelope::new(8, Request::Shutdown)).expect("shutdown round trip");
    assert_eq!(shutdown.response, Response::Ok);
    // The received descriptor stays valid after the helper tears down the session: it is ours.
    assert!(descriptor.as_raw_fd() >= 0);
    // The packaged helper stays alive for the next daemon session.
    assert!(
        helper.try_wait().expect("poll helper").is_none(),
        "helper exits after a session shutdown"
    );
    let mut second_session =
        helper_client::connect(&socket.to_string_lossy()).expect("connects after shutdown");
    let (fresh, _) = send(
        &mut second_session,
        &Envelope::new(
            1,
            Request::SetDnsCapture {
                enabled: false,
                redirect_port: None,
            },
        ),
    )
    .expect("fresh snapshot accepted after reconnect");
    assert_eq!(
        fresh.response,
        Response::Ok,
        "snapshot sequence must restart at 1 for each connection"
    );
    let (second_shutdown, _) = send(&mut second_session, &Envelope::new(2, Request::Shutdown))
        .expect("second shutdown round trip");
    assert_eq!(second_shutdown.response, Response::Ok);
    let _ = helper.kill();
    let _ = helper.wait();

    let shown = Command::new("ip")
        .args(["route", "show", "table", "4242"])
        .output()
        .expect("reads the routing table");
    assert!(
        String::from_utf8_lossy(&shown.stdout).trim().is_empty(),
        "the route is gone"
    );
    let rules = Command::new("ip")
        .args(["rule", "show"])
        .output()
        .expect("reads the rules");
    let rules = String::from_utf8_lossy(&rules.stdout).to_string();
    assert!(
        !rules.contains("fwmark 0x1092") && !rules.contains("fwmark 4242"),
        "the policy rules are gone: {rules}"
    );

    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(!table.status.success(), "the table is gone");

    let _ = std::fs::remove_file(&socket);
}

#[test]
fn allow_direct_installs_firewall_permit_and_policy_rule_and_cleans_up() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let socket = socket_path().with_file_name(format!(
        "ordonnanz-helper-direct-{}.sock",
        std::process::id()
    ));
    let mut helper = Command::new(env!("CARGO_BIN_EXE_ordonnanz-helper"))
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");
    assert!(
        wait_for_socket(&socket, &mut helper),
        "the helper binds its socket"
    );
    let mut stream = helper_client::connect(&socket.to_string_lossy()).expect("connects");
    let interface = format!("ordnzd{}", std::process::id() % 10_000);
    let (opened, _) = send(
        &mut stream,
        &Envelope::new(
            1,
            Request::OpenTun {
                name: interface,
                mtu: 1420,
            },
        ),
    )
    .expect("open tun round trip");
    assert!(matches!(opened.response, Response::Tun(_)));
    let (firewall, _) = send(
        &mut stream,
        &Envelope::new(
            2,
            Request::ApplyFirewall {
                rules: Vec::new(),
                allowed_marks: Vec::new(),
            },
        ),
    )
    .expect("firewall round trip");
    assert_eq!(firewall.response, Response::Ok);

    let v4: std::net::SocketAddr = "203.0.113.10:443".parse().expect("v4");
    let v6: std::net::SocketAddr = "[2001:db8::10]:443".parse().expect("v6");
    for (snapshot, destination) in [(3, v4), (4, v4), (5, v6)] {
        let (reply, _) = send(
            &mut stream,
            &Envelope::new(snapshot, Request::AllowDirect { destination }),
        )
        .expect("direct permit round trip");
        assert_eq!(reply.response, Response::Ok, "snapshot {snapshot}");
    }

    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(table.status.success(), "the table exists");
    let text = String::from_utf8_lossy(&table.stdout).to_string();
    assert!(
        text.contains("ip daddr 203.0.113.10 accept"),
        "IPv4 direct permit: {text}"
    );
    assert!(
        text.contains("ip6 daddr 2001:db8::10 accept"),
        "IPv6 direct permit: {text}"
    );
    let rules_v4 = Command::new("ip")
        .args(["-4", "rule", "show"])
        .output()
        .expect("reads IPv4 rules");
    let rules_v4 = String::from_utf8_lossy(&rules_v4.stdout).to_string();
    assert!(
        rules_v4.contains("203.0.113.10") && rules_v4.contains("lookup main"),
        "IPv4 direct policy rule: {rules_v4}"
    );
    let rules_v6 = Command::new("ip")
        .args(["-6", "rule", "show"])
        .output()
        .expect("reads IPv6 rules");
    let rules_v6 = String::from_utf8_lossy(&rules_v6.stdout).to_string();
    assert!(
        rules_v6.contains("2001:db8::10") && rules_v6.contains("lookup main"),
        "IPv6 direct policy rule: {rules_v6}"
    );

    let (shutdown, _) =
        send(&mut stream, &Envelope::new(6, Request::Shutdown)).expect("shutdown round trip");
    assert_eq!(shutdown.response, Response::Ok);
    assert!(
        helper.try_wait().expect("poll helper").is_none(),
        "helper stays alive after session shutdown"
    );
    let _ = helper.kill();
    let _ = helper.wait();
    let rules_v4 = Command::new("ip")
        .args(["-4", "rule", "show"])
        .output()
        .expect("reads IPv4 rules");
    assert!(
        !String::from_utf8_lossy(&rules_v4.stdout).contains("203.0.113.10"),
        "IPv4 direct policy rule is removed"
    );
    let rules_v6 = Command::new("ip")
        .args(["-6", "rule", "show"])
        .output()
        .expect("reads IPv6 rules");
    assert!(
        !String::from_utf8_lossy(&rules_v6.stdout).contains("2001:db8::10"),
        "IPv6 direct policy rule is removed"
    );
    let table = Command::new("nft")
        .args(["list", "table", "inet", "ordonnanz"])
        .output()
        .expect("reads the ruleset");
    assert!(!table.status.success(), "the guard table is gone");
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn mark_socket_request_applies_only_known_marks() {
    let socket =
        socket_path().with_file_name(format!("ordonnanz-helper-mark-{}.sock", std::process::id()));
    let mut helper = Command::new(env!("CARGO_BIN_EXE_ordonnanz-helper"))
        .arg(&socket)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper starts");
    assert!(
        wait_for_socket(&socket, &mut helper),
        "the helper binds its socket"
    );
    let mut stream = helper_client::connect(&socket.to_string_lossy()).expect("connects");
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("binds udp socket");

    let (marked, reply_descriptor) = helper_client::request_with_descriptor(
        &mut stream,
        &Envelope::new(1, Request::MarkSocket { mark: 4242 }),
        Some(udp.as_raw_fd()),
    )
    .expect("mark request round trip");
    assert_eq!(marked.response, Response::Ok);
    assert!(reply_descriptor.is_none());
    let mut observed: u32 = 0;
    let mut length = std::mem::size_of::<u32>() as libc::socklen_t;
    // SAFETY: the udp socket descriptor is open and the output u32 buffer is valid.
    let result = unsafe {
        libc::getsockopt(
            udp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mut observed as *mut u32).cast(),
            &mut length,
        )
    };
    assert_eq!(
        result,
        0,
        "getsockopt SO_MARK: {}",
        io::Error::last_os_error()
    );
    assert_eq!(observed, 4242);

    let (unsupported, _) = helper_client::request_with_descriptor(
        &mut stream,
        &Envelope::new(2, Request::MarkSocket { mark: 7 }),
        Some(udp.as_raw_fd()),
    )
    .expect("unsupported mark round trip");
    assert!(matches!(
        unsupported.response,
        Response::Rejected {
            reason: RejectReason::Invalid { .. }
        }
    ));

    let (missing, _) = send(
        &mut stream,
        &Envelope::new(3, Request::MarkSocket { mark: 4242 }),
    )
    .expect("missing descriptor round trip");
    assert!(matches!(
        missing.response,
        Response::Rejected {
            reason: RejectReason::Invalid { .. }
        }
    ));

    let (shutdown, _) =
        send(&mut stream, &Envelope::new(4, Request::Shutdown)).expect("shutdown round trip");
    assert_eq!(shutdown.response, Response::Ok);
    assert!(
        helper.try_wait().expect("poll helper").is_none(),
        "helper keeps serving after a session shutdown"
    );
    let _ = helper.kill();
    let _ = helper.wait();
    let _ = std::fs::remove_file(&socket);
}
