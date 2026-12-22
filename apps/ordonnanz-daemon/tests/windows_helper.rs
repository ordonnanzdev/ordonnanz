//! Windows end-to-end: the helper owns Wintun and the daemon runs the shared routed flow
//! loop over the packet channel. Covers probe-gated activation, proxy/direct/reject flows
//! and ledger fields, captured DNS, IPv6 blocking, clean disconnect restoration, and the
//! crash fail-closed state plus the documented `ordonnanz-helper repair` recovery.
#![cfg(target_os = "windows")]
#![allow(clippy::expect_used)]
#![allow(missing_docs)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ordonnanz_control::daemon::{
    ConnectionView, DaemonClient, DownRequest, FlowAttribution, FlowDecision, FlowIngress,
    FlowState, UpRequest,
};
use ordonnanz_platform::windows::windows_program;
use ordonnanz_platform::windows_helper::{connect_helper_pipe, current_process_user_sid};

static SERIAL: Mutex<()> = Mutex::new(());

struct HelperProcess {
    child: Option<Child>,
    pipe: String,
}

impl Drop for HelperProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct DaemonProcess {
    child: Option<Child>,
    pipe: String,
    directory: PathBuf,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl DaemonProcess {
    fn logs(&self) -> String {
        let stdout = std::fs::read_to_string(&self.stdout_path).unwrap_or_default();
        let stderr = std::fs::read_to_string(&self.stderr_path).unwrap_or_default();
        format!("stdout:\n{stdout}\nstderr:\n{stderr}")
    }

    fn kill_now(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn daemon_binary() -> PathBuf {
    std::env::var_os("ORDONNANZ_DAEMON_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_ordonnanzd")))
}

fn helper_binary() -> PathBuf {
    std::env::var_os("ORDONNANZ_HELPER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            daemon_binary()
                .with_file_name(format!("ordonnanz-helper{}", std::env::consts::EXE_SUFFIX))
        })
}

fn wintun_dll() -> PathBuf {
    let path = std::env::var_os("ORDONNANZ_WINTUN_DLL")
        .map(PathBuf::from)
        .unwrap_or_else(|| helper_binary().with_file_name("wintun.dll"));
    assert!(
        path.is_absolute() && path.is_file(),
        "set ORDONNANZ_WINTUN_DLL to the signed Wintun DLL before running this test"
    );
    path
}

fn wait_until<F: FnMut() -> bool>(mut condition: F, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

fn run_powershell(script: &str) -> String {
    let output = Command::new(windows_program("powershell"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()
        .expect("powershell runs");
    assert!(
        output.status.success(),
        "powershell failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

const STATE_SCRIPT: &str = r#"
function Show-State {
    param([string]$Label)
    $fw = (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { $_.Name + ':' + $_.DefaultOutboundAction }) -join ','
    $rules = @(Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue).Count
    $nrpt = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -like 'ordonnanz*' }).Count
    $global = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'ordonnanz' -and $_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1' }).Count
    $adapter = $null -ne (Get-NetAdapter -Name 'ordnzt0' -ErrorAction SilentlyContinue)
    $route = ($null -ne (Get-NetRoute -DestinationPrefix '0.0.0.0/1' -InterfaceAlias 'ordnzt0' -ErrorAction SilentlyContinue)) -and ($null -ne (Get-NetRoute -DestinationPrefix '128.0.0.0/1' -InterfaceAlias 'ordnzt0' -ErrorAction SilentlyContinue))
    $v6 = $null -ne (Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex 1 -ErrorAction SilentlyContinue)
    $addr = $null -ne (Get-NetIPAddress -InterfaceAlias 'ordnzt0' -IPAddress '10.0.0.2' -ErrorAction SilentlyContinue)
    $tunrule = @(Get-NetFirewallRule -DisplayName 'ordonnanz-allow-tun' -ErrorAction SilentlyContinue).Count
    Write-Output ($Label + ':fw=' + $fw + ';rules=' + $rules + ';nrpt=' + $nrpt + ';global=' + $global + ';adapter=' + $adapter + ';route=' + $route + ';v6=' + $v6 + ';addr=' + $addr + ';tunrule=' + $tunrule)
}
Show-State state
"#;

fn host_state() -> String {
    run_powershell(STATE_SCRIPT)
}

fn wfp_filter_count() -> usize {
    let script = r#"
$ErrorActionPreference='SilentlyContinue'
$f = Join-Path $env:TEMP 'ordonnanz-wfp-test.xml'
Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
netsh wfp show filters file=$f | Out-Null
$c = 0
if (Test-Path -LiteralPath $f) {
    $c = @(Select-String -LiteralPath $f -Pattern 'ordonnanz:' -SimpleMatch).Count
    Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
}
Write-Output $c
"#;
    run_powershell(script).trim().parse().unwrap_or(0)
}

fn baseline_expectation(original_fw: &str) -> String {
    format!(
        "state:fw={original_fw};rules=0;nrpt=0;global=0;adapter=False;route=False;v6=False;addr=False;tunrule=0"
    )
}

fn extract_firewall(state: &str) -> String {
    let state = state.strip_prefix("state:").unwrap_or(state);
    let field = state
        .split(';')
        .find_map(|part| part.strip_prefix("fw="))
        .expect("fw field in host state");
    field.to_string()
}

fn start_helper(pipe: &str) -> HelperProcess {
    let helper = helper_binary();
    assert!(
        helper.is_file(),
        "helper binary is missing: {}",
        helper.display()
    );
    let sid = current_process_user_sid().expect("current user SID");
    let dll = wintun_dll();
    let child = Command::new(&helper)
        .args([
            "run",
            "--pipe",
            pipe,
            "--owner-sid",
            &sid,
            "--wintun-dll",
            &dll.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("helper starts");
    let ready = wait_until(
        || connect_helper_pipe(pipe).is_ok(),
        Duration::from_secs(10),
    );
    if !ready {
        let mut process = HelperProcess {
            child: Some(child),
            pipe: pipe.to_string(),
        };
        if let Some(mut child) = process.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        panic!("helper pipe {pipe} did not become ready");
    }
    HelperProcess {
        child: Some(child),
        pipe: pipe.to_string(),
    }
}

fn start_daemon(
    slug: &str,
    helper_pipe: &str,
    profile: &str,
    probes: &[String],
    probe_timeout: &str,
) -> DaemonProcess {
    let directory =
        std::env::temp_dir().join(format!("ordonnanzd-windows-{slug}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let profiles = directory.join("profiles");
    let state = directory.join("state");
    std::fs::create_dir_all(&profiles).expect("profiles dir");
    std::fs::create_dir_all(&state).expect("state dir");
    std::fs::write(profiles.join("work.ordn"), profile).expect("writes profile");
    let control_pipe = format!(r"\\.\pipe\ordonnanz-f2-test-{slug}-{}", std::process::id());
    let stdout_path = directory.join("daemon.out");
    let stderr_path = directory.join("daemon.err");
    let stdout = std::fs::File::create(&stdout_path).expect("daemon stdout file");
    let stderr = std::fs::File::create(&stderr_path).expect("daemon stderr file");
    let mut arguments = vec![
        "serve".to_string(),
        "--socket".to_string(),
        control_pipe.clone(),
        "--profiles-dir".to_string(),
        profiles.to_string_lossy().into_owned(),
        "--state-dir".to_string(),
        state.to_string_lossy().into_owned(),
        "--helper-socket".to_string(),
        helper_pipe.to_string(),
        "--interface".to_string(),
        "ordnzt0".to_string(),
        "--mtu".to_string(),
        "1420".to_string(),
        "--probe-timeout-secs".to_string(),
        probe_timeout.to_string(),
    ];
    arguments.extend(probes.iter().cloned());
    let child = Command::new(daemon_binary())
        .args(&arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("daemon starts");
    let process = DaemonProcess {
        child: Some(child),
        pipe: control_pipe,
        directory,
        stdout_path,
        stderr_path,
    };
    let client = DaemonClient::new(PathBuf::from(&process.pipe));
    let ready = wait_until(|| client.status().is_ok(), Duration::from_secs(20));
    if !ready {
        panic!(
            "daemon did not answer on its control pipe: {}",
            process.logs()
        );
    }
    process
}

fn start_probe_dns() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("probe DNS binds");
    let address = socket.local_addr().expect("probe DNS address");
    let answer: Ipv4Addr = "203.0.113.53".parse().expect("probe DNS answer");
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
            response.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01]);
            response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            response.extend_from_slice(&buffer[12..question_end]);
            response.extend_from_slice(&[
                0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
            ]);
            response.extend_from_slice(&answer.octets());
            let _ = socket.send_to(&response, peer);
        }
    });
    address
}

fn start_probe_stun() -> SocketAddr {
    const MAGIC_COOKIE: u32 = 0x2112_A442;
    let socket = UdpSocket::bind("127.0.0.1:0").expect("probe STUN binds");
    let address = socket.local_addr().expect("probe STUN address");
    let mapped: SocketAddr = "127.0.0.1:50000".parse().expect("mapped address");
    std::thread::spawn(move || {
        let mut buffer = [0_u8; 128];
        loop {
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            if length < 20 {
                continue;
            }
            let SocketAddr::V4(mapped) = mapped else {
                continue;
            };
            let mut response = Vec::with_capacity(32);
            response.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]);
            response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            response.extend_from_slice(&buffer[8..20]);
            response.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
            response.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
            let value = u32::from(*mapped.ip()) ^ MAGIC_COOKIE;
            response.extend_from_slice(&value.to_be_bytes());
            let _ = socket.send_to(&response, peer);
        }
    });
    address
}

fn start_mock_dns(answer: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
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
            let mut labels = Vec::new();
            while cursor < length {
                let label = usize::from(buffer[cursor]);
                cursor += 1;
                if label == 0 {
                    break;
                }
                if label > 63 || cursor + label > length {
                    labels.clear();
                    break;
                }
                if let Ok(text) = std::str::from_utf8(&buffer[cursor..cursor + label]) {
                    labels.push(text.to_ascii_lowercase());
                }
                cursor += label;
            }
            let question_end = cursor + 4;
            if question_end > length {
                continue;
            }
            let name = labels.join(".");
            let mut response = Vec::with_capacity(64);
            response.extend_from_slice(&buffer[0..2]);
            response.extend_from_slice(&[0x81, 0x80]);
            response.extend_from_slice(&[0x00, 0x01]);
            if name == "canary.example" {
                response.extend_from_slice(&[0x00, 0x01]);
                response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                response.extend_from_slice(&buffer[12..question_end]);
                response.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                ]);
                response.extend_from_slice(&answer.octets());
                counter.fetch_add(1, Ordering::SeqCst);
            } else {
                response[3] = 0x83;
                response.extend_from_slice(&[0x00, 0x00]);
                response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                response.extend_from_slice(&buffer[12..question_end]);
            }
            let _ = socket.send_to(&response, peer);
        }
    });
    (address, hits)
}

fn start_mock_vless() -> SocketAddr {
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
                    .unwrap_or(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST))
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
                        std::thread::sleep(Duration::from_secs(3));
                        return;
                    }
                    if socket.send_to(&payload, target).is_err() {
                        return;
                    }
                    if socket
                        .set_read_timeout(Some(Duration::from_secs(8)))
                        .is_err()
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

fn profile_text(mock: SocketAddr, dns_upstream: SocketAddr) -> String {
    format!(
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
          "route": {{
            "rules": [
              {{
                "outbound": "reject",
                "ip_cidr": [
                  "198.51.100.0/24",
                  "224.0.0.0/4",
                  "239.0.0.0/8",
                  "255.255.255.255/32",
                  "10.0.0.0/8",
                  "169.254.0.0/16",
                  "0.0.0.0/8",
                  "ff00::/8",
                  "fe80::/10"
                ]
              }},
              {{ "outbound": "direct", "ip_cidr": ["203.0.113.0/24"] }}
            ],
            "final": "mock"
          }}
        }}"#,
        mock.port(),
        dns_upstream
    )
}

fn probe_arguments(dns_probe: SocketAddr, stun: SocketAddr, canary: &str) -> Vec<String> {
    vec![
        "--probe-dns".to_string(),
        dns_probe.to_string(),
        "--probe-stun".to_string(),
        stun.to_string(),
        "--probe-canary".to_string(),
        canary.to_string(),
    ]
}

fn find_closed_flow(
    client: &DaemonClient,
    probe: FlowDecision,
    target: SocketAddr,
    timeout: Duration,
) -> ConnectionView {
    let destination = target.to_string();
    let deadline = Instant::now() + timeout;
    loop {
        let snapshot = client
            .connections()
            .unwrap_or_else(|error| panic!("{probe:?} probe connections failed: {error}"));
        if let Some(flow) = snapshot
            .recent
            .iter()
            .find(|flow| flow.destination == destination)
        {
            return flow.clone();
        }
        if Instant::now() >= deadline {
            // Other applications can share the adapter. Never dump their flow records.
            let active = snapshot
                .connections
                .iter()
                .filter(|flow| flow.destination == destination)
                .count();
            panic!(
                "{probe:?} probe missing from closed flows after {timeout:?}; matching active={active}, recent total={}",
                snapshot.recent.len()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn windows_tun_session_carries_flows_observes_ledger_and_restores_host_state() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let original_state = host_state();
    let original_fw = extract_firewall(&original_state);
    let expected_clean = baseline_expectation(&original_fw);

    let helper = start_helper(&format!(
        r"\\.\pipe\ordonnanz-f2-main-{}",
        std::process::id()
    ));
    let mock = start_mock_vless();
    let answer: Ipv4Addr = "192.0.2.55".parse().expect("fixture answer");
    let (dns_upstream, dns_hits) = start_mock_dns(answer);
    let probe_dns = start_probe_dns();
    let stun = start_probe_stun();
    let profile = profile_text(mock, dns_upstream);
    let probes = probe_arguments(probe_dns, stun, "192.0.2.1:4444");
    let mut daemon = start_daemon("main", &helper.pipe, &profile, &probes, "6");
    let client = DaemonClient::new(PathBuf::from(&daemon.pipe));

    let capabilities = client
        .settings_capabilities()
        .unwrap_or_else(|error| panic!("capabilities failed: {error}\n{}", daemon.logs()));
    let tun = capabilities
        .capabilities
        .iter()
        .find(|capability| capability.key == "connection.tun")
        .expect("connection.tun capability");
    assert!(
        tun.supported,
        "Windows helper pipe enables TUN: {}",
        tun.detail
    );
    assert!(
        tun.detail.contains("tun+local-proxy") && tun.detail.contains("Wintun"),
        "capability detail names implemented Windows modes: {}",
        tun.detail
    );

    let status = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
        })
        .unwrap_or_else(|error| panic!("up failed: {error}\n{}", daemon.logs()));
    assert_eq!(status.state, "active", "probes passed before activation");
    let active_state = host_state();
    assert!(
        active_state.contains("adapter=True;route=True;v6=True;addr=True"),
        "Wintun adapter, default route, IPv6 blackhole and address are active: {active_state}"
    );
    assert!(
        active_state.contains("nrpt=1;global=1"),
        "global NRPT capture rule points at the loopback resolver: {active_state}"
    );
    assert!(
        active_state.contains(&format!(
            "fw={original_fw};rules=0;nrpt=1;global=1;adapter=True;route=True;v6=True;addr=True;tunrule=0"
        )),
        "Windows Firewall profile defaults stay untouched while the WFP guard is active: {active_state}"
    );
    assert_eq!(
        wfp_filter_count(),
        16,
        "persistent WFP guard, loopback, DHCP, Wintun permit and strict-route DNS filters are installed"
    );

    // Captured DNS through the Windows resolver and NRPT rule.
    let resolved = run_powershell(
        "$ErrorActionPreference='Stop'; $r = Resolve-DnsName -Name canary.example -Type A -DnsOnly -ErrorAction Stop; ($r | Where-Object { $_.Type -eq 'A' } | Select-Object -First 1).IPAddress",
    );
    assert!(
        resolved.contains("192.0.2.55"),
        "system resolver returned the mock captured answer: {resolved}"
    );
    assert!(
        dns_hits.load(Ordering::SeqCst) > 0,
        "local resolver forwarded the captured DNS query through the VLESS UDP path"
    );

    // Proxy flow through TUN: echo through the mock VLESS server.
    let target: SocketAddr = "192.0.2.55:80".parse().expect("proxy target");
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5))
        .unwrap_or_else(|error| panic!("proxy target connect failed: {error}\n{}", daemon.logs()));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
        .write_all(b"windows-tun-proxy")
        .expect("writes proxy payload");
    let mut echoed = [0_u8; 17];
    stream
        .read_exact(&mut echoed)
        .expect("reads echoed proxy payload");
    assert_eq!(&echoed, b"windows-tun-proxy");
    drop(stream);
    let proxy_flow = find_closed_flow(&client, FlowDecision::Proxy, target, Duration::from_secs(8));
    assert_eq!(proxy_flow.decision, FlowDecision::Proxy);
    assert_eq!(proxy_flow.attribution, FlowAttribution::Resolved);
    assert!(
        proxy_flow
            .app
            .as_ref()
            .is_some_and(|app| !app.name.is_empty())
    );
    assert_eq!(proxy_flow.ingress, Some(FlowIngress::Tun));
    assert_eq!(proxy_flow.domain.as_deref(), Some("canary.example"));
    assert!(proxy_flow.bytes_up >= 17 && proxy_flow.bytes_down >= 17);
    assert_eq!(proxy_flow.state, FlowState::Closed);

    // Reject flow: blocked attempt carries zero bytes and stays visible.
    let rejected: SocketAddr = "198.51.100.10:80".parse().expect("reject target");
    let mut rejected_stream = TcpStream::connect_timeout(&rejected, Duration::from_secs(5))
        .expect("host TCP handshake reaches the netstack");
    let _ = rejected_stream.write_all(b"blocked");
    let mut rejected_buffer = [0_u8; 16];
    assert!(
        rejected_stream.read(&mut rejected_buffer).is_err()
            || rejected_buffer.iter().all(|byte| *byte == 0),
        "reject flow closes without carrying payload"
    );
    drop(rejected_stream);
    let blocked_flow = find_closed_flow(
        &client,
        FlowDecision::Block,
        rejected,
        Duration::from_secs(8),
    );
    assert_eq!(blocked_flow.decision, FlowDecision::Block);
    assert_eq!(blocked_flow.bytes_up, 0);
    assert_eq!(blocked_flow.bytes_down, 0);
    assert_ne!(blocked_flow.attribution, FlowAttribution::Unsupported);

    // Direct flow: the decision is recorded whether the physical target accepts or not;
    // some NAT gateways answer TEST-NET destinations, leaving the direct flow active.
    let direct: SocketAddr = "203.0.113.10:80".parse().expect("direct target");
    let mut direct_stream = TcpStream::connect_timeout(&direct, Duration::from_secs(5))
        .expect("direct probe TCP handshake reaches the local netstack");
    let _ = direct_stream.write_all(b"direct");
    drop(direct_stream);
    let direct_deadline = Instant::now() + Duration::from_secs(10);
    let direct_flow = loop {
        let snapshot = client
            .connections()
            .unwrap_or_else(|error| panic!("direct probe connections failed: {error}"));
        if let Some(flow) = snapshot
            .connections
            .iter()
            .chain(snapshot.recent.iter())
            .find(|flow| flow.destination == direct.to_string())
        {
            break flow.clone();
        }
        if Instant::now() >= direct_deadline {
            panic!(
                "Direct probe missing from active and closed flows after 10s; recent total={}",
                snapshot.recent.len()
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(direct_flow.decision, FlowDecision::Direct);
    assert_eq!(direct_flow.ingress, Some(FlowIngress::Tun));

    let connections = client
        .connections()
        .unwrap_or_else(|error| panic!("connections failed: {error}\n{}", daemon.logs()));
    assert!(connections.summary.session.proxy >= 1);
    assert!(connections.summary.session.blocked >= 1);
    assert!(connections.summary.session.direct >= 1);
    assert!(connections.summary.session_bytes.proxy.up >= 17);
    assert!(connections.summary.session_bytes.proxy.down >= 17);
    assert_eq!(connections.summary.session_bytes.blocked.up, 0);
    assert_eq!(connections.summary.session_bytes.blocked.down, 0);
    let traffic = client
        .traffic()
        .unwrap_or_else(|error| panic!("traffic failed: {error}\n{}", daemon.logs()));
    assert!(traffic.session_bytes_up > 0 && traffic.session_bytes_down > 0);

    // Normal disconnect restores every host change captured at start.
    let down = client
        .down(&DownRequest { force: Some(false) })
        .unwrap_or_else(|error| panic!("down failed: {error}\n{}", daemon.logs()));
    assert_eq!(down.state, "idle");
    let restored = host_state();
    assert_eq!(
        restored, expected_clean,
        "clean disconnect restores routes, DNS, firewall profiles and removes the adapter"
    );
    assert_eq!(
        wfp_filter_count(),
        0,
        "clean disconnect releases the ordonnanz-owned WFP filters"
    );

    // Second session, then crash the daemon without a clean down: the guard stays closed
    // and the documented helper repair workflow clears the session.
    let second_up = client
        .up(&UpRequest {
            profile: Some("work".to_string()),
            wait: Some(true),
        })
        .unwrap_or_else(|error| panic!("second up failed: {error}\n{}", daemon.logs()));
    assert_eq!(second_up.state, "active");
    daemon.kill_now();
    let failed_state = host_state();
    assert!(
        failed_state.contains(&format!("fw={original_fw};rules=0;nrpt=1;global=1"))
            && failed_state.contains("tunrule=0"),
        "crash leaves the persistent WFP guard installed instead of open without touching Windows Firewall profiles: {failed_state}"
    );
    assert_eq!(
        wfp_filter_count(),
        16,
        "persistent WFP guard and strict-route filters survive a daemon crash"
    );
    let repair = Command::new(helper_binary())
        .args(["repair", "--pipe", &helper.pipe])
        .output()
        .expect("helper repair runs");
    assert!(
        repair.status.success(),
        "helper repair recovers: {}",
        String::from_utf8_lossy(&repair.stderr)
    );
    assert!(
        wait_until(
            || host_state() == expected_clean && wfp_filter_count() == 0,
            Duration::from_secs(10)
        ),
        "documented repair restores the pre-session host state and removes WFP filters; got {} (wfp {})",
        host_state(),
        wfp_filter_count()
    );
    drop(helper);
}

#[test]
fn windows_probe_failure_is_not_reported_active_and_restores_host_state() {
    let _guard = SERIAL.lock().expect("serial test lock");
    let original_state = host_state();
    let original_fw = extract_firewall(&original_state);
    let expected_clean = baseline_expectation(&original_fw);

    let helper = start_helper(&format!(
        r"\\.\pipe\ordonnanz-f2-fail-{}",
        std::process::id()
    ));
    let mock = start_mock_vless();
    let answer: Ipv4Addr = "192.0.2.56".parse().expect("fixture answer");
    let (dns_upstream, _dns_hits) = start_mock_dns(answer);
    let probe_dns = start_probe_dns();
    let stun = start_probe_stun();
    let profile = profile_text(mock, dns_upstream);
    // A closed loopback port makes the canary probe fail deterministically.
    let probes = probe_arguments(probe_dns, stun, "127.0.0.1:9");
    let daemon = start_daemon("fail", &helper.pipe, &profile, &probes, "3");
    let client = DaemonClient::new(PathBuf::from(&daemon.pipe));
    let result = client.up(&UpRequest {
        profile: Some("work".to_string()),
        wait: Some(true),
    });
    assert!(
        result.is_err(),
        "failed probe never returns an active status"
    );
    let status = client
        .status()
        .unwrap_or_else(|error| panic!("status failed: {error}\n{}", daemon.logs()));
    assert_ne!(status.state, "active");
    assert_eq!(status.state, "error");
    assert!(
        wait_until(
            || host_state() == expected_clean && wfp_filter_count() == 0,
            Duration::from_secs(10)
        ),
        "failed probe teardown restores host state and removes WFP filters; got {} (wfp {})",
        host_state(),
        wfp_filter_count()
    );
    drop(helper);
}
