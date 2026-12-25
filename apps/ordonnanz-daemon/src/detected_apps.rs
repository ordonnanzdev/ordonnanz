//! Detection of third-party VPN, proxy core and proxy panel software, plus orphan cleanup.
//!
//! Detection matches running processes, listening sockets and installed application, service
//! or binary entries against a small signature catalog. Detection itself changes no state,
//! reads no configuration files and inspects no traffic: only process names, parent links,
//! executable paths, listening port numbers and installed entry names are inspected, and
//! every finding keeps the evidence that produced it. Missing tools or permission failures
//! are reported as notes instead of being inferred. Orphan cleanup is separate: it only acts
//! on confirmed leftovers (a core whose client is gone, or a system proxy pointing at a dead
//! loopback port) and never touches a live client's processes or settings.

use std::collections::{BTreeMap, BTreeSet};

use ordonnanz_control::daemon::{
    DetectedAppView, NetworkConflictView, NetworkInterfaceView, NetworkProxyView, NetworkRouteView,
    OrphanCleanupAction, OrphanFindingView,
};

/// One known third-party VPN or proxy signature.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Signature {
    /// Stable detector identifier.
    pub id: &'static str,
    /// Display name reported as factual detection data.
    pub name: &'static str,
    /// Category: `proxy-core`, `vpn-client` or `proxy-panel`.
    pub kind: &'static str,
    /// Lowercase executable basenames that identify the software.
    pub executables: &'static [&'static str],
    /// Lowercase substrings in executable paths, app bundles, services or binaries.
    pub markers: &'static [&'static str],
}

/// Known third-party VPN and proxy signatures, most specific first.
pub(crate) const SIGNATURES: &[Signature] = &[
    Signature {
        id: "v2rayn",
        name: "v2rayN",
        kind: "vpn-client",
        executables: &["v2rayn"],
        markers: &["v2rayn"],
    },
    Signature {
        id: "v2rayu",
        name: "V2rayU",
        kind: "vpn-client",
        executables: &["v2rayu"],
        markers: &["v2rayu"],
    },
    Signature {
        id: "xray-core",
        name: "Xray-core",
        kind: "proxy-core",
        executables: &["xray"],
        markers: &["xray"],
    },
    Signature {
        id: "sing-box",
        name: "sing-box",
        kind: "proxy-core",
        executables: &["sing-box"],
        markers: &["sing-box"],
    },
    Signature {
        id: "v2ray",
        name: "V2Ray",
        kind: "proxy-core",
        executables: &["v2ray"],
        markers: &["v2ray"],
    },
    Signature {
        id: "mihomo",
        name: "Mihomo / Clash",
        kind: "proxy-core",
        executables: &[
            "mihomo",
            "clash",
            "clash-meta",
            "clash-verge",
            "clash-verge-service",
            "clashx",
            "clash-nyanpasu",
        ],
        markers: &["mihomo", "clash"],
    },
    Signature {
        id: "throne",
        name: "Throne",
        kind: "vpn-client",
        executables: &["throne"],
        markers: &["throne"],
    },
    Signature {
        id: "x-ui",
        name: "3x-ui / x-ui",
        kind: "proxy-panel",
        executables: &["x-ui"],
        markers: &["x-ui"],
    },
    Signature {
        id: "hiddify",
        name: "Hiddify",
        kind: "vpn-client",
        executables: &["hiddify", "hiddify-cli", "hiddify-core"],
        markers: &["hiddify"],
    },
    Signature {
        id: "nekoray",
        name: "NekoRay / NekoBox",
        kind: "vpn-client",
        executables: &["nekoray", "nekoray_core", "nekobox", "nekobox_core"],
        markers: &["nekoray", "nekobox"],
    },
    Signature {
        id: "karing",
        name: "Karing",
        kind: "vpn-client",
        executables: &["karing"],
        markers: &["karing"],
    },
    Signature {
        id: "hysteria",
        name: "Hysteria",
        kind: "proxy-core",
        executables: &["hysteria"],
        markers: &["hysteria"],
    },
    Signature {
        id: "trojan",
        name: "Trojan",
        kind: "proxy-core",
        executables: &["trojan", "trojan-go"],
        markers: &["trojan"],
    },
    Signature {
        id: "naiveproxy",
        name: "NaiveProxy",
        kind: "proxy-core",
        executables: &["naive", "naiveproxy"],
        markers: &["naiveproxy"],
    },
    Signature {
        id: "shadowsocks",
        name: "Shadowsocks",
        kind: "proxy-core",
        executables: &[
            "ss-local",
            "ss-server",
            "sslocal",
            "ssserver",
            "ssservice",
            "shadowsocks",
            "shadowsocks-rust",
            "shadowsocks-libev",
        ],
        markers: &["shadowsocks"],
    },
];

/// One process observed in the OS process table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RunningProcess {
    /// Process identifier.
    pub pid: u32,
    /// Parent process identifier; equals `pid` when the OS did not report a parent.
    pub ppid: u32,
    /// Executable path when available, otherwise the process name.
    pub command: String,
}

/// One local TCP listening socket attributed to its owner when the OS reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listener {
    /// Owning process identifier when known.
    pub pid: Option<u32>,
    /// Local listening port.
    pub port: u16,
}

/// One installed application, service or binary candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InstalledItem {
    /// How it was installed: `app`, `service` or `binary`.
    pub source: &'static str,
    /// Bundle, unit or binary file name.
    pub name: String,
    /// Filesystem path when known.
    pub path: Option<String>,
}

/// Daemon state needed to tell a third-party conflict from ordonnanz's own behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConflictContext {
    /// Port configured for the ordonnanz local mixed proxy.
    pub local_proxy_port: u16,
    /// Whether an ordonnanz tunnel is active now.
    pub tunnel_active: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PlatformObservations {
    /// Processes observed in the OS process table with parent links.
    pub processes: Vec<RunningProcess>,
    /// Local TCP listening sockets attributed to their owning pid when known.
    pub listeners: Vec<Listener>,
    /// Installed applications, services and binaries matched against the catalog.
    pub installed: Vec<InstalledItem>,
}

const MAX_PROCESS_EVIDENCE: usize = 3;

/// Collect the raw OS observations and controller notes for the current platform.
pub(crate) fn collect_observations(
    #[cfg(target_os = "windows")] probes: &crate::network_map::WindowsNetworkProbes,
) -> (PlatformObservations, Vec<String>) {
    let mut notes = Vec::new();
    let observations = collect_platform(
        &mut notes,
        #[cfg(target_os = "windows")]
        probes,
    );
    (observations, notes)
}

/// Collect the raw OS observations for the current platform.
fn collect_platform(
    notes: &mut Vec<String>,
    #[cfg(target_os = "windows")] probes: &crate::network_map::WindowsNetworkProbes,
) -> PlatformObservations {
    #[cfg(target_os = "macos")]
    {
        macos::collect(notes)
    }
    #[cfg(target_os = "linux")]
    {
        linux::collect(notes)
    }
    #[cfg(target_os = "windows")]
    {
        windows::collect(notes, probes)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        notes.push(
            "third-party software detection is implemented on macOS, Linux and Windows".to_string(),
        );
        PlatformObservations::default()
    }
}

fn basename(command: &str) -> &str {
    command
        .rsplit(['/', '\\'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(command)
}

fn normalize_executable(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    lower
        .strip_suffix(".exe")
        .map_or_else(|| lower.clone(), str::to_string)
}

fn signature_matches_process(signature: &Signature, process: &RunningProcess) -> bool {
    let command_lower = process.command.to_ascii_lowercase();
    let file_name = normalize_executable(basename(&process.command));
    if signature
        .executables
        .iter()
        .any(|candidate| *candidate == file_name)
    {
        return true;
    }
    signature
        .markers
        .iter()
        .any(|marker| command_lower.contains(marker))
}

fn signature_matches_item(signature: &Signature, item: &InstalledItem) -> bool {
    let name_lower = item.name.to_ascii_lowercase();
    let path_lower = item
        .path
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let file_name = normalize_executable(basename(&item.name));
    if signature
        .executables
        .iter()
        .any(|candidate| *candidate == file_name)
    {
        return true;
    }
    signature
        .markers
        .iter()
        .any(|marker| name_lower.contains(marker) || path_lower.contains(marker))
}

fn is_known_item(item: &InstalledItem) -> bool {
    SIGNATURES
        .iter()
        .any(|signature| signature_matches_item(signature, item))
}

fn add_source(sources: &mut Vec<String>, source: &str) {
    if !sources.iter().any(|existing| existing == source) {
        sources.push(source.to_string());
    }
}

fn add_unique<T: PartialEq + Clone>(values: &mut Vec<T>, value: T) {
    if !values.contains(&value) {
        values.push(value);
    }
}

/// Correlate raw OS observations into one view per matched signature.
pub(crate) fn correlate(
    signatures: &[Signature],
    processes: &[RunningProcess],
    listeners: &[Listener],
    installed: &[InstalledItem],
) -> Vec<DetectedAppView> {
    let mut results = Vec::new();
    // Each observation is attributed to the first matching signature only, so a process such as
    // `v2rayN` is not also reported as `v2ray`.
    let process_owners: Vec<Option<usize>> = processes
        .iter()
        .map(|process| {
            signatures
                .iter()
                .position(|signature| signature_matches_process(signature, process))
        })
        .collect();
    let item_owners: Vec<Option<usize>> = installed
        .iter()
        .map(|item| {
            signatures
                .iter()
                .position(|signature| signature_matches_item(signature, item))
        })
        .collect();
    for (signature_index, signature) in signatures.iter().enumerate() {
        let mut pids: Vec<u32> = Vec::new();
        let mut ports: Vec<u16> = Vec::new();
        let mut path: Option<String> = None;
        let mut sources: Vec<String> = Vec::new();
        let mut evidence: Vec<String> = Vec::new();
        let mut matched_processes = 0_usize;

        for (process, owner) in processes.iter().zip(&process_owners) {
            if *owner != Some(signature_index) {
                continue;
            }
            matched_processes += 1;
            add_unique(&mut pids, process.pid);
            if matched_processes <= MAX_PROCESS_EVIDENCE {
                evidence.push(format!(
                    "running process: {} (pid {})",
                    process.command, process.pid
                ));
            }
            if path.is_none() && process.command.starts_with('/') {
                path = Some(process.command.clone());
            }
        }
        if matched_processes > MAX_PROCESS_EVIDENCE {
            evidence.push(format!(
                "and {} more matching process(es)",
                matched_processes - MAX_PROCESS_EVIDENCE
            ));
        }
        if !pids.is_empty() {
            add_source(&mut sources, "process");
        }
        pids.sort_unstable();

        for listener in listeners {
            let Some(listener_pid) = listener.pid else {
                continue;
            };
            if !pids.contains(&listener_pid) || ports.contains(&listener.port) {
                continue;
            }
            ports.push(listener.port);
            add_source(&mut sources, "port");
            evidence.push(format!(
                "listening on port {} (pid {listener_pid})",
                listener.port
            ));
        }
        ports.sort_unstable();

        for (item, owner) in installed.iter().zip(&item_owners) {
            if *owner != Some(signature_index) {
                continue;
            }
            add_source(&mut sources, item.source);
            let label = match item.source {
                "app" => "installed application",
                "service" => "installed service",
                _ => "installed binary",
            };
            let line = match item.path.as_deref() {
                Some(item_path) if !item_path.is_empty() => format!("{label}: {item_path}"),
                _ => format!("{label}: {}", item.name),
            };
            add_unique(&mut evidence, line);
            if path.is_none() {
                path = item.path.clone();
            }
        }

        if sources.is_empty() {
            continue;
        }
        results.push(DetectedAppView {
            id: signature.id.to_string(),
            name: signature.name.to_string(),
            kind: signature.kind.to_string(),
            running: !pids.is_empty(),
            pids,
            ports,
            path,
            sources,
            evidence,
        });
    }
    results.sort_by(|left, right| {
        right.running.cmp(&left.running).then_with(|| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
        })
    });
    results
}

/// Parse `ps -axo pid=,ppid=,comm=` output into running processes.
#[allow(dead_code)]
pub(crate) fn parse_ps_processes(text: &str) -> Vec<RunningProcess> {
    let mut processes = Vec::new();
    for line in text.lines() {
        let Some((pid, rest)) = first_unsigned(line.trim_start()) else {
            continue;
        };
        let Some((ppid, command)) = first_unsigned(rest) else {
            continue;
        };
        let command = command.trim();
        if command.is_empty() {
            continue;
        }
        processes.push(RunningProcess {
            pid,
            ppid,
            command: command.to_string(),
        });
    }
    processes
}

fn first_unsigned(text: &str) -> Option<(u32, &str)> {
    let trimmed = text.trim_start();
    let end = trimmed
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    let value = trimmed[..end].parse::<u32>().ok()?;
    Some((value, &trimmed[end..]))
}

/// Parse the `PPid:` line of `/proc/<pid>/status`.
#[allow(dead_code)]
pub(crate) fn parse_proc_status_parent(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("PPid:")?;
        rest.trim().parse::<u32>().ok()
    })
}

/// Parse `lsof -nP -iTCP -sTCP:LISTEN -Fpcn` output into listening ports.
#[allow(dead_code)]
pub(crate) fn parse_lsof_listeners(text: &str) -> Vec<Listener> {
    let mut listeners = Vec::new();
    let mut current_pid: Option<u32> = None;
    for line in text.lines() {
        let mut fields = line.chars();
        let Some(kind) = fields.next() else {
            continue;
        };
        let value = fields.as_str();
        match kind {
            'p' => current_pid = value.trim().parse::<u32>().ok(),
            'n' => {
                let Some(port) = listener_port(value) else {
                    continue;
                };
                let Some(pid) = current_pid else {
                    continue;
                };
                let listener = Listener {
                    pid: Some(pid),
                    port,
                };
                if !listeners.contains(&listener) {
                    listeners.push(listener);
                }
            }
            _ => {}
        }
    }
    listeners
}

fn listener_port(name: &str) -> Option<u16> {
    let (_, port) = name.trim().rsplit_once(':')?;
    port.parse::<u16>().ok()
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` lines into listening `(port, inode)` pairs.
#[allow(dead_code)]
pub(crate) fn parse_proc_net_tcp(text: &str) -> Vec<(u16, u64)> {
    let mut listening = Vec::new();
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || !fields[3].eq_ignore_ascii_case("0A") {
            continue;
        }
        let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        listening.push((port, inode));
    }
    listening
}

/// Parse Windows PowerShell process JSON into running processes.
#[allow(dead_code)]
pub(crate) fn parse_windows_processes(text: &str) -> Vec<RunningProcess> {
    let mut processes = Vec::new();
    for value in json_items(text) {
        let Some(pid) = value.get("ProcessId").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let Ok(pid) = u32::try_from(pid) else {
            continue;
        };
        let ppid = value
            .get("ParentProcessId")
            .and_then(serde_json::Value::as_u64)
            .and_then(|ppid| u32::try_from(ppid).ok())
            .unwrap_or(pid);
        let command = value
            .get("ExecutablePath")
            .and_then(serde_json::Value::as_str)
            .filter(|path| !path.trim().is_empty())
            .or_else(|| value.get("Name").and_then(serde_json::Value::as_str))
            .unwrap_or_default()
            .trim();
        if command.is_empty() {
            continue;
        }
        processes.push(RunningProcess {
            pid,
            ppid,
            command: command.to_string(),
        });
    }
    processes
}

/// Parse Windows PowerShell TCP listener JSON into listening `(pid, port)` pairs.
#[allow(dead_code)]
pub(crate) fn parse_windows_listeners(text: &str) -> Vec<Listener> {
    let mut listeners = Vec::new();
    for value in json_items(text) {
        let Some(port) = value.get("LocalPort").and_then(serde_json::Value::as_u64) else {
            continue;
        };
        let Ok(port) = u16::try_from(port) else {
            continue;
        };
        let pid = value
            .get("OwningProcess")
            .and_then(serde_json::Value::as_u64)
            .and_then(|pid| u32::try_from(pid).ok());
        let listener = Listener { pid, port };
        if !listeners.contains(&listener) {
            listeners.push(listener);
        }
    }
    listeners
}

#[allow(dead_code)]
fn json_items(text: &str) -> Vec<serde_json::Value> {
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Vec::new();
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Array(items)) => items,
        Ok(value @ serde_json::Value::Object(_)) => vec![value],
        _ => Vec::new(),
    }
}

/// Return the loopback host and port of a proxy URL, when it targets a local endpoint.
pub(crate) fn loopback_proxy_endpoint(url: &str) -> Option<(String, u16)> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, rest)| rest);
    let (host, port_text) = if let Some(rest) = host_port.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        (host, tail.strip_prefix(':')?)
    } else {
        host_port.rsplit_once(':')?
    };
    let host = host.to_ascii_lowercase();
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    let port = port_text.parse::<u16>().ok()?;
    Some((host, port))
}

fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Evaluate conflicts between detected third-party software and ordonnanz's own state.
pub(crate) fn evaluate_conflicts(
    proxy: &NetworkProxyView,
    detected_apps: &[DetectedAppView],
    default_routes: &[NetworkRouteView],
    interfaces: &[NetworkInterfaceView],
    context: &ConflictContext,
) -> Vec<NetworkConflictView> {
    let mut conflicts = Vec::new();
    let mut seen_proxy_ports: BTreeSet<u16> = BTreeSet::new();

    for url in [&proxy.http_proxy, &proxy.https_proxy, &proxy.socks_proxy]
        .into_iter()
        .flatten()
    {
        let Some((host, port)) = loopback_proxy_endpoint(url) else {
            continue;
        };
        if !seen_proxy_ports.insert(port) {
            continue;
        }
        let endpoint = format_endpoint(&host, port);
        let owner = detected_apps.iter().find(|app| app.ports.contains(&port));
        if let Some(app) = owner {
            conflicts.push(NetworkConflictView {
                code: "system-proxy".to_string(),
                severity: "warning".to_string(),
                app_id: Some(app.id.clone()),
                app_name: Some(app.name.clone()),
                detail: Some(endpoint.clone()),
                summary: format!(
                    "The operating system proxy points to {endpoint}, which is in use by {}.",
                    app.name
                ),
            });
        } else if port != context.local_proxy_port {
            conflicts.push(NetworkConflictView {
                code: "system-proxy".to_string(),
                severity: "info".to_string(),
                app_id: None,
                app_name: None,
                detail: Some(endpoint.clone()),
                summary: format!(
                    "The operating system proxy points to local address {endpoint}, which does not belong to ordonnanz or a detected app."
                ),
            });
        }
    }

    for app in detected_apps {
        if app.ports.contains(&context.local_proxy_port) {
            conflicts.push(NetworkConflictView {
                code: "port-conflict".to_string(),
                severity: "warning".to_string(),
                app_id: Some(app.id.clone()),
                app_name: Some(app.name.clone()),
                detail: Some(context.local_proxy_port.to_string()),
                summary: format!(
                    "{} is listening on port {}, the port ordonnanz uses for its local proxy.",
                    app.name, context.local_proxy_port
                ),
            });
        }
    }

    if !context.tunnel_active {
        let mut seen_interfaces: BTreeSet<String> = BTreeSet::new();
        for route in default_routes {
            // Darwin netstat marks defaults tied to a single interface with RTF_IFSCOPE.
            if route.flags.iter().any(|flag| flag == "I") {
                continue;
            }
            let Some(interface_name) = route.interface.as_deref() else {
                continue;
            };
            if !seen_interfaces.insert(interface_name.to_string()) {
                continue;
            }
            let is_tunnel = interfaces
                .iter()
                .any(|interface| interface.name == interface_name && interface.kind == "tunnel");
            if !is_tunnel {
                continue;
            }
            conflicts.push(NetworkConflictView {
                code: "tunnel-interface".to_string(),
                severity: "warning".to_string(),
                app_id: None,
                app_name: None,
                detail: Some(interface_name.to_string()),
                summary: format!(
                    "The default {} route goes through tunnel interface {interface_name} while ordonnanz is not connected; another VPN client may be routing traffic.",
                    route.family
                ),
            });
        }
    }

    conflicts
}

fn process_signature<'a>(
    signatures: &'a [Signature],
    process: &RunningProcess,
) -> Option<&'a Signature> {
    signatures
        .iter()
        .find(|signature| signature_matches_process(signature, process))
}

/// Return the running client application that owns `process`, if any.
fn live_client_owner(
    signatures: &[Signature],
    process: &RunningProcess,
    process_by_pid: &BTreeMap<u32, &RunningProcess>,
    client_processes: &[&RunningProcess],
    daemon_pid: u32,
) -> Option<String> {
    let mut current = process.ppid;
    let mut guard = 0_u32;
    while current > 1 && guard < 64 {
        guard += 1;
        if current == daemon_pid {
            return Some("ordonnanz".to_string());
        }
        let Some(parent) = process_by_pid.get(&current) else {
            break;
        };
        if let Some(signature) = process_signature(signatures, parent) {
            if signature.kind == "vpn-client" {
                return Some(signature.name.to_string());
            }
        }
        current = parent.ppid;
    }
    // Detached cores still living inside a running client's app bundle belong to that client.
    let core_path = process.command.to_ascii_lowercase();
    for client in client_processes {
        let Some(root) = app_bundle_root(&client.command) else {
            continue;
        };
        if core_path.starts_with(&root.to_ascii_lowercase()) {
            let name = process_signature(signatures, client).map_or_else(
                || "running client".to_string(),
                |signature| signature.name.to_string(),
            );
            return Some(name);
        }
    }
    None
}

/// The `.app` bundle prefix of an executable path, when it lives inside one.
fn app_bundle_root(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    let marker = ".app/";
    let index = lower.find(marker)?;
    Some(command[..index + ".app".len()].to_string())
}

/// Identify orphan leftover processes and dead loopback system-proxy settings.
#[allow(clippy::too_many_arguments)]
pub(crate) fn detect_orphans(
    signatures: &[Signature],
    processes: &[RunningProcess],
    listeners: &[Listener],
    detected_apps: &[DetectedAppView],
    proxy: &NetworkProxyView,
    default_routes: &[NetworkRouteView],
    interfaces: &[NetworkInterfaceView],
    context: &ConflictContext,
    daemon_pid: u32,
) -> Vec<OrphanFindingView> {
    let mut findings = Vec::new();
    let process_by_pid: BTreeMap<u32, &RunningProcess> = processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    let client_processes: Vec<&RunningProcess> = processes
        .iter()
        .filter(|process| {
            process_signature(signatures, process)
                .is_some_and(|signature| signature.kind == "vpn-client")
        })
        .collect();

    for signature in signatures {
        if signature.kind != "proxy-core" {
            continue;
        }
        let Some(app) = detected_apps.iter().find(|app| app.id == signature.id) else {
            continue;
        };
        for pid in &app.pids {
            if *pid == daemon_pid || *pid == 0 {
                continue;
            }
            let Some(process) = process_by_pid.get(pid) else {
                continue;
            };
            if live_client_owner(
                signatures,
                process,
                &process_by_pid,
                &client_processes,
                daemon_pid,
            )
            .is_some()
            {
                // Owned by a running client such as Throne; never an orphan.
                continue;
            }
            let parent_orphaned = if process.ppid == process.pid {
                false
            } else if process.ppid <= 1 {
                true
            } else {
                !process_by_pid.contains_key(&process.ppid)
            };
            if !parent_orphaned {
                continue;
            }
            if app.sources.iter().any(|source| source == "service") {
                findings.push(OrphanFindingView {
                    kind: "process".to_string(),
                    target: app.name.clone(),
                    pid: Some(*pid),
                    detail: Some(process.command.clone()),
                    status: "protected".to_string(),
                    owner: Some(app.name.clone()),
                    reason: format!("{} is managed by an installed service; kept.", app.name),
                });
                continue;
            }
            findings.push(OrphanFindingView {
                kind: "process".to_string(),
                target: app.name.clone(),
                pid: Some(*pid),
                detail: Some(process.command.clone()),
                status: if cfg!(unix) { "removable" } else { "manual" }.to_owned(),
                owner: None,
                reason: format!(
                    "{} is still running after its parent exited and no running client owns it.",
                    app.name
                ),
            });
        }
    }

    let mut seen_endpoints: BTreeSet<(String, u16)> = BTreeSet::new();
    for url in [&proxy.http_proxy, &proxy.https_proxy, &proxy.socks_proxy]
        .into_iter()
        .flatten()
    {
        let Some((host, port)) = loopback_proxy_endpoint(url) else {
            continue;
        };
        if port == context.local_proxy_port || !seen_endpoints.insert((host.clone(), port)) {
            continue;
        }
        if listeners.iter().any(|listener| listener.port == port) {
            // Something is still listening; a running client's proxy is not an orphan.
            continue;
        }
        let endpoint = format_endpoint(&host, port);
        findings.push(OrphanFindingView {
            kind: "system-proxy".to_string(),
            target: endpoint.clone(),
            pid: None,
            detail: Some(url.clone()),
            status: if cfg!(any(target_os = "macos", target_os = "windows")) { "removable" } else { "manual" }.to_owned(),
            owner: None,
            reason: format!(
                "The operating system proxy points to {endpoint}, where nothing is listening; a previous VPN or proxy session probably crashed and left it behind."
            ),
        });
    }

    if !context.tunnel_active {
        let running_clients: Vec<String> = detected_apps
            .iter()
            .filter(|app| app.kind == "vpn-client" && app.running)
            .map(|app| app.name.clone())
            .collect();
        let mut seen_interfaces: BTreeSet<String> = BTreeSet::new();
        for route in default_routes {
            // Darwin netstat marks defaults tied to a single interface with RTF_IFSCOPE.
            if route.flags.iter().any(|flag| flag == "I") {
                continue;
            }
            let Some(interface_name) = route.interface.as_deref() else {
                continue;
            };
            if !seen_interfaces.insert(interface_name.to_string()) {
                continue;
            }
            let is_tunnel = interfaces
                .iter()
                .any(|interface| interface.name == interface_name && interface.kind == "tunnel");
            if !is_tunnel {
                continue;
            }
            if running_clients.is_empty() {
                findings.push(OrphanFindingView {
                    kind: "tunnel-route".to_string(),
                    target: interface_name.to_string(),
                    pid: None,
                    detail: Some(format!("default {} route", route.family)),
                    status: "manual".to_string(),
                    owner: None,
                    reason: format!(
                        "The system default route uses {interface_name}. Check the VPN that configured this route before removing it."
                    ),
                });
            } else {
                findings.push(OrphanFindingView {
                    kind: "tunnel-route".to_string(),
                    target: interface_name.to_string(),
                    pid: None,
                    detail: Some(format!("default {} route", route.family)),
                    status: "protected".to_string(),
                    owner: None,
                    reason: format!(
                        "The system default route uses {interface_name} while a VPN client is running. Disconnect it and refresh to check whether this route remains."
                    ),
                });
            }
        }
    }

    findings
}

/// Terminate orphan processes and clear dead loopback system-proxy settings with safety re-checks.
pub(crate) fn cleanup_orphans(
    targets: &[OrphanFindingView],
    findings: &[OrphanFindingView],
    processes: &[RunningProcess],
    listeners: &[Listener],
    context: &ConflictContext,
    daemon_pid: u32,
) -> Vec<OrphanCleanupAction> {
    let mut actions = Vec::new();
    for finding in targets {
        if finding.status != "removable" || !findings.contains(finding) {
            actions.push(OrphanCleanupAction {
                kind: finding.kind.clone(),
                target: finding.target.clone(),
                result: "skipped".to_owned(),
                detail: "The finding is no longer eligible for cleanup.".to_owned(),
            });
            continue;
        }
        match finding.kind.as_str() {
            "process" => {
                let Some(pid) = finding.pid else {
                    continue;
                };
                // Re-check at removal time: never signal our own daemon or a pid that vanished.
                if pid <= 1
                    || pid == daemon_pid
                    || !processes.iter().any(|process| {
                        process.pid == pid
                            && finding.detail.as_deref() == Some(process.command.as_str())
                    })
                {
                    actions.push(OrphanCleanupAction {
                        kind: "process".to_string(),
                        target: finding.target.clone(),
                        result: "skipped".to_string(),
                        detail: format!("pid {pid} is no longer removable"),
                    });
                    continue;
                }
                match terminate_process(pid) {
                    Ok(()) => actions.push(OrphanCleanupAction {
                        kind: "process".to_owned(),
                        target: finding.target.clone(),
                        result: "stop_requested".to_owned(),
                        detail: format!("Requested a graceful stop for orphan process {pid}."),
                    }),
                    Err(error) => actions.push(OrphanCleanupAction {
                        kind: "process".to_string(),
                        target: finding.target.clone(),
                        result: "failed".to_string(),
                        detail: format!("could not signal pid {pid}: {error}"),
                    }),
                }
            }
            "system-proxy" => {
                let Some(detail) = finding.detail.as_deref() else {
                    continue;
                };
                let Some((host, port)) = loopback_proxy_endpoint(detail) else {
                    continue;
                };
                // Re-check at removal time: our own proxy port and live listeners are never cleared.
                if port == context.local_proxy_port
                    || listeners.iter().any(|listener| listener.port == port)
                    || !loopback_port_refuses_connections(&host, port)
                {
                    actions.push(OrphanCleanupAction {
                        kind: "system-proxy".to_string(),
                        target: finding.target.clone(),
                        result: "skipped".to_string(),
                        detail: format!("{host}:{port} is no longer a dead local endpoint"),
                    });
                    continue;
                }
                match clear_stale_system_proxy(&host, port) {
                    Ok(true) => actions.push(OrphanCleanupAction {
                        kind: "system-proxy".to_string(),
                        target: finding.target.clone(),
                        result: "cleared".to_string(),
                        detail: format!("cleared stale system proxy pointing at {host}:{port}"),
                    }),
                    Ok(false) => actions.push(OrphanCleanupAction {
                        kind: "system-proxy".to_owned(),
                        target: finding.target.clone(),
                        result: "skipped".to_owned(),
                        detail: "No matching proxy setting remained eligible for cleanup."
                            .to_owned(),
                    }),
                    Err(error) => actions.push(OrphanCleanupAction {
                        kind: "system-proxy".to_string(),
                        target: finding.target.clone(),
                        result: "failed".to_string(),
                        detail: format!(
                            "could not clear stale system proxy {host}:{port}: {error}"
                        ),
                    }),
                }
            }
            _ => {}
        }
    }
    actions
}

fn loopback_port_refuses_connections(host: &str, port: u16) -> bool {
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    let refuses = |ip| {
        TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_millis(150))
            .is_err_and(|error| error.kind() == ErrorKind::ConnectionRefused)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return refuses(Ipv4Addr::LOCALHOST.into()) && refuses(Ipv6Addr::LOCALHOST.into());
    }
    host.parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() && refuses(ip))
}

#[cfg(unix)]
fn terminate_process(pid: u32) -> Result<(), String> {
    let output = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .output()
        .map_err(|error| format!("kill: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
    Err(if detail.is_empty() {
        format!("kill exited with {}", output.status)
    } else {
        detail
    })
}

#[cfg(not(unix))]
fn terminate_process(_pid: u32) -> Result<(), String> {
    Err("process cleanup is implemented on Unix targets".to_string())
}

#[cfg(target_os = "macos")]
fn clear_stale_system_proxy(host: &str, port: u16) -> Result<bool, String> {
    ordonnanz_platform::macos::MacosSystemProxy::new()
        .clear_matching(host, port)
        .map_err(|error| format!("networksetup clear failed: {error}"))
}

#[cfg(target_os = "windows")]
fn clear_stale_system_proxy(host: &str, port: u16) -> Result<bool, String> {
    ordonnanz_platform::windows_system_proxy::clear_matching_current(host, port)
        .map_err(|error| format!("WinINET proxy clear failed: {error}"))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn clear_stale_system_proxy(_host: &str, _port: u16) -> Result<bool, String> {
    Err("stale system-proxy cleanup is implemented on macOS and Windows".to_string())
}

/// Enumerate executable names only. Do not collect command lines, services or listeners.
pub(crate) fn gaming_processes() -> Option<Vec<RunningProcess>> {
    #[cfg(target_os = "macos")]
    {
        use ordonnanz_platform::attribution::{MacosProcessTable, ProcessIdentityTable};
        let snapshot = command_output("/bin/ps", &["-wwaxo", "pid=,ppid=,comm="]).ok()?;
        let mut rows = parse_ps_processes(&snapshot);
        for row in &mut rows {
            if crate::gaming::wrapper(&row.command) {
                if let Ok(Some(identity)) = MacosProcessTable.identity(row.pid) {
                    if identity
                        .executable_path
                        .as_deref()
                        .is_some_and(crate::gaming::wrapper)
                    {
                        resolve_wrapper_name(row, &identity.name);
                    }
                }
            }
        }
        Some(rows)
    }
    #[cfg(target_os = "linux")]
    {
        let mut rows = linux::read_linux_processes(false)?;
        for row in &mut rows {
            if crate::gaming::wrapper(&row.command) {
                if let Ok(name) = std::fs::read_to_string(format!("/proc/{}/comm", row.pid)) {
                    resolve_wrapper_name(row, name.trim());
                }
            }
        }
        Some(rows)
    }
    #[cfg(target_os = "windows")]
    {
        let mut rows = crate::monitoring::windows_process_names().ok()?;
        for row in &mut rows {
            resolve_game_image(row, game_image_path);
        }
        Some(rows)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn resolve_wrapper_name(row: &mut RunningProcess, name: &str) {
    if crate::gaming::owner_title(Some(&row.command), Some(name)).is_some() {
        row.command = name.to_owned();
    }
}

// These executable names need a directory to distinguish the title.
// Never request process access for the rest of the snapshot.
#[cfg(any(test, windows))]
fn resolve_game_image(row: &mut RunningProcess, lookup: impl FnOnce(u32) -> Option<String>) {
    let name = row.command.to_ascii_lowercase();
    if matches!(
        name.strip_suffix(".exe").unwrap_or(&name),
        "discovery"
            | "discovery-d"
            | "discovery-e"
            | "launcher"
            | "client-win64-shipping"
            | "pathofexile"
            | "pathofexilesteam"
            | "pathofexile_x64"
            | "pathofexile_x64steam"
    ) {
        if let Some(path) = lookup(row.pid) {
            if path
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|file| file.eq_ignore_ascii_case(&name))
            {
                row.command = path;
            }
        }
    }
}

#[cfg(windows)]
fn game_image_path(pid: u32) -> Option<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    // SAFETY: the PID is a value from the snapshot. No pointers are passed.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returned a new non-null handle exclusively owned here.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut buffer = vec![0u16; 32768];
    let mut len = buffer.len() as u32;
    // SAFETY: process remains open and buffer holds len writable UTF-16 units.
    if unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, buffer.as_mut_ptr(), &mut len)
    } == 0
    {
        return None;
    }
    String::from_utf16(&buffer[..len as usize]).ok()
}

#[cfg(target_os = "macos")]
fn command_output(program: &str, args: &[&str]) -> Result<String, String> {
    let mut command = std::process::Command::new(program);
    ordonnanz_platform::windows::hide_console_window(&mut command);
    let output = command
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if detail.is_empty() {
            format!("{program} exited with {}", output.status)
        } else {
            format!("{program}: {detail}")
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub(super) fn collect(notes: &mut Vec<String>) -> PlatformObservations {
        let processes = match command_output("ps", &["-axo", "pid=,ppid=,comm="]) {
            Ok(text) => parse_ps_processes(&text),
            Err(error) => {
                notes.push(format!("process table unavailable: {error}"));
                Vec::new()
            }
        };
        let listeners = match lsof_listeners() {
            Ok(text) => parse_lsof_listeners(&text),
            Err(error) => {
                notes.push(format!("listening ports unavailable: {error}"));
                Vec::new()
            }
        };
        let mut installed = Vec::new();
        for directory in [
            PathBuf::from("/Applications"),
            home_dir().join("Applications"),
        ] {
            scan_named_entries(&directory, ".app", "app", &mut installed);
        }
        for directory in [
            PathBuf::from("/Library/LaunchAgents"),
            PathBuf::from("/Library/LaunchDaemons"),
            home_dir().join("Library/LaunchAgents"),
        ] {
            scan_named_entries(&directory, ".plist", "service", &mut installed);
        }
        PlatformObservations {
            processes,
            listeners,
            installed,
        }
    }

    fn lsof_listeners() -> Result<String, String> {
        let output = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:LISTEN", "-Fpcn"])
            .env("LC_ALL", "C")
            .output()
            .map_err(|error| format!("lsof: {error}"))?;
        if !output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // lsof exits non-zero with empty output when no socket matches.
            if stdout.trim().is_empty() && stderr.is_empty() {
                return Ok(String::new());
            }
            return Err(if stderr.is_empty() {
                format!("lsof exited with {}", output.status)
            } else {
                format!("lsof: {stderr}")
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("/"), PathBuf::from)
    }

    fn scan_named_entries(
        directory: &Path,
        suffix: &str,
        source: &'static str,
        installed: &mut Vec<InstalledItem>,
    ) {
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().ends_with(suffix) {
                continue;
            }
            let item = InstalledItem {
                source,
                name,
                path: Some(entry.path().display().to_string()),
            };
            if is_known_item(&item) {
                installed.push(item);
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};

    pub(super) fn collect(notes: &mut Vec<String>) -> PlatformObservations {
        let processes = read_linux_processes(true).unwrap_or_default();
        let listeners = read_linux_listeners(notes);
        let mut installed = Vec::new();
        for directory in [
            PathBuf::from("/etc/systemd/system"),
            PathBuf::from("/usr/lib/systemd/system"),
            PathBuf::from("/lib/systemd/system"),
            home_dir().join(".config/systemd/user"),
        ] {
            scan_units(&directory, &mut installed);
        }
        for directory in [
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/usr/bin"),
            home_dir().join(".local/bin"),
        ] {
            scan_binaries(&directory, &mut installed);
        }
        PlatformObservations {
            processes,
            listeners,
            installed,
        }
    }

    fn home_dir() -> PathBuf {
        std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("/"), PathBuf::from)
    }

    pub(super) fn read_linux_processes(include_parents: bool) -> Option<Vec<RunningProcess>> {
        let mut processes = Vec::new();
        let entries = fs::read_dir("/proc").ok()?;
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let command = fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|target| {
                    let text = target.to_string_lossy().into_owned();
                    text.strip_suffix(" (deleted)")
                        .map_or_else(|| text.clone(), str::to_string)
                })
                .or_else(|| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .ok()
                        .map(|comm| comm.trim().to_string())
                });
            let Some(command) = command.filter(|value| !value.is_empty()) else {
                continue;
            };
            let ppid = if include_parents {
                fs::read_to_string(format!("/proc/{pid}/status"))
                    .ok()
                    .and_then(|status| parse_proc_status_parent(&status))
                    .unwrap_or(pid)
            } else {
                pid
            };
            processes.push(RunningProcess { pid, ppid, command });
        }
        Some(processes)
    }

    fn read_linux_listeners(notes: &mut Vec<String>) -> Vec<Listener> {
        let owners = socket_owners();
        let mut listeners = Vec::new();
        for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let text = match fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) => {
                    notes.push(format!("{path} unavailable: {error}"));
                    continue;
                }
            };
            for (port, inode) in parse_proc_net_tcp(&text) {
                // Sockets whose owning process is hidden (other users, permissions) cannot be
                // attributed to a detected app without guessing.
                let Some(pid) = owners.get(&inode).copied() else {
                    continue;
                };
                let listener = Listener {
                    pid: Some(pid),
                    port,
                };
                if !listeners.contains(&listener) {
                    listeners.push(listener);
                }
            }
        }
        listeners
    }

    fn socket_owners() -> HashMap<u64, u32> {
        let mut owners = HashMap::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return owners;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(descriptors) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for descriptor in descriptors.flatten() {
                let Ok(target) = fs::read_link(descriptor.path()) else {
                    continue;
                };
                let target = target.to_string_lossy();
                let Some(inode) = target
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                    .and_then(|rest| rest.parse::<u64>().ok())
                else {
                    continue;
                };
                owners.entry(inode).or_insert(pid);
            }
        }
        owners
    }

    fn scan_units(directory: &Path, installed: &mut Vec<InstalledItem>) {
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().ends_with(".service") {
                continue;
            }
            let item = InstalledItem {
                source: "service",
                name,
                path: Some(entry.path().display().to_string()),
            };
            if is_known_item(&item) {
                installed.push(item);
            }
        }
    }

    fn scan_binaries(directory: &Path, installed: &mut Vec<InstalledItem>) {
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let item = InstalledItem {
                source: "binary",
                name,
                path: Some(entry.path().display().to_string()),
            };
            if is_known_item(&item) {
                installed.push(item);
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use crate::network_map::WindowsNetworkProbes;
    use std::fs;
    use std::path::{Path, PathBuf};

    pub(super) fn collect(
        notes: &mut Vec<String>,
        probes: &WindowsNetworkProbes,
    ) -> PlatformObservations {
        let processes = probes
            .output("processes", "process list unavailable", notes)
            .map(parse_windows_processes)
            .unwrap_or_default();
        let listeners = probes
            .output("listeners", "listening ports unavailable", notes)
            .map(parse_windows_listeners)
            .unwrap_or_default();
        let mut installed = Vec::new();
        if let Some(text) = probes.output("services", "service list unavailable", notes) {
            for service in json_items(text) {
                let Some(name) = service.get("Name").and_then(serde_json::Value::as_str) else {
                    continue;
                };
                let item = InstalledItem {
                    source: "service",
                    name: name.to_string(),
                    path: None,
                };
                if is_known_item(&item) {
                    installed.push(item);
                }
            }
        }
        for directory in windows_install_dirs() {
            scan_windows_dir(&directory, &mut installed);
        }
        PlatformObservations {
            processes,
            listeners,
            installed,
        }
    }

    fn windows_install_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for name in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Some(value) = std::env::var_os(name).filter(|value| !value.is_empty()) {
                dirs.push(PathBuf::from(value));
            }
        }
        dirs
    }

    fn scan_windows_dir(directory: &Path, installed: &mut Vec<InstalledItem>) {
        let Ok(entries) = fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let item = InstalledItem {
                source: "app",
                name,
                path: Some(entry.path().display().to_string()),
            };
            if is_known_item(&item) {
                installed.push(item);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_control::daemon::{NetworkAddressView, NetworkInterfaceView, NetworkProxyView};

    #[test]
    fn gaming_snapshot_requests_paths_only_for_ambiguous_names() {
        let mut launcher = process(10, "Steam.exe");
        resolve_game_image(&mut launcher, |_| panic!("unexpected process query"));
        assert_eq!(
            ordonnanz_gaming::catalog::identify(&launcher.command)
                .unwrap()
                .id,
            "steam"
        );
        let mut game = process(11, "Discovery.EXE");
        resolve_game_image(&mut game, |_| None);
        assert_eq!(
            ordonnanz_gaming::catalog::identify(&game.command)
                .unwrap()
                .id,
            "finals",
            "a missing image path must still identify THE FINALS"
        );
        resolve_game_image(&mut game, |_| Some("D:/Games/Steam.exe".into()));
        assert_eq!(game.command, "Discovery.EXE");
        resolve_game_image(&mut game, |_| {
            Some("D:/Games/THE FINALS/Discovery.exe".into())
        });
        assert_eq!(
            ordonnanz_gaming::catalog::identify(&game.command)
                .unwrap()
                .id,
            "finals"
        );
        for name in ["Discovery-d.EXE", "Discovery-e.EXE"] {
            let mut variant = process(12, name);
            resolve_game_image(&mut variant, |_| None);
            assert_eq!(
                ordonnanz_gaming::catalog::identify(&variant.command)
                    .unwrap()
                    .id,
                "finals",
                "a missing image path must still identify THE FINALS ({name})"
            );
            resolve_game_image(&mut variant, |_| Some("D:/Games/Steam.exe".into()));
            assert_eq!(variant.command, name);
            let unrelated = format!("D:/Tools/{name}");
            resolve_game_image(&mut variant, |_| Some(unrelated.clone()));
            assert_eq!(variant.command, unrelated);
            assert!(ordonnanz_gaming::catalog::identify(&variant.command).is_none());
            let swapped = format!(r"D:\Games\The Finals\Discovery\Binaries\Win64\{name}");
            let mut installed = process(13, name);
            resolve_game_image(&mut installed, |_| Some(swapped.clone()));
            assert_eq!(installed.command, swapped);
            assert_eq!(
                ordonnanz_gaming::catalog::identify(&installed.command)
                    .unwrap()
                    .id,
                "finals"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn gaming_unix_snapshot_preserves_full_names_and_ignores_truncation() {
        let mut wrapper = process(10, "/opt/wine64-preloader");
        resolve_wrapper_name(&mut wrapper, "GenshinImpact.e");
        assert_eq!(wrapper.command, "/opt/wine64-preloader");
        resolve_wrapper_name(&mut wrapper, "GenshinImpact.exe");
        assert_eq!(wrapper.command, "GenshinImpact.exe");
        let pid = std::process::id();
        let rows = gaming_processes().unwrap();
        assert!(rows.iter().any(|row| row.pid == pid));
        #[cfg(target_os = "linux")]
        assert!(rows.iter().all(|row| row.pid == row.ppid));
    }

    #[cfg(windows)]
    #[test]
    fn gaming_snapshot_contains_current_executable() {
        let pid = std::process::id();
        let image = game_image_path(pid).unwrap();
        let names = gaming_processes().unwrap();
        assert!(
            names
                .iter()
                .any(|row| row.pid == pid && image.ends_with(&row.command))
        );
    }

    fn process(pid: u32, command: &str) -> RunningProcess {
        child_process(pid, 1, command)
    }

    fn child_process(pid: u32, ppid: u32, command: &str) -> RunningProcess {
        RunningProcess {
            pid,
            ppid,
            command: command.to_string(),
        }
    }

    fn listener(pid: u32, port: u16) -> Listener {
        Listener {
            pid: Some(pid),
            port,
        }
    }

    fn item(source: &'static str, name: &str, path: &str) -> InstalledItem {
        InstalledItem {
            source,
            name: name.to_string(),
            path: Some(path.to_string()),
        }
    }

    #[test]
    fn parses_ps_process_paths_with_spaces() {
        let processes = parse_ps_processes(
            "  101   1 /usr/local/bin/sing-box\n  202 101 /Applications/Clash Verge.app/Contents/MacOS/clash-verge\n  303   1 bash\n",
        );
        assert_eq!(processes.len(), 3);
        assert_eq!(processes[0].pid, 101);
        assert_eq!(processes[0].ppid, 1);
        assert_eq!(processes[0].command, "/usr/local/bin/sing-box");
        assert_eq!(processes[1].ppid, 101);
        assert_eq!(
            processes[1].command,
            "/Applications/Clash Verge.app/Contents/MacOS/clash-verge"
        );
        assert_eq!(processes[2].pid, 303);
        assert_eq!(processes[2].ppid, 1);
    }

    #[test]
    fn parses_linux_proc_status_parent() {
        let status = "Name:\txray\nState:\tS (sleeping)\nPid:\t700\nPPid:\t1\n";
        assert_eq!(parse_proc_status_parent(status), Some(1));
        assert_eq!(parse_proc_status_parent("Name:\txray\n"), None);
    }

    #[test]
    fn parses_lsof_listener_fields() {
        let listeners = parse_lsof_listeners(
            "p189\ncControlCenter\nf9\nn*:7000\nf10\nn*:7000\np577\ncxray\nf4\nn127.0.0.1:10809\nf5\nn[::1]:10808\n",
        );
        assert_eq!(listeners.len(), 3);
        assert_eq!(listeners[0], listener(189, 7000));
        assert_eq!(listeners[1], listener(577, 10809));
        assert_eq!(listeners[2], listener(577, 10808));
    }

    #[test]
    fn matches_running_processes_by_executable_and_path_marker() {
        let processes = vec![
            process(10, "/usr/local/bin/xray"),
            process(11, "/Applications/Throne.app/Contents/MacOS/Throne"),
            process(12, "sing-box.exe"),
            process(13, "/usr/bin/v2rayN"),
        ];
        let apps = correlate(SIGNATURES, &processes, &[], &[]);
        let ids: Vec<&str> = apps.iter().map(|app| app.id.as_str()).collect();
        assert_eq!(ids, vec!["sing-box", "throne", "v2rayn", "xray-core"]);
        assert!(apps.iter().all(|app| app.running));
    }

    #[test]
    fn attributes_ports_and_installed_entries_to_matching_apps() {
        let processes = vec![
            process(500, "/Applications/Throne.app/Contents/MacOS/Throne"),
            process(
                501,
                "/Applications/Throne.app/Contents/Frameworks/Throne Helper.app/Contents/MacOS/Throne Helper",
            ),
            process(600, "/usr/local/bin/xray"),
        ];
        let listeners = vec![
            listener(600, 10809),
            listener(600, 10808),
            listener(999, 443),
        ];
        let installed = vec![
            item("app", "Throne.app", "/Applications/Throne.app"),
            item(
                "service",
                "x-ui.service",
                "/etc/systemd/system/x-ui.service",
            ),
            item("binary", "sing-box", "/usr/local/bin/sing-box"),
            item("app", "Safari.app", "/Applications/Safari.app"),
        ];
        let apps = correlate(SIGNATURES, &processes, &listeners, &installed);
        let throne = apps
            .iter()
            .find(|app| app.id == "throne")
            .expect("throne detected");
        assert!(throne.running);
        assert_eq!(throne.pids, vec![500, 501]);
        assert!(throne.ports.is_empty());
        assert!(throne.sources.contains(&"process".to_string()));
        assert!(throne.sources.contains(&"app".to_string()));
        assert!(
            throne
                .evidence
                .iter()
                .any(|line| line.contains("installed application"))
        );

        let xray = apps
            .iter()
            .find(|app| app.id == "xray-core")
            .expect("xray detected");
        assert_eq!(xray.ports, vec![10808, 10809]);
        assert!(xray.sources.contains(&"port".to_string()));

        let xui = apps
            .iter()
            .find(|app| app.id == "x-ui")
            .expect("x-ui service detected");
        assert!(!xui.running);
        assert!(xui.sources.contains(&"service".to_string()));

        let sing_box = apps
            .iter()
            .find(|app| app.id == "sing-box")
            .expect("sing-box binary detected");
        assert!(!sing_box.running);
        assert!(sing_box.sources.contains(&"binary".to_string()));
        assert!(
            apps.iter()
                .all(|app| app.evidence.iter().all(|line| !line.contains("Safari")))
        );
    }

    #[test]
    fn parses_loopback_proxy_endpoints_only() {
        assert_eq!(
            loopback_proxy_endpoint("http://127.0.0.1:10809"),
            Some(("127.0.0.1".to_string(), 10809))
        );
        assert_eq!(
            loopback_proxy_endpoint("socks5://localhost:10808/"),
            Some(("localhost".to_string(), 10808))
        );
        assert_eq!(
            loopback_proxy_endpoint("http://[::1]:2090"),
            Some(("::1".to_string(), 2090))
        );
        assert_eq!(loopback_proxy_endpoint("http://proxy.example:8080"), None);
        assert_eq!(loopback_proxy_endpoint("http://127.0.0.1:notaport"), None);
        assert_eq!(loopback_proxy_endpoint(""), None);
    }

    #[test]
    fn reports_system_proxy_and_port_conflicts_for_detected_apps() {
        let proxy = NetworkProxyView {
            http_proxy: Some("http://127.0.0.1:10809".to_string()),
            ..NetworkProxyView::default()
        };
        let xray = DetectedAppView {
            id: "xray-core".to_string(),
            name: "Xray-core".to_string(),
            kind: "proxy-core".to_string(),
            running: true,
            pids: vec![600],
            ports: vec![10809, 2090],
            path: None,
            sources: vec!["process".to_string()],
            evidence: Vec::new(),
        };
        let context = ConflictContext {
            local_proxy_port: 2090,
            tunnel_active: false,
        };
        let conflicts = evaluate_conflicts(&proxy, &[xray], &[], &[], &context);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].code, "system-proxy");
        assert_eq!(conflicts[0].severity, "warning");
        assert_eq!(conflicts[0].app_name.as_deref(), Some("Xray-core"));
        assert!(conflicts[0].summary.contains("127.0.0.1:10809"));
        assert_eq!(conflicts[1].code, "port-conflict");
        assert_eq!(conflicts[1].detail.as_deref(), Some("2090"));
    }

    #[test]
    fn treats_own_local_proxy_and_unknown_local_proxy_differently() {
        let proxy = NetworkProxyView {
            http_proxy: Some("http://127.0.0.1:2090".to_string()),
            https_proxy: Some("http://127.0.0.1:33333".to_string()),
            ..NetworkProxyView::default()
        };
        let context = ConflictContext {
            local_proxy_port: 2090,
            tunnel_active: false,
        };
        let conflicts = evaluate_conflicts(&proxy, &[], &[], &[], &context);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].code, "system-proxy");
        assert_eq!(conflicts[0].severity, "info");
        assert!(conflicts[0].app_id.is_none());
        assert_eq!(conflicts[0].detail.as_deref(), Some("127.0.0.1:33333"));
    }

    #[test]
    fn flags_tunnel_default_route_only_while_ordonnanz_is_disconnected() {
        let interfaces = vec![NetworkInterfaceView {
            name: "utun4".to_string(),
            description: None,
            kind: "tunnel".to_string(),
            up: true,
            mac_address: None,
            mtu: Some(1420),
            addresses: vec![NetworkAddressView {
                family: "ipv4".to_string(),
                address: "10.8.0.2".to_string(),
                prefix_len: Some(24),
                scope: None,
            }],
        }];
        let default_routes = vec![NetworkRouteView {
            family: "ipv4".to_string(),
            destination: "default".to_string(),
            gateway: Some("10.8.0.1".to_string()),
            interface: Some("utun4".to_string()),
            metric: None,
            flags: Vec::new(),
        }];
        let proxy = NetworkProxyView::default();
        let idle = evaluate_conflicts(
            &proxy,
            &[],
            &default_routes,
            &interfaces,
            &ConflictContext {
                local_proxy_port: 2090,
                tunnel_active: false,
            },
        );
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].code, "tunnel-interface");
        assert_eq!(idle[0].detail.as_deref(), Some("utun4"));
        let connected = evaluate_conflicts(
            &proxy,
            &[],
            &default_routes,
            &interfaces,
            &ConflictContext {
                local_proxy_port: 2090,
                tunnel_active: true,
            },
        );
        assert!(connected.is_empty());
    }

    #[test]
    fn parses_proc_net_tcp_listening_entries() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:08A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 123456 1 0 100 0 0 10 0\n   1: 0100007F:1F90 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 777777 1 0 100 0 0 10 0\n";
        assert_eq!(parse_proc_net_tcp(text), vec![(0x08A0, 123456)]);
    }

    #[test]
    fn parses_windows_powershell_json_outputs() {
        let processes = parse_windows_processes(
            r#"[{"ProcessId":42,"ParentProcessId":10,"Name":"sing-box.exe","ExecutablePath":"C:\\Program Files\\sing-box\\sing-box.exe"},{"ProcessId":43,"ParentProcessId":1,"Name":"Throne.exe","ExecutablePath":null}]"#,
        );
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].pid, 42);
        assert_eq!(processes[0].ppid, 10);
        assert_eq!(
            processes[0].command,
            "C:\\Program Files\\sing-box\\sing-box.exe"
        );
        assert_eq!(processes[1].ppid, 1);
        assert_eq!(processes[1].command, "Throne.exe");

        let single = parse_windows_processes(
            r#"{"ProcessId":7,"ParentProcessId":3,"Name":"xray.exe","ExecutablePath":"C:\\xray\\xray.exe"}"#,
        );
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].ppid, 3);

        let listeners = parse_windows_listeners(
            r#"[{"LocalPort":10809,"OwningProcess":42},{"LocalPort":2090,"OwningProcess":43}]"#,
        );
        assert_eq!(listeners, vec![listener(42, 10809), listener(43, 2090)]);
    }

    fn detected_process(
        id: &str,
        name: &str,
        kind: &str,
        pid: u32,
        sources: &[&str],
    ) -> DetectedAppView {
        DetectedAppView {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
            running: true,
            pids: vec![pid],
            ports: Vec::new(),
            path: None,
            sources: sources.iter().map(|source| (*source).to_string()).collect(),
            evidence: vec!["fixture".to_string()],
        }
    }

    fn orphan_context() -> ConflictContext {
        ConflictContext {
            local_proxy_port: 2090,
            tunnel_active: false,
        }
    }

    #[test]
    fn orphan_core_is_removable_when_its_parent_exited_and_no_client_runs() {
        let processes = vec![child_process(700, 1, "/opt/sing-box/sing-box")];
        let apps = correlate(SIGNATURES, &processes, &[], &[]);
        let findings = detect_orphans(
            SIGNATURES,
            &processes,
            &[],
            &apps,
            &NetworkProxyView::default(),
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "process");
        assert_eq!(findings[0].pid, Some(700));
        assert_eq!(
            findings[0].status,
            if cfg!(unix) { "removable" } else { "manual" }
        );
    }

    #[test]
    fn core_owned_by_running_client_or_live_parent_is_not_an_orphan() {
        let processes = vec![
            child_process(100, 1, "/Applications/Throne.app/Contents/MacOS/Throne"),
            child_process(101, 100, "/Applications/Throne.app/Contents/Resources/xray"),
            child_process(200, 1, "/bin/zsh"),
            child_process(201, 200, "/usr/local/bin/xray"),
        ];
        let apps = correlate(SIGNATURES, &processes, &[], &[]);
        let findings = detect_orphans(
            SIGNATURES,
            &processes,
            &[],
            &apps,
            &NetworkProxyView::default(),
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        assert!(
            findings.iter().all(|finding| finding.status != "removable"),
            "{findings:?}"
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn detached_core_inside_running_client_bundle_is_protected() {
        let processes = vec![
            child_process(100, 1, "/Applications/Throne.app/Contents/MacOS/Throne"),
            child_process(101, 1, "/Applications/Throne.app/Contents/Resources/xray"),
        ];
        let apps = correlate(SIGNATURES, &processes, &[], &[]);
        let findings = detect_orphans(
            SIGNATURES,
            &processes,
            &[],
            &apps,
            &NetworkProxyView::default(),
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn orphan_detection_protects_installed_service_processes() {
        let processes = vec![child_process(700, 1, "/usr/local/bin/sing-box")];
        let apps = correlate(
            SIGNATURES,
            &processes,
            &[],
            &[item(
                "service",
                "sing-box.service",
                "/etc/systemd/system/sing-box.service",
            )],
        );
        let findings = detect_orphans(
            SIGNATURES,
            &processes,
            &[],
            &apps,
            &NetworkProxyView::default(),
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        let finding = findings
            .iter()
            .find(|finding| finding.pid == Some(700))
            .expect("service process finding");
        assert_eq!(finding.status, "protected");
    }

    #[test]
    fn dead_loopback_system_proxy_is_removable_but_live_listener_is_kept() {
        let proxy = NetworkProxyView {
            http_proxy: Some("http://127.0.0.1:10809".to_string()),
            socks_proxy: Some("socks5://127.0.0.1:2090".to_string()),
            ..NetworkProxyView::default()
        };
        let findings = detect_orphans(
            SIGNATURES,
            &[],
            &[],
            &[],
            &proxy,
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].kind, "system-proxy");
        assert_eq!(findings[0].target, "127.0.0.1:10809");
        assert_eq!(
            findings[0].status,
            if cfg!(any(target_os = "macos", target_os = "windows")) {
                "removable"
            } else {
                "manual"
            }
        );

        let live = vec![listener(500, 10809)];
        let findings = detect_orphans(
            SIGNATURES,
            &[],
            &live,
            &[],
            &proxy,
            &[],
            &[],
            &orphan_context(),
            9999,
        );
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn tunnel_default_route_is_manual_without_client_and_protected_with_client() {
        let interfaces = vec![NetworkInterfaceView {
            name: "utun4".to_string(),
            description: None,
            kind: "tunnel".to_string(),
            up: true,
            mac_address: None,
            mtu: Some(1420),
            addresses: Vec::new(),
        }];
        let routes = vec![NetworkRouteView {
            family: "ipv4".to_string(),
            destination: "default".to_string(),
            gateway: Some("10.8.0.1".to_string()),
            interface: Some("utun4".to_string()),
            metric: None,
            flags: Vec::new(),
        }];
        let none = detect_orphans(
            SIGNATURES,
            &[],
            &[],
            &[],
            &NetworkProxyView::default(),
            &routes,
            &interfaces,
            &orphan_context(),
            9999,
        );
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].kind, "tunnel-route");
        assert_eq!(none[0].status, "manual");

        let throne = detected_process("throne", "Throne", "vpn-client", 100, &["process"]);
        let protected = detect_orphans(
            SIGNATURES,
            &[],
            &[],
            &[throne],
            &NetworkProxyView::default(),
            &routes,
            &interfaces,
            &orphan_context(),
            9999,
        );
        assert_eq!(protected.len(), 1);
        assert_eq!(protected[0].status, "protected");
        assert!(protected[0].owner.is_none());
    }

    #[test]
    fn interface_scoped_ipv6_defaults_are_not_conflicts_or_orphans() {
        let proxy = NetworkProxyView::default();
        let routes = vec![NetworkRouteView {
            family: "ipv6".to_owned(),
            destination: "default".to_owned(),
            interface: Some("utun4".to_owned()),
            flags: vec!["U".to_owned(), "G".to_owned(), "I".to_owned()],
            ..NetworkRouteView::default()
        }];
        let interfaces = vec![NetworkInterfaceView {
            name: "utun4".to_owned(),
            kind: "tunnel".to_owned(),
            up: true,
            description: None,
            mac_address: None,
            mtu: None,
            addresses: Vec::new(),
        }];
        let apps = [detected_process(
            "throne",
            "Throne",
            "vpn-client",
            100,
            &["process"],
        )];
        assert!(
            evaluate_conflicts(&proxy, &apps, &routes, &interfaces, &orphan_context()).is_empty()
        );
        assert!(
            detect_orphans(
                SIGNATURES,
                &[],
                &[],
                &apps,
                &proxy,
                &routes,
                &interfaces,
                &orphan_context(),
                9999
            )
            .is_empty()
        );
    }

    #[test]
    fn cleanup_rechecks_targets_before_acting() {
        let processes = vec![child_process(9999, 1, "/usr/local/bin/ordennanzd")];
        let findings = vec![
            OrphanFindingView {
                kind: "process".to_string(),
                target: "orphan".to_string(),
                pid: Some(9999),
                detail: None,
                status: "removable".to_string(),
                owner: None,
                reason: "fixture".to_string(),
            },
            OrphanFindingView {
                kind: "system-proxy".to_string(),
                target: "127.0.0.1:10809".to_string(),
                pid: None,
                detail: Some("http://127.0.0.1:10809".to_string()),
                status: "removable".to_string(),
                owner: None,
                reason: "fixture".to_string(),
            },
            OrphanFindingView {
                kind: "process".to_string(),
                target: "protected".to_string(),
                pid: Some(123),
                detail: None,
                status: "protected".to_string(),
                owner: Some("Throne".to_string()),
                reason: "fixture".to_string(),
            },
        ];
        let live = vec![listener(500, 10809)];
        let actions = cleanup_orphans(
            &findings,
            &findings,
            &processes,
            &live,
            &orphan_context(),
            9999,
        );
        let stale = cleanup_orphans(
            &findings[..1],
            &[],
            &processes,
            &live,
            &orphan_context(),
            9999,
        );
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].result, "skipped");
        assert_eq!(actions.len(), 3, "{actions:?}");
        assert!(actions.iter().all(|action| action.result == "skipped"));
    }
}
