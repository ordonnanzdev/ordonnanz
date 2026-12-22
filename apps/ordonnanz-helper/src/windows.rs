//! Windows helper service entry point, lifecycle commands and local named-pipe IPC.
//!
//! Invariants: the service runs under SCM with a real dispatcher/handler entry point;
//! lifecycle commands are idempotent and only touch the fixed `ordonnanz-helper` service;
//! the helper pipe is local, owner-ACL protected, verifies the client SID/session before
//! decoding requests, and never exposes a remote listener or logs request payloads. The
//! helper owns the Wintun adapter and streams bounded packet frames over a sibling owner-ACL
//! packet pipe while the unprivileged daemon owns routing policy and secrets.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail};
use ordonnanz_client_core::platform::{Family, Ipv6Policy, Platform as _, TunnelPlan};
use ordonnanz_ipc::{Envelope, RejectReason, Request, Response};
use ordonnanz_observe::redaction::redact;
use ordonnanz_platform::windows::{
    SystemRunner, WindowsPlatform, WindowsWintunBackend, WintunConfig,
    detect_interface_conflicts_with_runner, detect_physical_default_route, parse_permit_server,
    reconcile_windows_recovery, system_dns_servers,
};
use ordonnanz_platform::windows_helper::{
    HelperServiceConfig, HelperServiceManager, HelperServiceStatus, connect_helper_pipe,
    current_process_user_sid, format_helper_log_line, helper_packet_pipe_paths, helper_pipe_path,
    helper_pipe_request, helper_service_command_arguments, serve_helper_packet_pipe,
    serve_helper_pipe,
};
use ordonnanz_platform::windows_packet::HelperPacketSession;
use ordonnanz_platform::windows_recovery::{WindowsRecoveryJournal, WindowsRecoveryState};
use ordonnanz_platform::windows_wfp::WfpSocketPermit;

#[derive(Debug, Clone)]
struct ServiceLaunch {
    pipe_path: String,
    owner_sid: String,
    session_id: Option<u32>,
    wintun_dll: Option<PathBuf>,
}

impl ServiceLaunch {
    fn from_options(options: &BTreeMap<String, String>, require_pipe: bool) -> Result<Self> {
        let pipe_path = match options.get("pipe") {
            Some(path) => path.clone(),
            None if !require_pipe => helper_pipe_path(None),
            None => bail!("Windows helper service requires --pipe <local-pipe>"),
        };
        let owner_sid = options
            .get("owner-sid")
            .cloned()
            .context("Windows helper requires --owner-sid <SID>")?;
        let session_id = match options.get("session-id") {
            Some(raw) => Some(raw.parse::<u32>().context("invalid --session-id")?),
            None => None,
        };
        let wintun_dll = options.get("wintun-dll").map(PathBuf::from);
        if let Some(path) = &wintun_dll {
            if !path.is_absolute() {
                bail!("--wintun-dll must be an absolute path to the signed Wintun DLL");
            }
        }
        Ok(Self {
            pipe_path,
            owner_sid,
            session_id,
            wintun_dll,
        })
    }

    fn config(&self, binary: PathBuf) -> Result<HelperServiceConfig> {
        let mut config =
            HelperServiceConfig::new(binary, self.pipe_path.clone(), self.owner_sid.clone())
                .context("invalid Windows helper service configuration")?;
        if let Some(wintun_dll) = &self.wintun_dll {
            config = config.with_wintun_dll(wintun_dll)?;
        }
        Ok(config)
    }
}

fn resolve_wintun_dll(option: Option<&Path>) -> Result<PathBuf> {
    let path = match option {
        Some(path) => path.to_path_buf(),
        None => std::env::current_exe()
            .context("cannot determine the helper executable path")?
            .parent()
            .context("helper executable has no parent directory")?
            .join("wintun.dll"),
    };
    if !path.is_absolute() {
        bail!("Wintun DLL path must be absolute");
    }
    Ok(path)
}

fn program_data_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Ordonnanz")
}

fn recovery_journal_path() -> PathBuf {
    program_data_dir().join("helper-recovery.json")
}

fn service_log_path() -> PathBuf {
    program_data_dir().join("logs").join("helper-service.log")
}

fn append_service_log(level: &str, event: &str, detail: &str) {
    let line = format_helper_log_line(level, event, &redact(detail));
    let path = service_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(metadata) = std::fs::metadata(&path) {
        if metadata.len() > 1_048_576 {
            let backup = path.with_extension("log.1");
            let _ = std::fs::remove_file(&backup);
            let _ = std::fs::rename(&path, &backup);
        }
    }
    use std::io::Write as _;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
    eprintln!("ordonnanz-helper: {line}");
}

struct HelperTunnel {
    platform: WindowsPlatform<SystemRunner>,
    address: Option<String>,
}

struct ControlState {
    sessions: Arc<Mutex<Option<HelperPacketSession>>>,
    tunnel: Option<HelperTunnel>,
    profile_switch_guard: bool,
    kill_switch: bool,
    socket_permits: BTreeMap<(u16, SocketAddr, bool), WfpSocketPermit>,
    deferred_bypass: Vec<String>,
    wintun_dll: PathBuf,
    journal: WindowsRecoveryJournal,
}

impl ControlState {
    fn new(
        sessions: Arc<Mutex<Option<HelperPacketSession>>>,
        wintun_dll: PathBuf,
        journal: WindowsRecoveryJournal,
    ) -> Self {
        Self {
            sessions,
            tunnel: None,
            profile_switch_guard: false,
            kill_switch: false,
            socket_permits: BTreeMap::new(),
            deferred_bypass: Vec::new(),
            wintun_dll,
            journal,
        }
    }

    fn sync_journal(&self) {
        let result = match &self.tunnel {
            Some(tunnel) => {
                let mut state = tunnel.platform.recovery_state();
                state.kill_switch = self.kill_switch;
                state.wfp_guard |= self.profile_switch_guard || self.kill_switch;
                self.journal.save(&state)
            }
            None if self.kill_switch => self.journal.save(&Self::idle_kill_switch_state()),
            None => self.journal.clear(),
        };
        if let Err(error) = result {
            append_service_log(
                "error",
                "recovery_journal_sync",
                &format!("cannot update helper recovery journal: {error}"),
            );
        }
    }

    fn idle_kill_switch_state() -> WindowsRecoveryState {
        WindowsRecoveryState {
            kill_switch: true,
            wfp_guard: true,
            ..WindowsRecoveryState::empty()
        }
    }

    fn set_kill_switch(&mut self, enabled: bool) -> Result<(), String> {
        if enabled == self.kill_switch {
            return Ok(());
        }
        if self.tunnel.is_some() || self.profile_switch_guard {
            return Err("finish the active tunnel or protected profile switch first".into());
        }
        self.socket_permits.clear();
        // Keep a recoverable intent before arming. On release keep the old intent until
        // WFP has accepted the change, so interrupted operations can only rearm the guard.
        let mut platform = WindowsPlatform::new();
        if enabled {
            self.journal
                .save(&Self::idle_kill_switch_state())
                .map_err(|error| error.to_string())?;
            if let Err(error) = platform.install_drop_rule() {
                self.journal.clear().map_err(|error| error.to_string())?;
                return Err(error.to_string());
            }
        } else {
            platform
                .restore_host_firewall()
                .map_err(|error| error.to_string())?;
            if let Err(error) = self.journal.clear() {
                platform
                    .install_drop_rule()
                    .map_err(|error| error.to_string())?;
                return Err(error.to_string());
            }
        }
        self.kill_switch = enabled;
        Ok(())
    }

    fn set_socket_permit(
        &mut self,
        image: Option<&std::ffi::OsStr>,
        source_port: u16,
        destination: SocketAddr,
        udp: bool,
        enabled: bool,
    ) -> Response {
        let key = (source_port, destination, udp);
        if !enabled {
            self.socket_permits.remove(&key);
            return Response::Ok;
        }
        if self.socket_permits.contains_key(&key) {
            return Response::Ok;
        }
        if source_port == 0
            || destination.port() == 0
            || destination.ip().is_loopback()
            || destination.ip().is_multicast()
            || destination.ip().is_unspecified()
            || self.socket_permits.len() >= 32
        {
            return invalid("invalid or excessive scoped socket permits".into());
        }
        if self.profile_switch_guard
            || (self.kill_switch
                && (self.tunnel.is_some()
                    || !udp
                    || destination.port() != 53
                    || !system_dns_servers()
                        .is_ok_and(|servers| servers.contains(&destination.ip()))))
            || (!self.kill_switch && self.tunnel.is_none())
        {
            return invalid("this socket is outside the permitted connection path".into());
        }
        let Some(image) = image else {
            return invalid(
                "cannot identify the process requesting the scoped socket permit".into(),
            );
        };
        match WfpSocketPermit::install(image, source_port, destination, udp) {
            Ok(permit) => {
                self.socket_permits.insert(key, permit);
                Response::Ok
            }
            Err(error) => invalid(format!("scoped WFP socket permit: {error}")),
        }
    }

    fn reconcile_journal(&mut self) -> std::result::Result<(), String> {
        match self.journal.load() {
            Ok(Some(state)) => {
                reconcile_windows_recovery(&SystemRunner, &state)
                    .map_err(|error| format!("stale helper state reconciliation: {error}"))?;
                self.kill_switch = state.kill_switch;
                if self.kill_switch {
                    self.journal.save(&Self::idle_kill_switch_state())
                } else {
                    self.journal.clear()
                }
                .map_err(|error| format!("cannot update helper recovery journal: {error}"))?;
                append_service_log(
                    "info",
                    "recovery_reconciled",
                    "product-owned stale Windows state reconciled",
                );
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(error) => Err(format!("helper recovery journal: {error}")),
        }
    }

    fn stop_packet_session(&self) {
        if let Ok(mut sessions) = self.sessions.lock() {
            if let Some(session) = sessions.take() {
                session.stop();
            }
        }
    }

    fn cleanup(&mut self) -> Result<(), String> {
        self.socket_permits.clear();
        let keep_guard = self.profile_switch_guard || self.kill_switch;
        if keep_guard {
            if let Some(tunnel) = &mut self.tunnel {
                tunnel
                    .platform
                    .hold_disconnected_guard()
                    .map_err(|error| error.to_string())?;
            }
        }
        self.stop_packet_session();
        self.deferred_bypass.clear();
        let Some(mut tunnel) = self.tunnel.take() else {
            return Ok(());
        };
        let mut errors = Vec::new();
        if !tunnel.platform.state().drop_rule {
            if let Err(error) = tunnel.platform.install_drop_rule() {
                errors.push(format!("drop rule: {error}"));
            }
        }
        if let Err(error) = tunnel.platform.remove_routes() {
            errors.push(format!("routes/DNS: {error}"));
        }
        if let Some(address) = tunnel.address.take() {
            if let Err(error) = tunnel.platform.remove_address(&address) {
                errors.push(format!("address: {error}"));
            }
        }
        while !tunnel.platform.state().permits.is_empty() {
            if let Err(error) = tunnel.platform.remove_permit() {
                errors.push(format!("permit: {error}"));
                break;
            }
        }
        if errors.is_empty() && !keep_guard {
            if let Err(error) = tunnel.platform.restore_host_firewall() {
                errors.push(format!("firewall transition: {error}"));
            }
        }
        if errors.is_empty() {
            let result = if self.kill_switch {
                self.journal.save(&Self::idle_kill_switch_state())
            } else if self.profile_switch_guard {
                let mut state = tunnel.platform.recovery_state();
                state.wfp_guard = true;
                self.journal.save(&state)
            } else {
                self.journal.clear()
            };
            if let Err(error) = result {
                errors.push(format!("recovery journal: {error}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn handle(&mut self, request: Request, image: Option<&std::ffi::OsStr>) -> Response {
        match request {
            Request::OpenTun { name, mtu } => self.open_tun(name, mtu),
            Request::SetAddress { cidr } => self.set_address(cidr),
            Request::ApplyRoutes { routes } => self.apply_routes(routes),
            Request::ApplyBypass { .. } if self.kill_switch => Response::Ok,
            Request::ApplyBypass { prefixes } if self.profile_switch_guard => {
                if prefixes.len() > 128 {
                    return invalid("too many bypass prefixes".to_owned());
                }
                self.deferred_bypass = prefixes;
                Response::Ok
            }
            Request::ApplyBypass { prefixes } => self.apply_bypass(prefixes),
            Request::HoldKillSwitch { bootstrap_dns } if bootstrap_dns.is_empty() => {
                match self.set_kill_switch(true) {
                    Ok(()) => Response::Ok,
                    Err(error) => invalid(format!("kill switch: {error}")),
                }
            }
            Request::ArmKillSwitch { .. } | Request::HoldKillSwitch { .. } => {
                invalid("Windows requires scoped socket permits for DNS bootstrap".into())
            }
            Request::ReleaseKillSwitch => match self.set_kill_switch(false) {
                Ok(()) => Response::Ok,
                Err(error) => invalid(format!("kill switch: {error}")),
            },
            Request::SetProfileSwitchGuard { enabled } => {
                self.socket_permits.clear();
                let result = if !enabled && self.kill_switch {
                    Ok(())
                } else if !enabled && self.tunnel.is_none() {
                    self.reconcile_journal().and_then(|()| {
                        WindowsPlatform::new()
                            .restore_host_firewall()
                            .map_err(|error| error.to_string())
                    })
                } else if enabled && self.tunnel.is_none() {
                    let mut platform = WindowsPlatform::new();
                    platform
                        .install_drop_rule()
                        .map_err(|error| error.to_string())
                        .and_then(|()| {
                            let mut state = platform.recovery_state();
                            state.kill_switch = self.kill_switch;
                            self.journal.save(&state).map_err(|error| error.to_string())
                        })
                } else if enabled {
                    self.tunnel
                        .as_mut()
                        .ok_or_else(|| "the Windows tunnel firewall is unavailable".to_string())
                        .and_then(|tunnel| {
                            tunnel
                                .platform
                                .pause_profile_switch_bypass()
                                .map_err(|error| error.to_string())
                        })
                } else if let Some(tunnel) = &mut self.tunnel {
                    tunnel
                        .platform
                        .apply_bypass_prefixes(&self.deferred_bypass)
                        .map_err(|error| error.to_string())
                } else {
                    Ok(())
                };
                match result {
                    Ok(()) => {
                        self.profile_switch_guard = enabled;
                        if !enabled {
                            self.deferred_bypass.clear();
                            if self.tunnel.is_some() {
                                self.sync_journal();
                            }
                        }
                        Response::Ok
                    }
                    Err(error) => invalid(format!("profile switch firewall: {error}")),
                }
            }
            Request::SetStrictRoute { enabled } => self.set_strict_route(enabled),
            Request::ApplyFirewall {
                rules,
                allowed_marks: _,
            } => self.apply_firewall(&rules),
            Request::SetDnsCapture {
                enabled,
                redirect_port,
            } => self.set_dns_capture(enabled, redirect_port),
            Request::AllowDirect { .. } if self.profile_switch_guard || self.kill_switch => {
                invalid("direct traffic is paused by connection protection".into())
            }
            Request::AllowDirect { destination } => self.allow_direct(destination),
            Request::SetTestSocketPermit {
                source_port,
                destination,
                udp,
                enabled,
            } => self.set_socket_permit(image, source_port, destination, udp, enabled),
            Request::RevokeDirect { destination } => self.revoke_direct(destination),
            Request::Ping => Response::Ok,
            Request::Shutdown => match self.cleanup().and_then(|()| {
                if self.profile_switch_guard {
                    Ok(())
                } else {
                    self.reconcile_journal()
                }
            }) {
                Ok(()) => Response::Ok,
                Err(detail) => {
                    append_service_log("error", "teardown_incomplete", &detail);
                    Response::Rejected {
                        reason: RejectReason::Invalid {
                            detail: format!("Windows helper teardown incomplete: {detail}"),
                        },
                    }
                }
            },
            Request::Reconcile { .. } => invalid(
                "Windows baseline tunnel reconciliation is not implemented; reconnect the profile"
                    .to_string(),
            ),
            Request::MarkSocket { .. } => {
                invalid("socket marks are only supported by the Linux helper".to_string())
            }
            Request::SuspendNetworkManagerConnectivityCheck { .. } => invalid(
                "NetworkManager connectivity control is only supported by the Linux helper"
                    .to_string(),
            ),
        }
    }

    fn open_tun(&mut self, name: String, mtu: u16) -> Response {
        if self.tunnel.is_some() {
            if let Err(error) = self.cleanup() {
                return invalid(format!("cannot clear the previous Windows tunnel: {error}"));
            }
        }
        let route = match detect_physical_default_route(&SystemRunner) {
            Ok(route) => route,
            Err(error) => {
                return invalid(format!(
                    "cannot inspect the physical default route: {error}"
                ));
            }
        };
        let Some(physical) = route.interface else {
            return invalid(
                "no physical default route is available to carry the server permit".to_string(),
            );
        };
        let config = WintunConfig {
            adapter_name: name.clone(),
            mtu: usize::from(mtu),
            ..WintunConfig::default()
        };
        if let Err(error) = config.validate() {
            return invalid(format!("invalid Wintun configuration: {error}"));
        }
        let backend = match WindowsWintunBackend::start(&config, &self.wintun_dll) {
            Ok(backend) => backend,
            Err(error) => {
                return invalid(format!(
                    "cannot open Wintun adapter `{name}` from the configured DLL: {}",
                    redact(&error.to_string())
                ));
            }
        };
        if let Ok(warnings) =
            detect_interface_conflicts_with_runner(&SystemRunner, &config.adapter_name, &physical)
        {
            for warning in warnings {
                append_service_log("warn", "interface_conflict", &warning);
            }
        }
        let session = HelperPacketSession::new(backend, usize::from(mtu));
        let mut platform = WindowsPlatform::new();
        platform.set_interface(&config.adapter_name);
        platform.set_physical_interface(&physical);
        platform.set_physical_gateways(route.gateway_v4, route.gateway_v6);
        let Ok(mut sessions) = self.sessions.lock() else {
            return invalid("Windows helper packet session lock is poisoned".to_string());
        };
        *sessions = Some(session);
        drop(sessions);
        self.tunnel = Some(HelperTunnel {
            platform,
            address: None,
        });
        self.sync_journal();
        Response::Tun(ordonnanz_ipc::TunInfo {
            name: config.adapter_name,
            mtu,
        })
    }

    fn require_tunnel(&mut self) -> Result<&mut HelperTunnel, Response> {
        self.tunnel
            .as_mut()
            .ok_or_else(|| invalid("request needs an open Windows tunnel".to_string()))
    }

    fn set_address(&mut self, cidr: String) -> Response {
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.apply_address(&cidr),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                if let Some(tunnel) = &mut self.tunnel {
                    tunnel.address = Some(cidr);
                }
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("interface address {cidr}: {error}")),
        }
    }

    fn apply_routes(&mut self, routes: Vec<ordonnanz_ipc::Route>) -> Response {
        if routes.is_empty() {
            return invalid("ApplyRoutes requires at least one route".to_string());
        }
        let mut families = Vec::new();
        let mut tunnel_ipv6 = false;
        for route in &routes {
            match route.destination.as_str() {
                "0.0.0.0/1" | "128.0.0.0/1" => {
                    if !families.contains(&Family::V4) {
                        families.push(Family::V4);
                    }
                }
                "::/1" | "8000::/1" => tunnel_ipv6 = true,
                other => {
                    return invalid(format!(
                        "route destination `{other}` is not a split-default tunnel prefix"
                    ));
                }
            }
        }
        if tunnel_ipv6 && !families.contains(&Family::V6) {
            families.push(Family::V6);
        }
        if families.is_empty() {
            return invalid(
                "ApplyRoutes requires at least one IPv4 or IPv6 split route".to_string(),
            );
        }
        let ipv6 = if tunnel_ipv6 {
            Ipv6Policy::Tunnel
        } else {
            Ipv6Policy::Block
        };
        let plan = TunnelPlan {
            families,
            dns_capture: Vec::new(),
            server: SocketAddr::from(([127, 0, 0, 1], 53)),
            ipv6,
        };
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.apply_routes(&plan),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("tunnel routes: {error}")),
        }
    }

    fn apply_bypass(&mut self, prefixes: Vec<String>) -> Response {
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.apply_bypass_prefixes(&prefixes),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("bypass prefixes: {error}")),
        }
    }

    fn set_strict_route(&mut self, enabled: bool) -> Response {
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.set_strict_route(enabled),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("strict route: {error}")),
        }
    }

    fn set_dns_capture(&mut self, enabled: bool, redirect_port: Option<u16>) -> Response {
        if let Some(port) = redirect_port {
            if port != 53 && enabled {
                return invalid(format!(
                    "Windows NRPT capture requires the loopback resolver on port 53, got {port}"
                ));
            }
        }
        let result = match self.require_tunnel() {
            Ok(tunnel) => {
                if enabled {
                    tunnel.platform.install_dns_capture(&[53])
                } else {
                    tunnel.platform.clear_dns_capture()
                }
            }
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!(
                "DNS capture {}: {error}",
                if enabled { "set" } else { "clear" }
            )),
        }
    }

    fn apply_firewall(&mut self, rules: &[String]) -> Response {
        if !rules.is_empty() {
            let Some(server) = parse_permit_server(rules) else {
                return invalid("firewall request did not include a server permit".to_string());
            };
            if self.kill_switch {
                let Some(tunnel) = &self.tunnel else {
                    return invalid("open the Windows tunnel first".into());
                };
                let mut state = tunnel.platform.recovery_state();
                state.kill_switch = true;
                if !state.permits.contains(&server) {
                    state.permits.push(server);
                }
                if let Err(error) = self.journal.save(&state) {
                    return invalid(format!("cannot record guarded server permit: {error}"));
                }
            }
            let result = match self.require_tunnel() {
                Ok(tunnel) => tunnel.platform.install_permit(server),
                Err(response) => return response,
            };
            return match result {
                Ok(()) => {
                    self.sync_journal();
                    Response::Ok
                }
                Err(error) => invalid(format!("server permit {server}: {error}")),
            };
        }
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.install_drop_rule(),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("fail-closed firewall guard: {error}")),
        }
    }

    fn allow_direct(&mut self, destination: SocketAddr) -> Response {
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.install_permit(destination),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("direct permit {destination}: {error}")),
        }
    }

    fn revoke_direct(&mut self, destination: SocketAddr) -> Response {
        let result = match self.require_tunnel() {
            Ok(tunnel) => tunnel.platform.remove_permit_destination(destination),
            Err(response) => return response,
        };
        match result {
            Ok(()) => {
                self.sync_journal();
                Response::Ok
            }
            Err(error) => invalid(format!("direct permit revoke {destination}: {error}")),
        }
    }
}

fn invalid(detail: String) -> Response {
    Response::Rejected {
        reason: RejectReason::Invalid { detail },
    }
}

fn spawn_packet_pipe_thread(
    label: &'static str,
    pipe_path: String,
    owner_sid: String,
    session_id: Option<u32>,
    sessions: Arc<Mutex<Option<HelperPacketSession>>>,
    pump: fn(&HelperPacketSession, &mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    std::thread::Builder::new()
        .name(format!("ordonnanz-helper-packet-{label}"))
        .spawn(move || {
            if let Err(error) =
                serve_helper_packet_pipe(&pipe_path, &owner_sid, session_id, |connection| {
                    let current = sessions.lock().ok().and_then(|guard| guard.clone());
                    if let Some(session) = current {
                        if let Err(error) = pump(&session, connection) {
                            append_service_log(
                                "error",
                                "packet_channel_stopped",
                                &format!("{label}: {error}"),
                            );
                        }
                    }
                })
            {
                append_service_log("error", "packet_pipe_failed", &format!("{label}: {error}"));
            }
        })
        .with_context(|| format!("cannot start the Windows helper packet {label} pipe thread"))?;
    Ok(())
}

struct PipeRuntime {
    state: Arc<Mutex<ControlState>>,
    server: mpsc::Receiver<std::io::Result<()>>,
    stop: Arc<AtomicBool>,
}

impl PipeRuntime {
    fn start(launch: ServiceLaunch, stop: Arc<AtomicBool>) -> Result<Self> {
        let wintun_dll = resolve_wintun_dll(launch.wintun_dll.as_deref())?;
        let journal = WindowsRecoveryJournal::new(recovery_journal_path());
        let (down_pipe, up_pipe) = helper_packet_pipe_paths(&launch.pipe_path)?;
        let sessions: Arc<Mutex<Option<HelperPacketSession>>> = Arc::new(Mutex::new(None));
        let state = Arc::new(Mutex::new(ControlState::new(
            Arc::clone(&sessions),
            wintun_dll,
            journal,
        )));
        {
            let mut guard = state
                .lock()
                .map_err(|_| anyhow!("Windows helper state lock is poisoned"))?;
            guard
                .reconcile_journal()
                .map_err(|detail| anyhow!("{detail}"))?;
        }
        spawn_packet_pipe_thread(
            "down",
            down_pipe,
            launch.owner_sid.clone(),
            launch.session_id,
            Arc::clone(&sessions),
            HelperPacketSession::pump_down,
        )?;
        spawn_packet_pipe_thread(
            "up",
            up_pipe,
            launch.owner_sid.clone(),
            launch.session_id,
            sessions,
            HelperPacketSession::pump_up,
        )?;
        let (sender, receiver) = mpsc::channel();
        let control_state = Arc::clone(&state);
        let pipe_path = launch.pipe_path.clone();
        let owner_sid = launch.owner_sid.clone();
        let session_id = launch.session_id;
        std::thread::Builder::new()
            .name("ordonnanz-helper-control-pipe".to_string())
            .spawn(move || {
                let result = serve_helper_pipe(
                    &pipe_path,
                    &owner_sid,
                    session_id,
                    |request, image| match control_state.lock() {
                        Ok(mut guard) => guard.handle(request, image),
                        Err(_) => invalid("Windows helper state lock is poisoned".to_string()),
                    },
                    || {
                        if let Ok(mut guard) = control_state.lock() {
                            if let Err(error) = guard.cleanup() {
                                append_service_log("error", "peer_teardown_incomplete", &error);
                            }
                        }
                    },
                );
                if let Err(error) = &result {
                    append_service_log("error", "control_pipe_failed", &error.to_string());
                }
                let _ = sender.send(result);
            })
            .context("cannot start the Windows helper control pipe thread")?;
        Ok(Self {
            state,
            server: receiver,
            stop,
        })
    }

    fn poll_server_failure(&self) -> Option<String> {
        use std::sync::mpsc::TryRecvError;
        match self.server.try_recv() {
            Ok(Ok(())) => Some("Windows helper control pipe stopped".to_string()),
            Ok(Err(error)) => Some(format!("Windows helper control pipe failed: {error}")),
            Err(TryRecvError::Disconnected) => {
                Some("Windows helper control pipe thread exited".to_string())
            }
            Err(TryRecvError::Empty) => None,
        }
    }

    fn shutdown(&self) -> std::result::Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "Windows helper state lock is poisoned".to_string())?;
        guard.cleanup()?;
        guard.reconcile_journal()?;
        append_service_log("info", "helper_stopped", "helper service state reconciled");
        Ok(())
    }
}

fn run_pipe_server(launch: ServiceLaunch) -> Result<()> {
    let runtime = PipeRuntime::start(launch, Arc::new(AtomicBool::new(false)))?;
    match runtime.server.recv() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error).context("helper pipe failed"),
        Err(_) => Ok(()),
    }
}

/// Run the Windows helper command line.
#[must_use]
pub fn main(arguments: impl IntoIterator<Item = String>) -> ExitCode {
    match run_cli(arguments.into_iter().collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("ordonnanz-helper: {}", redact(&format!("{error:#}")));
            ExitCode::FAILURE
        }
    }
}

fn run_cli(args: Vec<String>) -> Result<ExitCode> {
    let Some(command) = args.first().map(String::as_str) else {
        return usage();
    };
    let options = parse_options(&args[1..])?;
    match command {
        "install" => run_install(&options),
        "start" => run_service_command("start"),
        "stop" => run_service_command("stop"),
        "uninstall" => run_service_command("uninstall"),
        "status" => run_status(),
        "probe" => {
            let pipe_path = options
                .get("pipe")
                .cloned()
                .unwrap_or_else(|| helper_pipe_path(None));
            let mut stream = connect_helper_pipe(&pipe_path)
                .with_context(|| format!("cannot connect to helper pipe {pipe_path}"))?;
            let reply = helper_pipe_request(&mut stream, &Envelope::new(1, Request::Ping))
                .context("helper pipe request failed")?;
            match reply.response {
                Response::Ok => {
                    println!("ordonnanz-helper: Windows helper service reachable");
                    Ok(ExitCode::SUCCESS)
                }
                other => bail!("helper refused probe: {other:?}"),
            }
        }
        "repair" => {
            let pipe_path = options
                .get("pipe")
                .cloned()
                .unwrap_or_else(|| helper_pipe_path(None));
            let mut stream = connect_helper_pipe(&pipe_path)
                .with_context(|| format!("cannot connect to helper pipe {pipe_path}"))?;
            let reply = helper_pipe_request(&mut stream, &Envelope::new(1, Request::Shutdown))
                .context("helper repair request failed")?;
            match reply.response {
                Response::Ok => {
                    println!("ordonnanz-helper: Windows helper session state cleared");
                    Ok(ExitCode::SUCCESS)
                }
                other => bail!("helper refused repair: {other:?}"),
            }
        }
        "run" => {
            let launch = ServiceLaunch::from_options(&options, false)?;
            run_pipe_server(launch)?;
            Ok(ExitCode::SUCCESS)
        }
        "service" => {
            let launch = ServiceLaunch::from_options(&options, true)?;
            run_service(launch)?;
            Ok(ExitCode::SUCCESS)
        }
        "print-command" => {
            let binary = options
                .get("binary")
                .map(PathBuf::from)
                .map_or_else(std::env::current_exe, Ok)
                .context("cannot determine helper binary path")?;
            let launch = ServiceLaunch::from_options(&options, false)?;
            let config = launch.config(binary)?;
            for argument in helper_service_command_arguments(&config) {
                println!("{argument}");
            }
            Ok(ExitCode::SUCCESS)
        }
        "--help" | "-h" | "help" => usage(),
        other => {
            eprintln!("ordonnanz-helper: unknown command `{other}`");
            usage()
        }
    }
}

fn parse_options(args: &[String]) -> Result<BTreeMap<String, String>> {
    let mut options = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let raw = &args[index];
        let Some(key) = raw.strip_prefix("--") else {
            bail!("unexpected argument `{raw}`");
        };
        let (key, value) = match key.split_once('=') {
            Some((key, value)) => (key.to_string(), value.to_string()),
            None => {
                index += 1;
                let Some(value) = args.get(index) else {
                    bail!("option --{key} requires a value");
                };
                if value.chars().any(char::is_control) {
                    bail!("option --{key} contains a control character");
                }
                (key.to_string(), value.clone())
            }
        };
        if value.chars().any(char::is_control) {
            bail!("option --{key} contains a control character");
        }
        if !matches!(
            key.as_str(),
            "pipe" | "owner-sid" | "session-id" | "binary" | "wintun-dll"
        ) {
            bail!("unknown option --{key}");
        }
        options.insert(key, value);
        index += 1;
    }
    Ok(options)
}

fn usage() -> Result<ExitCode> {
    eprintln!(
        "ordonnanz-helper Windows commands:\n  install [--binary PATH] [--pipe PIPE] [--owner-sid SID] [--wintun-dll PATH]\n  start | stop | uninstall | status | probe [--pipe PIPE] | repair [--pipe PIPE]\n  service --pipe PIPE --owner-sid SID [--session-id ID] [--wintun-dll PATH]\n  run [--pipe PIPE] --owner-sid SID [--session-id ID] [--wintun-dll PATH]"
    );
    Ok(ExitCode::from(2))
}

fn run_install(options: &BTreeMap<String, String>) -> Result<ExitCode> {
    let binary = match options.get("binary") {
        Some(path) => PathBuf::from(path),
        None => std::env::current_exe().context("cannot determine helper binary path")?,
    };
    let mut options = options.clone();
    if !options.contains_key("owner-sid") {
        options.insert(
            "owner-sid".to_string(),
            current_process_user_sid().context("cannot determine installing user SID")?,
        );
    }
    let launch = ServiceLaunch::from_options(&options, false)?;
    let config = launch.config(binary)?;
    let manager = HelperServiceManager::new(SystemRunner);
    manager
        .install(&config)
        .context("cannot install Windows helper service")?;
    println!("ordonnanz-helper: Windows helper service installed and started");
    Ok(ExitCode::SUCCESS)
}

fn run_service_command(action: &str) -> Result<ExitCode> {
    let manager = HelperServiceManager::new(SystemRunner);
    match action {
        "start" => manager
            .start()
            .context("cannot start Windows helper service")?,
        "stop" => manager
            .stop()
            .context("cannot stop Windows helper service")?,
        "uninstall" => {
            manager
                .uninstall()
                .context("cannot uninstall Windows helper service")?;
            let journal = WindowsRecoveryJournal::new(recovery_journal_path());
            if let Some(mut state) = journal
                .load()
                .context("cannot read helper recovery journal")?
            {
                state.kill_switch = false;
                reconcile_windows_recovery(&SystemRunner, &state)
                    .context("cannot remove Windows helper network protection")?;
                journal
                    .clear()
                    .context("cannot clear helper recovery journal")?;
            }
        }
        other => bail!("unsupported service action `{other}`"),
    }
    println!("ordonnanz-helper: Windows helper service {action} completed");
    Ok(ExitCode::SUCCESS)
}

fn run_status() -> Result<ExitCode> {
    let manager = HelperServiceManager::new(SystemRunner);
    let status = manager
        .status()
        .context("cannot query Windows helper service")?;
    println!(
        "ordonnanz-helper: Windows helper service {}",
        match status {
            HelperServiceStatus::Missing => "missing",
            HelperServiceStatus::Stopped => "stopped",
            HelperServiceStatus::Running => "running",
        }
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(windows)]
mod service {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread;
    use std::time::Duration;

    use anyhow::{Result, bail};
    use ordonnanz_platform::windows_helper::HELPER_SERVICE_NAME;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };
    use windows_sys::core::PWSTR;

    use super::{PipeRuntime, ServiceLaunch, append_service_log};

    static SERVICE_STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    static SERVICE_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static SERVICE_LAUNCH: OnceLock<ServiceLaunch> = OnceLock::new();

    fn wide(value: &str) -> Vec<u16> {
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn report_status(state: u32, controls_accepted: u32, wait_hint: u32) {
        let handle = SERVICE_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: NO_ERROR,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint,
        };
        // SAFETY: `handle` came from RegisterServiceCtrlHandlerExW for this service and
        // `status` is a valid SERVICE_STATUS for the duration of the call.
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }

    unsafe extern "system" fn service_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Some(stop) = SERVICE_STOP.get() {
                    stop.store(true, Ordering::SeqCst);
                }
            }
            SERVICE_CONTROL_INTERROGATE => {
                report_status(
                    SERVICE_RUNNING,
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                    0,
                );
            }
            _ => {}
        }
        NO_ERROR
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let name = wide(HELPER_SERVICE_NAME);
        // SAFETY: `name` is a valid NUL-terminated UTF-16 service name; the handler has the
        // documented `extern "system"` signature and the context is null.
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                name.as_ptr(),
                Some(service_handler),
                ptr::null::<c_void>(),
            )
        };
        if handle.is_null() {
            return;
        }
        SERVICE_HANDLE.store(handle as usize, Ordering::SeqCst);
        report_status(SERVICE_START_PENDING, 0, 3000);
        let Some(launch) = SERVICE_LAUNCH.get().cloned() else {
            report_status(SERVICE_STOPPED, 0, 0);
            return;
        };
        let stop = SERVICE_STOP
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let runtime = match PipeRuntime::start(launch, Arc::clone(&stop)) {
            Ok(runtime) => runtime,
            Err(error) => {
                append_service_log("error", "service_start_failed", &format!("{error:#}"));
                report_status(SERVICE_STOPPED, 0, 0);
                return;
            }
        };
        append_service_log("info", "service_started", "Windows helper service ready");
        report_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
        );
        loop {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            if let Some(failure) = runtime.poll_server_failure() {
                append_service_log("error", "service_pipe_stopped", &failure);
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        report_status(SERVICE_STOP_PENDING, 0, 3000);
        if let Err(error) = runtime.shutdown() {
            append_service_log("error", "service_stop_incomplete", &error);
        }
        report_status(SERVICE_STOPPED, 0, 0);
    }

    pub(super) fn run_service(launch: ServiceLaunch) -> Result<()> {
        if SERVICE_LAUNCH.set(launch).is_err() {
            bail!("Windows helper service dispatcher already initialized");
        }
        let _ = SERVICE_STOP.set(Arc::new(AtomicBool::new(false)));
        let name = wide(HELPER_SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_ptr() as PWSTR,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: the table contains a valid service name pointer and service-main callback
        // terminated by a null entry; SCM uses it for the lifetime of this call.
        let result = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if result == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
}

#[cfg(windows)]
use service::run_service;

#[cfg(not(windows))]
fn run_service(_launch: ServiceLaunch) -> Result<()> {
    bail!("Windows helper service is only supported on Windows")
}
