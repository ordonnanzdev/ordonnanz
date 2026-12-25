//! The Linux helper loop: one Unix socket, length-prefixed envelopes, no packet payloads.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use ordonnanz_client_core::dns_server::DNS_UPSTREAM_MARK;
use ordonnanz_client_core::tun::TunDevice;
use ordonnanz_ipc::{
    HelperStatusInfo, IpcError, PortOwner, PortTransport, RejectReason, Reply, Request, Response,
    Route, decode, encode_reply, is_own_product_process_name, is_protected_process_name,
    validate_recovery_port, verify_owner_for_stop, verify_service_for_stop,
};
use ordonnanz_platform::linux::helper_client;
use ordonnanz_platform::linux::network::{LinuxNetwork, ROUTE_TABLE, TABLE, TRANSPORT_MARK};
use ordonnanz_platform::linux::tun::LinuxTun;

/// Polkit action that authorizes the privileged helper verbs.
pub const POLKIT_ACTION_ID: &str = "org.ordonnanz.helper.manage";

/// Maximum direct-bypass destinations one session may permit.
const MAX_DIRECT_PERMITS: usize = 512;

/// Mode of the helper socket.
///
/// The socket must be reachable by an unprivileged per-user daemon so the helper can run
/// the polkit authorization step; peer identity is checked with `SO_PEERCRED` before any
/// request is read. The containing directory (`/run/ordonnanz`, mode 0755) is writable only
/// by the helper user/root.
pub const HELPER_SOCKET_MODE: u32 = 0o666;

/// Fixed absolute candidate paths for polkit's `pkcheck` binary.
///
/// The helper never resolves `pkcheck` through `PATH`: a privileged process must execute a
/// known system path. The first existing candidate is used; absence is an explicit
/// authorization-unavailable error.
pub const PKCHECK_CANDIDATES: &[&str] = &["/usr/bin/pkcheck", "/bin/pkcheck"];

/// Resolve the fixed `pkcheck` path to use.
#[must_use]
pub fn default_pkcheck_path() -> PathBuf {
    PKCHECK_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|candidate| candidate.exists())
        .unwrap_or_else(|| PathBuf::from(PKCHECK_CANDIDATES[0]))
}

/// Helper-owned file that remembers UIDs after their first successful polkit approval.
///
/// The helper systemd unit creates `/var/lib/ordonnanz-helper` (mode 0700) through
/// `StateDirectory=`, and distro package scripts create the same directory for OpenRC.
/// Removing this file revokes the remembered approvals after restarting the helper.
pub const TRUSTED_UIDS_FILE: &str = "/var/lib/ordonnanz-helper/authorized-uids";

/// Helper-owned marker recording that NetworkManager connectivity checking was enabled
/// before this helper suspended it. The marker survives helper crashes or reboots and is
/// removed only after the property is restored.
pub const NETWORKMANAGER_RESTORE_FILE: &str =
    "/var/lib/ordonnanz-helper/networkmanager-connectivity-restore";

/// Helper-owned journal of services stopped by Auto Recovery so they can be restored later.
pub const RECOVERY_SERVICES_FILE: &str = "/var/lib/ordonnanz-helper/recovery-services";

/// NetworkManager D-Bus destination, object, interface and property for connectivity
/// checking.
const NETWORKMANAGER_SERVICE: &str = "org.freedesktop.NetworkManager";
const NETWORKMANAGER_OBJECT: &str = "/org/freedesktop/NetworkManager";
const NETWORKMANAGER_INTERFACE: &str = "org.freedesktop.NetworkManager";
const NETWORKMANAGER_CONNECTIVITY_PROPERTY: &str = "ConnectivityCheckEnabled";

/// D-Bus property helpers in fallback order. The property operation itself is authorized
/// by the packaged polkit rule for the helper user; no shell or PATH-resolved authorization
/// binary is involved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbusTool {
    Busctl,
    DbusSend,
    Gdbus,
}

impl DbusTool {
    const ALL: [Self; 3] = [Self::Busctl, Self::DbusSend, Self::Gdbus];

    fn program(self) -> &'static str {
        match self {
            Self::Busctl => "busctl",
            Self::DbusSend => "dbus-send",
            Self::Gdbus => "gdbus",
        }
    }

    fn arguments(self, action: DbusAction) -> Vec<String> {
        match (self, action) {
            (Self::Busctl, DbusAction::Read) => vec![
                "--system".into(),
                "get-property".into(),
                NETWORKMANAGER_SERVICE.into(),
                NETWORKMANAGER_OBJECT.into(),
                NETWORKMANAGER_INTERFACE.into(),
                NETWORKMANAGER_CONNECTIVITY_PROPERTY.into(),
            ],
            (Self::Busctl, DbusAction::Write(enabled)) => vec![
                "--system".into(),
                "set-property".into(),
                NETWORKMANAGER_SERVICE.into(),
                NETWORKMANAGER_OBJECT.into(),
                NETWORKMANAGER_INTERFACE.into(),
                NETWORKMANAGER_CONNECTIVITY_PROPERTY.into(),
                "b".into(),
                if enabled { "true" } else { "false" }.into(),
            ],
            (Self::DbusSend, DbusAction::Read) => vec![
                "--system".into(),
                "--print-reply".into(),
                format!("--dest={NETWORKMANAGER_SERVICE}"),
                NETWORKMANAGER_OBJECT.into(),
                "org.freedesktop.DBus.Properties.Get".into(),
                format!("string:{NETWORKMANAGER_INTERFACE}"),
                format!("string:{NETWORKMANAGER_CONNECTIVITY_PROPERTY}"),
            ],
            (Self::DbusSend, DbusAction::Write(enabled)) => vec![
                "--system".into(),
                "--print-reply".into(),
                format!("--dest={NETWORKMANAGER_SERVICE}"),
                NETWORKMANAGER_OBJECT.into(),
                "org.freedesktop.DBus.Properties.Set".into(),
                format!("string:{NETWORKMANAGER_INTERFACE}"),
                format!("string:{NETWORKMANAGER_CONNECTIVITY_PROPERTY}"),
                format!("variant:boolean:{}", if enabled { "true" } else { "false" }),
            ],
            (Self::Gdbus, DbusAction::Read) => vec![
                "call".into(),
                "--system".into(),
                "--dest".into(),
                NETWORKMANAGER_SERVICE.into(),
                "--object-path".into(),
                NETWORKMANAGER_OBJECT.into(),
                "--method".into(),
                "org.freedesktop.DBus.Properties.Get".into(),
                NETWORKMANAGER_INTERFACE.into(),
                NETWORKMANAGER_CONNECTIVITY_PROPERTY.into(),
            ],
            (Self::Gdbus, DbusAction::Write(enabled)) => vec![
                "call".into(),
                "--system".into(),
                "--dest".into(),
                NETWORKMANAGER_SERVICE.into(),
                "--object-path".into(),
                NETWORKMANAGER_OBJECT.into(),
                "--method".into(),
                "org.freedesktop.DBus.Properties.Set".into(),
                NETWORKMANAGER_INTERFACE.into(),
                NETWORKMANAGER_CONNECTIVITY_PROPERTY.into(),
                format!("<{}>", if enabled { "true" } else { "false" }),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DbusAction {
    Read,
    Write(bool),
}

fn parse_connectivity_check_enabled(output: &str) -> Option<bool> {
    let lower = output.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.contains(&"true") {
        Some(true)
    } else if tokens.contains(&"false") {
        Some(false)
    } else {
        None
    }
}

fn run_dbus_tool(tool: DbusTool, program: &Path, action: DbusAction) -> std::io::Result<String> {
    let output = Command::new(program)
        .args(tool.arguments(action))
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(std::io::Error::other(if stderr.is_empty() {
            format!(
                "{} exited with {:?}",
                program.display(),
                output.status.code()
            )
        } else {
            format!("{}: {stderr}", program.display())
        }));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn read_network_manager_connectivity_check_with(
    program_for: &impl Fn(DbusTool) -> PathBuf,
) -> Result<bool, String> {
    let mut errors = Vec::new();
    for tool in DbusTool::ALL {
        let program = program_for(tool);
        match run_dbus_tool(tool, &program, DbusAction::Read) {
            Ok(output) => match parse_connectivity_check_enabled(&output) {
                Some(value) => return Ok(value),
                None => errors.push(format!(
                    "{} returned an unreadable {NETWORKMANAGER_CONNECTIVITY_PROPERTY} value",
                    program.display()
                )),
            },
            Err(error) => errors.push(format!("{}: {error}", program.display())),
        }
    }
    Err(errors.join("; "))
}

fn write_network_manager_connectivity_check_with(
    enabled: bool,
    program_for: &impl Fn(DbusTool) -> PathBuf,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for tool in DbusTool::ALL {
        let program = program_for(tool);
        match run_dbus_tool(tool, &program, DbusAction::Write(enabled)) {
            Ok(_) => return Ok(()),
            Err(error) => errors.push(format!("{}: {error}", program.display())),
        }
    }
    Err(errors.join("; "))
}

fn current_effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn write_private_state_file(
    path: &Path,
    contents: &str,
    effective_uid: u32,
) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state file has no parent directory",
        ));
    };
    std::fs::create_dir_all(parent)?;
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.file_type().is_dir()
        || metadata.uid() != effective_uid
        || metadata.mode() & 0o022 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "state directory is not owned by the helper user",
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "state file has no name")
        })?;
    let temporary = parent.join(format!(".{file_name}.{}.tmp", std::process::id()));
    let write_result = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        use std::io::Write as _;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&temporary, path)
    })();
    if write_result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    write_result
}

fn read_private_state_file(path: &Path, effective_uid: u32) -> std::io::Result<Option<String>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid
        || metadata.mode() & 0o022 != 0
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "state file is not safely owned by the helper user",
        ));
    }
    std::fs::read_to_string(path).map(Some)
}

/// Peer credentials read from the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerCredentials {
    uid: u32,
    pid: i32,
}

/// Why a peer failed authorization.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthDenial {
    /// The peer uid matched neither the helper user nor polkit authorization.
    PolkitDenied(String),
    /// Peer credentials or the authorization probe failed.
    Unavailable(String),
}

impl std::fmt::Display for AuthDenial {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolkitDenied(detail) => {
                write!(formatter, "polkit denied {POLKIT_ACTION_ID}: {detail}")
            }
            Self::Unavailable(detail) => write!(formatter, "authorization unavailable: {detail}"),
        }
    }
}

/// Authorization policy for helper peers.
#[derive(Debug)]
struct Authorizer {
    pkcheck: PathBuf,
    action_id: String,
    allow_interaction: bool,
    trust_file: Option<PathBuf>,
    remembered: Mutex<Option<HashSet<u32>>>,
}

impl Default for Authorizer {
    fn default() -> Self {
        Self {
            // Fixed absolute candidates: a root helper must never resolve an authorization
            // binary through PATH. Missing polkit is reported as an explicit denial.
            pkcheck: default_pkcheck_path(),
            action_id: POLKIT_ACTION_ID.to_string(),
            allow_interaction: true,
            trust_file: None,
            remembered: Mutex::new(None),
        }
    }
}

impl Authorizer {
    fn production() -> Self {
        Self {
            trust_file: Some(PathBuf::from(TRUSTED_UIDS_FILE)),
            ..Self::default()
        }
    }

    fn remembered_uids(
        &self,
        effective_uid: u32,
    ) -> std::sync::MutexGuard<'_, Option<HashSet<u32>>> {
        let mut guard = self
            .remembered
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            let loaded = self
                .trust_file
                .as_deref()
                .map(|path| load_trusted_uids(path, effective_uid))
                .unwrap_or_default();
            *guard = Some(loaded);
        }
        guard
    }

    fn is_remembered(&self, uid: u32, effective_uid: u32) -> bool {
        self.remembered_uids(effective_uid)
            .as_ref()
            .is_some_and(|uids| uids.contains(&uid))
    }

    fn remember(&self, uid: u32, effective_uid: u32) {
        let mut guard = self.remembered_uids(effective_uid);
        let Some(uids) = guard.as_mut() else {
            return;
        };
        if !uids.insert(uid) {
            return;
        }
        if let Some(path) = &self.trust_file {
            if let Err(error) = store_trusted_uids(path, uids, effective_uid) {
                eprintln!(
                    "ordonnanz-helper: cannot persist remembered authorization in {}: {error}",
                    path.display()
                );
            }
        }
    }

    /// Whether a peer may use the helper.
    ///
    /// The helper's own effective uid is always trusted (root helper or same-user test
    /// helper). Other peers must be authorized by polkit through `pkcheck`, which names the
    /// exact action and the kernel-reported peer pid. A successful interactive authorization
    /// remembers the peer UID in a helper-owned mode-0600 file so later sessions and
    /// reconnects do not prompt again until an administrator clears the file. Missing polkit
    /// or a non-zero exit is denied explicitly; there is no setuid or implicit sudo fallback.
    fn authorize(&self, peer: PeerCredentials, effective_uid: u32) -> Result<(), AuthDenial> {
        if peer.uid == effective_uid {
            return Ok(());
        }
        if self.is_remembered(peer.uid, effective_uid) {
            return Ok(());
        }
        if !self.pkcheck.is_absolute() {
            return Err(AuthDenial::Unavailable(format!(
                "pkcheck path {} is not absolute; refusing PATH-like authorization binaries",
                self.pkcheck.display()
            )));
        }
        if !self.pkcheck.is_file() {
            return Err(AuthDenial::Unavailable(format!(
                "{} is not installed; install polkit (pkcheck) or use the documented same-user/root helper fallback",
                self.pkcheck.display()
            )));
        }
        let mut command = Command::new(&self.pkcheck);
        command
            .arg("--action-id")
            .arg(&self.action_id)
            .arg("--process")
            .arg(peer.pid.to_string());
        if self.allow_interaction {
            command.arg("--allow-user-interaction");
        }
        match command.output() {
            Ok(output) if output.status.success() => {
                self.remember(peer.uid, effective_uid);
                Ok(())
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                let detail = if stderr.is_empty() {
                    format!("pkcheck exited with {:?}", output.status.code())
                } else {
                    ordonnanz_observe::redaction::redact(&stderr)
                };
                Err(AuthDenial::PolkitDenied(detail))
            }
            Err(error) => Err(AuthDenial::Unavailable(format!(
                "cannot run {}: {error}",
                self.pkcheck.display()
            ))),
        }
    }
}

fn load_trusted_uids(path: &Path, effective_uid: u32) -> HashSet<u32> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return HashSet::new(),
        Err(error) => {
            eprintln!(
                "ordonnanz-helper: ignoring unreadable remembered authorizations {}: {error}",
                path.display()
            );
            return HashSet::new();
        }
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != effective_uid
        || metadata.mode() & 0o022 != 0
    {
        eprintln!(
            "ordonnanz-helper: ignoring unsafe remembered-authorization file {}",
            path.display()
        );
        return HashSet::new();
    }
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!(
                "ordonnanz-helper: ignoring unreadable remembered authorizations {}: {error}",
                path.display()
            );
            return HashSet::new();
        }
    };
    let mut uids = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(uid) = line.parse::<u32>() {
            uids.insert(uid);
        }
    }
    uids
}

fn store_trusted_uids(path: &Path, uids: &HashSet<u32>, effective_uid: u32) -> std::io::Result<()> {
    let mut ordered: Vec<u32> = uids.iter().copied().collect();
    ordered.sort_unstable();
    let mut text = String::new();
    for uid in ordered {
        text.push_str(&uid.to_string());
        text.push('\n');
    }
    write_private_state_file(path, &text, effective_uid)
}

fn parse_restore_marker(text: &str) -> Result<bool, String> {
    match text.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(format!("unexpected restore marker value `{other}`")),
    }
}

fn suspend_network_manager_connectivity_with(
    restore_file: &Path,
    effective_uid: u32,
    program_for: &impl Fn(DbusTool) -> PathBuf,
) -> Result<bool, String> {
    let current = read_network_manager_connectivity_check_with(program_for)?;
    if !current {
        return Ok(false);
    }
    write_private_state_file(restore_file, "true\n", effective_uid)
        .map_err(|error| format!("cannot write {}: {error}", restore_file.display()))?;
    if let Err(error) = write_network_manager_connectivity_check_with(false, program_for) {
        let _ = std::fs::remove_file(restore_file);
        return Err(error);
    }
    Ok(true)
}

fn restore_network_manager_connectivity_with(
    restore_file: &Path,
    effective_uid: u32,
    program_for: &impl Fn(DbusTool) -> PathBuf,
) -> Result<(), String> {
    let text = match read_private_state_file(restore_file, effective_uid) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(()),
        Err(error) => return Err(format!("cannot read {}: {error}", restore_file.display())),
    };
    let previous = parse_restore_marker(&text)?;
    if previous {
        write_network_manager_connectivity_check_with(true, program_for)?;
    }
    std::fs::remove_file(restore_file)
        .map_err(|error| format!("cannot remove {}: {error}", restore_file.display()))?;
    Ok(())
}

fn recover_network_manager_connectivity_with(
    restore_file: &Path,
    effective_uid: u32,
    program_for: &impl Fn(DbusTool) -> PathBuf,
) {
    match restore_network_manager_connectivity_with(restore_file, effective_uid, program_for) {
        Ok(()) => {}
        Err(error) => eprintln!(
            "ordonnanz-helper: cannot restore NetworkManager connectivity checking from {}: {error}",
            restore_file.display()
        ),
    }
}

fn recover_network_manager_connectivity(restore_file: &Path, effective_uid: u32) {
    recover_network_manager_connectivity_with(restore_file, effective_uid, &|tool| {
        PathBuf::from(tool.program())
    });
}

/// Run until the listening socket fails.
///
/// A session [`Request::Shutdown`] tears down TUN-owned routes and DNS settings. The
/// separately armed kill switch stays until explicit release. The
/// helper keeps listening for the next daemon session. The packaged systemd/OpenRC service
/// therefore stays available across disconnect and reconnect and across desktop restarts.
///
/// # Errors
///
/// Returns an I/O error for the socket itself. A malformed or stale request is answered with
/// a rejection, never by exiting.
pub fn run(socket_path: &str) -> Result<()> {
    run_with_authorizer(socket_path, Authorizer::production())
}

fn run_with_authorizer(socket_path: &str, authorizer: Authorizer) -> Result<()> {
    let _ = std::fs::remove_file(socket_path);
    // The socket starts with umask 0177 so there is no window where it is world-writable
    // before the explicit mode is applied; the directory boundary and SO_PEERCRED + polkit
    // authorization protect the reachable authorization step.
    // SAFETY: `umask` has no preconditions and only affects this helper process.
    unsafe {
        libc::umask(0o177);
    }
    let listener =
        UnixListener::bind(socket_path).with_context(|| format!("cannot bind {socket_path}"))?;
    std::fs::set_permissions(
        socket_path,
        std::fs::Permissions::from_mode(HELPER_SOCKET_MODE),
    )
    .with_context(|| format!("cannot set helper socket permissions on {socket_path}"))?;
    eprintln!("ordonnanz-helper: listening on {socket_path}");

    // SAFETY: geteuid has no preconditions.
    let effective_uid = unsafe { libc::geteuid() };
    recover_network_manager_connectivity(Path::new(NETWORKMANAGER_RESTORE_FILE), effective_uid);
    cleanup_stale_session_state();
    let _ = restore_recovery_services(Path::new(RECOVERY_SERVICES_FILE));
    for stream in listener.incoming() {
        let mut stream = stream.context("accepting a connection")?;
        let Some(peer) = peer_credentials(&stream) else {
            eprintln!("ordonnanz-helper: refusing a connection without peer credentials");
            let detail = "cannot read SO_PEERCRED".to_string();
            let _ = send_denial(&mut stream, &detail);
            continue;
        };
        if let Err(denial) = authorizer.authorize(peer, effective_uid) {
            let detail = denial.to_string();
            eprintln!(
                "ordonnanz-helper: refusing connection from uid {} pid {}: {detail}",
                peer.uid, peer.pid
            );
            let _ = send_denial(&mut stream, &detail);
            continue;
        }
        // Each connection is a fresh daemon session: snapshot numbering restarts at zero
        // and no host state from an earlier peer can leak into the next session.
        recover_network_manager_connectivity(Path::new(NETWORKMANAGER_RESTORE_FILE), effective_uid);
        let mut state = State {
            peer_uid: peer.uid,
            ..State::default()
        };
        if let Err(error) = state.serve(&mut stream) {
            state.teardown_session();
            let _ = std::fs::remove_file(socket_path);
            return Err(error);
        }
        // Session teardown leaves only the explicit kill switch, if armed.
        state.teardown_session();
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn cleanup_stale_session_state() {
    let network = LinuxNetwork::new();
    if let Err(error) = network.remove_table_if_present() {
        eprintln!("ordonnanz-helper: cannot remove stale firewall table: {error}");
    }
    if let Err(error) = network.flush_route_table(ROUTE_TABLE) {
        eprintln!("ordonnanz-helper: cannot flush stale route table: {error}");
    }
    if let Err(error) = network.remove_policy_rules(TRANSPORT_MARK, ROUTE_TABLE) {
        eprintln!("ordonnanz-helper: cannot remove stale policy rules: {error}");
    }
    if let Err(error) = network.remove_direct_policy_rules() {
        eprintln!("ordonnanz-helper: cannot remove stale direct policy rules: {error}");
    }
}

fn cleanup_missing_resource(error: &std::io::Error) -> bool {
    let text = error.to_string().to_ascii_lowercase();
    text.contains("no such process")
        || text.contains("no such file or directory")
        || text.contains("cannot find device")
        || text.contains("cannot assign requested address")
}

fn send_denial(stream: &mut UnixStream, detail: &str) -> Result<()> {
    let reply = Reply::new(
        0,
        Response::Rejected {
            reason: RejectReason::PermissionDenied {
                detail: detail.to_string(),
            },
        },
    );
    let encoded = encode_reply(&reply)?;
    helper_client::send_reply(stream, &encoded, None)?;
    Ok(())
}

struct State {
    peer_uid: u32,
    kill_switch_bootstrap: bool,
    snapshot: u64,
    tun: Option<LinuxTun>,
    routes: Vec<Route>,
    table_installed: bool,
    firewall_rules: Vec<String>,
    allowed_marks: Vec<u32>,
    direct_permits: BTreeSet<IpAddr>,
    private_direct: bool,
    address: Option<String>,
    policy_rules: bool,
    dns_capture: bool,
    dns_redirect: Option<u16>,
    networkmanager_suspended: bool,
    networkmanager_restore_file: PathBuf,
    effective_uid: u32,
    shutdown: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            peer_uid: 0,
            kill_switch_bootstrap: false,
            snapshot: 0,
            tun: None,
            routes: Vec::new(),
            table_installed: false,
            firewall_rules: Vec::new(),
            allowed_marks: Vec::new(),
            direct_permits: BTreeSet::new(),
            private_direct: false,
            address: None,
            policy_rules: false,
            dns_capture: false,
            dns_redirect: None,
            networkmanager_suspended: false,
            networkmanager_restore_file: PathBuf::from(NETWORKMANAGER_RESTORE_FILE),
            effective_uid: current_effective_uid(),
            shutdown: false,
        }
    }
}

impl State {
    fn serve(&mut self, stream: &mut UnixStream) -> Result<()> {
        loop {
            let Some((body, incoming_descriptor)) = helper_client::receive_message(stream)? else {
                return Ok(());
            };
            let (response, descriptor) =
                self.handle(&body, incoming_descriptor.as_ref().map(AsRawFd::as_raw_fd));
            let encoded = encode_reply(&Reply::new(self.snapshot, response))?;
            helper_client::send_reply(stream, &encoded, descriptor)?;
            if self.shutdown {
                return Ok(());
            }
        }
    }

    fn handle(&mut self, body: &[u8], descriptor: Option<RawFd>) -> (Response, Option<RawFd>) {
        match decode(body, self.snapshot) {
            Ok(envelope) => {
                self.snapshot = envelope.snapshot;
                self.apply(envelope.request, descriptor)
            }
            Err(IpcError::StaleSnapshot { offered, current }) => (
                Response::Rejected {
                    reason: RejectReason::StaleSnapshot { offered, current },
                },
                None,
            ),
            Err(IpcError::UnknownVersion { offered }) => (
                Response::Rejected {
                    reason: RejectReason::UnknownVersion { version: offered },
                },
                None,
            ),
            Err(error) => (
                Response::Rejected {
                    reason: RejectReason::Invalid {
                        detail: error.to_string(),
                    },
                },
                None,
            ),
        }
    }

    fn apply(&mut self, request: Request, descriptor: Option<RawFd>) -> (Response, Option<RawFd>) {
        match request {
            Request::OpenTun { name, mtu } => match LinuxTun::create(&name, mtu) {
                Ok(tun) => {
                    let info = ordonnanz_ipc::TunInfo {
                        name: tun.name().to_string(),
                        mtu: tun.mtu() as u16,
                    };
                    let descriptor = tun.raw_fd();
                    self.tun = Some(tun);
                    (Response::Tun(info), Some(descriptor))
                }
                Err(error) => (invalid(format!("cannot create {name}: {error}")), None),
            },
            Request::SetAddress { cidr } => (self.set_address(&cidr), None),
            Request::ApplyRoutes { routes } => (self.apply_routes(routes), None),
            Request::ApplyBypass {
                prefixes,
                private_direct,
            } => {
                if prefixes.is_empty() {
                    (self.set_private_direct(private_direct), None)
                } else {
                    (
                        invalid(
                            "OS prefix bypass is only supported by the Windows helper".to_string(),
                        ),
                        None,
                    )
                }
            }
            Request::SetStrictRoute { .. } => (
                invalid("strict route is only supported by the Windows helper".to_string()),
                None,
            ),
            Request::ApplyFirewall {
                rules,
                allowed_marks,
            } => (self.apply_firewall(&rules, &allowed_marks), None),
            Request::ArmKillSwitch { endpoints } => {
                let Some(tun) = self.tun.as_ref() else {
                    return (invalid("kill switch requires an open TUN".to_owned()), None);
                };
                let response = match LinuxNetwork::new().arm_kill_switch(
                    tun.name(),
                    self.peer_uid,
                    &endpoints,
                ) {
                    Ok(()) => Response::Ok,
                    Err(error) => invalid(format!("cannot install the kill switch: {error}")),
                };
                (response, None)
            }
            Request::HoldKillSwitch { bootstrap_dns } => {
                let response =
                    match LinuxNetwork::new().hold_kill_switch(self.peer_uid, &bootstrap_dns) {
                        Ok(()) => {
                            self.kill_switch_bootstrap = !bootstrap_dns.is_empty();
                            Response::Ok
                        }
                        Err(error) => invalid(format!("cannot install the kill switch: {error}")),
                    };
                (response, None)
            }
            Request::ReleaseKillSwitch => {
                let response = match LinuxNetwork::new().release_kill_switch() {
                    Ok(()) => {
                        self.kill_switch_bootstrap = false;
                        Response::Ok
                    }
                    Err(error) => invalid(format!("cannot release the kill switch: {error}")),
                };
                (response, None)
            }
            Request::SetProfileSwitchGuard { enabled } => {
                let network = LinuxNetwork::new();
                let result = if enabled {
                    network.hold_kill_switch(self.peer_uid, &[])
                } else {
                    network.release_kill_switch()
                };
                (
                    match result {
                        Ok(()) => {
                            self.kill_switch_bootstrap = false;
                            Response::Ok
                        }
                        Err(error) => invalid(format!("profile switch firewall: {error}")),
                    },
                    None,
                )
            }
            Request::SetDnsCapture {
                enabled,
                redirect_port,
            } => (self.set_dns_capture(enabled, redirect_port), None),
            Request::SuspendNetworkManagerConnectivityCheck { suspended } => {
                if suspended {
                    (self.suspend_network_manager_connectivity(), None)
                } else {
                    self.restore_network_manager_connectivity();
                    (Response::Ok, None)
                }
            }
            Request::MarkSocket { mark } => (self.mark_socket(mark, descriptor), None),
            Request::AllowDirect { destination } => (self.allow_direct(destination), None),
            Request::SetTestSocketPermit { .. } => (
                invalid("test socket permits are only needed by the macOS helper".to_owned()),
                None,
            ),
            Request::RevokeDirect { .. } => (
                invalid(
                    "direct permit revocation is only supported by the Windows helper".to_string(),
                ),
                None,
            ),
            Request::Reconcile { routes } => {
                if let Err(error) = self.remove_routes_checked() {
                    return (invalid(format!("route cleanup: {error}")), None);
                }
                (self.apply_routes(routes), None)
            }
            Request::HelperStatus => (Response::HelperStatus(HelperStatusInfo::current()), None),
            Request::ListPortOwners { port } => match list_port_owners(port) {
                Ok(owners) => (
                    Response::PortOwners {
                        port: ordonnanz_ipc::RECOVERY_PORT,
                        owners,
                    },
                    None,
                ),
                Err(detail) => (invalid(detail), None),
            },
            Request::StopPortOwner {
                port,
                transport,
                address,
                pid,
                identity,
            } => (
                stop_port_owner(port, transport, &address, pid, &identity),
                None,
            ),
            Request::StopPortService { port, service_name } => (
                stop_port_service(port, &service_name, Path::new(RECOVERY_SERVICES_FILE)),
                None,
            ),
            Request::RestoreRecoveryServices => (
                restore_recovery_services(Path::new(RECOVERY_SERVICES_FILE)),
                None,
            ),
            Request::ReconcileOwnedState => match self.reconcile_owned_state() {
                Ok(()) => (
                    Response::Reconciled {
                        cleared: vec![
                            "routes".to_string(),
                            "nftables".to_string(),
                            "dns".to_string(),
                            "tun".to_string(),
                            "helper-session".to_string(),
                        ],
                    },
                    None,
                ),
                Err(error) => (invalid(format!("reconcile owned state: {error}")), None),
            },
            Request::FlushDnsCache => (flush_dns_cache(), None),
            Request::ResetHelperSession => match self.teardown_session_checked() {
                Ok(()) => (
                    Response::Reconciled {
                        cleared: vec!["helper-session".to_string()],
                    },
                    None,
                ),
                Err(error) => (invalid(format!("reset helper session: {error}")), None),
            },
            Request::Ping => (Response::Ok, None),
            Request::Shutdown => match self.teardown_session_checked() {
                Ok(()) => {
                    let _ = restore_recovery_services(Path::new(RECOVERY_SERVICES_FILE));
                    self.shutdown = true;
                    (Response::Ok, None)
                }
                Err(error) => (invalid(format!("session cleanup: {error}")), None),
            },
        }
    }

    fn mark_socket(&self, mark: u32, descriptor: Option<RawFd>) -> Response {
        if !matches!(mark, TRANSPORT_MARK | DNS_UPSTREAM_MARK) {
            return invalid(format!("unsupported socket mark {mark}"));
        }
        let Some(descriptor) = descriptor else {
            return invalid("MarkSocket requires a socket descriptor".to_string());
        };
        let mut socket_type: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: descriptor is an open kernel descriptor received for this request and the
        // output buffer is valid for the duration of the call.
        let probe = unsafe {
            libc::getsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        if probe != 0 {
            return invalid(format!(
                "MarkSocket descriptor is not a socket: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: the descriptor is an open socket and `mark` lives for the whole call.
        let result = unsafe {
            libc::setsockopt(
                descriptor,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return invalid(format!(
                "cannot apply SO_MARK: {}",
                std::io::Error::last_os_error()
            ));
        }
        Response::Ok
    }

    /// Remove every piece of host state this session applied.
    ///
    /// Called on Shutdown, client disconnect, malformed session error and helper exit so a
    /// crashed daemon or vanished socket cannot leave routes, firewall rules, TUN address or
    /// capture state installed.
    fn teardown_session(&mut self) {
        let _ = self.teardown_session_checked();
    }

    fn teardown_session_checked(&mut self) -> std::result::Result<(), String> {
        let mut errors = Vec::new();
        if self.kill_switch_bootstrap {
            match LinuxNetwork::new().hold_kill_switch(self.peer_uid, &[]) {
                Ok(()) => self.kill_switch_bootstrap = false,
                Err(error) => errors.push(format!("DNS bootstrap: {error}")),
            }
        }

        let network = LinuxNetwork::new();
        let permits = std::mem::take(&mut self.direct_permits);
        for ip in permits {
            if let Err(error) = network.remove_direct_policy_rule(ip) {
                errors.push(format!("direct policy rule {ip}: {error}"));
                self.direct_permits.insert(ip);
            }
        }
        if let Err(error) = self.remove_routes_checked() {
            errors.push(error);
        }
        if let Err(error) = self.remove_table_checked() {
            errors.push(error);
        }
        if let (Some(tun), Some(cidr)) = (self.tun.as_ref(), self.address.clone()) {
            match LinuxNetwork::new().remove_address(tun.name(), &cidr) {
                Ok(()) => self.address = None,
                Err(error) if cleanup_missing_resource(&error) => self.address = None,
                Err(error) => errors.push(format!("address {cidr}: {error}")),
            }
        }
        self.tun = None;
        self.dns_capture = false;
        self.dns_redirect = None;
        self.firewall_rules.clear();
        self.allowed_marks.clear();
        self.private_direct = false;
        self.restore_network_manager_connectivity();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn reconcile_owned_state(&mut self) -> std::result::Result<(), String> {
        let mut errors = Vec::new();
        if let Err(error) = self.teardown_session_checked() {
            errors.push(error);
        }
        let network = LinuxNetwork::new();
        if let Err(error) = network.remove_table_if_present() {
            errors.push(format!("nftables table: {error}"));
        } else {
            self.table_installed = false;
        }
        if let Err(error) = network.flush_route_table(ROUTE_TABLE) {
            errors.push(format!("route table: {error}"));
        } else {
            self.routes.clear();
        }
        if let Err(error) = network.remove_policy_rules(TRANSPORT_MARK, ROUTE_TABLE) {
            errors.push(format!("policy rules: {error}"));
        } else {
            self.policy_rules = false;
        }
        if let Err(error) = network.remove_direct_policy_rules() {
            errors.push(format!("direct policy rules: {error}"));
        } else {
            self.direct_permits.clear();
        }
        let _ = flush_dns_cache();
        self.restore_network_manager_connectivity();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn suspend_network_manager_connectivity(&mut self) -> Response {
        if self.networkmanager_suspended {
            return Response::Ok;
        }
        match suspend_network_manager_connectivity_with(
            &self.networkmanager_restore_file,
            self.effective_uid,
            &|tool| PathBuf::from(tool.program()),
        ) {
            Ok(true) => self.networkmanager_suspended = true,
            Ok(false) => {}
            Err(error) => eprintln!(
                "ordonnanz-helper: NetworkManager connectivity check was left unchanged: {error}"
            ),
        }
        Response::Ok
    }

    fn restore_network_manager_connectivity(&mut self) {
        if !self.networkmanager_suspended {
            return;
        }
        match restore_network_manager_connectivity_with(
            &self.networkmanager_restore_file,
            self.effective_uid,
            &|tool| PathBuf::from(tool.program()),
        ) {
            Ok(()) => self.networkmanager_suspended = false,
            Err(error) => eprintln!(
                "ordonnanz-helper: cannot restore NetworkManager connectivity checking from {}: {error}",
                self.networkmanager_restore_file.display()
            ),
        }
    }

    fn set_address(&mut self, cidr: &str) -> Response {
        let Some(tun) = self.tun.as_ref() else {
            return invalid("SetAddress needs an open tunnel".to_string());
        };
        let interface = tun.name().to_string();
        let network = LinuxNetwork::new();
        if let Some(previous) = &self.address
            && previous != cidr
        {
            let _ = network.remove_address(&interface, previous);
        }
        match network.add_address(&interface, cidr) {
            Ok(()) => {
                self.address = Some(cidr.to_string());
                Response::Ok
            }
            Err(error) => invalid(format!("address {cidr}: {error}")),
        }
    }

    fn apply_routes(&mut self, routes: Vec<Route>) -> Response {
        if let Err(error) = self.remove_routes_checked() {
            return invalid(format!("previous routes: {error}"));
        }
        let network = LinuxNetwork::new();
        if let Err(error) = network.add_policy_rules(TRANSPORT_MARK, ROUTE_TABLE) {
            return invalid(format!("policy rules: {error}"));
        }
        self.policy_rules = true;
        let mut applied: Vec<String> = Vec::new();

        for route in &routes {
            if let Err(error) = network.add_table_route(
                &route.destination,
                route.gateway.as_deref(),
                &route.interface,
                route.metric,
                ROUTE_TABLE,
            ) {
                for destination in &applied {
                    let _ = network.remove_table_route(destination, ROUTE_TABLE);
                }
                let _ = network.remove_policy_rules(TRANSPORT_MARK, ROUTE_TABLE);
                self.policy_rules = false;
                return invalid(format!("route {}: {error}", route.destination));
            }
            applied.push(route.destination.clone());
        }

        self.routes = routes;
        Response::Ok
    }

    fn remove_routes_checked(&mut self) -> std::result::Result<(), String> {
        let network = LinuxNetwork::new();
        let mut errors = Vec::new();
        let routes = std::mem::take(&mut self.routes);
        for route in routes {
            if let Err(error) = network.remove_table_route(&route.destination, ROUTE_TABLE) {
                if !cleanup_missing_resource(&error) {
                    errors.push(format!("route {}: {error}", route.destination));
                    self.routes.push(route);
                }
            }
        }
        if self.policy_rules {
            match network.remove_policy_rules(TRANSPORT_MARK, ROUTE_TABLE) {
                Ok(()) => self.policy_rules = false,
                Err(error) => errors.push(format!("policy rules: {error}")),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn allow_direct(&mut self, destination: SocketAddr) -> Response {
        if self.tun.is_none() {
            return invalid("AllowDirect needs an open tunnel".to_string());
        }
        let ip = destination.ip();
        if self.direct_permits.contains(&ip) {
            return Response::Ok;
        }
        if self.direct_permits.len() >= MAX_DIRECT_PERMITS {
            return invalid("direct permit limit reached".to_string());
        }
        let network = LinuxNetwork::new();
        if let Err(error) = network.add_direct_policy_rule(ip) {
            return invalid(format!("direct policy rule {ip}: {error}"));
        }
        self.direct_permits.insert(ip);
        if self.table_installed {
            let effective = self.firewall_rules_with_direct_permits();
            let interface = self.tun.as_ref().map(|tun| tun.name().to_string());
            let ruleset = match guard_ruleset(
                &effective,
                &self.allowed_marks,
                interface.as_deref(),
                self.dns_capture,
                self.dns_redirect,
                self.private_direct,
            ) {
                Ok(ruleset) => ruleset,
                Err(error) => {
                    let _ = network.remove_direct_policy_rule(ip);
                    self.direct_permits.remove(&ip);
                    return invalid(error);
                }
            };
            if let Err(error) = network.replace_ruleset(&ruleset) {
                let _ = network.remove_direct_policy_rule(ip);
                self.direct_permits.remove(&ip);
                return invalid(format!("nft: {error}"));
            }
        }
        Response::Ok
    }

    fn firewall_rules_with_direct_permits(&self) -> Vec<String> {
        let mut rules = self.firewall_rules.clone();
        for ip in &self.direct_permits {
            let keyword = match ip {
                IpAddr::V4(_) => "ip daddr",
                IpAddr::V6(_) => "ip6 daddr",
            };
            rules.push(format!("{keyword} {ip} accept"));
        }
        rules
    }

    fn set_private_direct(&mut self, enabled: bool) -> Response {
        if self.private_direct == enabled {
            return Response::Ok;
        }
        self.private_direct = enabled;
        if !self.table_installed {
            return Response::Ok;
        }
        let interface = self.tun.as_ref().map(|tun| tun.name().to_string());
        let effective = self.firewall_rules_with_direct_permits();
        let ruleset = match guard_ruleset(
            &effective,
            &self.allowed_marks,
            interface.as_deref(),
            self.dns_capture,
            self.dns_redirect,
            enabled,
        ) {
            Ok(ruleset) => ruleset,
            Err(error) => {
                self.private_direct = !enabled;
                return invalid(error);
            }
        };
        match LinuxNetwork::new().replace_ruleset(&ruleset) {
            Ok(()) => Response::Ok,
            Err(error) => {
                self.private_direct = !enabled;
                invalid(format!("nft: {error}"))
            }
        }
    }

    fn apply_firewall(&mut self, rules: &[String], allowed_marks: &[u32]) -> Response {
        let interface = self.tun.as_ref().map(|tun| tun.name().to_string());
        let mut effective = rules.to_vec();
        for ip in &self.direct_permits {
            let keyword = match ip {
                IpAddr::V4(_) => "ip daddr",
                IpAddr::V6(_) => "ip6 daddr",
            };
            effective.push(format!("{keyword} {ip} accept"));
        }
        let ruleset = match guard_ruleset(
            &effective,
            allowed_marks,
            interface.as_deref(),
            self.dns_capture,
            self.dns_redirect,
            self.private_direct,
        ) {
            Ok(ruleset) => ruleset,
            Err(error) => return invalid(error),
        };

        let network = LinuxNetwork::new();
        match network.replace_ruleset(&ruleset) {
            Ok(()) => {
                self.firewall_rules = rules.to_vec();
                self.allowed_marks = allowed_marks.to_vec();
                self.table_installed = true;
                Response::Ok
            }
            Err(error) => invalid(format!("nft: {error}")),
        }
    }

    fn set_dns_capture(&mut self, enabled: bool, redirect_port: Option<u16>) -> Response {
        let wanted_redirect = if enabled { redirect_port } else { None };
        if self.dns_capture == enabled && self.dns_redirect == wanted_redirect {
            return Response::Ok;
        }
        if !self.table_installed {
            self.dns_capture = enabled;
            self.dns_redirect = wanted_redirect;
            return Response::Ok;
        }
        let interface = self.tun.as_ref().map(|tun| tun.name().to_string());
        let effective = self.firewall_rules_with_direct_permits();
        let ruleset = match guard_ruleset(
            &effective,
            &self.allowed_marks,
            interface.as_deref(),
            enabled,
            wanted_redirect,
            self.private_direct,
        ) {
            Ok(ruleset) => ruleset,
            Err(error) => return invalid(error),
        };
        let network = LinuxNetwork::new();
        match network.replace_ruleset(&ruleset) {
            Ok(()) => {
                self.dns_capture = enabled;
                self.dns_redirect = wanted_redirect;
                Response::Ok
            }
            Err(error) => invalid(format!("nft: {error}")),
        }
    }

    fn remove_table_checked(&mut self) -> std::result::Result<(), String> {
        if !self.table_installed {
            return Ok(());
        }
        match LinuxNetwork::new().remove_table_if_present() {
            Ok(()) => {
                self.table_installed = false;
                Ok(())
            }
            Err(error) => Err(format!("nftables table: {error}")),
        }
    }
}

fn parse_systemd_service(cgroup: &str) -> Option<String> {
    for line in cgroup.lines() {
        let path = line.rsplit_once(':').map_or(line, |(_, path)| path);
        for component in path.split('/').rev() {
            if component.ends_with(".service") && component.len() > ".service".len() {
                return Some(component.to_string());
            }
        }
    }
    None
}

fn parse_proc_local_address(raw: &str) -> Option<SocketAddr> {
    let (address, port) = raw.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if address.len() == 8 {
        let value = u32::from_str_radix(address, 16).ok()?;
        IpAddr::V4(std::net::Ipv4Addr::from(value.to_le_bytes()))
    } else if address.len() == 32 {
        let mut bytes = [0_u8; 16];
        for (index, chunk) in address.as_bytes().chunks_exact(8).enumerate() {
            let text = std::str::from_utf8(chunk).ok()?;
            let value = u32::from_str_radix(text, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    } else {
        return None;
    };
    Some(SocketAddr::new(ip, port))
}

fn parse_proc_port_owners(
    table: &str,
    transport: PortTransport,
    port: u16,
    lookup: &dyn Fn(u64) -> Option<(u32, String, Option<String>)>,
) -> Vec<PortOwner> {
    let mut owners = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = parse_proc_local_address(fields[1]) else {
            continue;
        };
        if local.port() != port {
            continue;
        }
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        let Some((pid, process_name, service_name)) = lookup(inode) else {
            continue;
        };
        let protected = is_protected_process_name(&process_name);
        let own_product = is_own_product_process_name(&process_name);
        owners.push(PortOwner {
            transport,
            address: local.to_string(),
            pid,
            process_name: process_name.clone(),
            app_label: None,
            service_name,
            protected,
            own_product,
            identity: format!("{pid}:{inode}:{}", process_name.to_ascii_lowercase()),
        });
    }
    owners
}

fn proc_inode_owners() -> HashMap<u64, (u32, String, Option<String>)> {
    let mut owners = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return owners;
    };
    for entry in entries.flatten() {
        let pid = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|pid| *pid > 1);
        let Some(pid) = pid else {
            continue;
        };
        let path = entry.path();
        let Ok(fds) = std::fs::read_dir(path.join("fd")) else {
            continue;
        };
        let process_name = std::fs::read_to_string(path.join("comm"))
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let service = std::fs::read_to_string(path.join("cgroup"))
            .ok()
            .and_then(|text| parse_systemd_service(&text));
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = target
                .to_str()
                .and_then(|value| value.strip_prefix("socket:["))
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<u64>().ok())
            else {
                continue;
            };
            owners
                .entry(inode)
                .or_insert_with(|| (pid, process_name.clone(), service.clone()));
        }
    }
    owners
}

fn list_port_owners(port: u16) -> std::result::Result<Vec<PortOwner>, String> {
    validate_recovery_port(port).map_err(str::to_string)?;
    let owners = proc_inode_owners();
    let lookup = |inode: u64| owners.get(&inode).cloned();
    let mut result = Vec::new();
    for (path, transport) in [
        ("/proc/net/udp", PortTransport::Udp),
        ("/proc/net/udp6", PortTransport::Udp),
        ("/proc/net/tcp", PortTransport::Tcp),
        ("/proc/net/tcp6", PortTransport::Tcp),
    ] {
        if let Ok(table) = std::fs::read_to_string(path) {
            result.extend(parse_proc_port_owners(&table, transport, port, &lookup));
        }
    }
    result.sort_by(|left, right| {
        (left.transport, &left.address, left.pid).cmp(&(right.transport, &right.address, right.pid))
    });
    result.dedup_by(|left, right| {
        left.transport == right.transport && left.address == right.address && left.pid == right.pid
    });
    Ok(result)
}

fn stop_port_owner(
    port: u16,
    transport: PortTransport,
    address: &str,
    pid: u32,
    identity: &str,
) -> Response {
    let owners = match list_port_owners(port) {
        Ok(owners) => owners,
        Err(detail) => return invalid(detail),
    };
    let verified = match verify_owner_for_stop(&owners, port, transport, address, pid, identity) {
        Ok(owner) => owner,
        Err(rejection) => return invalid(rejection.detail().to_string()),
    };
    if verified.pid <= 1 || verified.pid == std::process::id() {
        return invalid("refusing to stop an invalid process".to_string());
    }
    let target = verified.pid as libc::pid_t;
    // SAFETY: target is a verified pid above 1 and not this helper process; kill has no
    // memory preconditions.
    if unsafe { libc::kill(target, libc::SIGTERM) } != 0 {
        return invalid(format!(
            "cannot stop process: {}",
            std::io::Error::last_os_error()
        ));
    }
    for _ in 0..30 {
        // SAFETY: signal 0 only checks existence for the same verified pid.
        if unsafe { libc::kill(target, 0) } != 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Response::PortOwnerStopped {
        pid: verified.pid,
        process_name: verified.process_name.clone(),
    }
}

fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '@' | '.' | '_' | ':' | '-')
        })
}

fn parse_recovery_services(text: &str) -> Vec<String> {
    let mut services = Vec::new();
    for line in text.lines() {
        let name = line.trim();
        if valid_service_name(name) && !services.iter().any(|existing| existing == name) {
            services.push(name.to_string());
        }
    }
    services
}

fn format_recovery_services(services: &[String]) -> String {
    let mut text = String::new();
    for service in services {
        if valid_service_name(service) && !text.lines().any(|existing| existing == service) {
            text.push_str(service);
            text.push('\n');
        }
    }
    text
}

fn read_recovery_services(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .map(|text| parse_recovery_services(&text))
        .unwrap_or_default()
}

fn write_recovery_services(path: &Path, services: &[String]) -> std::result::Result<(), String> {
    if services.is_empty() {
        return match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(format!("cannot clear recovery services: {error}")),
        };
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot prepare recovery service state: {error}"))?;
    }
    std::fs::write(path, format_recovery_services(services))
        .map_err(|error| format!("cannot save recovery service state: {error}"))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
}

fn run_service_command(service: &str, start: bool) -> std::result::Result<(), String> {
    let action = if start { "start" } else { "stop" };
    if Path::new("/run/systemd/system").is_dir() {
        let program = ["/usr/bin/systemctl", "/bin/systemctl"]
            .iter()
            .find(|path| Path::new(path).is_file())
            .ok_or_else(|| "systemctl is not installed".to_string())?;
        let output = Command::new(program)
            .args([action, service])
            .output()
            .map_err(|error| format!("systemctl {action}: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        return Err(format!("systemctl {action} failed"));
    }
    if Path::new("/sbin/openrc-run").is_file() || Path::new("/usr/sbin/openrc-run").is_file() {
        let program = ["/sbin/rc-service", "/usr/sbin/rc-service"]
            .iter()
            .find(|path| Path::new(path).is_file())
            .ok_or_else(|| "rc-service is not installed".to_string())?;
        let output = Command::new(program)
            .args([service, action])
            .output()
            .map_err(|error| format!("rc-service {action}: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        return Err(format!("rc-service {action} failed"));
    }
    Err("no supported init system is available".to_string())
}

fn stop_port_service(port: u16, service_name: &str, journal_path: &Path) -> Response {
    if !valid_service_name(service_name) {
        return invalid("invalid service name".to_string());
    }
    let owners = match list_port_owners(port) {
        Ok(owners) => owners,
        Err(detail) => return invalid(detail),
    };
    if let Err(rejection) = verify_service_for_stop(&owners, port, service_name) {
        return invalid(rejection.detail().to_string());
    }
    let mut services = read_recovery_services(journal_path);
    if !services.iter().any(|existing| existing == service_name) {
        services.push(service_name.to_string());
        if let Err(error) = write_recovery_services(journal_path, &services) {
            return invalid(error);
        }
    }
    if let Err(error) = run_service_command(service_name, false) {
        services.retain(|existing| existing != service_name);
        let _ = write_recovery_services(journal_path, &services);
        return invalid(error);
    }
    Response::ServiceStopped {
        service_name: service_name.to_string(),
    }
}

fn restore_recovery_services(journal_path: &Path) -> Response {
    let services = read_recovery_services(journal_path);
    let mut restored = Vec::new();
    let mut failed = Vec::new();
    for service in &services {
        if run_service_command(service, true).is_ok() {
            restored.push(service.clone());
        } else {
            failed.push(service.clone());
        }
    }
    if let Err(error) = write_recovery_services(journal_path, &failed) {
        return invalid(error);
    }
    Response::ServicesRestored { restored, failed }
}

fn flush_dns_cache() -> Response {
    let candidates = [
        "/usr/bin/resolvectl",
        "/bin/resolvectl",
        "/usr/sbin/resolvectl",
        "/sbin/resolvectl",
    ];
    let Some(program) = candidates.iter().find(|path| Path::new(path).is_file()) else {
        return Response::Ok;
    };
    match Command::new(program).args(["flush-caches"]).output() {
        Ok(output) if output.status.success() => Response::Ok,
        Ok(_) => invalid("resolvectl could not flush the DNS cache".to_string()),
        Err(error) => invalid(format!("cannot flush the DNS cache: {error}")),
    }
}

/// Build the guard ruleset: an output chain whose policy is drop.
///
/// Loopback, the tunnel interface and marked transport traffic are accepted; the caller's
/// rules add the one server permit and nothing else. With the chain in place the machine is
/// closed before any route is added, which is LI-6.
///
/// A rule may not contain a terminator: this string is fed to `nft`, and a rule that closes
/// the table would let one request install something the plan never described.
fn guard_ruleset(
    rules: &[String],
    allowed_marks: &[u32],
    interface: Option<&str>,
    dns_capture: bool,
    redirect_port: Option<u16>,
    private_direct: bool,
) -> Result<String, String> {
    for rule in rules {
        if rule.contains('}') || rule.contains(';') || rule.contains('{') || rule.contains('\n') {
            return Err(format!("rule `{rule}` contains a ruleset terminator"));
        }
    }

    let mut ruleset = format!(
        "table inet {TABLE} {{\n  chain output {{\n    type filter hook output priority 0; policy drop;\n    oifname \"lo\" accept\n"
    );
    if let Some(interface) = interface {
        if !interface.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        }) {
            return Err(format!(
                "interface `{interface}` has characters nft cannot quote"
            ));
        }
        ruleset.push_str(&format!("    oifname \"{interface}\" accept\n"));
    }
    for mark in allowed_marks {
        ruleset.push_str(&format!("    meta mark {mark} accept\n"));
    }
    for rule in rules {
        ruleset.push_str(&format!("    {rule}\n"));
    }
    if dns_capture {
        // LI-3: port-level capture. Plain DNS and DoT/DoQ to any destination that
        // loopback, the tunnel interface, marked transport or an explicit permit did not
        // already accept are dropped instead of escaping.
        ruleset.push_str(
            "    udp dport 53 drop\n    tcp dport 53 drop\n    udp dport 853 drop\n    tcp dport 853 drop\n",
        );
    }
    if private_direct {
        for cidr in ordonnanz_platform::PRIVATE_NETWORK_CIDRS {
            let keyword = if cidr.contains(':') {
                "ip6 daddr"
            } else {
                "ip daddr"
            };
            ruleset.push_str(&format!("    {keyword} {cidr} accept\n"));
        }
    }
    ruleset.push_str("  }\n");
    if dns_capture {
        if let Some(port) = redirect_port {
            if port == 0 {
                return Err("redirect port 0 is invalid".to_string());
            }
            // The DNAT chain runs before the output filter. Loopback, the resolver's own
            // upstream mark and transport-marked sockets are left alone; captured queries
            // are redirected to the daemon's local resolver on 127.0.0.1.
            ruleset.push_str(&format!(
                "  chain dns_redirect {{\n    type nat hook output priority -100; policy accept;\n    oifname \"lo\" return\n    meta mark {DNS_UPSTREAM_MARK} return\n    meta mark {TRANSPORT_MARK} return\n    udp dport 53 dnat ip to 127.0.0.1:{port}\n    tcp dport 53 dnat ip to 127.0.0.1:{port}\n    tcp dport 853 dnat ip to 127.0.0.1:{port}\n  }}\n"
            ));
        }
    }
    ruleset.push_str("}\n");
    Ok(ruleset)
}

/// Read kernel peer credentials (`SO_PEERCRED`) from a Unix stream.
fn peer_credentials(stream: &UnixStream) -> Option<PeerCredentials> {
    use std::os::fd::AsRawFd as _;

    // SAFETY: a zeroed `ucred` is the documented starting state for `getsockopt`.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the buffer is a correctly sized `ucred` and the length is its size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return None;
    }
    Some(PeerCredentials {
        uid: credentials.uid,
        pid: credentials.pid,
    })
}

fn invalid(detail: String) -> Response {
    Response::Rejected {
        reason: RejectReason::Invalid { detail },
    }
}

/// Re-exported for the integration test.
#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_ipc::{Envelope, decode, decode_reply, encode};

    #[test]
    fn a_rule_with_a_terminator_is_refused() {
        let error = guard_ruleset(&["accept }".to_string()], &[], None, false, None, false)
            .expect_err("must refuse");
        assert!(error.contains("terminator"));

        let error = guard_ruleset(&["accept; drop".to_string()], &[], None, false, None, false)
            .expect_err("must refuse");
        assert!(error.contains("terminator"));
    }

    #[test]
    fn an_interface_name_with_quotes_is_refused() {
        let error = guard_ruleset(&[], &[], Some("tun\" accept; }"), false, None, false)
            .expect_err("must refuse");
        assert!(error.contains("characters nft cannot quote"));
    }

    #[test]
    #[ignore = "requires an isolated Linux network namespace with /dev/net/tun and nftables"]
    fn kill_switch_blocks_direct_traffic_until_explicit_release() {
        use std::net::UdpSocket;

        for args in [
            &["link", "add", "ord-test-phy", "type", "dummy"][..],
            &["addr", "add", "192.0.2.1/24", "dev", "ord-test-phy"],
            &[
                "-6",
                "addr",
                "add",
                "2001:db8::1/64",
                "dev",
                "ord-test-phy",
                "nodad",
            ],
            &["link", "set", "ord-test-phy", "up"],
        ] {
            assert!(Command::new("ip").args(args).status().unwrap().success());
        }

        let ipv4 = UdpSocket::bind("0.0.0.0:0").unwrap();
        let ipv6 = UdpSocket::bind("[::]:0").unwrap();
        let server = "192.0.2.2:443".parse().unwrap();
        let dns: SocketAddr = "192.0.2.2:53".parse().unwrap();
        let server_v6 = "[2001:db8::2]:443".parse().unwrap();
        let mut state = State::default();
        assert!(ipv4.send_to(b"before", server).is_ok());
        assert!(ipv6.send_to(b"before", server_v6).is_ok());
        assert_eq!(
            state
                .apply(
                    Request::HoldKillSwitch {
                        bootstrap_dns: vec![]
                    },
                    None
                )
                .0,
            Response::Ok
        );
        assert!(ipv4.send_to(b"enabled without a tunnel", server).is_err());
        assert!(
            ipv6.send_to(b"enabled without a tunnel", server_v6)
                .is_err()
        );
        assert_eq!(
            state
                .apply(
                    Request::HoldKillSwitch {
                        bootstrap_dns: vec![dns.ip()]
                    },
                    None
                )
                .0,
            Response::Ok
        );
        assert!(ipv4.send_to(b"unmarked DNS", dns).is_err());
        let bootstrap = UdpSocket::bind("0.0.0.0:0").unwrap();
        assert_eq!(
            state.mark_socket(TRANSPORT_MARK, Some(bootstrap.as_raw_fd())),
            Response::Ok
        );
        assert!(bootstrap.send_to(b"marked DNS", dns).is_ok());
        assert!(bootstrap.send_to(b"no outside internet", server).is_err());
        state.teardown_session();
        assert!(bootstrap.send_to(b"bootstrap session closed", dns).is_err());
        assert!(matches!(
            state
                .apply(
                    Request::OpenTun {
                        name: "ord-test-tun".into(),
                        mtu: 1420
                    },
                    None
                )
                .0,
            Response::Tun(_)
        ));
        assert_eq!(
            state
                .apply(
                    Request::ArmKillSwitch {
                        endpoints: vec![server, server_v6]
                    },
                    None
                )
                .0,
            Response::Ok
        );
        assert_eq!(
            state
                .apply(
                    Request::ApplyFirewall {
                        rules: Vec::new(),
                        allowed_marks: vec![TRANSPORT_MARK]
                    },
                    None
                )
                .0,
            Response::Ok
        );
        assert!(ipv4.send_to(b"unmarked", server).is_err());
        assert!(ipv6.send_to(b"unmarked", server_v6).is_err());
        for socket in [&ipv4, &ipv6] {
            assert_eq!(
                state.mark_socket(TRANSPORT_MARK, Some(socket.as_raw_fd())),
                Response::Ok
            );
        }
        assert!(ipv4.send_to(b"vpn", server).is_ok());
        assert!(ipv6.send_to(b"vpn", server_v6).is_ok());
        assert!(ipv4.send_to(b"direct DNS", dns).is_err());

        assert_eq!(state.apply(Request::Shutdown, None).0, Response::Ok);
        let mut next = State::default();
        let fresh = UdpSocket::bind("0.0.0.0:0").unwrap();
        assert!(fresh.send_to(b"while disconnected", server).is_err());
        assert!(ipv4.send_to(b"no extra marked permits", dns).is_err());
        assert_eq!(next.apply(Request::ReleaseKillSwitch, None).0, Response::Ok);
        assert!(fresh.send_to(b"released", server).is_ok());
        // A temporary switch blocks the physical network between helper sessions.
        assert_eq!(
            next.apply(Request::SetProfileSwitchGuard { enabled: true }, None)
                .0,
            Response::Ok
        );
        assert!(fresh.send_to(b"between tunnels", server).is_err());
        assert!(ipv4.send_to(b"old marked transport", server).is_err());
        assert!(
            ipv6.send_to(b"old marked IPv6 transport", server_v6)
                .is_err()
        );
        assert_eq!(next.apply(Request::Shutdown, None).0, Response::Ok);
        let mut replacement = State::default();
        assert!(fresh.send_to(b"replacement did not start", server).is_err());
        assert_eq!(
            replacement
                .apply(Request::SetProfileSwitchGuard { enabled: false }, None)
                .0,
            Response::Ok
        );
        assert!(fresh.send_to(b"switch cancelled", server).is_ok());
        assert_eq!(next.apply(Request::ReleaseKillSwitch, None).0, Response::Ok);
        assert!(
            Command::new("ip")
                .args(["link", "del", "ord-test-phy"])
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn mark_socket_requires_a_descriptor_and_known_marks() {
        let state = State::default();
        let unsupported = state.mark_socket(7, None);
        assert!(matches!(
            unsupported,
            Response::Rejected {
                reason: RejectReason::Invalid { ref detail }
            } if detail.contains("unsupported socket mark 7")
        ));
        for mark in [TRANSPORT_MARK, DNS_UPSTREAM_MARK] {
            let missing = state.mark_socket(mark, None);
            assert!(matches!(
                missing,
                Response::Rejected {
                    reason: RejectReason::Invalid { ref detail }
                } if detail.contains("requires a socket descriptor")
            ));
        }
    }

    #[test]
    fn dns_capture_drops_plain_dns_and_dot_after_explicit_permits() {
        let ruleset = guard_ruleset(
            &["ip daddr 203.0.113.9 tcp dport 443 accept".to_string()],
            &[31],
            Some("tun0"),
            true,
            None,
            false,
        )
        .expect("builds");
        for rule in [
            "udp dport 53 drop",
            "tcp dport 53 drop",
            "udp dport 853 drop",
            "tcp dport 853 drop",
        ] {
            assert!(ruleset.contains(rule), "missing {rule}: {ruleset}");
        }
        let permit = ruleset
            .find("ip daddr 203.0.113.9 tcp dport 443 accept")
            .expect("permit");
        let capture = ruleset.find("udp dport 53 drop").expect("capture");
        assert!(
            permit < capture,
            "explicit permits stay authoritative: {ruleset}"
        );
        let without = guard_ruleset(&[], &[31], Some("tun0"), false, None, false).expect("builds");
        assert!(!without.contains("dport 53"));
    }

    #[test]
    fn private_direct_permits_only_builtin_private_ranges_after_dns_capture() {
        let ruleset =
            guard_ruleset(&[], &[TRANSPORT_MARK], Some("tun0"), false, None, true).expect("builds");
        for cidr in ordonnanz_platform::PRIVATE_NETWORK_CIDRS {
            let keyword = if cidr.contains(':') {
                "ip6 daddr"
            } else {
                "ip daddr"
            };
            let rule = format!("{keyword} {cidr} accept");
            assert!(ruleset.contains(&rule), "missing {rule}: {ruleset}");
        }
        let without = guard_ruleset(&[], &[TRANSPORT_MARK], Some("tun0"), false, None, false)
            .expect("builds");
        assert!(!without.contains("192.168.0.0/16"));
        assert!(!without.contains("fc00::/7"));
        let captured = guard_ruleset(&[], &[TRANSPORT_MARK], Some("tun0"), true, Some(5353), true)
            .expect("builds");
        let drop = captured.find("udp dport 53 drop").expect("DNS drop");
        let private = captured
            .find("192.168.0.0/16 accept")
            .expect("private permit");
        assert!(
            drop < private,
            "DNS capture must stay authoritative over private permits: {captured}"
        );
    }

    #[test]
    fn apply_bypass_updates_private_direct_without_accepting_windows_prefixes() {
        let mut state = State::default();
        assert_eq!(
            state
                .apply(
                    Request::ApplyBypass {
                        prefixes: Vec::new(),
                        private_direct: true,
                    },
                    None,
                )
                .0,
            Response::Ok
        );
        assert!(state.private_direct);
        assert_eq!(
            state
                .apply(
                    Request::ApplyBypass {
                        prefixes: Vec::new(),
                        private_direct: false,
                    },
                    None,
                )
                .0,
            Response::Ok
        );
        assert!(!state.private_direct);
        let rejected = state
            .apply(
                Request::ApplyBypass {
                    prefixes: vec!["203.0.113.0/24".to_string()],
                    private_direct: true,
                },
                None,
            )
            .0;
        assert!(matches!(
            rejected,
            Response::Rejected {
                reason: RejectReason::Invalid { ref detail }
            } if detail.contains("only supported by the Windows helper")
        ));
        assert!(!state.private_direct);
    }

    #[test]
    fn the_ruleset_drops_by_default_and_carries_loopback_tun_marks_and_rules() {
        let ruleset = guard_ruleset(
            &["ip daddr 203.0.113.9 tcp dport 443 accept".to_string()],
            &[31],
            Some("tun0"),
            false,
            None,
            false,
        )
        .expect("builds");
        assert!(ruleset.contains("table inet ordonnanz"));
        assert!(ruleset.contains("hook output priority 0; policy drop;"));
        assert!(ruleset.contains("oifname \"lo\" accept"));
        assert!(ruleset.contains("oifname \"tun0\" accept"));
        assert!(ruleset.contains("meta mark 31 accept"));
        assert!(ruleset.contains("ip daddr 203.0.113.9 tcp dport 443 accept"));
    }

    #[test]
    fn dns_capture_redirect_installs_a_dnat_chain_for_53_and_853() {
        let ruleset =
            guard_ruleset(&[], &[4242], Some("tun0"), true, Some(5353), false).expect("builds");
        assert!(ruleset.contains("chain dns_redirect"));
        assert!(ruleset.contains("type nat hook output priority -100; policy accept;"));
        assert!(ruleset.contains("oifname \"lo\" return"));
        assert!(ruleset.contains("meta mark 4243 return"));
        assert!(ruleset.contains("meta mark 4242 return"));
        assert!(ruleset.contains("udp dport 53 dnat ip to 127.0.0.1:5353"));
        assert!(ruleset.contains("tcp dport 53 dnat ip to 127.0.0.1:5353"));
        assert!(ruleset.contains("tcp dport 853 dnat ip to 127.0.0.1:5353"));
        assert_eq!(
            guard_ruleset(&[], &[4242], Some("tun0"), true, Some(0), false)
                .expect_err("refuses zero"),
            "redirect port 0 is invalid"
        );
        let without = guard_ruleset(&[], &[4242], Some("tun0"), false, Some(5353), false)
            .expect("disabled capture has no redirect");
        assert!(!without.contains("dns_redirect"));
    }

    #[test]
    fn a_reply_round_trips() {
        let reply = Reply::new(4, Response::Ok);
        let bytes = encode_reply(&reply).expect("encodes");
        assert_eq!(decode_reply(&bytes).expect("decodes"), reply);
    }

    #[test]
    fn an_envelope_reaches_the_decoder() {
        let envelope = Envelope::new(1, Request::Shutdown);
        let bytes = encode(&envelope).expect("encodes");
        assert_eq!(decode(&bytes, 1).expect("decodes"), envelope);
    }

    #[test]
    fn networkmanager_dbus_property_parsing_covers_tool_outputs() {
        assert_eq!(parse_connectivity_check_enabled("b true\n"), Some(true));
        assert_eq!(parse_connectivity_check_enabled("b false\n"), Some(false));
        assert_eq!(
            parse_connectivity_check_enabled("variant       boolean true\n"),
            Some(true)
        );
        assert_eq!(
            parse_connectivity_check_enabled("(<false>,)\n"),
            Some(false)
        );
        assert_eq!(parse_connectivity_check_enabled("(nothing)"), None);
        let read = DbusTool::Busctl.arguments(DbusAction::Read);
        assert!(read.contains(&NETWORKMANAGER_CONNECTIVITY_PROPERTY.to_string()));
        let write = DbusTool::Busctl.arguments(DbusAction::Write(false));
        assert!(write.contains(&"set-property".to_string()));
        assert!(write.contains(&"false".to_string()));
    }

    #[test]
    fn networkmanager_connectivity_suspend_restores_previous_enabled_state() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-helper-nm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        std::fs::create_dir_all(&directory).expect("temp dir");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .expect("temp mode");
        let script = directory.join("busctl");
        std::fs::write(
            &script,
            r#"#!/bin/sh
dir=$(dirname "$0")
if [ "$2" = "get-property" ]; then
    printf 'b %s\n' "$(cat "$dir/enabled")"
else
    printf '%s\n' "$8" > "$dir/enabled"
    printf '%s\n' "$2 $8" >> "$dir/calls"
fi
"#,
        )
        .expect("script");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .expect("script mode");
        std::fs::write(directory.join("enabled"), "true\n").expect("enabled state");
        let restore_file = directory.join("state/restore-marker");
        let effective_uid = current_effective_uid();
        let program_for = |tool: DbusTool| {
            if tool == DbusTool::Busctl {
                script.clone()
            } else {
                PathBuf::from("/definitely/missing/networkmanager-dbus-tool")
            }
        };

        assert!(
            suspend_network_manager_connectivity_with(&restore_file, effective_uid, &program_for)
                .expect("suspends")
        );
        assert_eq!(
            std::fs::read_to_string(directory.join("enabled"))
                .expect("enabled state")
                .trim(),
            "false"
        );
        assert_eq!(
            std::fs::read_to_string(&restore_file)
                .expect("marker")
                .trim(),
            "true"
        );

        // Restore after a simulated helper crash uses the marker rather than trusting the
        // current property value.
        recover_network_manager_connectivity_with(&restore_file, effective_uid, &program_for);
        assert_eq!(
            std::fs::read_to_string(directory.join("enabled"))
                .expect("enabled state")
                .trim(),
            "true"
        );
        assert!(!restore_file.exists(), "marker removed after restore");

        // If the user had already disabled checking, suspending leaves it disabled and
        // writes no marker, so teardown does not enable it behind the user's back.
        std::fs::write(directory.join("enabled"), "false\n").expect("disabled state");
        assert!(
            !suspend_network_manager_connectivity_with(&restore_file, effective_uid, &program_for)
                .expect("already disabled")
        );
        assert!(!restore_file.exists(), "no marker when nothing changed");
        assert_eq!(
            std::fs::read_to_string(directory.join("enabled"))
                .expect("enabled state")
                .trim(),
            "false"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::*;

    fn fake_pkcheck(script: &str) -> (PathBuf, tempdir_cleanup::Cleanup) {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-helper-pkcheck-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        std::fs::create_dir_all(&directory).expect("temp dir");
        let path = directory.join("pkcheck");
        std::fs::write(&path, script).expect("script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("mode");
        (path, tempdir_cleanup::Cleanup(directory))
    }

    mod tempdir_cleanup {
        use std::path::PathBuf;
        pub struct Cleanup(pub PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn same_uid_peer_is_trusted_without_polkit() {
        assert_eq!(PKCHECK_CANDIDATES[0], "/usr/bin/pkcheck");
        assert!(PKCHECK_CANDIDATES.iter().all(|path| path.starts_with('/')));
        assert!(Authorizer::default().pkcheck.is_absolute());
        let authorizer = Authorizer {
            pkcheck: PathBuf::from("/definitely/missing/pkcheck"),
            ..Authorizer::default()
        };
        authorizer
            .authorize(PeerCredentials { uid: 1000, pid: 42 }, 1000)
            .expect("same uid allowed");
    }

    #[test]
    fn relative_or_missing_pkcheck_is_denied_before_spawning() {
        let relative = Authorizer {
            pkcheck: PathBuf::from("pkcheck"),
            ..Authorizer::default()
        };
        let error = relative
            .authorize(PeerCredentials { uid: 1001, pid: 42 }, 1000)
            .expect_err("relative path refused");
        assert!(matches!(error, AuthDenial::Unavailable(_)), "{error:?}");
        assert!(error.to_string().contains("not absolute"));

        let missing = Authorizer {
            pkcheck: PathBuf::from("/definitely/missing/pkcheck"),
            ..Authorizer::default()
        };
        let error = missing
            .authorize(PeerCredentials { uid: 1001, pid: 42 }, 1000)
            .expect_err("missing pkcheck refused");
        assert!(matches!(error, AuthDenial::Unavailable(_)), "{error:?}");
        assert!(error.to_string().contains("not installed"));
    }

    #[test]
    fn different_uid_peer_needs_polkit_and_denial_is_explicit() {
        let (allow_path, _cleanup) = fake_pkcheck("#!/bin/sh\nexit 0\n");
        let authorizer = Authorizer {
            pkcheck: allow_path,
            allow_interaction: false,
            ..Authorizer::default()
        };
        authorizer
            .authorize(PeerCredentials { uid: 1001, pid: 42 }, 1000)
            .expect("polkit authorized");

        let (deny_path, _cleanup2) = fake_pkcheck("#!/bin/sh\necho 'not authorized' >&2\nexit 1\n");
        let denied = Authorizer {
            pkcheck: deny_path,
            allow_interaction: false,
            ..Authorizer::default()
        };
        let error = denied
            .authorize(PeerCredentials { uid: 1001, pid: 42 }, 1000)
            .expect_err("polkit denied");
        assert!(matches!(error, AuthDenial::PolkitDenied(_)), "{error:?}");
        assert!(error.to_string().contains(POLKIT_ACTION_ID));
        assert!(error.to_string().contains("not authorized"));

        let missing = Authorizer {
            pkcheck: PathBuf::from("/definitely/missing/pkcheck"),
            ..Authorizer::default()
        };
        let error = missing
            .authorize(PeerCredentials { uid: 1001, pid: 42 }, 1000)
            .expect_err("missing polkit");
        assert!(matches!(error, AuthDenial::Unavailable(_)), "{error:?}");
    }

    fn fixture_uid(file: &std::path::Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        // The system temporary directory can belong to a different user.
        std::fs::metadata(file).expect("fixture metadata").uid()
    }

    #[test]
    fn successful_polkit_approval_is_remembered_for_the_uid_across_restarts() {
        let (allow_path, _cleanup) =
            fake_pkcheck("#!/bin/sh\necho called >> \"$(dirname \"$0\")/calls\"\nexit 0\n");
        let effective_uid = fixture_uid(&allow_path);
        let calls = allow_path.parent().expect("parent").join("calls");
        let trust = allow_path
            .parent()
            .expect("parent")
            .join("state/authorized-uids");
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(trust.parent().expect("state directory"))
            .expect("private state directory");
        let authorizer = Authorizer {
            pkcheck: allow_path.clone(),
            allow_interaction: false,
            trust_file: Some(trust.clone()),
            ..Authorizer::default()
        };
        authorizer
            .authorize(
                PeerCredentials {
                    uid: effective_uid + 1,
                    pid: 42,
                },
                effective_uid,
            )
            .expect("first authorization");
        assert_eq!(
            std::fs::read_to_string(&calls)
                .expect("calls log")
                .lines()
                .count(),
            1
        );
        assert_eq!(
            std::fs::metadata(&trust)
                .expect("trust file metadata")
                .mode()
                & 0o777,
            0o600
        );

        // A newly started helper reads the remembered UID and skips pkcheck entirely.
        let restarted = Authorizer {
            pkcheck: PathBuf::from("/definitely/missing/pkcheck"),
            allow_interaction: false,
            trust_file: Some(trust.clone()),
            ..Authorizer::default()
        };
        restarted
            .authorize(
                PeerCredentials {
                    uid: effective_uid + 1,
                    pid: 99,
                },
                effective_uid,
            )
            .expect("remembered after helper restart");
        let error = restarted
            .authorize(
                PeerCredentials {
                    uid: effective_uid + 2,
                    pid: 99,
                },
                effective_uid,
            )
            .expect_err("other uid still requires polkit");
        assert!(matches!(error, AuthDenial::Unavailable(_)), "{error:?}");
    }

    #[test]
    fn denied_or_unsafe_remembered_entries_never_authorize_a_peer() {
        let (deny_path, _cleanup) = fake_pkcheck("#!/bin/sh\nexit 1\n");
        let effective_uid = fixture_uid(&deny_path);
        let trust = deny_path
            .parent()
            .expect("parent")
            .join("state/authorized-uids");
        let denied = Authorizer {
            pkcheck: deny_path.clone(),
            allow_interaction: false,
            trust_file: Some(trust.clone()),
            ..Authorizer::default()
        };
        let error = denied
            .authorize(
                PeerCredentials {
                    uid: effective_uid + 1,
                    pid: 42,
                },
                effective_uid,
            )
            .expect_err("denied peer");
        assert!(matches!(error, AuthDenial::PolkitDenied(_)), "{error:?}");
        assert!(!trust.exists(), "denied uid must not be remembered");

        std::fs::create_dir_all(trust.parent().expect("parent")).expect("state dir");
        std::fs::write(&trust, format!("{}\n", effective_uid + 1)).expect("unsafe trust file");
        std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o666))
            .expect("world-writable mode");
        let unsafe_authorizer = Authorizer {
            pkcheck: deny_path.clone(),
            allow_interaction: false,
            trust_file: Some(trust.clone()),
            ..Authorizer::default()
        };
        let error = unsafe_authorizer
            .authorize(
                PeerCredentials {
                    uid: effective_uid + 1,
                    pid: 42,
                },
                effective_uid,
            )
            .expect_err("unsafe trust file ignored");
        assert!(matches!(error, AuthDenial::PolkitDenied(_)), "{error:?}");
    }

    #[test]
    fn shipped_polkit_rule_allows_only_helper_to_toggle_connectivity_check() {
        let rules = include_str!("../../../packaging/polkit/50-ordonnanz-helper.rules");
        assert!(rules.contains("org.freedesktop.NetworkManager.enable-disable-connectivity-check"));
        assert!(rules.contains("subject.user == \"ordonnanz-helper\""));
        assert!(rules.contains("polkit.Result.YES"));
        assert!(rules.contains("polkit.addRule"));
    }

    #[test]
    fn shipped_polkit_action_xml_names_the_helper_action_and_policy() {
        let policy = include_str!("../../../packaging/polkit/org.ordonnanz.Helper1.policy");
        assert!(policy.contains(POLKIT_ACTION_ID));
        assert!(policy.contains("<allow_active>auth_admin_keep</allow_active>"));
        assert!(policy.contains("<allow_any>auth_admin</allow_any>"));
        assert!(policy.contains("<allow_inactive>auth_admin</allow_inactive>"));
        // The helper runs as a non-root dedicated user; polkit only lets uid 0 or the
        // action owner call CheckAuthorization for another identity (the daemon peer).
        assert!(
            policy.contains(
                "<annotate key=\"org.freedesktop.policykit.owner\">unix-user:ordonnanz-helper</annotate>"
            ),
            "polkit action must trust the ordonnanz-helper user to check peer authorizations"
        );
    }

    #[test]
    fn parses_proc_port_owners_with_addresses_and_identity() {
        let fixture = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12345 2 00000000 100 0 0 10 0\n   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 999 2 00000000 100 0 0 10 0\n   2: 0100007F:0036 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 777 2 00000000 100 0 0 10 0\n";
        let owners =
            parse_proc_port_owners(&fixture, PortTransport::Udp, 53, &|inode| match inode {
                12345 => Some((501, "example-dns".to_string(), None)),
                999 => Some((
                    502,
                    "ordonnanzd".to_string(),
                    Some("ordonnanzd.service".to_string()),
                )),
                _ => None,
            });
        assert_eq!(owners.len(), 2);
        let first = owners
            .iter()
            .find(|owner| owner.pid == 501)
            .expect("ipv4 owner");
        assert_eq!(first.address, "127.0.0.1:53");
        assert_eq!(first.transport, PortTransport::Udp);
        assert!(!first.protected && !first.own_product);
        assert_eq!(first.identity, "501:12345:example-dns");
        let second = owners
            .iter()
            .find(|owner| owner.pid == 502)
            .expect("ipv6 owner");
        assert_eq!(second.address, "[::1]:53");
        assert!(second.own_product);
        assert_eq!(second.service_name.as_deref(), Some("ordonnanzd.service"));
    }

    #[test]
    fn parses_systemd_units_and_service_journal() {
        assert_eq!(
            parse_systemd_service("0::/system.slice/example-dns.service\n"),
            Some("example-dns.service".to_string())
        );
        assert_eq!(parse_systemd_service("0::/user.slice/session.scope"), None);
        assert!(valid_service_name("example-dns.service"));
        assert!(valid_service_name("dnsmasq@lan"));
        assert!(!valid_service_name("--evil"));
        assert!(!valid_service_name("bad name"));
        let services = vec!["example-dns.service".to_string(), "dnsmasq".to_string()];
        let formatted = format_recovery_services(&services);
        assert_eq!(parse_recovery_services(&formatted), services);
        assert!(parse_recovery_services("example-dns.service\nbad name\n").len() == 1);
    }

    #[test]
    fn recovery_requests_validate_port_and_status_shape() {
        let mut state = State::default();
        let (status, _) = state.apply(Request::HelperStatus, None);
        match status {
            Response::HelperStatus(info) => {
                assert_eq!(info.protocol, ordonnanz_ipc::PROTOCOL_VERSION);
                assert!(info.capabilities.iter().any(|cap| cap == "dns-cache-flush"));
            }
            other => panic!("unexpected response: {other:?}"),
        }
        let (rejected, _) = state.apply(Request::ListPortOwners { port: 80 }, None);
        assert!(matches!(
            rejected,
            Response::Rejected {
                reason: RejectReason::Invalid { .. }
            }
        ));
    }
}
