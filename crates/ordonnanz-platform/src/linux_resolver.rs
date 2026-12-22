//! Linux system resolver provider for active tunnels (ADR-0023 / UI-59).
//!
//! While a tunnel is active the daemon points the active resolver manager at the captured
//! tunnel gateway address (`10.0.0.1`), so DNS queries traverse the tunnel link and are
//! intercepted by the helper's nftables capture before leaving the host. Provider detection
//! follows ADR-0023: systemd-resolved, then openresolv/resolvconf, then a snapshot-backed
//! plain `/etc/resolv.conf`. Snapshot state lives under the daemon state directory with
//! mode 0600 and is restored on disconnect or on the next daemon start after a crash.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

/// Captured DNS server address configured on the tunnel link.
pub const TUN_GATEWAY_DNS: &str = "10.0.0.1";
/// Linux/macOS raw errno for `EBUSY` (bind-mounted resolver files cannot be replaced).
const EBUSY_RAW: i32 = 16;
/// Plain resolver file used only when it is an unmanaged regular file.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Name of the persisted state file under the daemon state directory.
pub const RESOLVER_STATE_FILE: &str = "linux-resolver-state.json";
const RESOLVER_STATE_SCHEMA: u32 = 1;
const RESOLVECTL_CANDIDATES: &[&str] = &["/usr/bin/resolvectl", "/bin/resolvectl"];
const RESOLVCONF_CANDIDATES: &[&str] = &[
    "/usr/sbin/resolvconf",
    "/sbin/resolvconf",
    "/usr/bin/resolvconf",
    "/bin/resolvconf",
];

/// Resolver integration selected for the active tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverMethod {
    /// systemd-resolved per-link configuration through `resolvectl`.
    SystemdResolved,
    /// openresolv/resolvconf per-interface entry.
    OpenResolv,
    /// Snapshot-backed plain `/etc/resolv.conf` rewrite.
    PlainFile,
    /// `/etc/resolv.conf` was not writable by the unprivileged daemon; the existing
    /// nftables port-53/853 capture still intercepts DNS without changing resolver files.
    PacketCaptureOnly,
}

impl ResolverMethod {
    /// Stable lowercase name used in state and logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SystemdResolved => "systemd_resolved",
            Self::OpenResolv => "openresolv",
            Self::PlainFile => "plain_file",
            Self::PacketCaptureOnly => "packet_capture_only",
        }
    }

    fn from_state(value: &str) -> Option<Self> {
        match value {
            "systemd_resolved" => Some(Self::SystemdResolved),
            "openresolv" => Some(Self::OpenResolv),
            "plain_file" => Some(Self::PlainFile),
            "packet_capture_only" => Some(Self::PacketCaptureOnly),
            _ => None,
        }
    }
}

/// Whether a captured DNS address can be used as a direct/local resolver.
fn usable_local_dns(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

/// Parse nameserver lines from `/etc/resolv.conf`, filtering unusable addresses.
#[must_use]
pub fn parse_resolv_conf_dns(contents: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        if tokens.next() != Some("nameserver") {
            continue;
        }
        let Some(address) = tokens.next().and_then(|token| token.parse::<IpAddr>().ok()) else {
            continue;
        };
        if usable_local_dns(address) && !servers.contains(&address) {
            servers.push(address);
        }
    }
    servers
}

/// Parse `resolvectl dns` output into usable resolver addresses.
#[must_use]
pub fn parse_resolvectl_dns(output: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for token in output.split_whitespace() {
        let token = token.trim_end_matches([',', ';']);
        let Ok(address) = token.parse::<IpAddr>() else {
            continue;
        };
        if usable_local_dns(address) && !servers.contains(&address) {
            servers.push(address);
        }
    }
    servers
}

/// Capture the host's physical DNS servers before tunnel DNS capture or resolver rewrite.
///
/// Reads `/etc/resolv.conf` first; when it only points at a loopback stub such as
/// systemd-resolved's `127.0.0.53`, falls back to `resolvectl dns`.
#[must_use]
pub fn system_dns_servers<R: ResolverRunner>(runner: &R) -> Vec<IpAddr> {
    if let Ok(bytes) = runner.read(Path::new(RESOLV_CONF))
        && let Ok(contents) = String::from_utf8(bytes)
    {
        let servers = parse_resolv_conf_dns(&contents);
        if !servers.is_empty() {
            return servers;
        }
    }
    for candidate in RESOLVECTL_CANDIDATES {
        if let Ok(output) = runner.run(candidate, &["dns".to_string()], None) {
            let servers = parse_resolvectl_dns(&output);
            if !servers.is_empty() {
                return servers;
            }
        }
    }
    Vec::new()
}

/// Errors from resolver detection, apply or restore. Messages never include credentials.
#[derive(Debug, thiserror::Error)]
pub enum ResolverError {
    /// A resolver command failed or returned non-zero.
    #[error("resolver command `{program}` failed: {detail}")]
    Command {
        /// Absolute command path.
        program: String,
        /// Redacted stderr/stdout detail.
        detail: String,
    },
    /// Filesystem error while reading or writing resolver state.
    #[error("resolver I/O error: {0}")]
    Io(#[from] io::Error),
    /// The saved state conflicts with the current file; nothing was overwritten.
    #[error("resolver state conflict: {0}")]
    Conflict(String),
    /// No safe resolver action applies on this host.
    #[error("resolver configuration unsupported: {0}")]
    Unsupported(String),
}

/// Injectable command/file runner for resolver operations.
pub trait ResolverRunner: Send + Sync {
    /// Run an absolute command with optional stdin and return stdout.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for launch failure or a non-zero exit.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String>;
    /// Whether a path exists.
    fn exists(&self, path: &Path) -> bool;
    /// Whether a path is a symlink.
    fn is_symlink(&self, path: &Path) -> bool;
    /// Unix mode of a regular file, when available.
    fn mode(&self, path: &Path) -> io::Result<Option<u32>>;
    /// Read a file.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// Atomically replace a file with `bytes` and the requested mode.
    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()>;
    /// Remove a file, propagating errors except not-found is handled by the caller.
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    /// Whether this runner may change the host's system resolver without interactive
    /// administrator authorization. The unprivileged desktop daemon keeps DNS capture on
    /// the tunnel traffic instead of prompting for polkit on every connect or disconnect.
    fn can_modify_system_resolver(&self) -> bool {
        true
    }
}

/// Production runner backed by system commands and the filesystem.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolverRunner;

fn run_system(program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
    let mut command = Command::new(program);
    command.args(args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command.spawn()?;
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            use std::io::Write as _;
            pipe.write_all(input.as_bytes())?;
        }
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(io::Error::other(format!(
            "{} exited with {:?}: {}",
            program,
            output.status.code(),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl ResolverRunner for SystemResolverRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        run_system(program, args, stdin)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_symlink(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
    }

    fn mode(&self, path: &Path) -> io::Result<Option<u32>> {
        let metadata = match std::fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            Ok(Some(metadata.permissions().mode() & 0o777))
        }
        #[cfg(not(unix))]
        {
            let _ = metadata;
            Ok(None)
        }
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }

    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let temporary = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
        let write_result = std::fs::write(&temporary, bytes).and_then(|()| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))?;
            }
            #[cfg(not(unix))]
            {
                let _ = mode;
            }
            std::fs::rename(&temporary, path)
        });
        if write_result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        write_result
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn can_modify_system_resolver(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // SAFETY: geteuid has no preconditions and only reads the process credential.
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }
}

impl<T: ResolverRunner + ?Sized> ResolverRunner for &T {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        (**self).run(program, args, stdin)
    }
    fn exists(&self, path: &Path) -> bool {
        (**self).exists(path)
    }
    fn is_symlink(&self, path: &Path) -> bool {
        (**self).is_symlink(path)
    }
    fn mode(&self, path: &Path) -> io::Result<Option<u32>> {
        (**self).mode(path)
    }
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        (**self).read(path)
    }
    fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
        (**self).write_atomic(path, bytes, mode)
    }
    fn remove_file(&self, path: &Path) -> io::Result<()> {
        (**self).remove_file(path)
    }
    fn can_modify_system_resolver(&self) -> bool {
        (**self).can_modify_system_resolver()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PersistedResolverState {
    schema: u32,
    method: String,
    interface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    openresolv_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    written_hex: Option<String>,
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let raw = text.as_bytes();
    let mut index = 0_usize;
    while index < raw.len() {
        let high = (raw[index] as char).to_digit(16)?;
        let low = (raw[index + 1] as char).to_digit(16)?;
        bytes.push(((high << 4) | low) as u8);
        index += 2;
    }
    Some(bytes)
}

fn command_error(program: &str, error: io::Error) -> ResolverError {
    let mut detail = String::new();
    for character in error.to_string().chars() {
        if character.is_control() {
            detail.push(' ');
        } else {
            detail.push(character);
        }
        if detail.len() >= 240 {
            break;
        }
    }
    ResolverError::Command {
        program: program.to_string(),
        detail: detail.trim().to_string(),
    }
}

fn run_checked(
    runner: &dyn ResolverRunner,
    program: &str,
    args: &[&str],
    stdin: Option<&str>,
) -> Result<String, ResolverError> {
    let args: Vec<String> = args.iter().map(|value| (*value).to_string()).collect();
    runner
        .run(program, &args, stdin)
        .map_err(|error| command_error(program, error))
}

/// Linux resolver lifecycle manager with a persisted crash-safe snapshot.
pub struct LinuxResolverManager<R = SystemResolverRunner> {
    runner: R,
    interface: String,
    state_dir: PathBuf,
    active: Option<ResolverMethod>,
}

impl LinuxResolverManager<SystemResolverRunner> {
    /// Build a manager backed by the real system commands and filesystem.
    #[must_use]
    pub fn new(interface: &str, state_dir: PathBuf) -> Self {
        Self::with_runner(SystemResolverRunner, interface, state_dir)
    }
}

impl<R: ResolverRunner> LinuxResolverManager<R> {
    /// Build a manager with an injected runner.
    #[must_use]
    pub fn with_runner(runner: R, interface: &str, state_dir: PathBuf) -> Self {
        Self {
            runner,
            interface: interface.to_string(),
            state_dir,
            active: None,
        }
    }

    /// Method applied by the last successful [`Self::apply`], if any.
    #[must_use]
    pub fn method(&self) -> Option<ResolverMethod> {
        self.active
    }

    fn state_path(&self) -> PathBuf {
        self.state_dir.join(RESOLVER_STATE_FILE)
    }

    fn find_program(&self, candidates: &[&str]) -> Option<String> {
        candidates
            .iter()
            .map(Path::new)
            .find(|candidate| self.runner.exists(candidate))
            .map(|candidate| candidate.to_string_lossy().into_owned())
    }

    fn write_state(&self, state: &PersistedResolverState) -> Result<(), ResolverError> {
        let text = serde_json::to_vec(state).map_err(|error| {
            ResolverError::Unsupported(format!("cannot serialize resolver state: {error}"))
        })?;
        self.runner
            .write_atomic(&self.state_path(), &text, 0o600)
            .map_err(ResolverError::Io)
    }

    fn remove_state(&self) {
        let _ = self.runner.remove_file(&self.state_path());
    }

    fn rollback_resolved(&self, program: &str) {
        let _ = run_checked(&self.runner, program, &["revert", &self.interface], None);
    }

    fn try_resolved(&self) -> Result<ResolverMethod, ResolverError> {
        let Some(program) = self.find_program(RESOLVECTL_CANDIDATES) else {
            return Err(ResolverError::Unsupported(
                "resolvectl is not installed".to_string(),
            ));
        };
        let state = PersistedResolverState {
            schema: RESOLVER_STATE_SCHEMA,
            method: ResolverMethod::SystemdResolved.as_str().to_string(),
            interface: self.interface.clone(),
            openresolv_id: None,
            original_hex: None,
            original_mode: None,
            written_hex: None,
        };
        self.write_state(&state)?;
        let result = (|| -> Result<(), ResolverError> {
            let _ = run_checked(
                &self.runner,
                &program,
                &["dns", self.interface.as_str(), TUN_GATEWAY_DNS],
                None,
            )?;
            let _ = run_checked(
                &self.runner,
                &program,
                &["domain", self.interface.as_str(), "~."],
                None,
            )?;
            let dns = run_checked(
                &self.runner,
                &program,
                &["dns", self.interface.as_str()],
                None,
            )?;
            if !dns.contains(TUN_GATEWAY_DNS) {
                return Err(ResolverError::Unsupported(format!(
                    "systemd-resolved readback did not contain {TUN_GATEWAY_DNS}: {}",
                    dns.trim()
                )));
            }
            let domains = run_checked(
                &self.runner,
                &program,
                &["domain", self.interface.as_str()],
                None,
            )?;
            if !domains.contains("~.") {
                return Err(ResolverError::Unsupported(format!(
                    "systemd-resolved domain readback did not contain ~.: {}",
                    domains.trim()
                )));
            }
            Ok(())
        })();
        if let Err(error) = result {
            self.rollback_resolved(&program);
            self.remove_state();
            return Err(error);
        }
        Ok(ResolverMethod::SystemdResolved)
    }

    fn try_openresolv(&self) -> Result<ResolverMethod, ResolverError> {
        let Some(program) = self.find_program(RESOLVCONF_CANDIDATES) else {
            return Err(ResolverError::Unsupported(
                "resolvconf is not installed".to_string(),
            ));
        };
        let id = format!("ordonnanz.{}", self.interface);
        let state = PersistedResolverState {
            schema: RESOLVER_STATE_SCHEMA,
            method: ResolverMethod::OpenResolv.as_str().to_string(),
            interface: self.interface.clone(),
            openresolv_id: Some(id.clone()),
            original_hex: None,
            original_mode: None,
            written_hex: None,
        };
        self.write_state(&state)?;
        let result = (|| -> Result<(), ResolverError> {
            let _ = run_checked(
                &self.runner,
                &program,
                &["-a", id.as_str()],
                Some(&format!("nameserver {TUN_GATEWAY_DNS}\n")),
            )?;
            let readback = run_checked(&self.runner, &program, &["-l", id.as_str()], None)?;
            if !readback.contains(TUN_GATEWAY_DNS) {
                return Err(ResolverError::Unsupported(format!(
                    "resolvconf readback did not contain {TUN_GATEWAY_DNS}: {}",
                    readback.trim()
                )));
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = run_checked(&self.runner, &program, &["-d", id.as_str()], None);
            self.remove_state();
            return Err(error);
        }
        Ok(ResolverMethod::OpenResolv)
    }

    fn try_plain_file(&self) -> Result<ResolverMethod, ResolverError> {
        let path = Path::new(RESOLV_CONF);
        if self.runner.is_symlink(path) {
            return Err(ResolverError::Unsupported(
                "/etc/resolv.conf is a symlink managed by another resolver; refusing to overwrite it".to_string(),
            ));
        }
        let original = match self.runner.read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(ResolverError::Unsupported(format!(
                    "cannot read /etc/resolv.conf: {error}"
                )));
            }
        };
        let original_mode = self.runner.mode(path).ok().flatten();
        let written = format!("nameserver {TUN_GATEWAY_DNS}\n").into_bytes();
        let state = PersistedResolverState {
            schema: RESOLVER_STATE_SCHEMA,
            method: ResolverMethod::PlainFile.as_str().to_string(),
            interface: self.interface.clone(),
            openresolv_id: None,
            original_hex: original.as_ref().map(|bytes| encode_hex(bytes)),
            original_mode,
            written_hex: Some(encode_hex(&written)),
        };
        self.write_state(&state)?;
        let write_result = self
            .runner
            .write_atomic(path, &written, original_mode.unwrap_or(0o644));
        if let Err(error) = write_result {
            self.remove_state();
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.raw_os_error() == Some(EBUSY_RAW)
            {
                // The capture layer still intercepts port 53/853 for the existing resolver
                // configuration; this also covers bind-mounted resolv.conf files (for
                // example in containers) that cannot be atomically replaced. Report the
                // capture-only method explicitly rather than claiming a rewrite.
                return Ok(ResolverMethod::PacketCaptureOnly);
            }
            return Err(ResolverError::Io(error));
        }
        match self.runner.read(path) {
            Ok(readback) if readback == written => Ok(ResolverMethod::PlainFile),
            Ok(other) => {
                let _ = self.restore_original(&state);
                self.remove_state();
                Err(ResolverError::Unsupported(format!(
                    "resolv.conf readback mismatch after write ({} bytes)",
                    other.len()
                )))
            }
            Err(error) => {
                let _ = self.restore_original(&state);
                self.remove_state();
                Err(ResolverError::Io(error))
            }
        }
    }

    fn restore_original(&self, state: &PersistedResolverState) -> Result<(), ResolverError> {
        let path = Path::new(RESOLV_CONF);
        let restore_result = match state.original_hex.as_deref().and_then(decode_hex) {
            Some(original) => {
                self.runner
                    .write_atomic(path, &original, state.original_mode.unwrap_or(0o644))
            }
            None => match self.runner.remove_file(path) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            },
        };
        restore_result.map_err(ResolverError::Io)?;
        let expected = state.original_hex.as_deref().and_then(decode_hex);
        let readback = self.runner.read(path).ok();
        if expected.is_some() && readback != expected {
            return Err(ResolverError::Conflict(
                "resolv.conf restore readback did not match the saved snapshot".to_string(),
            ));
        }
        if expected.is_none() && readback.is_some() {
            return Err(ResolverError::Conflict(
                "resolv.conf still exists after restoring the absent snapshot".to_string(),
            ));
        }
        Ok(())
    }

    fn restore_plain(&self, state: &PersistedResolverState) -> Result<(), ResolverError> {
        let path = Path::new(RESOLV_CONF);
        let written = state
            .written_hex
            .as_deref()
            .and_then(decode_hex)
            .ok_or_else(|| {
                ResolverError::Conflict("saved resolv.conf bytes are corrupt".to_string())
            })?;
        let current = self.runner.read(path).ok();
        if current.as_deref() != Some(written.as_slice()) {
            return Err(ResolverError::Conflict(
                "/etc/resolv.conf changed externally since the tunnel applied it; snapshot kept without overwriting".to_string(),
            ));
        }
        self.restore_original(state)
    }

    fn restore_state(&self, state: &PersistedResolverState) -> Result<(), ResolverError> {
        if state.schema != RESOLVER_STATE_SCHEMA {
            return Err(ResolverError::Conflict(format!(
                "unsupported resolver state schema {}",
                state.schema
            )));
        }
        match ResolverMethod::from_state(&state.method) {
            Some(ResolverMethod::SystemdResolved) => {
                if let Some(program) = self.find_program(RESOLVECTL_CANDIDATES) {
                    if let Ok(dns) = run_checked(
                        &self.runner,
                        &program,
                        &["dns", state.interface.as_str()],
                        None,
                    ) {
                        if dns.contains(TUN_GATEWAY_DNS) {
                            let _ = run_checked(
                                &self.runner,
                                &program,
                                &["revert", state.interface.as_str()],
                                None,
                            )?;
                        }
                    }
                }
                Ok(())
            }
            Some(ResolverMethod::OpenResolv) => {
                let id = state.openresolv_id.clone().ok_or_else(|| {
                    ResolverError::Conflict(
                        "openresolv state is missing its interface id".to_string(),
                    )
                })?;
                if let Some(program) = self.find_program(RESOLVCONF_CANDIDATES) {
                    let _ = run_checked(&self.runner, &program, &["-d", id.as_str()], None)?;
                }
                Ok(())
            }
            Some(ResolverMethod::PlainFile) => self.restore_plain(state),
            Some(ResolverMethod::PacketCaptureOnly) => Ok(()),
            None => Err(ResolverError::Conflict(format!(
                "unknown resolver method `{}`",
                state.method
            ))),
        }
    }

    fn load_state(&self) -> Result<Option<PersistedResolverState>, ResolverError> {
        let path = self.state_path();
        if !self.runner.exists(&path) {
            return Ok(None);
        }
        let bytes = self.runner.read(&path).map_err(ResolverError::Io)?;
        let state: PersistedResolverState = serde_json::from_slice(&bytes).map_err(|error| {
            ResolverError::Conflict(format!("corrupt resolver state file: {error}"))
        })?;
        Ok(Some(state))
    }

    /// Configure the active resolver manager for the tunnel; rolls back on partial failure.
    ///
    /// # Errors
    ///
    /// Returns an error only when no safe resolver action applies (for example an
    /// unmanaged symlink that another manager owns) or a state file cannot be persisted.
    pub fn apply(&mut self) -> Result<ResolverMethod, ResolverError> {
        if let Some(method) = self.active {
            return Ok(method);
        }
        let privileged = self.runner.can_modify_system_resolver();
        if !privileged {
            // Unprivileged daemons cannot call resolvectl/resolvconf/rewrite resolv.conf
            // without interactive polkit/admin authorization. The helper's nftables
            // port-53/853 redirect already captures DNS, so use it without prompting and
            // discard stale privileged-resolver bookkeeping without running commands.
            self.remove_state();
            self.active = Some(ResolverMethod::PacketCaptureOnly);
            return Ok(ResolverMethod::PacketCaptureOnly);
        }
        if let Some(stale) = self.load_state()? {
            self.restore_state(&stale)?;
            self.remove_state();
        }
        let resolved_detail = match self.try_resolved() {
            Ok(method) => {
                self.active = Some(method);
                return Ok(method);
            }
            Err(error) => error.to_string(),
        };
        let openresolv_detail = match self.try_openresolv() {
            Ok(method) => {
                self.active = Some(method);
                return Ok(method);
            }
            Err(error) => error.to_string(),
        };
        match self.try_plain_file() {
            Ok(method) => {
                self.active = Some(method);
                Ok(method)
            }
            Err(error) => Err(ResolverError::Unsupported(format!(
                "{error}; systemd-resolved attempt: {resolved_detail}; openresolv attempt: {openresolv_detail}"
            ))),
        }
    }

    /// Restore resolver state saved by this manager, if any.
    ///
    /// # Errors
    ///
    /// Returns an error when the saved state cannot be restored safely; the snapshot file
    /// is kept for a later retry unless restore completed.
    pub fn restore(&mut self) -> Result<(), ResolverError> {
        let state_path = self.state_path();
        if !self.runner.exists(&state_path) {
            self.active = None;
            return Ok(());
        }
        let state = self.load_state()?.ok_or_else(|| {
            ResolverError::Conflict("resolver state disappeared while restoring".to_string())
        })?;
        if state.method == ResolverMethod::PacketCaptureOnly.as_str() {
            self.remove_state();
            self.active = None;
            return Ok(());
        }
        self.restore_state(&state)?;
        self.remove_state();
        self.active = None;
        Ok(())
    }
}

/// Recover a stale resolver snapshot left behind by a crashed daemon.
///
/// Returns `true` when a saved state existed and was restored. Intended to be called before
/// the daemon reports readiness on its next start.
///
/// # Errors
///
/// Returns an error when the saved state cannot be read or restored; the snapshot is kept.
pub fn recover_stale<R: ResolverRunner>(
    runner: &R,
    state_dir: &Path,
) -> Result<bool, ResolverError> {
    let state_path = state_dir.join(RESOLVER_STATE_FILE);
    if !runner.exists(&state_path) {
        return Ok(false);
    }
    let bytes = runner.read(&state_path).map_err(ResolverError::Io)?;
    let state: PersistedResolverState = serde_json::from_slice(&bytes).map_err(|error| {
        ResolverError::Conflict(format!("corrupt resolver state file: {error}"))
    })?;
    if state.method == ResolverMethod::PacketCaptureOnly.as_str()
        || (!runner.can_modify_system_resolver()
            && state.method != ResolverMethod::PlainFile.as_str())
    {
        // No host-side resolver command was required (or the unprivileged daemon cannot
        // run privileged resolver commands); discarding stale state never prompts.
        let _ = runner.remove_file(&state_path);
        return Ok(true);
    }
    let manager =
        LinuxResolverManager::with_runner(runner, &state.interface, state_dir.to_path_buf());
    manager.restore_state(&state)?;
    let _ = runner.remove_file(&state_path);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeFiles {
        files: BTreeMap<PathBuf, Vec<u8>>,
        modes: BTreeMap<PathBuf, u32>,
        symlinks: BTreeMap<PathBuf, bool>,
        programs: Vec<String>,
    }

    type RecordedCommand = (String, Vec<String>, Option<String>);

    #[derive(Default)]
    struct FakeRunner {
        files: Mutex<FakeFiles>,
        commands: Mutex<Vec<RecordedCommand>>,
        responses: Mutex<BTreeMap<String, Result<String, String>>>,
        write_permission_denied: Mutex<BTreeMap<PathBuf, bool>>,
        write_busy: Mutex<BTreeMap<PathBuf, bool>>,
        unprivileged: bool,
    }

    impl FakeRunner {
        fn with_programs(programs: &[&str]) -> Self {
            let runner = Self::default();
            runner.files.lock().unwrap().programs =
                programs.iter().map(|value| (*value).to_string()).collect();
            runner
        }

        fn unprivileged(mut self) -> Self {
            self.unprivileged = true;
            self
        }

        fn respond(&self, key: &str, result: Result<&str, &str>) {
            self.responses.lock().unwrap().insert(
                key.to_string(),
                result.map(str::to_string).map_err(str::to_string),
            );
        }

        fn command_key(program: &str, args: &[String]) -> String {
            let base = program.rsplit('/').next().unwrap_or(program);
            format!("{base} {}", args.join(" "))
        }

        fn put_file(&self, path: &str, bytes: &[u8], mode: u32) {
            let mut files = self.files.lock().unwrap();
            files.files.insert(PathBuf::from(path), bytes.to_vec());
            files.modes.insert(PathBuf::from(path), mode);
        }

        fn put_symlink(&self, path: &str) {
            self.files
                .lock()
                .unwrap()
                .symlinks
                .insert(PathBuf::from(path), true);
        }

        fn file(&self, path: &str) -> Option<Vec<u8>> {
            self.files
                .lock()
                .unwrap()
                .files
                .get(&PathBuf::from(path))
                .cloned()
        }

        fn commands(&self) -> Vec<RecordedCommand> {
            self.commands.lock().unwrap().clone()
        }
    }

    impl ResolverRunner for FakeRunner {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            self.commands.lock().unwrap().push((
                program.to_string(),
                args.to_vec(),
                stdin.map(str::to_string),
            ));
            let key = Self::command_key(program, args);
            let responses = self.responses.lock().unwrap();
            if let Some(response) = responses.get(&key) {
                return match response {
                    Ok(output) => Ok(output.clone()),
                    Err(detail) => Err(io::Error::other(detail.clone())),
                };
            }
            Err(io::Error::other(format!("unexpected command {key}")))
        }

        fn exists(&self, path: &Path) -> bool {
            let files = self.files.lock().unwrap();
            files
                .programs
                .iter()
                .any(|program| program == &path.to_string_lossy())
                || files.files.contains_key(path)
                || files.symlinks.contains_key(path)
        }

        fn is_symlink(&self, path: &Path) -> bool {
            self.files
                .lock()
                .unwrap()
                .symlinks
                .get(path)
                .copied()
                .unwrap_or(false)
        }

        fn mode(&self, path: &Path) -> io::Result<Option<u32>> {
            Ok(self.files.lock().unwrap().modes.get(path).copied())
        }

        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            self.files
                .lock()
                .unwrap()
                .files
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }

        fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
            if self
                .write_permission_denied
                .lock()
                .unwrap()
                .get(path)
                .copied()
                .unwrap_or(false)
            {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "read-only"));
            }
            if self
                .write_busy
                .lock()
                .unwrap()
                .get(path)
                .copied()
                .unwrap_or(false)
            {
                return Err(io::Error::from_raw_os_error(EBUSY_RAW));
            }
            let mut files = self.files.lock().unwrap();
            files.files.insert(path.to_path_buf(), bytes.to_vec());
            files.modes.insert(path.to_path_buf(), mode);
            Ok(())
        }

        fn remove_file(&self, path: &Path) -> io::Result<()> {
            let mut files = self.files.lock().unwrap();
            files
                .files
                .remove(path)
                .map(|_| ())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        }

        fn can_modify_system_resolver(&self) -> bool {
            !self.unprivileged
        }
    }

    fn state_dir() -> PathBuf {
        PathBuf::from("/var/lib/ordonnanz")
    }

    #[test]
    fn systemd_resolved_is_first_and_restored_with_revert() {
        let runner = FakeRunner::with_programs(&["/usr/bin/resolvectl"]);
        runner.respond("resolvectl dns ordnzt0 10.0.0.1", Ok(""));
        runner.respond("resolvectl domain ordnzt0 ~.", Ok(""));
        runner.respond("resolvectl dns ordnzt0", Ok("10.0.0.1"));
        runner.respond("resolvectl domain ordnzt0", Ok("~."));
        runner.respond("resolvectl revert ordnzt0", Ok(""));
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(
            manager.apply().expect("apply"),
            ResolverMethod::SystemdResolved
        );
        let commands = manager.runner.commands();
        assert!(
            commands
                .iter()
                .any(|(program, args, _)| program == "/usr/bin/resolvectl"
                    && args
                        == &vec![
                            "dns".to_string(),
                            "ordnzt0".to_string(),
                            "10.0.0.1".to_string()
                        ])
        );
        assert!(
            manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        manager.restore().expect("restore");
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        let commands = manager.runner.commands();
        assert!(
            commands
                .iter()
                .any(|(_, args, _)| args == &vec!["revert".to_string(), "ordnzt0".to_string()])
        );
    }

    #[test]
    fn failed_resolved_readback_rolls_back_and_falls_back_to_openresolv() {
        let runner = FakeRunner::with_programs(&["/usr/bin/resolvectl", "/sbin/resolvconf"]);
        runner.respond("resolvectl dns ordnzt0 10.0.0.1", Ok(""));
        runner.respond("resolvectl domain ordnzt0 ~.", Ok(""));
        runner.respond("resolvectl dns ordnzt0", Ok("1.1.1.1"));
        runner.respond("resolvectl revert ordnzt0", Ok(""));
        runner.respond("resolvconf -a ordonnanz.ordnzt0", Ok(""));
        runner.respond(
            "resolvconf -l ordonnanz.ordnzt0",
            Ok("# ordonnanz.ordnzt0\nnameserver 10.0.0.1\n"),
        );
        runner.respond("resolvconf -d ordonnanz.ordnzt0", Ok(""));
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(
            manager.apply().expect("apply fallback"),
            ResolverMethod::OpenResolv
        );
        assert!(
            manager
                .runner
                .commands()
                .iter()
                .any(|(_, args, _)| args == &vec!["revert".to_string(), "ordnzt0".to_string()])
        );
        assert!(manager.runner.commands().iter().any(|(_, args, stdin)| args
            == &vec!["-a".to_string(), "ordonnanz.ordnzt0".to_string()]
            && stdin.as_deref() == Some("nameserver 10.0.0.1\n")));
        manager.restore().expect("restore");
        assert!(
            manager.runner.commands().iter().any(
                |(_, args, _)| args == &vec!["-d".to_string(), "ordonnanz.ordnzt0".to_string()]
            )
        );
    }

    #[test]
    fn plain_resolv_conf_is_snapshotted_and_restored_exactly() {
        let runner = FakeRunner::default();
        runner.put_file(RESOLV_CONF, b"nameserver 192.0.2.53\nsearch lan\n", 0o640);
        runner.respond("", Ok("")); // no commands expected
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(manager.apply().expect("apply"), ResolverMethod::PlainFile);
        assert_eq!(
            manager.runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 10.0.0.1\n".as_slice())
        );
        let state = manager
            .runner
            .file(&state_dir().join(RESOLVER_STATE_FILE).to_string_lossy())
            .expect("state");
        let state_text = String::from_utf8(state).unwrap();
        assert!(state_text.contains("\"method\":\"plain_file\""));
        manager.restore().expect("restore");
        assert_eq!(
            manager.runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 192.0.2.53\nsearch lan\n".as_slice())
        );
        assert_eq!(
            manager.runner.mode(Path::new(RESOLV_CONF)).unwrap(),
            Some(0o640)
        );
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
    }

    #[test]
    fn symlink_resolv_conf_is_refused_without_overwrite() {
        let runner = FakeRunner::default();
        runner.put_symlink(RESOLV_CONF);
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        let error = manager.apply().expect_err("symlink refused");
        assert!(error.to_string().contains("symlink"));
        assert!(manager.runner.is_symlink(Path::new(RESOLV_CONF)));
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
    }

    #[test]
    fn unprivileged_daemon_uses_capture_without_prompting_resolver_commands() {
        let runner = FakeRunner::with_programs(&["/usr/bin/resolvectl"]).unprivileged();
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(
            manager.apply().expect("capture only"),
            ResolverMethod::PacketCaptureOnly
        );
        assert!(manager.runner.commands().is_empty());
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        manager.restore().expect("capture-only restore is a no-op");
    }

    #[test]
    fn unprivileged_stale_resolver_state_is_discarded_without_commands() {
        let runner = FakeRunner::with_programs(&["/usr/bin/resolvectl"]).unprivileged();
        let state_path = state_dir().join(RESOLVER_STATE_FILE);
        let stale = PersistedResolverState {
            schema: RESOLVER_STATE_SCHEMA,
            method: "systemd_resolved".to_string(),
            interface: "ordnzt0".to_string(),
            openresolv_id: None,
            original_hex: None,
            original_mode: None,
            written_hex: None,
        };
        runner.put_file(
            &state_path.to_string_lossy(),
            &serde_json::to_vec(&stale).expect("state json"),
            0o600,
        );
        assert!(recover_stale(&runner, &state_dir()).expect("stale recovered"));
        assert!(runner.commands().is_empty());
        assert!(!runner.exists(&state_path));
    }

    #[test]
    fn read_only_plain_resolv_conf_reports_capture_only_without_state() {
        let runner = FakeRunner::default();
        runner.put_file(RESOLV_CONF, b"nameserver 192.0.2.53\n", 0o644);
        runner
            .write_permission_denied
            .lock()
            .unwrap()
            .insert(PathBuf::from(RESOLV_CONF), true);
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(
            manager.apply().expect("apply capture only"),
            ResolverMethod::PacketCaptureOnly
        );
        assert_eq!(
            manager.runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 192.0.2.53\n".as_slice())
        );
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        manager.restore().expect("restore no-op");
    }

    #[test]
    fn bind_mounted_plain_resolv_conf_reports_capture_only_without_state() {
        let runner = FakeRunner::default();
        runner.put_file(RESOLV_CONF, b"nameserver 192.0.2.53\n", 0o644);
        runner
            .write_busy
            .lock()
            .unwrap()
            .insert(PathBuf::from(RESOLV_CONF), true);
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(
            manager.apply().expect("apply capture only"),
            ResolverMethod::PacketCaptureOnly
        );
        assert_eq!(
            manager.runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 192.0.2.53\n".as_slice())
        );
        assert!(
            !manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        manager.restore().expect("restore capture only");
    }

    #[test]
    fn plain_resolv_conf_external_change_is_not_clobbered() {
        let runner = FakeRunner::default();
        runner.put_file(RESOLV_CONF, b"nameserver 192.0.2.53\n", 0o644);
        let mut manager = LinuxResolverManager::with_runner(runner, "ordnzt0", state_dir());
        assert_eq!(manager.apply().expect("apply"), ResolverMethod::PlainFile);
        let mut files = manager.runner.files.lock().unwrap();
        files.files.insert(
            PathBuf::from(RESOLV_CONF),
            b"nameserver 198.51.100.7\n".to_vec(),
        );
        drop(files);
        let error = manager.restore().expect_err("conflict");
        assert!(error.to_string().contains("changed externally"));
        assert!(
            manager
                .runner
                .exists(&state_dir().join(RESOLVER_STATE_FILE))
        );
        assert_eq!(
            manager.runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 198.51.100.7\n".as_slice())
        );
    }

    #[test]
    fn stale_plain_snapshot_is_recovered_on_next_start() {
        let runner = FakeRunner::default();
        runner.put_file(RESOLV_CONF, b"nameserver 192.0.2.53\n", 0o644);
        {
            let mut manager =
                LinuxResolverManager::with_runner(FakeRef(&runner), "ordnzt0", state_dir());
            assert_eq!(manager.apply().expect("apply"), ResolverMethod::PlainFile);
        }
        // Simulate crash before restore: the state file and rewritten file remain.
        assert_eq!(
            runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 10.0.0.1\n".as_slice())
        );
        assert!(recover_stale(&runner, &state_dir()).expect("recover"));
        assert_eq!(
            runner.file(RESOLV_CONF).as_deref(),
            Some(b"nameserver 192.0.2.53\n".as_slice())
        );
        assert!(!runner.exists(&state_dir().join(RESOLVER_STATE_FILE)));
        assert!(!recover_stale(&runner, &state_dir()).expect("no stale state"));
    }

    struct FakeRef<'a>(&'a FakeRunner);
    impl ResolverRunner for FakeRef<'_> {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
            self.0.run(program, args, stdin)
        }
        fn exists(&self, path: &Path) -> bool {
            self.0.exists(path)
        }
        fn is_symlink(&self, path: &Path) -> bool {
            self.0.is_symlink(path)
        }
        fn mode(&self, path: &Path) -> io::Result<Option<u32>> {
            self.0.mode(path)
        }
        fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
            self.0.read(path)
        }
        fn write_atomic(&self, path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
            self.0.write_atomic(path, bytes, mode)
        }
        fn remove_file(&self, path: &Path) -> io::Result<()> {
            self.0.remove_file(path)
        }
        fn can_modify_system_resolver(&self) -> bool {
            self.0.can_modify_system_resolver()
        }
    }
}

#[cfg(test)]
mod system_dns_tests {
    use super::*;

    #[test]
    fn resolv_conf_nameservers_skip_loopback_stubs_and_deduplicate() {
        let parsed = parse_resolv_conf_dns(
            "# comment\nnameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver 192.168.1.1\nnameserver 2606:4700:4700::1111\nsearch lan\n",
        );
        assert_eq!(
            parsed,
            vec![
                "192.168.1.1".parse::<IpAddr>().expect("v4"),
                "2606:4700:4700::1111".parse::<IpAddr>().expect("v6"),
            ]
        );
        assert!(parse_resolv_conf_dns("nameserver 127.0.0.53\nnameserver fe80::1\n").is_empty());
    }

    #[test]
    fn resolvectl_dns_output_is_parsed_without_link_labels() {
        let parsed =
            parse_resolvectl_dns("Global: 9.9.9.9 2620:fe::fe\nLink 2 (enp0s3): 192.168.1.1\n");
        assert_eq!(
            parsed,
            vec![
                "9.9.9.9".parse::<IpAddr>().expect("global v4"),
                "2620:fe::fe".parse::<IpAddr>().expect("global v6"),
                "192.168.1.1".parse::<IpAddr>().expect("link v4"),
            ]
        );
    }
}
