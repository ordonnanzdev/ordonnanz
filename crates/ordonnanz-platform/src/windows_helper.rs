//! Windows privileged helper service management and owner-ACL named-pipe IPC.
//!
//! Invariants: only the ordonnanz helper service is installed/removed; install, start, stop
//! and uninstall scripts are idempotent and re-runnable after reboot or upgrade; the helper
//! pipe never listens on a network endpoint, its DACL is limited to LocalSystem,
//! Administrators and the explicit owner SID, and every accepted client's user SID (and
//! optional session) is verified before any request frame is read. Frames use the shared
//! `ordonnanz-ipc` envelope with a bounded four-byte length prefix; malformed, oversized,
//! unknown-version and stale-snapshot requests are rejected explicitly.

use std::io::{self, Read, Write};
use std::path::PathBuf;

use ordonnanz_ipc::{
    Envelope, IpcError, MAX_MESSAGE_BYTES, Reply, Request, Response, decode, decode_reply, encode,
    encode_reply,
};

use crate::windows::{CommandRunner, powershell_call};

/// Windows service name registered for the privileged helper.
pub const HELPER_SERVICE_NAME: &str = "ordonnanz-helper";
/// Human-readable Windows service display name.
pub const HELPER_SERVICE_DISPLAY_NAME: &str = "Ordonnanz Helper";
/// Default owner-ACL named pipe endpoint used by the Windows helper service.
pub const HELPER_DEFAULT_PIPE: &str = r"\\.\pipe\ordonnanz-helper";
/// Prefix used by scoped helper pipe paths (for example per-session endpoints).
pub const HELPER_PIPE_PREFIX: &str = r"\\.\pipe\ordonnanz-helper-";

/// Derive the two local packet-channel pipe endpoints served beside the control helper pipe.
///
/// Returns `(down, up)`: `down` carries Wintun-bound packets from the helper to the daemon,
/// and `up` carries daemon packets into the helper-owned Wintun adapter. Each direction uses
/// its own pipe handle so teardown closes both streams without cross-direction blocking.
///
/// # Errors
///
/// Returns an invalid-input error when the control pipe is not a valid local helper pipe path
/// or a derived packet name would exceed the Windows named-pipe length bound.
pub fn helper_packet_pipe_paths(pipe_path: &str) -> io::Result<(String, String)> {
    validate_helper_pipe_path(pipe_path)?;
    let name = pipe_path
        .strip_prefix(r"\\.\pipe\")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "helper pipe is not local"))?;
    let down = format!("{name}-packets-down");
    let up = format!("{name}-packets-up");
    if down.len() > 128 || up.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper packet pipe name is too long",
        ));
    }
    Ok((format!(r"\\.\pipe\{down}"), format!(r"\\.\pipe\{up}")))
}

/// Normalize a helper pipe scope and build its local named-pipe path.
///
/// An absent or empty scope maps to the default `\\.\pipe\ordonnanz-helper` endpoint.
/// Characters outside ASCII letters, digits, `.` and `-` become `_`, and the scope is bounded
/// to 48 characters so the pipe name stays local and deterministic.
#[must_use]
pub fn helper_pipe_path(scope: Option<&str>) -> String {
    let raw = scope.unwrap_or_default().trim();
    let mut normalized = String::new();
    let mut previous_separator = false;
    for character in raw.chars() {
        let lowered = character.to_ascii_lowercase();
        if lowered.is_ascii_alphanumeric() || lowered == '.' || lowered == '-' {
            normalized.push(lowered);
            previous_separator = false;
        } else if !previous_separator {
            normalized.push('_');
            previous_separator = true;
        }
    }
    let trimmed = normalized.trim_matches('_');
    let bounded: String = trimmed.chars().take(48).collect();
    if bounded.is_empty() {
        HELPER_DEFAULT_PIPE.to_string()
    } else {
        format!("{HELPER_PIPE_PREFIX}{bounded}")
    }
}

/// Validate a helper pipe path: local named-pipe namespace, safe ASCII characters, bounded.
///
/// # Errors
///
/// Returns an invalid-input error for remote, empty, control-character or malformed paths.
pub fn validate_helper_pipe_path(path: &str) -> io::Result<()> {
    let Some(name) = path.strip_prefix(r"\\.\pipe\") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper pipe must be a local named pipe under \\\\.\\pipe\\",
        ));
    };
    if name.is_empty()
        || name.len() > 128
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "helper pipe name is empty, too long or contains unsupported characters",
        ));
    }
    Ok(())
}

/// Validate a Windows user SID string (`S-1-...`) before placing it in a DACL or service
/// command line.
///
/// # Errors
///
/// Returns an invalid-input error for empty, oversized or non-numeric SID text.
pub fn validate_user_sid(sid: &str) -> io::Result<()> {
    let trimmed = sid.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.starts_with("S-")
        || !trimmed[2..]
            .chars()
            .all(|character| character.is_ascii_digit() || character == '-')
        || trimmed.ends_with('-')
        || trimmed.contains("--")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owner SID must look like S-1-5-21-...",
        ));
    }
    Ok(())
}

/// Format one bounded, single-line structured helper log record.
///
/// Callers must pass already-redacted detail text; this function additionally strips control
/// characters (including newlines) and truncates long details so a log line cannot be injected
/// or grow without bound. It never logs request payloads or secrets on its own.
#[must_use]
pub fn format_helper_log_line(level: &str, event: &str, detail: &str) -> String {
    fn token(value: &str) -> String {
        let cleaned: String = value
            .chars()
            .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'))
            .take(48)
            .collect();
        if cleaned.is_empty() {
            "unknown".to_string()
        } else {
            cleaned
        }
    }
    let mut escaped = String::new();
    for character in detail.chars().take(512) {
        match character {
            '\r' | '\n' | '\t' | '\0' => escaped.push(' '),
            '"' => escaped.push('\''),
            '\\' => escaped.push('/'),
            other if other.is_control() => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    format!(
        "ts={seconds} level={} event={} detail=\"{escaped}\"",
        token(level),
        token(event)
    )
}

/// Build the owner-only DACL string for a helper named pipe.
///
/// LocalSystem and Administrators retain access for service management while only the
/// explicit owner SID is authorized as an unprivileged daemon client; the native server also
/// verifies the accepted client's token SID before reading bytes.
///
/// # Errors
///
/// Returns an invalid-input error when `owner_sid` is malformed.
pub fn helper_pipe_sddl(owner_sid: &str) -> io::Result<String> {
    validate_user_sid(owner_sid)?;
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})",
        owner_sid.trim()
    ))
}

/// Why a helper pipe client was rejected before serving requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperPeerRejection {
    /// The client process SID could not be determined.
    MissingIdentity,
    /// The client's user SID does not equal the configured owner SID.
    WrongOwner,
    /// The operating system did not report a session for the client.
    MissingSession,
    /// The client connected from a session other than the configured helper session.
    WrongSession,
}

impl std::fmt::Display for HelperPeerRejection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::MissingIdentity => "cannot determine Windows client user SID",
            Self::WrongOwner => "Windows client user SID is not the authorized helper owner",
            Self::MissingSession => "cannot determine Windows client session",
            Self::WrongSession => "Windows client session is not the authorized helper session",
        })
    }
}

impl std::error::Error for HelperPeerRejection {}

/// Validate a helper pipe client's user SID and optional session against the configured
/// owner.
///
/// # Errors
///
/// Returns [`HelperPeerRejection`] for a missing identity, a different user SID or a session
/// mismatch when a session is required.
pub fn validate_helper_peer(
    owner_sid: &str,
    peer_sid: Option<&str>,
    allowed_session: Option<u32>,
    peer_session: Option<u32>,
) -> Result<(), HelperPeerRejection> {
    let Some(peer_sid) = peer_sid.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(HelperPeerRejection::MissingIdentity);
    };
    if !peer_sid.eq_ignore_ascii_case(owner_sid.trim()) {
        return Err(HelperPeerRejection::WrongOwner);
    }
    if let Some(allowed_session) = allowed_session {
        let Some(peer_session) = peer_session else {
            return Err(HelperPeerRejection::MissingSession);
        };
        if peer_session != allowed_session {
            return Err(HelperPeerRejection::WrongSession);
        }
    }
    Ok(())
}

/// Write one helper IPC frame: four-byte big-endian length followed by the encoded body.
///
/// # Errors
///
/// Returns an invalid-input error for a body above [`MAX_MESSAGE_BYTES`] or an I/O error on
/// a failed or short write.
pub fn write_helper_frame<W: Write>(writer: &mut W, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "helper frame of {} bytes exceeds the message limit",
                body.len()
            ),
        ));
    }
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(body)?;
    writer.flush()
}

/// Read one helper IPC frame, rejecting header-level oversized declarations before
/// allocating the body.
///
/// Returns `Ok(None)` when the peer closes cleanly before the next header byte.
///
/// # Errors
///
/// Returns an I/O error for a truncated frame, an oversized declared length or a read error.
pub fn read_helper_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0_u8; 4];
    let mut filled = 0;
    while filled < header.len() {
        let read = reader.read(&mut header[filled..])?;
        if read == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper pipe closed mid-frame header",
            ));
        }
        filled += read;
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("helper frame of {length} bytes exceeds the message limit"),
        ));
    }
    let mut body = vec![0_u8; length];
    if length > 0 {
        reader.read_exact(&mut body)?;
    }
    Ok(Some(body))
}

/// Encode and send one helper request frame.
///
/// # Errors
///
/// Returns an I/O error for encoding or transport failures.
pub fn send_helper_request<S: Write>(stream: &mut S, envelope: &Envelope) -> io::Result<()> {
    let body = encode(envelope).map_err(io::Error::other)?;
    write_helper_frame(stream, &body)
}

/// Read one helper reply frame.
///
/// # Errors
///
/// Returns an I/O error for a missing, oversized, truncated or malformed reply.
pub fn receive_helper_reply<R: Read>(stream: &mut R) -> io::Result<Reply> {
    let Some(body) = read_helper_frame(stream)? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "helper closed the pipe before replying",
        ));
    };
    decode_reply(&body).map_err(io::Error::other)
}

/// Send one request and read its reply over a byte stream.
///
/// # Errors
///
/// Returns an I/O error for encoding, transport or malformed-reply failures.
pub fn helper_request<S: Read + Write>(stream: &mut S, envelope: &Envelope) -> io::Result<Reply> {
    send_helper_request(stream, envelope)?;
    receive_helper_reply(stream)
}

/// Validate and dispatch one request frame against a connection's snapshot sequence.
///
/// The frame is decoded before the handler runs; malformed, oversized, unknown-version and
/// stale-snapshot requests produce explicit [`ordonnanz_ipc::RejectReason`] replies and never
/// reach the privileged operation handler.
///
/// # Errors
///
/// Returns an invalid-data error only when the reply cannot be encoded.
pub fn dispatch_helper_frame(
    snapshot: &mut u64,
    body: &[u8],
    handler: &mut impl FnMut(Request) -> Response,
) -> io::Result<Reply> {
    let response = match decode(body, *snapshot) {
        Ok(envelope) => {
            *snapshot = envelope.snapshot;
            handler(envelope.request)
        }
        Err(IpcError::StaleSnapshot { offered, current }) => Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::StaleSnapshot { offered, current },
        },
        Err(IpcError::UnknownVersion { offered }) => Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::UnknownVersion { version: offered },
        },
        Err(error) => Response::Rejected {
            reason: ordonnanz_ipc::RejectReason::Invalid {
                detail: error.to_string(),
            },
        },
    };
    let reply = Reply::new(*snapshot, response);
    let encoded = encode_reply(&reply).map_err(io::Error::other)?;
    // Keep the exact wire size bounded by the same protocol limit.
    if encoded.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "helper reply exceeds the message limit",
        ));
    }
    Ok(reply)
}

/// Build the encoded reply bytes for one request frame.
///
/// # Errors
///
/// Returns an invalid-data error when the reply cannot be encoded.
pub fn dispatch_helper_frame_bytes(
    snapshot: &mut u64,
    body: &[u8],
    handler: &mut impl FnMut(Request) -> Response,
) -> io::Result<Vec<u8>> {
    let reply = dispatch_helper_frame(snapshot, body, handler)?;
    encode_reply(&reply).map_err(io::Error::other)
}

fn ps_literal(value: &str) -> io::Result<String> {
    if value.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service value contains a control character",
        ));
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

/// Validated configuration for one-time Windows helper service installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperServiceConfig {
    binary: PathBuf,
    pipe_path: String,
    owner_sid: String,
    wintun_dll: Option<PathBuf>,
}

impl HelperServiceConfig {
    /// Validate the helper binary path, pipe endpoint and owner SID.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for empty/control/quote characters, a malformed pipe
    /// or SID, or a built-in or virtual service account as the desktop owner.
    pub fn new(
        binary: impl Into<PathBuf>,
        pipe_path: impl Into<String>,
        owner_sid: impl Into<String>,
    ) -> io::Result<Self> {
        let binary = binary.into();
        let pipe_path = pipe_path.into();
        let owner_sid = owner_sid.into();
        let rendered = binary.to_string_lossy();
        if rendered.trim().is_empty()
            || rendered
                .chars()
                .any(|character| character.is_control() || character == '"')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "helper binary path must be non-empty and free of quotes or control characters",
            ));
        }
        validate_helper_pipe_path(&pipe_path)?;
        validate_user_sid(&owner_sid)?;
        let owner_sid = owner_sid.trim();
        if matches!(owner_sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
            || owner_sid.starts_with("S-1-5-80-")
            || owner_sid.starts_with("S-1-5-82-")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the Windows helper owner must be a desktop user; run setup as that user or pass its SID with --owner-sid",
            ));
        }
        Ok(Self {
            binary,
            pipe_path,
            owner_sid: owner_sid.to_string(),
            wintun_dll: None,
        })
    }

    /// Attach the explicit signed Wintun DLL path passed to the service command line.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for an empty path or one containing quotes or control
    /// characters.
    pub fn with_wintun_dll(mut self, path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        validate_service_path(&path, "Wintun DLL path")?;
        self.wintun_dll = Some(path);
        Ok(self)
    }

    /// The explicit Wintun DLL path configured for the helper service, when set.
    #[must_use]
    pub fn wintun_dll(&self) -> Option<&std::path::Path> {
        self.wintun_dll.as_deref()
    }

    /// The helper binary path installed as the service executable.
    #[must_use]
    pub fn binary(&self) -> &std::path::Path {
        &self.binary
    }

    /// The local helper pipe endpoint passed to the service.
    #[must_use]
    pub fn pipe_path(&self) -> &str {
        &self.pipe_path
    }

    /// The owner SID authorized to connect to the helper pipe.
    #[must_use]
    pub fn owner_sid(&self) -> &str {
        &self.owner_sid
    }

    /// Full service binary command line (`"<binary>" service --pipe ... --owner-sid ...`).
    #[must_use]
    pub fn service_command_line(&self) -> String {
        let mut command = format!(
            "\"{}\" service --pipe \"{}\" --owner-sid \"{}\"",
            self.binary.display(),
            self.pipe_path,
            self.owner_sid
        );
        if let Some(wintun_dll) = &self.wintun_dll {
            command.push_str(&format!(" --wintun-dll \"{}\"", wintun_dll.display()));
        }
        command
    }
}

fn validate_service_path(path: &std::path::Path, label: &str) -> io::Result<()> {
    let rendered = path.to_string_lossy();
    if rendered.trim().is_empty()
        || rendered
            .chars()
            .any(|character| character.is_control() || character == '"')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} must be non-empty and free of quotes or control characters"),
        ));
    }
    Ok(())
}

fn service_sc_path() -> &'static str {
    crate::windows::SC_EXE
}

/// PowerShell script that idempotently installs or refreshes the helper service, configures
/// SCM restart recovery and starts it. It only creates/updates the fixed `ordonnanz-helper`
/// service and never touches unrelated services or firewall state.
///
/// # Errors
///
/// Returns an invalid-input error for malformed configuration values.
pub fn helper_service_install_script(config: &HelperServiceConfig) -> io::Result<String> {
    let name = ps_literal(HELPER_SERVICE_NAME)?;
    let display = ps_literal(HELPER_SERVICE_DISPLAY_NAME)?;
    let bin_path = ps_literal(&config.service_command_line())?;
    let binary = ps_literal(&config.binary().to_string_lossy())?;
    let sc = ps_literal(service_sc_path())?;
    Ok(format!(
        "$ErrorActionPreference='Stop'; $name={name}; $binPath={bin_path}; $display={display}; $binary={binary}; $sc={sc}; $marker=Join-Path $env:ProgramData 'Ordonnanz\\helper-service-image.sha256'; $binaryHash=(Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant(); $previous=$null; if (Test-Path -LiteralPath $marker) {{ $previous=(Get-Content -LiteralPath $marker -Raw -ErrorAction SilentlyContinue).Trim() }}; $service=Get-CimInstance Win32_Service -Filter \"Name='$name'\" -ErrorAction SilentlyContinue; $pathMatches=(($null -ne $service) -and ($service.PathName -eq $binPath)); $hashMatches=(($null -ne $service) -and ($previous -eq $binaryHash)); if ($null -eq $service) {{ New-Service -Name $name -BinaryPathName $binPath -DisplayName $display -StartupType Automatic | Out-Null }} else {{ if (-not $pathMatches) {{ Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{{ PathName = $binPath; StartMode = 'Automatic'; DisplayName = $display }} | Out-Null }}; if (-not ($pathMatches -and $hashMatches)) {{ $current=Get-Service -Name $name -ErrorAction Stop; if ($current.Status -eq 'Running') {{ Stop-Service -Name $name -Force }}; $deadline=(Get-Date).AddSeconds(10); while (((Get-Service -Name $name -ErrorAction SilentlyContinue).Status -ne 'Stopped') -and ((Get-Date) -lt $deadline)) {{ Start-Sleep -Milliseconds 200 }} }} }}; & $sc failure $name reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null; $current=Get-Service -Name $name -ErrorAction Stop; if ($current.Status -ne 'Running') {{ Start-Service -Name $name }}; New-Item -ItemType Directory -Force -Path (Split-Path -Parent $marker) | Out-Null; Set-Content -LiteralPath $marker -Value $binaryHash -NoNewline; exit 0"
    ))
}

/// PowerShell script that idempotently starts the installed helper service.
///
/// # Errors
///
/// Returns an invalid-input error when a literal cannot be rendered safely.
pub fn helper_service_start_script() -> io::Result<String> {
    let name = ps_literal(HELPER_SERVICE_NAME)?;
    Ok(format!(
        "$ErrorActionPreference='Stop'; $service=Get-Service -Name {name} -ErrorAction SilentlyContinue; if ($null -eq $service) {{ throw 'ordonnanz-helper service is not installed' }}; if ($service.Status -ne 'Running') {{ Start-Service -Name {name} }}; exit 0"
    ))
}

/// PowerShell script that idempotently stops the helper service when installed.
///
/// # Errors
///
/// Returns an invalid-input error when a literal cannot be rendered safely.
pub fn helper_service_stop_script() -> io::Result<String> {
    let name = ps_literal(HELPER_SERVICE_NAME)?;
    Ok(format!(
        "$ErrorActionPreference='Stop'; $service=Get-Service -Name {name} -ErrorAction SilentlyContinue; if ($null -ne $service -and $service.Status -ne 'Stopped') {{ Stop-Service -Name {name} -Force }}; exit 0"
    ))
}

/// PowerShell script that idempotently removes only the ordonnanz helper service after
/// stopping it. It leaves unrelated services and user files untouched.
///
/// # Errors
///
/// Returns an invalid-input error when a literal cannot be rendered safely.
pub fn helper_service_uninstall_script() -> io::Result<String> {
    let name = ps_literal(HELPER_SERVICE_NAME)?;
    let sc = ps_literal(service_sc_path())?;
    Ok(format!(
        "$ErrorActionPreference='Stop'; $name={name}; $sc={sc}; $service=Get-Service -Name $name -ErrorAction SilentlyContinue; if ($null -ne $service) {{ if ($service.Status -ne 'Stopped') {{ Stop-Service -Name $name -Force }}; & $sc delete $name | Out-Null; $deadline=(Get-Date).AddSeconds(10); while ((Get-Service -Name $name -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {{ Start-Sleep -Milliseconds 200 }} }}; exit 0"
    ))
}

/// PowerShell script that prints the helper service state as `running`, `stopped` or
/// `missing`.
///
/// # Errors
///
/// Returns an invalid-input error when a literal cannot be rendered safely.
pub fn helper_service_status_script() -> io::Result<String> {
    let name = ps_literal(HELPER_SERVICE_NAME)?;
    Ok(format!(
        "$service=Get-Service -Name {name} -ErrorAction SilentlyContinue; if ($null -eq $service) {{ 'missing' }} elseif ($service.Status -eq 'Running') {{ 'running' }} else {{ 'stopped' }}; exit 0"
    ))
}

/// Observed helper service state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperServiceStatus {
    /// The service is not registered.
    Missing,
    /// The service is registered but not running.
    Stopped,
    /// The service is running.
    Running,
}

/// Query the helper service state without spawning PowerShell.
///
/// Windows reads the state from the Service Control Manager. Other targets report
/// [`io::ErrorKind::Unsupported`].
///
/// # Errors
///
/// Returns an I/O error when the Service Control Manager cannot be queried.
pub fn query_helper_service_status() -> io::Result<HelperServiceStatus> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError,
        };
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS_PROCESS,
        };

        struct ServiceHandle(SC_HANDLE);

        impl Drop for ServiceHandle {
            fn drop(&mut self) {
                // SAFETY: the handle was returned by a successful Service Control Manager
                // open call and is closed exactly once here.
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }

        let name: Vec<u16> = HELPER_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: null machine/database names request the local Service Control Manager.
        let manager =
            unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = ServiceHandle(manager);
        // SAFETY: manager is a live handle and name is a NUL-terminated UTF-16 string.
        let service = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
        if service.is_null() {
            // SAFETY: GetLastError has no preconditions and is read immediately.
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_DOES_NOT_EXIST || code == ERROR_FILE_NOT_FOUND {
                return Ok(HelperServiceStatus::Missing);
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let service = ServiceHandle(service);
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0_u32;
        // SAFETY: service is a live handle and status is writable with its exact size.
        let ok = unsafe {
            QueryServiceStatusEx(
                service.0,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if status.dwCurrentState == SERVICE_RUNNING {
            Ok(HelperServiceStatus::Running)
        } else {
            Ok(HelperServiceStatus::Stopped)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows helper service status is only available on Windows",
        ))
    }
}

/// Execute helper-service lifecycle scripts through an injectable command runner.
pub struct HelperServiceManager<R> {
    runner: R,
}

impl<R: CommandRunner> HelperServiceManager<R> {
    /// Build a manager over a command runner (real absolute PowerShell on Windows).
    #[must_use]
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    fn run_script(&self, script: String) -> io::Result<String> {
        let call = powershell_call(&script);
        self.runner.run(&call.program, &call.args, None)
    }

    /// Install or refresh the helper service and ensure it is running (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the elevated PowerShell script fails.
    pub fn install(&self, config: &HelperServiceConfig) -> io::Result<()> {
        self.run_script(helper_service_install_script(config)?)
            .map(|_| ())
    }

    /// Start the installed helper service when not already running (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the service is missing or cannot be started.
    pub fn start(&self) -> io::Result<()> {
        self.run_script(helper_service_start_script()?).map(|_| ())
    }

    /// Stop the installed helper service when running (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the service cannot be stopped.
    pub fn stop(&self) -> io::Result<()> {
        self.run_script(helper_service_stop_script()?).map(|_| ())
    }

    /// Remove only the helper service after stopping it (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the service cannot be stopped or deleted.
    pub fn uninstall(&self) -> io::Result<()> {
        self.run_script(helper_service_uninstall_script()?)
            .map(|_| ())
    }

    /// Query the helper service state.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the query fails or prints an unexpected state.
    pub fn status(&self) -> io::Result<HelperServiceStatus> {
        let output = self.run_script(helper_service_status_script()?)?;
        match output.trim().to_ascii_lowercase().as_str() {
            "missing" => Ok(HelperServiceStatus::Missing),
            "stopped" => Ok(HelperServiceStatus::Stopped),
            "running" => Ok(HelperServiceStatus::Running),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected helper service status `{other}`"),
            )),
        }
    }
}

/// Parse a plaintext service control command line generated by the install script into its
/// arguments for validation; used by tests and packagers.
#[must_use]
pub fn helper_service_command_arguments(config: &HelperServiceConfig) -> Vec<String> {
    let mut arguments = vec![
        "service".to_string(),
        "--pipe".to_string(),
        config.pipe_path().to_string(),
        "--owner-sid".to_string(),
        config.owner_sid().to_string(),
    ];
    if let Some(wintun_dll) = config.wintun_dll() {
        arguments.push("--wintun-dll".to_string());
        arguments.push(wintun_dll.to_string_lossy().into_owned());
    }
    arguments
}

#[cfg(windows)]
mod native {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::OsStringExt as _;
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, RawHandle};
    use std::ptr;

    use ordonnanz_ipc::{Envelope, RejectReason, Reply, Request, Response, encode_reply};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
        ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::core::PWSTR;

    use super::{
        HELPER_DEFAULT_PIPE, dispatch_helper_frame_bytes, helper_pipe_sddl, read_helper_frame,
        validate_helper_peer, validate_helper_pipe_path, write_helper_frame,
    };

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const CONNECT_ATTEMPTS: u32 = 3;
    const WAIT_PIPE_MS: u32 = 250;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn token_user_sid(process: HANDLE) -> Option<String> {
        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: `process` is a live handle and `token` is a valid out pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let result = read_token_user_sid(token);
        // SAFETY: `token` was returned by OpenProcessToken and is no longer used.
        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn read_token_user_sid(token: HANDLE) -> Option<String> {
        let mut length = 0_u32;
        // SAFETY: a null buffer only asks for the required byte length.
        let first =
            unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut length) };
        if first != 0 || length == 0 {
            return None;
        }
        let words = (length as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buffer = vec![0_usize; words];
        // SAFETY: `buffer` is pointer-aligned and writable for `length` bytes; Windows writes
        // TOKEN_USER at its start and points User.Sid inside the buffer.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: TOKEN_USER is aligned inside `buffer` and `User.Sid` points into it.
        let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let mut wide_sid: PWSTR = ptr::null_mut();
        // SAFETY: `sid` is a valid SID and `wide_sid` is a valid out pointer.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_sid) };
        if ok == 0 || wide_sid.is_null() {
            return None;
        }
        let mut units = 0_usize;
        // SAFETY: ConvertSidToStringSidW returns a LocalAlloc NUL-terminated wide string.
        unsafe {
            while *wide_sid.add(units) != 0 {
                units += 1;
            }
        }
        // SAFETY: `units` counts initialized UTF-16 units before the NUL terminator.
        let text = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, units)) };
        // SAFETY: the SID string was allocated by ConvertSidToStringSidW and freed once.
        unsafe {
            LocalFree(wide_sid as HLOCAL);
        }
        Some(text)
    }

    /// Return the current process user SID for one-time elevated helper installation.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the process token cannot be inspected.
    pub fn current_process_user_sid() -> io::Result<String> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle valid for token queries.
        let process = unsafe { GetCurrentProcess() };
        token_user_sid(process)
            .ok_or_else(|| io::Error::other("cannot determine current Windows user SID"))
    }

    fn peer_identity(
        handle: HANDLE,
        identify_image: bool,
    ) -> (Option<String>, Option<u32>, Option<OsString>) {
        let mut process_id = 0_u32;
        // SAFETY: `handle` is a connected server pipe and `process_id` is writable.
        if unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) } == 0 {
            return (None, None, None);
        }
        let mut session_id = 0_u32;
        // SAFETY: the PID is a value returned by the pipe API and the output points to
        // a writable u32. We read it only when the call reports success.
        let session = if unsafe { ProcessIdToSessionId(process_id, &mut session_id) } != 0 {
            Some(session_id)
        } else {
            None
        };
        // SAFETY: OpenProcess only queries limited rights for a live PID.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return (None, session, None);
        }
        let sid = token_user_sid(process);
        let image = if identify_image && sid.is_some() {
            let mut buffer = vec![0_u16; 32_768];
            let mut len = buffer.len() as u32;
            // SAFETY: the live process has query access and the buffer has len UTF-16 slots.
            if unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len) } != 0
            {
                Some(OsString::from_wide(&buffer[..len as usize]))
            } else {
                None
            }
        } else {
            None
        };
        // SAFETY: `process` was returned by OpenProcess and is no longer used.
        unsafe {
            CloseHandle(process);
        }
        (sid, session, image)
    }

    struct SecurityDescriptor(*mut core::ffi::c_void);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the descriptor came from the conversion API and is freed once.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    fn security_attributes(
        owner_sid: &str,
    ) -> io::Result<(SecurityDescriptor, SECURITY_ATTRIBUTES)> {
        let sddl = helper_pipe_sddl(owner_sid)?;
        let wide_sddl = wide(&sddl);
        let mut descriptor: *mut core::ffi::c_void = ptr::null_mut();
        // SAFETY: both strings are NUL-terminated and `descriptor` is a valid out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SECURITY_DESCRIPTOR_REVISION,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return Err(io::Error::last_os_error());
        }
        let guard = SecurityDescriptor(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: guard.0,
            bInheritHandle: 0,
        };
        Ok((guard, attributes))
    }

    fn create_pipe_instance(name: &[u16], attributes: &SECURITY_ATTRIBUTES) -> io::Result<HANDLE> {
        // SAFETY: `name` is NUL-terminated and `attributes` keeps its descriptor alive.
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(handle)
        }
    }

    fn connect_pipe(path: &str) -> io::Result<File> {
        validate_helper_pipe_path(path)?;
        let name = wide(path);
        for attempt in 0..CONNECT_ATTEMPTS {
            // SAFETY: `name` is NUL-terminated; optional pointers are null.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                // SAFETY: `handle` is a valid owned pipe handle from CreateFileW.
                return Ok(unsafe { File::from_raw_handle(handle as RawHandle) });
            }
            let error = io::Error::last_os_error();
            if attempt + 1 < CONNECT_ATTEMPTS
                && error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
            {
                // SAFETY: `name` is a valid NUL-terminated pipe name.
                let _ = unsafe { WaitNamedPipeW(name.as_ptr(), WAIT_PIPE_MS) };
                continue;
            }
            return Err(error);
        }
        Err(io::Error::other("helper pipe connect retry exhausted"))
    }

    fn is_closed_error(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(code)
                if code == ERROR_BROKEN_PIPE
                    || code == ERROR_PIPE_NOT_CONNECTED
                    || code == ERROR_NO_DATA
        )
    }

    /// Connect to a local Windows helper named pipe (no remote endpoints are permitted).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe is absent, busy after retries, or refuses access.
    pub fn connect_helper_pipe(path: &str) -> io::Result<File> {
        connect_pipe(path)
    }

    /// Send one request and read its reply over a connected helper pipe.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe closes or the reply is malformed.
    pub fn helper_pipe_request(stream: &mut File, envelope: &Envelope) -> io::Result<Reply> {
        let body = super::encode(envelope).map_err(io::Error::other)?;
        match write_helper_frame(stream, &body) {
            Ok(()) => super::receive_helper_reply(stream),
            Err(write_error) => {
                // An unauthorized server may write a PermissionDenied reply and close before
                // the client's request write completes. Prefer reading that explicit reply;
                // otherwise report the original write failure.
                match super::receive_helper_reply(stream) {
                    Ok(reply) => Ok(reply),
                    Err(_) => Err(write_error),
                }
            }
        }
    }

    /// Run the helper named-pipe server until an accept error occurs.
    ///
    /// Each connection starts with a fresh snapshot sequence, verifies the caller's Windows
    /// user SID (and optional session) before reading anything, and dispatches framed
    /// requests through the provided handler. Unauthorized clients receive a
    /// `PermissionDenied` reply and are disconnected without touching the handler. The callback
    /// drops peer-owned firewall and tunnel state when an authorized connection closes.
    ///
    /// # Errors
    ///
    /// Returns pipe creation or accept/read I/O errors.
    pub fn serve_helper_pipe(
        pipe_path: &str,
        owner_sid: &str,
        allowed_session: Option<u32>,
        mut handler: impl FnMut(Request, Option<&OsStr>) -> Response,
        mut on_disconnect: impl FnMut(),
    ) -> io::Result<()> {
        validate_helper_pipe_path(pipe_path)?;
        let (security_descriptor, attributes) = security_attributes(owner_sid)?;
        let _keep_alive = security_descriptor;
        let name = wide(pipe_path);
        let mut pending = create_pipe_instance(&name, &attributes)?;
        loop {
            // SAFETY: `pending` is a live synchronous pipe instance.
            let connected = unsafe { ConnectNamedPipe(pending, ptr::null_mut()) };
            let connected = if connected != 0 {
                true
            } else {
                let error = io::Error::last_os_error();
                match error.raw_os_error().map(|code| code as u32) {
                    Some(code) if code == ERROR_PIPE_CONNECTED => true,
                    Some(code) if code == ERROR_NO_DATA || code == ERROR_PIPE_NOT_CONNECTED => {
                        false
                    }
                    _ => {
                        // SAFETY: `pending` is an owned pipe handle not wrapped in File.
                        unsafe {
                            CloseHandle(pending);
                        }
                        return Err(error);
                    }
                }
            };
            if !connected {
                // SAFETY: `pending` is an owned pipe handle not wrapped in File.
                unsafe {
                    CloseHandle(pending);
                }
                pending = create_pipe_instance(&name, &attributes)?;
                continue;
            }
            let (peer_sid, peer_session, image) = peer_identity(pending, true);
            if let Err(rejection) = validate_helper_peer(
                owner_sid,
                peer_sid.as_deref(),
                allowed_session,
                peer_session,
            ) {
                let encoded = encode_reply(&Reply::new(
                    0,
                    Response::Rejected {
                        reason: RejectReason::PermissionDenied {
                            detail: rejection.to_string(),
                        },
                    },
                ))
                .map_err(io::Error::other)?;
                // SAFETY: `pending` is a live connected pipe handle.
                let mut denied = unsafe { File::from_raw_handle(pending as RawHandle) };
                let _ = write_helper_frame(&mut denied, &encoded);
                // Closing the server handle after the denial keeps the connection rejected
                // without reading any request frame; never call the request handler.
                drop(denied);
                pending = create_pipe_instance(&name, &attributes)?;
                continue;
            }
            let next = create_pipe_instance(&name, &attributes)?;
            // SAFETY: `pending` is connected and owned; File takes ownership from here.
            let mut connection = unsafe { File::from_raw_handle(pending as RawHandle) };
            let mut snapshot = 0_u64;
            loop {
                match read_helper_frame(&mut connection) {
                    Ok(Some(body)) => {
                        let reply =
                            dispatch_helper_frame_bytes(&mut snapshot, &body, &mut |request| {
                                handler(request, image.as_deref())
                            })?;
                        if write_helper_frame(&mut connection, &reply).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) if is_closed_error(&error) => break,
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        let reply = Reply::new(
                            snapshot,
                            Response::Rejected {
                                reason: RejectReason::Invalid {
                                    detail: error.to_string(),
                                },
                            },
                        );
                        if let Ok(encoded) = encode_reply(&reply) {
                            let _ = write_helper_frame(&mut connection, &encoded);
                        }
                        break;
                    }
                    Err(error) => {
                        on_disconnect();
                        drop(connection);
                        // SAFETY: `next` is an owned pipe handle not wrapped in File.
                        unsafe {
                            CloseHandle(next);
                        }
                        return Err(error);
                    }
                }
            }
            on_disconnect();
            // SAFETY: `connection` is a connected owned pipe handle.
            let _ = unsafe { DisconnectNamedPipe(connection.as_raw_handle() as HANDLE) };
            drop(connection);
            pending = next;
        }
    }

    /// Connect to the local packet-channel named pipe served by the helper.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the pipe is absent, busy after retries or refuses access.
    pub fn connect_helper_packet_pipe(path: &str) -> io::Result<File> {
        connect_pipe(path)
    }

    /// Accept authorized packet-channel clients sequentially and hand each one to `on_client`.
    ///
    /// The pipe uses the same owner-only DACL and peer SID/session verification as the
    /// control pipe; unauthorized clients are disconnected before any packet is exchanged.
    ///
    /// # Errors
    ///
    /// Returns pipe creation, security-descriptor or accept I/O errors.
    pub fn serve_helper_packet_pipe(
        pipe_path: &str,
        owner_sid: &str,
        allowed_session: Option<u32>,
        mut on_client: impl FnMut(&mut File),
    ) -> io::Result<()> {
        validate_helper_pipe_path(pipe_path)?;
        let (security_descriptor, attributes) = security_attributes(owner_sid)?;
        let _keep_alive = security_descriptor;
        let name = wide(pipe_path);
        let mut pending = create_pipe_instance(&name, &attributes)?;
        loop {
            // SAFETY: `pending` is a live synchronous pipe instance.
            let connected = unsafe { ConnectNamedPipe(pending, ptr::null_mut()) };
            let connected = if connected != 0 {
                true
            } else {
                let error = io::Error::last_os_error();
                match error.raw_os_error().map(|code| code as u32) {
                    Some(code) if code == ERROR_PIPE_CONNECTED => true,
                    Some(code) if code == ERROR_NO_DATA || code == ERROR_PIPE_NOT_CONNECTED => {
                        false
                    }
                    _ => {
                        // SAFETY: `pending` is an owned pipe handle not wrapped in File.
                        unsafe {
                            CloseHandle(pending);
                        }
                        return Err(error);
                    }
                }
            };
            if !connected {
                // SAFETY: `pending` is an owned pipe handle not wrapped in File.
                unsafe {
                    CloseHandle(pending);
                }
                pending = create_pipe_instance(&name, &attributes)?;
                continue;
            }
            let (peer_sid, peer_session, _) = peer_identity(pending, false);
            if validate_helper_peer(
                owner_sid,
                peer_sid.as_deref(),
                allowed_session,
                peer_session,
            )
            .is_err()
            {
                // SAFETY: `pending` is an owned pipe handle not wrapped in File; closing it
                // denies the unauthorized packet client without reading any frame.
                unsafe {
                    CloseHandle(pending);
                }
                pending = create_pipe_instance(&name, &attributes)?;
                continue;
            }
            // SAFETY: `pending` is connected and owned; File takes ownership from here.
            let mut connection = unsafe { File::from_raw_handle(pending as RawHandle) };
            on_client(&mut connection);
            // SAFETY: `connection` is a connected owned pipe handle.
            let _ = unsafe { DisconnectNamedPipe(connection.as_raw_handle() as HANDLE) };
            drop(connection);
            pending = create_pipe_instance(&name, &attributes)?;
        }
    }

    const _: &str = HELPER_DEFAULT_PIPE;
}

#[cfg(windows)]
pub use native::{
    connect_helper_packet_pipe, connect_helper_pipe, current_process_user_sid, helper_pipe_request,
    serve_helper_packet_pipe, serve_helper_pipe,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    type RecordedCall = (String, Vec<String>);

    #[derive(Clone)]
    struct ScriptedRunner {
        replies: Arc<Mutex<VecDeque<io::Result<String>>>>,
        calls: Arc<Mutex<Vec<RecordedCall>>>,
    }

    impl ScriptedRunner {
        fn new(replies: Vec<io::Result<String>>) -> Self {
            Self {
                replies: Arc::new(Mutex::new(replies.into())),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl CommandRunner for ScriptedRunner {
        fn run(&self, program: &str, args: &[String], _stdin: Option<&str>) -> io::Result<String> {
            self.calls
                .lock()
                .expect("calls lock")
                .push((program.to_string(), args.to_vec()));
            self.replies
                .lock()
                .expect("replies lock")
                .pop_front()
                .unwrap_or_else(|| Ok(String::new()))
        }
    }

    #[test]
    fn helper_log_line_is_single_line_bounded_and_level_sanitized() {
        let line = format_helper_log_line(
            "Error!!",
            "teardown_incomplete",
            "detail\r\nwith\tcontrols \"quoted\" and \\slashes\\",
        );
        assert!(line.starts_with("ts="));
        assert!(line.contains("level=Error"));
        assert!(line.contains("event=teardown_incomplete"));
        assert!(line.contains("detail=\"detail  with controls 'quoted' and /slashes/\""));
        assert!(!line.contains('\n') && !line.contains('\r'));
        let long = format_helper_log_line("info", "event", &"x".repeat(2000));
        assert!(
            long.len() < 700,
            "long detail must be truncated: {}",
            long.len()
        );
        let empty = format_helper_log_line("", "", "");
        assert!(empty.contains("level=unknown"));
        assert!(empty.contains("event=unknown"));
    }

    #[test]
    fn helper_pipe_path_normalizes_and_bounds_scope() {
        assert_eq!(helper_pipe_path(None), HELPER_DEFAULT_PIPE);
        assert_eq!(helper_pipe_path(Some("  ")), HELPER_DEFAULT_PIPE);
        assert_eq!(
            helper_pipe_path(Some("EXAMPLE\\Alice Smith")),
            r"\\.\pipe\ordonnanz-helper-example_alice_smith"
        );
        let long_scope = "A".repeat(80);
        let pipe = helper_pipe_path(Some(&long_scope));
        assert!(pipe.starts_with(HELPER_PIPE_PREFIX));
        assert_eq!(pipe.trim_start_matches(HELPER_PIPE_PREFIX).len(), 48);
        assert!(validate_helper_pipe_path(&pipe).is_ok());
        let (down, up) = helper_packet_pipe_paths(HELPER_DEFAULT_PIPE).expect("packet pipes");
        assert_eq!(down, r"\\.\pipe\ordonnanz-helper-packets-down");
        assert_eq!(up, r"\\.\pipe\ordonnanz-helper-packets-up");
        assert!(helper_packet_pipe_paths(&"a".repeat(120)).is_err());
        assert!(validate_helper_pipe_path(r"\\server\pipe\helper").is_err());
        assert!(validate_helper_pipe_path(r"\\.\pipe\bad name").is_err());
        assert!(validate_helper_pipe_path(r"\\.\pipe\").is_err());
    }

    #[test]
    fn helper_pipe_sddl_is_owner_only_and_rejects_bad_sids() {
        let owner = "S-1-5-21-1000-2000-3000-1001";
        let sddl = helper_pipe_sddl(owner).expect("sddl");
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.ends_with(&format!("(A;;GA;;;{owner})")));
        assert!(!sddl.contains("IU"));
        assert!(validate_user_sid("S-1-5-21-1-2-3-1001-").is_err());
        assert!(validate_user_sid("S-1-5-21-1--2").is_err());
        assert!(validate_user_sid("admin").is_err());
        assert!(helper_pipe_sddl("bad").is_err());
        assert!(validate_user_sid("").is_err());
    }

    #[test]
    fn helper_peer_validation_requires_owner_and_matching_session() {
        let owner = "S-1-5-21-1000-2000-3000-1001";
        assert_eq!(
            validate_helper_peer(owner, None, Some(1), None),
            Err(HelperPeerRejection::MissingIdentity)
        );
        assert_eq!(
            validate_helper_peer(
                owner,
                Some("S-1-5-21-1000-2000-3000-1002"),
                Some(1),
                Some(1)
            ),
            Err(HelperPeerRejection::WrongOwner)
        );
        assert_eq!(
            validate_helper_peer(owner, Some(owner), Some(1), None),
            Err(HelperPeerRejection::MissingSession)
        );
        assert_eq!(
            validate_helper_peer(owner, Some(owner), Some(1), Some(2)),
            Err(HelperPeerRejection::WrongSession)
        );
        assert!(validate_helper_peer(owner, Some(owner), Some(1), Some(1)).is_ok());
        assert!(validate_helper_peer(owner, Some(owner), None, Some(2)).is_ok());
        assert!(validate_helper_peer(owner, Some(&owner.to_ascii_lowercase()), None, None).is_ok());
    }

    #[test]
    fn helper_frames_and_request_dispatch_reject_bad_requests_explicitly() {
        let mut bytes = Vec::new();
        let envelope = Envelope::new(
            1,
            Request::AllowDirect {
                destination: "203.0.113.10:443".parse().expect("destination"),
            },
        );
        let body = encode(&envelope).expect("encode");
        write_helper_frame(&mut bytes, &body).expect("write frame");
        let mut cursor = std::io::Cursor::new(bytes.clone());
        assert_eq!(
            read_helper_frame(&mut cursor).expect("read frame"),
            Some(body.clone())
        );
        assert_eq!(read_helper_frame(&mut cursor).expect("eof"), None);

        let mut oversized = Vec::new();
        oversized.extend_from_slice(&(u32::MAX).to_be_bytes());
        let error =
            read_helper_frame(&mut std::io::Cursor::new(oversized)).expect_err("oversized frame");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(write_helper_frame(&mut Vec::new(), &vec![0_u8; MAX_MESSAGE_BYTES + 1]).is_err());

        let mut snapshot = 0_u64;
        let mut handler = |request: Request| match request {
            Request::Shutdown => Response::Ok,
            other => Response::Rejected {
                reason: ordonnanz_ipc::RejectReason::Invalid {
                    detail: format!("unexpected request: {other:?}"),
                },
            },
        };
        let first = dispatch_helper_frame(&mut snapshot, &body, &mut handler).expect("dispatch");
        assert_eq!(first.snapshot, 1);
        assert!(matches!(first.response, Response::Rejected { .. }));

        let reply = dispatch_helper_frame(&mut snapshot, b"not-an-envelope", &mut handler)
            .expect("malformed");
        assert!(matches!(
            reply.response,
            Response::Rejected {
                reason: ordonnanz_ipc::RejectReason::Invalid { .. }
            }
        ));
        let stale_body = encode(&Envelope::new(0, Request::Shutdown)).expect("stale encode");
        let stale = dispatch_helper_frame(&mut snapshot, &stale_body, &mut handler).expect("stale");
        assert!(matches!(
            stale.response,
            Response::Rejected {
                reason: ordonnanz_ipc::RejectReason::StaleSnapshot { .. }
            }
        ));

        let shutdown = encode(&Envelope::new(1, Request::Shutdown)).expect("shutdown encode");
        let reply = dispatch_helper_frame(&mut snapshot, &shutdown, &mut handler).expect("ok");
        assert_eq!(reply.response, Response::Ok);
        assert_eq!(reply.snapshot, 1);
    }

    #[test]
    fn helper_service_install_rejects_noninteractive_service_accounts() {
        for owner in [
            "S-1-5-18",           // LocalSystem
            "S-1-5-19",           // LocalService
            "S-1-5-20",           // NetworkService
            "S-1-5-80-1-2-3-4-5", // Virtual service account
            "S-1-5-82-1-2-3-4-5", // Application pool identity
        ] {
            let result = HelperServiceConfig::new(
                PathBuf::from(r"C:\Program Files\Ordonnanz\ordonnanz-helper.exe"),
                helper_pipe_path(None),
                owner,
            );
            assert_eq!(
                result.expect_err("service account owner").kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn helper_service_scripts_are_idempotent_and_owner_restricted() {
        let config = HelperServiceConfig::new(
            PathBuf::from(r"C:\Program Files\Ordonnanz\ordonnanz-helper.exe"),
            helper_pipe_path(None),
            "S-1-5-21-1000-2000-3000-1001",
        )
        .expect("config");
        assert_eq!(
            config.service_command_line(),
            r#""C:\Program Files\Ordonnanz\ordonnanz-helper.exe" service --pipe "\\.\pipe\ordonnanz-helper" --owner-sid "S-1-5-21-1000-2000-3000-1001""#
        );
        assert_eq!(
            helper_service_command_arguments(&config),
            vec![
                "service",
                "--pipe",
                r"\\.\pipe\ordonnanz-helper",
                "--owner-sid",
                "S-1-5-21-1000-2000-3000-1001"
            ]
        );
        let install = helper_service_install_script(&config).expect("install script");
        assert!(install.contains(HELPER_SERVICE_NAME));
        assert!(install.contains(HELPER_SERVICE_DISPLAY_NAME));
        assert!(install.contains("Get-CimInstance Win32_Service"));
        assert!(install.contains("New-Service -Name $name"));
        assert!(install.contains("if ($null -eq $service)"));
        assert!(install.contains("Invoke-CimMethod"));
        assert!(install.contains("PathName = $binPath"));
        assert!(install.contains("sc"));
        assert!(install.contains("restart/5000/restart/10000/restart/30000"));
        assert!(install.contains("Start-Service -Name $name"));
        assert!(install.contains("Get-FileHash -LiteralPath $binary -Algorithm SHA256"));
        assert!(install.contains("helper-service-image.sha256"));
        assert!(install.contains("Stop-Service -Name $name -Force"));
        assert!(install.contains("Set-Content -LiteralPath $marker"));
        let uninstall = helper_service_uninstall_script().expect("uninstall script");
        assert!(uninstall.contains("if ($null -ne $service)"));
        assert!(uninstall.contains("Stop-Service -Name $name -Force"));
        assert!(uninstall.contains("& $sc delete $name"));
        assert!(uninstall.contains("while ((Get-Service -Name $name"));
        let start = helper_service_start_script().expect("start script");
        assert!(start.contains("throw 'ordonnanz-helper service is not installed'"));
        assert!(start.contains("if ($service.Status -ne 'Running')"));
        let stop = helper_service_stop_script().expect("stop script");
        assert!(stop.contains("if ($null -ne $service -and $service.Status -ne 'Stopped')"));
        let status = helper_service_status_script().expect("status script");
        assert!(status.contains("'missing'"));
    }

    #[test]
    fn helper_service_config_rejects_unsafe_inputs() {
        assert!(
            HelperServiceConfig::new(
                PathBuf::from("a\"b\\helper.exe"),
                helper_pipe_path(None),
                "S-1-5-21-1-2-3-1001"
            )
            .is_err()
        );
        assert!(
            HelperServiceConfig::new(
                PathBuf::from(r"C:\helper.exe"),
                r"\\remote\pipe\helper",
                "S-1-5-21-1-2-3-1001"
            )
            .is_err()
        );
        assert!(
            HelperServiceConfig::new(
                PathBuf::from(r"C:\helper.exe"),
                helper_pipe_path(None),
                "not-a-sid"
            )
            .is_err()
        );
        assert!(
            HelperServiceConfig::new(
                PathBuf::new(),
                helper_pipe_path(None),
                "S-1-5-21-1-2-3-1001"
            )
            .is_err()
        );
    }

    #[test]
    fn helper_service_manager_runs_scripts_and_parses_status() {
        let runner = ScriptedRunner::new(vec![
            Ok("missing\n".to_string()),
            Ok(String::new()),
            Ok(String::new()),
            Ok(String::new()),
            Ok(String::new()),
            Ok("running\n".to_string()),
        ]);
        let calls = Arc::clone(&runner.calls);
        let manager = HelperServiceManager::new(runner);
        assert_eq!(
            manager.status().expect("status missing"),
            HelperServiceStatus::Missing
        );
        let config = HelperServiceConfig::new(
            PathBuf::from(r"C:\helper.exe"),
            helper_pipe_path(None),
            "S-1-5-21-1-2-3-1001",
        )
        .expect("config");
        manager.install(&config).expect("install");
        manager.start().expect("start");
        manager.stop().expect("stop");
        manager.uninstall().expect("uninstall");
        assert_eq!(
            manager.status().expect("status running"),
            HelperServiceStatus::Running
        );
        let recorded = calls.lock().expect("calls lock");
        assert_eq!(recorded.len(), 6);
        assert!(recorded.iter().all(|(program, _)| program == "powershell"));
        let scripts: Vec<&str> = recorded
            .iter()
            .map(|(_, args)| args.last().expect("script").as_str())
            .collect();
        assert!(scripts[0].contains("'missing'"));
        assert!(scripts[1].contains("New-Service -Name $name"));
        assert!(scripts[2].contains("Start-Service -Name 'ordonnanz-helper'"));
        assert!(scripts[3].contains("Stop-Service -Name 'ordonnanz-helper' -Force"));
        assert!(scripts[4].contains("& $sc delete $name"));
        assert!(scripts[5].contains("'running'"));
    }
}
