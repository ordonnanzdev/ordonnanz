//! Local control-plane transport selection: Unix domain sockets on Unix, owner-ACL named
//! pipes on Windows.
//!
//! Invariants: the HTTP/1.1 JSON protocol, authentication and route schema live above this
//! module; this module only moves bytes between the daemon and a local client. Unix peers
//! are checked with kernel peer credentials, Windows pipes carry an explicit owner-only DACL
//! and every accepted client's user SID is compared to the daemon user before the callback
//! runs. No remote listener is ever created.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::daemon::DaemonServerError;

#[cfg(windows)]
use std::cell::Cell;
#[cfg(unix)]
use std::io::Read as _;
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;

/// Resolve the canonical control endpoint from explicit environment values.
///
/// This function never reads process environment variables; application edges pass their
/// own values. On Unix it returns the runtime socket path (falling back to the state
/// directory and `/tmp`). On Windows it derives the per-user named pipe from `domain` and
/// `user`; an absent scope yields the `default` pipe name.
pub fn control_endpoint(
    runtime: Option<&Path>,
    state: Option<&Path>,
    home: Option<&Path>,
    domain: Option<&str>,
    user: Option<&str>,
) -> PathBuf {
    #[cfg(windows)]
    {
        let _ = (runtime, state, home);
        PathBuf::from(windows_pipe_path(
            windows_pipe_scope(domain, user).as_deref(),
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = (domain, user);
        unix_control_endpoint(runtime, state, home)
    }
}

/// Resolve the Unix control socket path from explicit XDG-style values.
pub fn unix_control_endpoint(
    runtime: Option<&Path>,
    state: Option<&Path>,
    home: Option<&Path>,
) -> PathBuf {
    if let Some(runtime) = runtime.filter(|path| !path.as_os_str().is_empty()) {
        return runtime.join("ordonnanz/control.sock");
    }
    let state = state
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| {
            home.filter(|path| !path.as_os_str().is_empty())
                .map(|home| home.join(".local/state"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    state.join("ordonnanz/run/control.sock")
}

/// Build the Windows named-pipe path for a user scope.
///
/// The scope is normalized to lowercase ASCII letters, digits, `.` and `-`; other characters
/// become a single `_`, the result is bounded to 48 characters and an empty scope becomes
/// `default`. The pipe DACL always restricts access to the daemon owner.
pub fn windows_pipe_path(scope: Option<&str>) -> String {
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
    let scope = if bounded.is_empty() {
        "default".to_string()
    } else {
        bounded
    };
    format!(r"\\.\pipe\ordonnanz-control-{scope}")
}

/// Combine explicit Windows domain and user values into a pipe scope.
pub fn windows_pipe_scope(domain: Option<&str>, user: Option<&str>) -> Option<String> {
    let domain = domain.map(str::trim).filter(|value| !value.is_empty());
    let user = user.map(str::trim).filter(|value| !value.is_empty())?;
    Some(match domain {
        Some(domain) => format!("{domain}\\{user}"),
        None => user.to_string(),
    })
}

/// One blocking local control-plane byte stream.
pub struct ControlStream {
    #[cfg(unix)]
    inner: std::os::unix::net::UnixStream,
    #[cfg(windows)]
    inner: std::fs::File,
    #[cfg(windows)]
    read_timeout: Cell<Option<Duration>>,
}

impl ControlStream {
    /// Connect to the local daemon endpoint.
    ///
    /// # Errors
    ///
    /// Returns the platform I/O error when the endpoint is absent or refuses the connection.
    pub fn connect(endpoint: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            Ok(Self {
                inner: std::os::unix::net::UnixStream::connect(endpoint)?,
            })
        }
        #[cfg(windows)]
        {
            let inner = windows::connect(endpoint)?;
            Ok(Self {
                inner,
                read_timeout: Cell::new(None),
            })
        }
    }

    /// Set the read timeout used by clients polling a streaming endpoint.
    ///
    /// # Errors
    ///
    /// Returns the platform I/O error when the timeout cannot be applied.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_read_timeout(timeout)
        }
        #[cfg(windows)]
        {
            self.read_timeout.set(timeout);
            Ok(())
        }
    }

    /// Set the write timeout for this stream.
    ///
    /// # Errors
    ///
    /// Returns the platform I/O error when the timeout cannot be applied. Windows named
    /// pipes created in byte-wait mode use the default blocking write behavior.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.set_write_timeout(timeout)
        }
        #[cfg(windows)]
        {
            let _ = timeout;
            Ok(())
        }
    }

    /// Whether the peer closed the connection (used by streaming loops).
    pub fn peer_closed(&mut self) -> bool {
        #[cfg(unix)]
        {
            let mut byte = [0_u8; 1];
            match self.inner.read(&mut byte) {
                Ok(0) => true,
                Ok(_) => false,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    false
                }
                Err(_) => true,
            }
        }
        #[cfg(windows)]
        {
            windows::peer_closed(&mut self.inner)
        }
    }

    /// Kernel-reported peer user id on Unix; Windows streams are pre-authorized by the
    /// server-side SID check and report the daemon user id `0` to the common authorization
    /// path.
    pub fn peer_uid(&self) -> Option<u32> {
        #[cfg(unix)]
        {
            unix_peer_uid(&self.inner)
        }
        #[cfg(windows)]
        {
            let _ = &self.inner;
            Some(0)
        }
    }
}

impl io::Read for ControlStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            self.inner.read(buffer)
        }
        #[cfg(windows)]
        {
            windows::read(&mut self.inner, buffer, self.read_timeout.get())
        }
    }
}

impl io::Write for ControlStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        #[cfg(unix)]
        {
            self.inner.write(buffer)
        }
        #[cfg(windows)]
        {
            self.inner.write(buffer)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(unix)]
        {
            self.inner.flush()
        }
        #[cfg(windows)]
        {
            self.inner.flush()
        }
    }
}

#[cfg(unix)]
fn bind_unix_listener(
    endpoint: &Path,
) -> Result<(std::fs::File, std::os::unix::net::UnixListener), DaemonServerError> {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};

    if let Some(parent) = endpoint.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(DaemonServerError::Io)?;
    }
    // Serialize endpoint replacement across processes so two daemons cannot each bind
    // after removing the other's live socket. The lock is released when `serve` returns
    // or the process exits, including a crash.
    let mut lock_name = endpoint.as_os_str().to_os_string();
    lock_name.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(PathBuf::from(lock_name))
        .map_err(DaemonServerError::Io)?;
    // SAFETY: `lock` owns a valid open descriptor and `flock` takes no pointers.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            DaemonServerError::AlreadyRunning(endpoint.to_path_buf())
        } else {
            DaemonServerError::Io(error)
        });
    }
    if endpoint.exists() {
        if UnixStream::connect(endpoint).is_ok() {
            return Err(DaemonServerError::AlreadyRunning(endpoint.to_path_buf()));
        }
        let _ = std::fs::remove_file(endpoint);
    }
    let listener = UnixListener::bind(endpoint).map_err(DaemonServerError::Io)?;
    std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))
        .map_err(DaemonServerError::Io)?;
    Ok((lock, listener))
}

/// Bind the local endpoint, accept clients forever and pass each authorized stream to
/// `on_client`.
///
/// # Errors
///
/// Returns [`DaemonServerError::AlreadyRunning`] when another daemon owns the endpoint and
/// [`DaemonServerError::Io`] for bind/accept failures.
#[cfg(unix)]
pub fn serve<F>(endpoint: &Path, on_client: F) -> Result<(), DaemonServerError>
where
    F: Fn(ControlStream) + Send + Sync + 'static,
{
    let (_lock, listener) = bind_unix_listener(endpoint)?;
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!(
                    "ordonnanzd: control socket accept failed: {}",
                    ordonnanz_observe::redaction::redact(&error.to_string())
                );
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EMFILE) | Some(libc::ENFILE)
                ) {
                    // Avoid a busy spin while descriptors are exhausted.
                    std::thread::sleep(Duration::from_millis(25));
                }
                continue;
            }
        };
        on_client(ControlStream { inner: stream });
    }
    Ok(())
}

/// Bind the Windows named pipe, restrict its DACL to the current user and verify every
/// accepted client's user SID before invoking `on_client`.
///
/// # Errors
///
/// Returns [`DaemonServerError::AlreadyRunning`] when another daemon owns the pipe and
/// [`DaemonServerError::Io`] for security-descriptor or pipe failures.
#[cfg(windows)]
pub fn serve<F>(endpoint: &Path, on_client: F) -> Result<(), DaemonServerError>
where
    F: Fn(ControlStream) + Send + Sync + 'static,
{
    windows::serve(endpoint, on_client)
}

#[cfg(unix)]
fn unix_peer_uid(stream: &std::os::unix::net::UnixStream) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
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
        Some(credentials.uid)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        let mut uid = 0_u32;
        let mut gid = 0_u32;
        // SAFETY: both pointers are valid writable u32 values for the call.
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if result != 0 { None } else { Some(uid) }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        let _ = stream;
        None
    }
}

#[cfg(windows)]
mod windows {
    use std::fs::File;
    use std::io::{self, Read as _};
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, RawHandle};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA,
        ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ,
        GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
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
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::core::PWSTR;

    use super::{ControlStream, DaemonServerError};

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
    const CONNECT_ATTEMPTS: u32 = 20;
    const WAIT_PIPE_MS: u32 = 250;

    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt as _;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) fn connect(endpoint: &Path) -> io::Result<File> {
        let name = wide(endpoint);
        for attempt in 0..CONNECT_ATTEMPTS {
            // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the call;
            // optional pointers are null and the access/disposition flags are standard.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                // SAFETY: `handle` is a valid owned pipe handle returned by CreateFileW.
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
        Err(io::Error::other("named pipe connect retry exhausted"))
    }

    fn peek_available(file: &File) -> io::Result<u32> {
        let mut available = 0_u32;
        // SAFETY: the pipe handle is live; null buffers ask only for the byte count.
        let ok = unsafe {
            PeekNamedPipe(
                file.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(available)
        }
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

    fn read_pipe_bytes(file: &mut File, buffer: &mut [u8]) -> io::Result<usize> {
        match file.read(buffer) {
            Err(error) if is_closed_error(&error) => Ok(0),
            other => other,
        }
    }

    pub(super) fn read(
        file: &mut File,
        buffer: &mut [u8],
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        let Some(timeout) = timeout else {
            return read_pipe_bytes(file, buffer);
        };
        let start = Instant::now();
        loop {
            match peek_available(file) {
                Ok(0) => {
                    if start.elapsed() >= timeout {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "named pipe read timed out",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(_) => return read_pipe_bytes(file, buffer),
                Err(error) if is_closed_error(&error) => return Ok(0),
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn peer_closed(file: &mut File) -> bool {
        match peek_available(file) {
            Ok(0) => false,
            Ok(_) => {
                let mut byte = [0_u8; 1];
                match read_pipe_bytes(file, &mut byte) {
                    Ok(0) | Err(_) => true,
                    Ok(_) => false,
                }
            }
            Err(error) => is_closed_error(&error),
        }
    }

    fn token_user_sid(process: HANDLE) -> Option<String> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: `process` is a live handle and `token` is a valid out pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let result = read_token_user_sid(token);
        // SAFETY: the token handle was returned by OpenProcessToken and is no longer used.
        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn read_token_user_sid(token: HANDLE) -> Option<String> {
        let mut length = 0_u32;
        // SAFETY: a null buffer asks for the required size and does not read memory.
        let first =
            unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut length) };
        if first != 0 || length == 0 {
            return None;
        }
        // `TOKEN_USER` contains pointer-sized fields; allocate pointer-aligned storage large
        // enough for the byte length Windows requested.
        let words = (length as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buffer = vec![0_usize; words];
        // SAFETY: `buffer` is pointer-aligned and writable for at least `length` bytes;
        // Windows fills TOKEN_USER at its start and owns the SID pointer inside it.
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
        // SAFETY: GetTokenInformation(TokenUser) wrote an aligned TOKEN_USER whose
        // `User.Sid` points inside `buffer`, which is still alive for this borrow.
        let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let mut wide_sid: PWSTR = std::ptr::null_mut();
        // SAFETY: `sid` is a valid SID pointer and `wide_sid` is a valid out pointer.
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_sid) };
        if ok == 0 || wide_sid.is_null() {
            return None;
        }
        let mut units = 0_usize;
        // SAFETY: ConvertSidToStringSidW returns a LocalAlloc NUL-terminated wide string;
        // scanning stops at its NUL terminator.
        unsafe {
            while *wide_sid.add(units) != 0 {
                units += 1;
            }
        }
        // SAFETY: `units` counts the initialized UTF-16 code units before the terminator.
        let text = unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, units)) };
        // SAFETY: the SID string was allocated by ConvertSidToStringSidW and is freed once.
        unsafe {
            LocalFree(wide_sid as HLOCAL);
        }
        Some(text)
    }

    fn current_user_sid() -> Option<String> {
        // SAFETY: GetCurrentProcess returns a pseudo-handle valid for token queries.
        let process = unsafe { GetCurrentProcess() };
        token_user_sid(process)
    }

    fn client_matches_owner(handle: HANDLE, owner_sid: &str) -> bool {
        let mut process_id = 0_u32;
        // SAFETY: `handle` is a connected server pipe handle and `process_id` is writable.
        if unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) } == 0 {
            return false;
        }
        // SAFETY: OpenProcess only queries access rights for a live PID and returns null on
        // failure; null is handled before the handle is closed.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
        if process.is_null() {
            return false;
        }
        let client_sid = token_user_sid(process);
        // SAFETY: the process handle was returned by OpenProcess and is no longer used.
        unsafe {
            CloseHandle(process);
        }
        client_sid.is_some_and(|sid| sid.eq_ignore_ascii_case(owner_sid))
    }

    struct SecurityDescriptor(*mut core::ffi::c_void);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the descriptor was allocated by
                // ConvertStringSecurityDescriptorToSecurityDescriptorW and is freed once.
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    fn owner_security_attributes(
        owner_sid: &str,
    ) -> io::Result<(SecurityDescriptor, SECURITY_ATTRIBUTES)> {
        let sddl = format!("D:P(A;;GA;;;{owner_sid})");
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: both strings are NUL-terminated and `descriptor` is a valid out pointer.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SECURITY_DESCRIPTOR_REVISION,
                &mut descriptor,
                std::ptr::null_mut(),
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

    fn pipe_exists(endpoint: &Path) -> io::Result<bool> {
        let name = wide(endpoint);
        // SAFETY: `name` is a NUL-terminated pipe name; invalid handles are checked below.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = io::Error::last_os_error();
            let code = error.raw_os_error().map(|value| value as u32);
            if code == Some(ERROR_FILE_NOT_FOUND) {
                return Ok(false);
            }
            if code == Some(ERROR_PIPE_BUSY) || code == Some(ERROR_ACCESS_DENIED) {
                return Ok(true);
            }
            return Err(error);
        }
        // SAFETY: `handle` is a valid pipe handle returned by CreateFileW.
        unsafe {
            CloseHandle(handle);
        }
        Ok(true)
    }

    fn close_owned_handle(handle: HANDLE) {
        // SAFETY: callers pass an owned pipe handle that has not been wrapped in a File.
        unsafe {
            CloseHandle(handle);
        }
    }

    fn create_instance(name: &[u16], attributes: &SECURITY_ATTRIBUTES) -> io::Result<HANDLE> {
        // SAFETY: `name` is a NUL-terminated UTF-16 pipe name and `attributes` points to a
        // live security descriptor for the duration of the call.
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

    fn wait_for_client(handle: HANDLE) -> io::Result<bool> {
        // SAFETY: `handle` is a live named-pipe instance; the overlapped pointer is null and
        // the instance is synchronous.
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        if connected != 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        let code = error.raw_os_error().map(|value| value as u32);
        match code {
            Some(code) if code == ERROR_PIPE_CONNECTED => Ok(true),
            Some(code) if code == ERROR_NO_DATA || code == ERROR_PIPE_NOT_CONNECTED => Ok(false),
            _ => Err(error),
        }
    }

    pub(super) fn serve<F>(endpoint: &Path, on_client: F) -> Result<(), DaemonServerError>
    where
        F: Fn(ControlStream) + Send + Sync + 'static,
    {
        if pipe_exists(endpoint)? {
            return Err(DaemonServerError::AlreadyRunning(endpoint.to_path_buf()));
        }
        let owner_sid = current_user_sid().ok_or_else(|| {
            DaemonServerError::Io(io::Error::other(
                "cannot determine the current Windows user SID for the control pipe",
            ))
        })?;
        let (security_descriptor, attributes) = owner_security_attributes(&owner_sid)?;
        let _keep_alive = security_descriptor;
        let name = wide(endpoint);
        let mut pending = create_instance(&name, &attributes)?;
        loop {
            match wait_for_client(pending) {
                Ok(true) => {}
                Ok(false) => {
                    close_owned_handle(pending);
                    pending = create_instance(&name, &attributes)?;
                    continue;
                }
                Err(error) => {
                    close_owned_handle(pending);
                    return Err(DaemonServerError::Io(error));
                }
            }
            if !client_matches_owner(pending, &owner_sid) {
                close_owned_handle(pending);
                pending = create_instance(&name, &attributes)?;
                continue;
            }
            let next = match create_instance(&name, &attributes) {
                Ok(handle) => handle,
                Err(error) => {
                    close_owned_handle(pending);
                    return Err(DaemonServerError::Io(error));
                }
            };
            // SAFETY: `pending` is a connected, owned server pipe instance; the File owns it
            // from here and the client handler thread closes it on drop.
            let file = unsafe { File::from_raw_handle(pending as RawHandle) };
            on_client(ControlStream {
                inner: file,
                read_timeout: std::cell::Cell::new(None),
            });
            pending = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn unix_endpoint_lock_refuses_a_duplicate_and_recovers_stale_sockets() {
        let directory = std::env::temp_dir().join(format!("oc-{}-lock", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let endpoint = directory.join("control.sock");
        let (first_lock, first_listener) = bind_unix_listener(&endpoint).expect("first listener");
        let duplicate = bind_unix_listener(&endpoint).expect_err("duplicate refused");
        assert!(matches!(duplicate, DaemonServerError::AlreadyRunning(_)));
        drop(first_listener);
        // The stale socket path remains, but releasing the lock allows a new listener.
        assert!(endpoint.exists());
        drop(first_lock);
        let (second_lock, second_listener) =
            bind_unix_listener(&endpoint).expect("stale socket recovered");
        assert!(endpoint.exists());
        drop(second_listener);
        drop(second_lock);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn unix_endpoint_prefers_runtime_and_falls_back_to_state() {
        let runtime = PathBuf::from("/run/user/1000");
        assert_eq!(
            unix_control_endpoint(Some(&runtime), None, None),
            PathBuf::from("/run/user/1000/ordonnanz/control.sock")
        );
        let state = PathBuf::from("/state");
        assert_eq!(
            unix_control_endpoint(None, Some(&state), Some(Path::new("/home/tester"))),
            PathBuf::from("/state/ordonnanz/run/control.sock")
        );
        assert_eq!(
            unix_control_endpoint(None, None, Some(Path::new("/home/tester"))),
            PathBuf::from("/home/tester/.local/state/ordonnanz/run/control.sock")
        );
        assert_eq!(
            unix_control_endpoint(None, None, None),
            PathBuf::from("/tmp/ordonnanz/run/control.sock")
        );
    }

    #[test]
    fn windows_pipe_path_normalizes_and_bounds_the_scope() {
        assert_eq!(
            windows_pipe_path(None),
            r"\\.\pipe\ordonnanz-control-default"
        );
        assert_eq!(
            windows_pipe_path(Some("  ")),
            r"\\.\pipe\ordonnanz-control-default"
        );
        assert_eq!(
            windows_pipe_path(Some("EXAMPLE\\Alice Smith")),
            r"\\.\pipe\ordonnanz-control-example_alice_smith"
        );
        let long_scope = "A".repeat(80);
        let pipe = windows_pipe_path(Some(&long_scope));
        assert!(pipe.starts_with(r"\\.\pipe\ordonnanz-control-"));
        assert_eq!(
            pipe.trim_start_matches(r"\\.\pipe\ordonnanz-control-")
                .len(),
            48
        );
    }

    #[test]
    fn windows_pipe_scope_joins_domain_and_user() {
        assert_eq!(windows_pipe_scope(None, None), None);
        assert_eq!(windows_pipe_scope(Some(""), Some("  ")), None);
        assert_eq!(
            windows_pipe_scope(None, Some("alice")),
            Some("alice".to_string())
        );
        assert_eq!(
            windows_pipe_scope(Some("EXAMPLE"), Some("alice")),
            Some("EXAMPLE\\alice".to_string())
        );
    }
}
