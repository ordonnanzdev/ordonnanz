//! Windows platform backend: Wintun packet session, PowerShell/NetTCPIP route and DNS
//! capture commands, Windows Firewall kill switch, and `sc.exe` service integration.
//!
//! The command-backed backend uses absolute Windows binaries (`powershell.exe`,
//! `sc.exe`) and injectable [`CommandRunner`]s for hermetic tests. Wintun is loaded from
//! an explicit signed-DLL path (`WintunCreateAdapter` + `WintunStartSession` with the
//! 4 MiB ring); a full ring drops sends rather than blocking, matching the Wintun
//! contract. The host firewall is fail-closed: `install_drop_rule` sets the default
//! outbound action to Block and teardown keeps that state with only loopback permitted.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use ordonnanz_client_core::platform::{
    Family, Ipv6Policy, Platform, PlatformError, PlatformState, TunnelPlan,
};
use ordonnanz_client_core::tun::{BoxFuture, TunDevice};

use crate::windows_recovery::WindowsRecoveryState;
#[cfg(target_os = "windows")]
use crate::windows_wfp::NativeWfpBackend;
use crate::windows_wfp::{MAX_WINDOWS_WFP_PERMITS, UnavailableWfpBackend, WfpBackend};

/// Absolute PowerShell path (never PATH-resolved).
pub const POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
/// Absolute Service Control Manager path.
pub const SC_EXE: &str = r"C:\Windows\System32\sc.exe";
/// Wintun session ring capacity used by the reference example (4 MiB).
pub const WINTUN_SESSION_CAPACITY: u32 = 0x40_0000;
/// Maximum Wintun packet size (16-bit IP packet length).
pub const WINTUN_MAX_PACKET_SIZE: usize = 65_535;
/// Absolute paths of privileged system programs used by this backend.
pub fn windows_program(program: &str) -> &str {
    match program {
        "powershell" => POWERSHELL,
        "sc" => SC_EXE,
        other => other,
    }
}

/// Wintun adapter/session configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WintunConfig {
    /// Adapter display name (also the PowerShell interface alias).
    pub adapter_name: String,
    /// Wintun tunnel type string.
    pub tunnel_type: String,
    /// Stable adapter GUID bytes (mixed-endian Windows GUID layout flattened).
    pub requested_guid: [u8; 16],
    /// Ring-buffer session capacity in bytes.
    pub session_capacity: u32,
    /// Interface MTU.
    pub mtu: usize,
}

impl Default for WintunConfig {
    fn default() -> Self {
        Self {
            adapter_name: "ordonnanz".to_string(),
            tunnel_type: "Ordonnanz".to_string(),
            requested_guid: [
                0x6f, 0x72, 0x64, 0x6f, 0x6e, 0x6e, 0x61, 0x6e, 0x7a, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ],
            session_capacity: WINTUN_SESSION_CAPACITY,
            mtu: 1420,
        }
    }
}

impl WintunConfig {
    /// Validate names, ring capacity and MTU.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for empty/oversized/control-character names, a
    /// capacity outside the Wintun power-of-two range or an out-of-range MTU.
    pub fn validate(&self) -> io::Result<()> {
        for (label, value) in [
            ("adapter name", &self.adapter_name),
            ("tunnel type", &self.tunnel_type),
        ] {
            if value.is_empty()
                || value.len() > 128
                || value.chars().any(|character| character.is_control())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid Wintun {label}"),
                ));
            }
        }
        if !(0x2_0000..=0x400_0000).contains(&self.session_capacity)
            || !self.session_capacity.is_power_of_two()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun session capacity must be a power of two between 128 KiB and 64 MiB",
            ));
        }
        if !(576..=65_535).contains(&self.mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wintun MTU must be between 576 and 65535",
            ));
        }
        Ok(())
    }
}

/// Result of a Wintun send attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WintunSend {
    /// Packet was copied into the ring and submitted.
    Sent,
    /// Ring was full (`ERROR_BUFFER_OVERFLOW`); the packet is silently dropped.
    DroppedRingFull,
}

/// Synchronous Wintun packet backend (dynamic DLL on Windows, scripted in tests).
pub trait WintunBackend: Send {
    /// Block for or poll one packet; `Ok(None)` means the session closed.
    fn receive_packet(&mut self) -> io::Result<Option<Vec<u8>>>;
    /// Send one packet, returning whether it was accepted into the ring.
    fn send_packet(&mut self, packet: &[u8]) -> io::Result<WintunSend>;
    /// End/close the session.
    fn close(&mut self);
}

/// A Wintun-backed [`TunDevice`] with lossy sends matching the 4 MiB ring contract.
pub struct WintunDevice<B: WintunBackend> {
    backend: B,
    name: String,
    mtu: usize,
}

impl<B: WintunBackend> WintunDevice<B> {
    /// Build a device from a validated config and backend.
    ///
    /// # Errors
    ///
    /// Returns the config validation error.
    pub fn new(config: &WintunConfig, backend: B) -> io::Result<Self> {
        config.validate()?;
        Ok(Self {
            backend,
            name: config.adapter_name.clone(),
            mtu: config.mtu,
        })
    }
}

impl<B: WintunBackend> Drop for WintunDevice<B> {
    fn drop(&mut self) {
        self.backend.close();
    }
}

impl<B: WintunBackend> TunDevice for WintunDevice<B> {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn read_packet<'a>(&'a mut self, buffer: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let Some(packet) = self.backend.receive_packet()? else {
                return Ok(0);
            };
            if packet.len() > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Wintun packet of {} bytes does not fit a {}-byte buffer",
                        packet.len(),
                        buffer.len()
                    ),
                ));
            }
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        })
    }

    fn write_packet<'a>(&'a mut self, packet: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if packet.len() > self.mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "packet of {} bytes exceeds the Wintun MTU of {}",
                        packet.len(),
                        self.mtu
                    ),
                ));
            }
            // Ring-full is a lossy send by design: never backpressure the engine.
            let _ = self.backend.send_packet(packet)?;
            Ok(())
        })
    }
}

#[cfg(target_os = "windows")]
mod wintun_windows {
    use super::{WINTUN_MAX_PACKET_SIZE, WintunBackend, WintunConfig, WintunSend};
    use std::ffi::{OsStr, c_void};
    use std::io;
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::Path;
    use std::ptr;
    use std::slice;
    use std::sync::atomic::{AtomicBool, Ordering};

    type Handle = *mut c_void;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;
    const ERROR_HANDLE_EOF: u32 = 38;
    const ERROR_NO_MORE_ITEMS: u32 = 259;
    const INFINITE: u32 = 0xffff_ffff;
    const PACKET_WAIT_MS: u32 = 100;
    const WAIT_FAILED: u32 = 0xffff_ffff;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn FreeLibrary(module: Handle) -> i32;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
        fn GetLastError() -> u32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    }

    type CreateAdapterFn = unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle;
    type CloseAdapterFn = unsafe extern "system" fn(Handle);
    type StartSessionFn = unsafe extern "system" fn(Handle, u32) -> Handle;
    type EndSessionFn = unsafe extern "system" fn(Handle);
    type GetReadWaitEventFn = unsafe extern "system" fn(Handle) -> Handle;
    type ReceivePacketFn = unsafe extern "system" fn(Handle, *mut u32) -> *mut u8;
    type ReleaseReceivePacketFn = unsafe extern "system" fn(Handle, *const u8);
    type AllocateSendPacketFn = unsafe extern "system" fn(Handle, u32) -> *mut u8;
    type SendPacketFn = unsafe extern "system" fn(Handle, *const u8);

    struct WintunApi {
        module: Handle,
        create_adapter: CreateAdapterFn,
        close_adapter: CloseAdapterFn,
        start_session: StartSessionFn,
        end_session: EndSessionFn,
        get_read_wait_event: GetReadWaitEventFn,
        receive_packet: ReceivePacketFn,
        release_receive_packet: ReleaseReceivePacketFn,
        allocate_send_packet: AllocateSendPacketFn,
        send_packet: SendPacketFn,
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn symbol<T: Copy>(module: Handle, name: &[u8]) -> io::Result<T> {
        // SAFETY: `module` is a live module handle and `name` is NUL-terminated.
        let pointer = unsafe { GetProcAddress(module, name.as_ptr()) };
        if pointer.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the Wintun export signature is fixed by wintun.h and matches `T` at
        // every call site in this module.
        let function: T = unsafe { std::mem::transmute_copy(&pointer) };
        Ok(function)
    }

    impl WintunApi {
        fn load(path: &Path) -> io::Result<Self> {
            if !path.is_absolute() || !path.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "wintun.dll must be an existing absolute path beside the signed application",
                ));
            }
            let path_wide = wide(&path.to_string_lossy());
            // SAFETY: `path_wide` is NUL-terminated UTF-16 and points at an existing file.
            let module = unsafe { LoadLibraryW(path_wide.as_ptr()) };
            if module.is_null() {
                return Err(io::Error::last_os_error());
            }
            let loaded = (|| -> io::Result<Self> {
                Ok(Self {
                    module,
                    create_adapter: symbol(module, b"WintunCreateAdapter\0")?,
                    close_adapter: symbol(module, b"WintunCloseAdapter\0")?,
                    start_session: symbol(module, b"WintunStartSession\0")?,
                    end_session: symbol(module, b"WintunEndSession\0")?,
                    get_read_wait_event: symbol(module, b"WintunGetReadWaitEvent\0")?,
                    receive_packet: symbol(module, b"WintunReceivePacket\0")?,
                    release_receive_packet: symbol(module, b"WintunReleaseReceivePacket\0")?,
                    allocate_send_packet: symbol(module, b"WintunAllocateSendPacket\0")?,
                    send_packet: symbol(module, b"WintunSendPacket\0")?,
                })
            })();
            if loaded.is_err() {
                // SAFETY: `module` is the handle returned by LoadLibraryW and is freed once.
                unsafe {
                    FreeLibrary(module);
                }
            }
            loaded
        }
    }

    impl Drop for WintunApi {
        fn drop(&mut self) {
            if !self.module.is_null() {
                // SAFETY: the module handle is owned here and freed exactly once.
                unsafe {
                    FreeLibrary(self.module);
                }
                self.module = ptr::null_mut();
            }
        }
    }

    struct WintunInner {
        api: WintunApi,
        adapter: Handle,
        session: Handle,
        read_event: Handle,
        ended: AtomicBool,
        adapter_closed: AtomicBool,
    }

    // SAFETY: Wintun's documented contract allows independent receive and send calls on one
    // session from different threads; the function table is immutable after load and handle
    // closing is serialized with atomics.
    unsafe impl Send for WintunInner {}
    // SAFETY: shared access uses the immutable API table and thread-safe send/receive
    // operations. The atomic guards prevent closing either handle more than once.
    unsafe impl Sync for WintunInner {}

    impl WintunInner {
        fn end_session(&self) {
            if !self.ended.swap(true, Ordering::SeqCst) {
                // SAFETY: `self.session` is a live Wintun session and ended is set once.
                unsafe {
                    (self.api.end_session)(self.session);
                }
            }
        }

        fn close_adapter(&self) {
            if !self.adapter_closed.swap(true, Ordering::SeqCst) {
                // SAFETY: `self.adapter` is a live Wintun adapter and closed is set once.
                unsafe {
                    (self.api.close_adapter)(self.adapter);
                }
            }
        }

        fn close(&self) {
            self.end_session();
            self.close_adapter();
        }
    }

    impl Drop for WintunInner {
        fn drop(&mut self) {
            self.close();
        }
    }

    /// Dynamic `wintun.dll` session backend.
    ///
    /// Clones share the same adapter/session so the helper can receive on one thread while
    /// sending on another; teardown is idempotent and closes the adapter only after every
    /// clone is dropped.
    #[derive(Clone)]
    pub struct WindowsWintunBackend {
        inner: std::sync::Arc<WintunInner>,
    }

    impl WindowsWintunBackend {
        /// Open a Wintun adapter and start its 4 MiB ring session.
        ///
        /// # Errors
        ///
        /// Returns validation, DLL-load, adapter or session errors.
        pub fn start(config: &WintunConfig, dll_path: &Path) -> io::Result<Self> {
            config.validate()?;
            let api = WintunApi::load(dll_path)?;
            let name = wide(&config.adapter_name);
            let tunnel = wide(&config.tunnel_type);
            let guid = Guid {
                data1: u32::from_le_bytes([
                    config.requested_guid[0],
                    config.requested_guid[1],
                    config.requested_guid[2],
                    config.requested_guid[3],
                ]),
                data2: u16::from_le_bytes([config.requested_guid[4], config.requested_guid[5]]),
                data3: u16::from_le_bytes([config.requested_guid[6], config.requested_guid[7]]),
                data4: [
                    config.requested_guid[8],
                    config.requested_guid[9],
                    config.requested_guid[10],
                    config.requested_guid[11],
                    config.requested_guid[12],
                    config.requested_guid[13],
                    config.requested_guid[14],
                    config.requested_guid[15],
                ],
            };
            // SAFETY: the Wintun export is called with valid NUL-terminated strings, a valid
            // GUID pointer and the loaded library handle; null means adapter creation failed.
            let adapter = unsafe { (api.create_adapter)(name.as_ptr(), tunnel.as_ptr(), &guid) };
            if adapter.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `adapter` is a live Wintun adapter and capacity was validated.
            let session = unsafe { (api.start_session)(adapter, config.session_capacity) };
            if session.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: `adapter` is live and not closed elsewhere.
                unsafe {
                    (api.close_adapter)(adapter);
                }
                return Err(error);
            }
            // SAFETY: `session` is a live Wintun session.
            let read_event = unsafe { (api.get_read_wait_event)(session) };
            if read_event.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: both handles are live and owned by this failed constructor.
                unsafe {
                    (api.end_session)(session);
                    (api.close_adapter)(adapter);
                }
                return Err(error);
            }
            Ok(Self {
                inner: std::sync::Arc::new(WintunInner {
                    api,
                    adapter,
                    session,
                    read_event,
                    ended: AtomicBool::new(false),
                    adapter_closed: AtomicBool::new(false),
                }),
            })
        }

        /// End the shared Wintun ring session once so blocked receives wake up.
        pub fn end_session(&self) {
            self.inner.end_session();
        }

        /// Receive one packet without blocking forever when the session is ended or stopped.
        ///
        /// # Errors
        ///
        /// Returns packet-size, OS or session errors from the Wintun API.
        pub fn receive_packet_interruptible(
            &self,
            stop: &AtomicBool,
        ) -> io::Result<Option<Vec<u8>>> {
            loop {
                if stop.load(Ordering::SeqCst) || self.inner.ended.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                let mut size = 0_u32;
                // SAFETY: the session handle is live and `size` is a valid out pointer.
                let pointer =
                    unsafe { (self.inner.api.receive_packet)(self.inner.session, &mut size) };
                if pointer.is_null() {
                    // SAFETY: GetLastError has no preconditions and is read immediately.
                    let code = unsafe { GetLastError() };
                    match code {
                        ERROR_NO_MORE_ITEMS => {
                            if stop.load(Ordering::SeqCst)
                                || self.inner.ended.load(Ordering::SeqCst)
                            {
                                return Ok(None);
                            }
                            // SAFETY: read_event belongs to this live session.
                            let waited = unsafe {
                                WaitForSingleObject(self.inner.read_event, PACKET_WAIT_MS)
                            };
                            if waited == WAIT_FAILED {
                                if stop.load(Ordering::SeqCst)
                                    || self.inner.ended.load(Ordering::SeqCst)
                                {
                                    return Ok(None);
                                }
                                return Err(io::Error::last_os_error());
                            }
                            continue;
                        }
                        ERROR_HANDLE_EOF => return Ok(None),
                        other => {
                            if stop.load(Ordering::SeqCst)
                                || self.inner.ended.load(Ordering::SeqCst)
                            {
                                return Ok(None);
                            }
                            return Err(io::Error::from_raw_os_error(other as i32));
                        }
                    }
                }
                if size as usize > WINTUN_MAX_PACKET_SIZE {
                    // SAFETY: pointer is the packet owned by this session until released.
                    unsafe {
                        (self.inner.api.release_receive_packet)(self.inner.session, pointer);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Wintun packet exceeds the maximum IP packet size",
                    ));
                }
                // SAFETY: Wintun returned a valid buffer of `size` bytes owned until release.
                let packet = unsafe { slice::from_raw_parts(pointer, size as usize) }.to_vec();
                // SAFETY: pointer is still the unreleased packet from this receive call.
                unsafe {
                    (self.inner.api.release_receive_packet)(self.inner.session, pointer);
                }
                return Ok(Some(packet));
            }
        }

        /// Send one packet to the Wintun ring, dropping it when the ring is full.
        ///
        /// # Errors
        ///
        /// Returns an invalid-input error for oversized packets or an OS send error.
        pub fn send_packet(&self, packet: &[u8]) -> io::Result<WintunSend> {
            if packet.len() > WINTUN_MAX_PACKET_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Wintun packet exceeds the maximum IP packet size",
                ));
            }
            let size = u32::try_from(packet.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "Wintun packet is too large")
            })?;
            // SAFETY: the session handle is live and `size` was checked against the limit.
            let pointer =
                unsafe { (self.inner.api.allocate_send_packet)(self.inner.session, size) };
            if pointer.is_null() {
                // SAFETY: GetLastError has no preconditions and is read immediately.
                let code = unsafe { GetLastError() };
                if code == ERROR_BUFFER_OVERFLOW {
                    return Ok(WintunSend::DroppedRingFull);
                }
                return Err(io::Error::from_raw_os_error(code as i32));
            }
            // SAFETY: Wintun allocated `size` writable bytes and transfers ownership on send.
            unsafe {
                ptr::copy_nonoverlapping(packet.as_ptr(), pointer, packet.len());
                (self.inner.api.send_packet)(self.inner.session, pointer);
            }
            Ok(WintunSend::Sent)
        }

        fn receive_blocking(&self) -> io::Result<Option<Vec<u8>>> {
            loop {
                let mut size = 0_u32;
                // SAFETY: the session handle is live and `size` is a valid out pointer.
                let pointer =
                    unsafe { (self.inner.api.receive_packet)(self.inner.session, &mut size) };
                if pointer.is_null() {
                    // SAFETY: GetLastError has no preconditions and is read immediately.
                    let code = unsafe { GetLastError() };
                    match code {
                        ERROR_NO_MORE_ITEMS => {
                            // SAFETY: read_event belongs to this live session.
                            let waited =
                                unsafe { WaitForSingleObject(self.inner.read_event, INFINITE) };
                            if waited == WAIT_FAILED {
                                return Err(io::Error::last_os_error());
                            }
                            continue;
                        }
                        ERROR_HANDLE_EOF => return Ok(None),
                        other => return Err(io::Error::from_raw_os_error(other as i32)),
                    }
                }
                if size as usize > WINTUN_MAX_PACKET_SIZE {
                    // SAFETY: pointer is owned by this session until released.
                    unsafe {
                        (self.inner.api.release_receive_packet)(self.inner.session, pointer);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Wintun packet exceeds the maximum IP packet size",
                    ));
                }
                // SAFETY: Wintun returned a valid buffer of `size` bytes owned until release.
                let packet = unsafe { slice::from_raw_parts(pointer, size as usize) }.to_vec();
                // SAFETY: pointer is still the unreleased packet from this receive call.
                unsafe {
                    (self.inner.api.release_receive_packet)(self.inner.session, pointer);
                }
                return Ok(Some(packet));
            }
        }
    }

    impl Drop for WindowsWintunBackend {
        fn drop(&mut self) {
            self.inner.close();
        }
    }

    impl WintunBackend for WindowsWintunBackend {
        fn receive_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
            self.receive_blocking()
        }

        fn send_packet(&mut self, packet: &[u8]) -> io::Result<WintunSend> {
            WindowsWintunBackend::send_packet(self, packet)
        }

        fn close(&mut self) {
            self.inner.close();
        }
    }
}

#[cfg(target_os = "windows")]
pub use wintun_windows::WindowsWintunBackend;

/// Open the Wintun device from an explicit signed DLL path on Windows.
///
/// # Errors
///
/// Returns config validation, DLL loading, adapter creation or session errors.
#[cfg(target_os = "windows")]
pub fn open_wintun_device(
    config: &WintunConfig,
    dll_path: &Path,
) -> io::Result<WintunDevice<WindowsWintunBackend>> {
    let backend = WindowsWintunBackend::start(config, dll_path)?;
    WintunDevice::new(config, backend)
}

/// One PowerShell command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsCommandCall {
    /// Program key (`powershell` or `sc`).
    pub program: String,
    /// Arguments.
    pub args: Vec<String>,
}

/// Executes platform commands, injectable for tests.
pub trait CommandRunner: Send + Sync {
    /// Run a command and return stdout on success.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String>;
}

/// Hide any console window created by a Windows child process (`CREATE_NO_WINDOW`).
///
/// Windows GUI hosts and background daemons use this for console-subsystem helpers such as
/// PowerShell, `sc.exe` and the sibling daemon so launching the app never flashes or opens
/// a command window. It is a no-op on other targets.
pub fn hide_console_window(command: &mut Command) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = command;
    }
}

/// Run an executable through the native Windows UAC elevation prompt (`ShellExecuteExW`
/// with the `runas` verb), hidden and wait for its exit code. Returns `ERROR_CANCELLED`
/// (1223) when the user declines elevation. Non-Windows targets return unsupported.
///
/// # Errors
///
/// Returns the ShellExecute/process error, or an unsupported error on non-Windows targets.
pub fn run_elevated_hidden(executable: &Path, parameters: &str) -> io::Result<u32> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, WAIT_FAILED};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        use windows_sys::Win32::UI::Shell::{
            SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        if parameters.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "elevated command parameters contain a control character",
            ));
        }
        let wide = |value: &std::ffi::OsStr| -> Vec<u16> {
            value.encode_wide().chain(std::iter::once(0)).collect()
        };
        let verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let file = wide(executable.as_os_str());
        let params: Vec<u16> = parameters
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            hwnd: std::ptr::null_mut(),
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            lpDirectory: std::ptr::null(),
            nShow: SW_HIDE,
            hInstApp: std::ptr::null_mut(),
            lpIDList: std::ptr::null_mut(),
            lpClass: std::ptr::null(),
            hkeyClass: std::ptr::null_mut(),
            dwHotKey: 0,
            Anonymous: Default::default(),
            hProcess: std::ptr::null_mut(),
        };
        // SAFETY: all wide strings are NUL-terminated and live for the call; `info` is a
        // valid initialized SHELLEXECUTEINFOW with the matching structure size.
        let launched = unsafe { ShellExecuteExW(&mut info) };
        if launched == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Err(io::Error::from_raw_os_error(ERROR_CANCELLED as i32));
            }
            return Err(io::Error::other(format!(
                "cannot start elevated helper through Windows UAC: {error}"
            )));
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(
                "Windows elevation did not return a process handle",
            ));
        }
        let process = info.hProcess;
        // SAFETY: `process` is an owned process handle from ShellExecuteExW with
        // SEE_MASK_NOCLOSEPROCESS and is closed before returning on every path.
        let wait = unsafe { WaitForSingleObject(process, 120_000) };
        if wait == WAIT_FAILED {
            let error = io::Error::last_os_error();
            // SAFETY: `process` is a valid owned handle; it is closed exactly once here.
            unsafe {
                CloseHandle(process);
            }
            return Err(error);
        }
        if wait != 0 {
            // SAFETY: `process` is a valid owned handle; it is closed exactly once here.
            unsafe {
                CloseHandle(process);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "elevated Windows helper did not finish in time",
            ));
        }
        let mut exit_code = 0_u32;
        // SAFETY: `process` is a live process handle and `exit_code` is a valid out pointer.
        let exit_ok = unsafe { GetExitCodeProcess(process, &mut exit_code) };
        let exit_error = if exit_ok == 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // SAFETY: `process` is a valid owned handle; it is closed exactly once here.
        unsafe {
            CloseHandle(process);
        }
        if let Some(error) = exit_error {
            return Err(error);
        }
        Ok(exit_code)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (executable, parameters);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows UAC elevation is only available on Windows",
        ))
    }
}

/// The system command runner using absolute Windows executables.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

const POWERSHELL_COMMAND_TIMEOUT: Duration = Duration::from_secs(20);
const SYSTEM_COMMAND_TIMEOUT: Duration = Duration::from_secs(120);

fn command_timeout(program: &str) -> Duration {
    if program == "powershell" {
        POWERSHELL_COMMAND_TIMEOUT
    } else {
        SYSTEM_COMMAND_TIMEOUT
    }
}

fn spawn_output_reader<R: io::Read + Send + 'static>(
    mut pipe: R,
) -> io::Result<std::thread::JoinHandle<io::Result<Vec<u8>>>> {
    std::thread::Builder::new()
        .name("ordonnanz-command-output".to_string())
        .spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes)?;
            Ok(bytes)
        })
}

fn join_output(reader: std::thread::JoinHandle<io::Result<Vec<u8>>>) -> io::Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| io::Error::other("command output reader panicked"))?
}

fn terminate_timed_out_child(child: &mut Child) {
    #[cfg(target_os = "windows")]
    {
        let pid = child.id().to_string();
        let mut command = Command::new("taskkill.exe");
        hide_console_window(&mut command);
        let _ = command
            .args(["/PID", &pid, "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<Output> {
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("command stdout is unavailable"))?;
    let stdout = spawn_output_reader(stdout_pipe)?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("command stderr is unavailable"))?;
    let stderr = match spawn_output_reader(stderr_pipe) {
        Ok(reader) => reader,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout.join();
            return Err(error);
        }
    };
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                terminate_timed_out_child(child);
                break Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("command timed out after {} seconds", timeout.as_secs()),
                ));
            }
            Err(error) => {
                terminate_timed_out_child(child);
                break Err(error);
            }
        }
    };
    // Returning on timeout/error without joining the reader threads prevents an inherited
    // pipe from blocking the timeout; the terminated process tree releases them.
    let status = status?;
    let stdout = join_output(stdout)?;
    let stderr = join_output(stderr)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> io::Result<String> {
        let executable = windows_program(program);
        let mut command = Command::new(executable);
        hide_console_window(&mut command);
        command.args(args);
        if stdin.is_some() {
            command.stdin(Stdio::piped());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn()?;
        if let Some(input) = stdin {
            if let Some(mut pipe) = child.stdin.take() {
                use std::io::Write as _;
                pipe.write_all(input.as_bytes())?;
            }
        }
        let output = wait_child_with_timeout(&mut child, command_timeout(program))?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "{executable} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn ps_quote(value: &str) -> io::Result<String> {
    if value.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PowerShell value contains a control character",
        ));
    }
    Ok(format!("'{}'", value.replace('\'', "''")))
}

fn validated_alias(alias: &str) -> io::Result<String> {
    if alias.is_empty() || alias.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface alias is empty or too long",
        ));
    }
    ps_quote(alias)
}

fn powershell_args(script: &str) -> Vec<String> {
    vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-ExecutionPolicy".to_string(),
        "Bypass".to_string(),
        "-Command".to_string(),
        script.to_string(),
    ]
}

/// Build a PowerShell command call.
pub fn powershell_call(script: &str) -> WindowsCommandCall {
    WindowsCommandCall {
        program: "powershell".to_string(),
        args: powershell_args(script),
    }
}

fn split_prefixes(family: Family) -> [(&'static str, &'static str); 2] {
    match family {
        Family::V4 => [("0.0.0.0/1", "0.0.0.0"), ("128.0.0.0/1", "0.0.0.0")],
        Family::V6 => [("::/1", "::"), ("8000::/1", "::")],
    }
}

fn split_default_route_scripts(
    action: &str,
    family: Family,
    alias: &str,
) -> io::Result<Vec<String>> {
    let alias = validated_alias(alias)?;
    let mut scripts = Vec::with_capacity(2);
    for (index, (prefix, next_hop)) in split_prefixes(family).into_iter().enumerate() {
        let script = match action {
            "add" => {
                let metric = if index == 0 {
                    format!(
                        "$ErrorActionPreference='Stop'; Set-NetIPInterface -InterfaceAlias {alias} -InterfaceMetric 1 -ErrorAction Stop | Out-Null; "
                    )
                } else {
                    String::new()
                };
                format!(
                    "{metric}$ErrorActionPreference='Stop'; New-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias} -NextHop '{next_hop}' -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; exit 0"
                )
            }
            "delete" => format!(
                "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias} -NextHop '{next_hop}' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; exit 0"
            ),
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unsupported route action `{other}`"),
                ));
            }
        };
        scripts.push(script);
    }
    Ok(scripts)
}

/// Return the split-default route prefixes written into the Wintun adapter for a family.
#[must_use]
pub fn split_default_prefixes(family: Family) -> [&'static str; 2] {
    let prefixes = split_prefixes(family);
    [prefixes[0].0, prefixes[1].0]
}

fn validated_cidr(cidr: &str) -> io::Result<(IpAddr, u8, &'static str)> {
    let (address, prefix) = cidr.split_once('/').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface address must use CIDR form, for example 10.0.0.2/24",
        )
    })?;
    let address: IpAddr = address.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface address contains an invalid IP address",
        )
    })?;
    let prefix: u8 = prefix.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface address contains an invalid prefix length",
        )
    })?;
    let (max_prefix, family) = match address {
        IpAddr::V4(_) => (32, "IPv4"),
        IpAddr::V6(_) => (128, "IPv6"),
    };
    if prefix > max_prefix {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface address prefix length is out of range",
        ));
    }
    Ok((address, prefix, family))
}

/// PowerShell script assigning or removing one address on the bound Wintun interface.
///
/// # Errors
///
/// Returns an invalid-input error for a bad alias, address, prefix or action.
pub fn address_script(action: &str, alias: &str, cidr: &str) -> io::Result<String> {
    let alias = validated_alias(alias)?;
    let (address, prefix, family) = validated_cidr(cidr)?;
    let script = match action {
        "add" => format!(
            "$ErrorActionPreference='Stop'; $existing = Get-NetIPAddress -InterfaceAlias {alias} -IPAddress '{address}' -AddressFamily {family} -ErrorAction SilentlyContinue; if ($null -eq $existing) {{ New-NetIPAddress -InterfaceAlias {alias} -IPAddress '{address}' -PrefixLength {prefix} -AddressFamily {family} -PolicyStore ActiveStore | Out-Null }}; exit 0"
        ),
        "delete" => format!(
            "$ErrorActionPreference='Stop'; Get-NetIPAddress -InterfaceAlias {alias} -IPAddress '{address}' -AddressFamily {family} -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction Stop; exit 0"
        ),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported address action `{other}`"),
            ));
        }
    };
    Ok(script)
}

/// PowerShell script adding or deleting the IPv6 loopback blackhole route.
///
/// # Errors
///
/// Returns an invalid-input error for an unsupported action.
pub fn blackhole_route_script(action: &str) -> io::Result<String> {
    match action {
        "add" => Ok(
            "New-NetRoute -DestinationPrefix '::/0' -InterfaceIndex 1 -NextHop '::' -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; exit 0".to_string(),
        ),
        "delete" => Ok(
            "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex 1 -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; exit 0".to_string(),
        ),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported route action `{other}`"),
        )),
    }
}

/// PowerShell script installing/refreshing the fail-closed firewall drop state.
pub fn drop_rule_script() -> String {
    [
        "$ErrorActionPreference='Stop'",
        "Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block",
        "exit 0",
    ]
    .join("; ")
}

/// PowerShell script installing the fail-closed firewall guard while allowing host traffic
/// only into the bound Wintun adapter interface.
///
/// # Errors
///
/// Returns an invalid-input error for a bad interface alias.
pub fn drop_rule_script_for_interface(alias: &str) -> io::Result<String> {
    let alias = validated_alias(alias)?;
    Ok([
        "$ErrorActionPreference='Stop'",
        "Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        &format!(
            "New-NetFirewallRule -DisplayName 'ordonnanz-allow-tun' -Direction Outbound -Action Allow -InterfaceAlias {alias} -Profile Any -Enabled True | Out-Null"
        ),
        "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Block",
        "exit 0",
    ]
    .join("; "))
}

/// PowerShell script querying the current outbound default action of each firewall profile.
pub fn firewall_profiles_query_script() -> &'static str {
    "$ErrorActionPreference='SilentlyContinue'; Get-NetFirewallProfile | ForEach-Object { $_.Name + '|' + $_.DefaultOutboundAction }; exit 0"
}

#[cfg(test)]
fn parse_firewall_profiles(output: &str) -> Option<Vec<(String, String)>> {
    let mut profiles = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let (name, action) = line.split_once('|')?;
        let name = name.trim();
        let action = action.trim();
        if name.is_empty()
            || name.len() > 32
            || !name.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, ' ' | '_' | '-')
            })
            || !matches!(action, "NotConfigured" | "Allow" | "Block")
            || profiles.iter().any(|(existing, _)| existing == name)
        {
            return None;
        }
        profiles.push((name.to_string(), action.to_string()));
    }
    if profiles.is_empty() {
        None
    } else {
        Some(profiles)
    }
}

fn restore_firewall_profile_script(profiles: &[(String, String)]) -> String {
    let mut parts = vec![
        "$ErrorActionPreference='Stop'".to_string(),
        "Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue".to_string(),
    ];
    for (name, action) in profiles {
        parts.push(format!(
            "Set-NetFirewallProfile -Profile '{name}' -DefaultOutboundAction {action}"
        ));
    }
    parts.push("exit 0".to_string());
    parts.join("; ")
}

/// PowerShell script refreshing the server permit firewall rules.
pub fn permit_firewall_script(permits: &[SocketAddr]) -> String {
    let mut parts = vec![
        "$ErrorActionPreference='Stop'".to_string(),
        "Get-NetFirewallRule -DisplayName 'ordonnanz-allow-server-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue".to_string(),
    ];
    for (index, permit) in permits.iter().enumerate() {
        if permit.ip().is_loopback() {
            // Windows Firewall cannot create rules for loopback addresses; loopback traffic
            // is exempt from the outbound block already.
            continue;
        }
        let address = permit.ip().to_string();
        let port = permit.port().to_string();
        for (suffix, protocol) in [("tcp", "TCP"), ("udp", "UDP")] {
            parts.push(format!(
                "New-NetFirewallRule -DisplayName 'ordonnanz-allow-server-{index}-{suffix}' -Direction Outbound -Action Allow -RemoteAddress '{address}' -RemotePort '{port}' -Protocol {protocol} -Profile Any -Enabled True | Out-Null"
            ));
        }
    }
    parts.push("exit 0".to_string());
    parts.join("; ")
}

/// PowerShell script removing all ordonnanz firewall rules and restoring default egress.
///
/// This is an explicit operator reset, never called by normal teardown because teardown
/// keeps the drop rule installed.
pub fn restore_firewall_script() -> String {
    [
        "$ErrorActionPreference='Stop'",
        "Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow",
        "exit 0",
    ]
    .join("; ")
}

/// Parse the server permit from helper firewall rule text.
///
/// Rules use the shared helper format, for example
/// `ip daddr 203.0.113.9 tcp dport 443 accept`; the first rule with a destination address
/// and port yields the permit endpoint.
#[must_use]
pub fn parse_permit_server(rules: &[String]) -> Option<SocketAddr> {
    for rule in rules {
        let tokens: Vec<&str> = rule.split_whitespace().collect();
        let mut address: Option<IpAddr> = None;
        let mut port: Option<u16> = None;
        let mut index = 0;
        while index + 1 < tokens.len() {
            match tokens[index] {
                "daddr" => address = tokens[index + 1].parse().ok(),
                "dport" => port = tokens[index + 1].parse().ok(),
                _ => {}
            }
            index += 1;
        }
        if let (Some(address), Some(port)) = (address, port) {
            return Some(SocketAddr::new(address, port));
        }
    }
    None
}

/// PowerShell script querying the DNS servers configured on one Windows interface alias.
///
/// # Errors
///
/// Returns an invalid-input error for an empty or malformed interface alias.
pub fn system_dns_servers_script(alias: &str) -> io::Result<String> {
    let alias = validated_alias(alias)?;
    Ok(format!(
        "$ErrorActionPreference='SilentlyContinue'; Get-DnsClientServerAddress -InterfaceAlias {alias} -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ServerAddresses }}; exit 0"
    ))
}

/// Parse DNS server addresses printed by the Windows interface DNS query.
#[must_use]
pub fn parse_windows_dns_servers(output: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for token in output.split_whitespace() {
        let Ok(address) = token.trim_matches([',', ';']).parse::<IpAddr>() else {
            continue;
        };
        let usable = match address {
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
        };
        if usable && !servers.contains(&address) {
            servers.push(address);
        }
    }
    servers
}

/// Capture the physical interface DNS servers using an injected command runner.
///
/// # Errors
///
/// Returns an error when the interface alias is invalid or the PowerShell query fails.
pub fn query_system_dns_servers_with_runner<R: CommandRunner + ?Sized>(
    runner: &R,
    alias: &str,
) -> io::Result<Vec<IpAddr>> {
    let script = system_dns_servers_script(alias)?;
    let output = runner.run("powershell", &powershell_args(&script), None)?;
    Ok(parse_windows_dns_servers(&output))
}

/// Capture the physical interface DNS servers before tunnel DNS capture is installed.
///
/// # Errors
///
/// Returns an error on non-Windows hosts or when the physical default interface or its DNS
/// query is unavailable.
pub fn system_dns_servers() -> io::Result<Vec<IpAddr>> {
    #[cfg(target_os = "windows")]
    {
        let alias = default_route_interface()?;
        query_system_dns_servers_with_runner(&SystemRunner, &alias)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows system DNS capture is only available on Windows",
        ))
    }
}

/// PowerShell script installing or clearing the global NRPT DNS capture rule.
pub fn dns_capture_script(servers: &[IpAddr]) -> String {
    let mut parts = vec![
        "$ErrorActionPreference='SilentlyContinue'".to_string(),
        "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'ordonnanz' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue".to_string(),
    ];
    if !servers.is_empty() {
        let list = servers
            .iter()
            .map(|server| format!("'{server}'"))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!(
            "Add-DnsClientNrptRule -Namespace '.' -NameServers {list} -Comment 'ordonnanz' -ErrorAction Stop | Out-Null"
        ));
    }
    parts.push("Clear-DnsClientCache -ErrorAction SilentlyContinue".to_string());
    parts.push("exit 0".to_string());
    parts.join("; ")
}

/// PowerShell script replacing split-DNS NRPT rules (`namespace -> servers`).
///
/// # Errors
///
/// Returns an invalid-input error for an illegal namespace or empty server list.
pub fn split_dns_script(rules: &[(String, Vec<IpAddr>)]) -> io::Result<String> {
    let mut parts = vec![
        "$ErrorActionPreference='SilentlyContinue'".to_string(),
        "Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'ordonnanz-split' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue".to_string(),
    ];
    for (namespace, servers) in rules {
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "split DNS namespace needs at least one server",
            ));
        }
        let namespace = ps_quote(namespace)?;
        let list = servers
            .iter()
            .map(|server| format!("'{server}'"))
            .collect::<Vec<_>>()
            .join(",");
        parts.push(format!(
            "Add-DnsClientNrptRule -Namespace {namespace} -NameServers {list} -Comment 'ordonnanz-split' -ErrorAction Stop | Out-Null"
        ));
    }
    parts.push("exit 0".to_string());
    Ok(parts.join("; "))
}

/// Build the `sc.exe create` call for the `ordonnanzd` Windows service.
///
/// # Errors
///
/// Returns an invalid-input error for empty paths or control characters.
pub fn service_install_call(binary: &Path, state_dir: &Path) -> io::Result<WindowsCommandCall> {
    let binary = binary.to_string_lossy();
    let state_dir = state_dir.to_string_lossy();
    if binary.is_empty()
        || state_dir.is_empty()
        || binary.chars().any(char::is_control)
        || state_dir.chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service paths must be non-empty and free of control characters",
        ));
    }
    if binary.contains('"') || state_dir.contains('"') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "service paths must not contain quotes",
        ));
    }
    let bin_path = format!("\"{binary}\" serve --state-dir \"{state_dir}\"");
    Ok(WindowsCommandCall {
        program: "sc".to_string(),
        args: vec![
            "create".to_string(),
            "ordonnanzd".to_string(),
            "binPath=".to_string(),
            bin_path,
            "start=".to_string(),
            "auto".to_string(),
            "DisplayName=".to_string(),
            "Ordonnanz Daemon".to_string(),
        ],
    })
}

/// Build a `sc.exe` service control call (`start`, `stop`, `delete`).
///
/// # Errors
///
/// Returns an invalid-input error for an unsupported action.
pub fn service_control_call(action: &str) -> io::Result<WindowsCommandCall> {
    if !matches!(action, "start" | "stop" | "delete") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported service action `{action}`"),
        ));
    }
    Ok(WindowsCommandCall {
        program: "sc".to_string(),
        args: vec![action.to_string(), "ordonnanzd".to_string()],
    })
}

/// Detected physical default route information used by the server and direct permits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalDefaultRoute {
    /// Physical interface alias carrying the IPv4 default route when present.
    pub interface: Option<String>,
    /// IPv4 default gateway when present and routable.
    pub gateway_v4: Option<IpAddr>,
    /// IPv6 default gateway when present and routable.
    pub gateway_v6: Option<IpAddr>,
}

/// PowerShell script that reads the physical default routes for IPv4 and IPv6.
pub fn physical_default_route_script() -> String {
    [
        "$ErrorActionPreference='SilentlyContinue'",
        "$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)",
        "$physical = @($adapters | Where-Object { $_.Status -eq 'Up' -and ($_.HardwareInterface -eq $true -or (-not $_.Virtual -and $_.InterfaceDescription -notmatch 'Wintun|TAP-Windows|WireGuard|Tailscale|OpenVPN|VPN|Tunnel')) } | Select-Object -ExpandProperty Name)",
        "$virtual = @($adapters | Where-Object { $_.Virtual -eq $true -or $_.InterfaceDescription -match 'Wintun|TAP-Windows|WireGuard|Tailscale|OpenVPN|VPN|Tunnel' -or $_.Name -match '(^|[-_ ])tun($|[-_ ])' } | Select-Object -ExpandProperty Name)",
        "foreach ($prefix in @('0.0.0.0/0','::/0')) { $routes = @(Get-NetRoute -DestinationPrefix $prefix -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceAlias -notlike 'ordnzt*' -and $_.InterfaceAlias -notlike 'ordonnanz*' }); $physicalRoutes = @($routes | Where-Object { $_.InterfaceAlias -in $physical }); if ($physicalRoutes.Count -gt 0) { $routes = $physicalRoutes } else { $routes = @($routes | Where-Object { $_.InterfaceAlias -notin $virtual }) }; $route = $routes | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1; if ($null -ne $route) { Write-Output ($prefix + '|' + $route.InterfaceAlias + '|' + $route.NextHop) } }",
        "exit 0",
    ]
    .join("; ")
}

/// Parse the physical default route table query output.
///
/// # Errors
///
/// Returns a refusal when an interface alias or next-hop address is malformed or contains a
/// control character.
pub fn parse_physical_default_route(output: &str) -> Result<PhysicalDefaultRoute, PlatformError> {
    let mut route = PhysicalDefaultRoute::default();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let mut parts = line.split('|');
        let (Some(prefix), Some(interface), Some(next_hop), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(PlatformError::Refused(
                "physical default route output is malformed".to_string(),
            ));
        };
        let interface = interface.trim();
        if interface.is_empty() || interface.len() > 128 || interface.chars().any(char::is_control)
        {
            return Err(PlatformError::Refused(
                "physical default route interface alias is invalid".to_string(),
            ));
        }
        let next_hop = next_hop.trim();
        let parsed_gateway = if next_hop.is_empty() {
            None
        } else {
            Some(next_hop.parse::<IpAddr>().map_err(|_| {
                PlatformError::Refused("physical default route gateway is invalid".to_string())
            })?)
        };
        match prefix.trim() {
            "0.0.0.0/0" => {
                if route.interface.is_none() {
                    route.interface = Some(interface.to_string());
                }
                route.gateway_v4 = parsed_gateway.filter(IpAddr::is_ipv4);
            }
            "::/0" => {
                if route.interface.is_none() {
                    route.interface = Some(interface.to_string());
                }
                route.gateway_v6 = parsed_gateway.filter(IpAddr::is_ipv6);
            }
            _ => {
                return Err(PlatformError::Refused(
                    "physical default route output has an unexpected prefix".to_string(),
                ));
            }
        }
    }
    Ok(route)
}

/// Query the current physical default interface and gateways through the injected runner.
///
/// # Errors
///
/// Returns a refusal when the query fails or prints malformed output.
pub fn detect_physical_default_route<R: CommandRunner>(
    runner: &R,
) -> Result<PhysicalDefaultRoute, PlatformError> {
    let args = powershell_args(&physical_default_route_script());
    let output = runner
        .run("powershell", &args, None)
        .map_err(|error| PlatformError::Refused(format!("powershell: {error}")))?;
    parse_physical_default_route(&output)
}

/// Resolve the physical default interface alias for Windows direct egress binding.
///
/// # Errors
///
/// Returns an I/O error when no physical default route is available.
pub fn default_route_interface() -> std::io::Result<String> {
    let route = detect_physical_default_route(&SystemRunner)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    route.interface.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no physical default route is available on Windows",
        )
    })
}

/// PowerShell script querying the primary non-link-local address of one interface.
///
/// # Errors
///
/// Returns an invalid-input error for a malformed interface alias.
pub fn primary_interface_address_script(alias: &str, ipv6: bool) -> io::Result<String> {
    let alias = validated_alias(alias)?;
    let family = if ipv6 { "IPv6" } else { "IPv4" };
    let filter = if ipv6 {
        "$_.IPAddress -notlike 'fe80*'"
    } else {
        "$_.IPAddress -notlike '169.254.*'"
    };
    Ok(format!(
        "$ErrorActionPreference='SilentlyContinue'; Get-NetIPAddress -InterfaceAlias {alias} -AddressFamily {family} -ErrorAction SilentlyContinue | Where-Object {{ {filter} }} | Select-Object -First 1 -ExpandProperty IPAddress; exit 0"
    ))
}

/// Query one physical interface's primary address through an injected runner.
///
/// # Errors
///
/// Returns an error when the alias or script is invalid, the command fails or no usable
/// address is printed.
pub fn primary_interface_address_with_runner<R: CommandRunner + ?Sized>(
    runner: &R,
    alias: &str,
    ipv6: bool,
) -> io::Result<IpAddr> {
    let script = primary_interface_address_script(alias, ipv6)?;
    let output = runner.run("powershell", &powershell_args(&script), None)?;
    output
        .split_whitespace()
        .find_map(|token| token.trim().parse::<IpAddr>().ok())
        .filter(|address| address.is_ipv6() == ipv6)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "no primary {} address found on Windows interface `{alias}`",
                    if ipv6 { "IPv6" } else { "IPv4" }
                ),
            )
        })
}

/// Query one physical interface's primary source address.
///
/// # Errors
///
/// Returns an unsupported error on non-Windows hosts or a lookup error when no address exists.
pub fn primary_interface_address(alias: &str, ipv6: bool) -> io::Result<IpAddr> {
    #[cfg(target_os = "windows")]
    {
        primary_interface_address_with_runner(&SystemRunner, alias, ipv6)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (alias, ipv6);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows interface source lookup is only available on Windows",
        ))
    }
}

/// Bind a Windows socket to one explicit local source address (port 0).
///
/// # Errors
///
/// Returns an unsupported error on non-Windows hosts or the Winsock bind error.
#[cfg(target_os = "windows")]
pub fn bind_socket_source_address(
    socket: std::os::windows::io::RawSocket,
    address: IpAddr,
) -> std::io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR,
        WSAGetLastError, bind,
    };
    let result = match address {
        IpAddr::V4(ip) => {
            let mut sockaddr = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: windows_sys::Win32::Networking::WinSock::IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sockaddr` is initialized and valid for the call.
            unsafe {
                bind(
                    socket as SOCKET,
                    (&mut sockaddr as *mut SOCKADDR_IN).cast(),
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                )
            }
        }
        IpAddr::V6(ip) => {
            let mut sockaddr = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: windows_sys::Win32::Networking::WinSock::IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6_0 {
                    sin6_scope_id: 0,
                },
            };
            // SAFETY: `sockaddr` is initialized and valid for the call.
            unsafe {
                bind(
                    socket as SOCKET,
                    (&mut sockaddr as *mut SOCKADDR_IN6).cast(),
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                )
            }
        }
    };
    if result == SOCKET_ERROR {
        // SAFETY: WSAGetLastError has no preconditions and is read on this thread.
        let error = unsafe { WSAGetLastError() };
        return Err(std::io::Error::from_raw_os_error(error));
    }
    Ok(())
}

/// Bind a Windows socket to a physical interface by setting `IP_UNICAST_IF` (IPv4 big-endian
/// interface index) or `IPV6_UNICAST_IF` (host-order interface index).
///
/// # Errors
///
/// Returns an invalid-input error for a bad interface alias, or a socket error when the
/// interface index cannot be resolved or the socket option is refused.
#[cfg(target_os = "windows")]
pub fn bind_socket_to_interface(
    socket: std::os::windows::io::RawSocket,
    interface: &str,
    ipv6: bool,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR,
        WSAGetLastError, setsockopt,
    };

    if interface.is_empty() || interface.len() > 128 || interface.chars().any(char::is_control) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "interface alias is empty, too long or contains a control character",
        ));
    }
    let wide: Vec<u16> = std::ffi::OsStr::new(interface)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut luid = NET_LUID_LH::default();
    // SAFETY: `wide` is NUL-terminated and `luid` is a valid out pointer.
    let status = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    let mut index = 0_u32;
    // SAFETY: `luid` is initialized and `index` is a valid out pointer.
    let status = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    let value: u32 = if ipv6 { index } else { index.to_be() };
    let (level, option) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF)
    };
    // SAFETY: `socket` is a live Winsock socket and `value` remains valid for the call.
    let result = unsafe {
        setsockopt(
            socket as SOCKET,
            level,
            option,
            (&value as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: WSAGetLastError has no preconditions and is read on this thread.
        let error = unsafe { WSAGetLastError() };
        return Err(std::io::Error::from_raw_os_error(error));
    }
    Ok(())
}

/// PowerShell script diagnosing weak host send/receive and Mobile Hotspot/ICS conflicts.
///
/// # Errors
///
/// Returns an invalid-input error for malformed interface aliases.
pub fn conflict_check_script(tun_alias: &str, physical_alias: &str) -> io::Result<String> {
    let tun = validated_alias(tun_alias)?;
    let physical = validated_alias(physical_alias)?;
    Ok(format!(
        "$ErrorActionPreference='SilentlyContinue'; foreach ($alias in @({tun},{physical})) {{ Get-NetIPInterface -InterfaceAlias $alias -ErrorAction SilentlyContinue | Where-Object {{ $_.WeakHostSend -eq 'Enabled' -or $_.WeakHostReceive -eq 'Enabled' }} | ForEach-Object {{ 'weak-host|' + $_.InterfaceAlias + '|send=' + $_.WeakHostSend + '|receive=' + $_.WeakHostReceive }} }}; Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Up' -and ($_.InterfaceDescription -match 'Wi-Fi Direct|Mobile Hotspot' -or $_.Name -like 'Local Area Connection*') }} | ForEach-Object {{ 'hotspot|' + $_.Name + '|' + $_.InterfaceDescription }}; exit 0"
    ))
}

/// Parse weak-host and hotspot conflict diagnostics into bounded plain-language warnings.
#[must_use]
pub fn parse_conflict_warnings(output: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let parts: Vec<&str> = line.split('|').collect();
        let warning = match parts.as_slice() {
            ["weak-host", alias, send, receive] => format!(
                "weak host send/receive is enabled on interface {alias} ({send}, {receive}); direct egress binding may not pin traffic to that interface"
            ),
            ["hotspot", name, description, ..] => format!(
                "Mobile Hotspot/ICS sharing adapter {name} ({description}) is active; sharing and tunnel routing may conflict"
            ),
            _ => continue,
        };
        if warning.len() <= 300 && !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    warnings
}

/// Run conflict diagnostics through an injected command runner.
///
/// # Errors
///
/// Returns an error when the script is invalid or the command fails.
pub fn detect_interface_conflicts_with_runner<R: CommandRunner + ?Sized>(
    runner: &R,
    tun_alias: &str,
    physical_alias: &str,
) -> io::Result<Vec<String>> {
    let script = conflict_check_script(tun_alias, physical_alias)?;
    let output = runner.run("powershell", &powershell_args(&script), None)?;
    Ok(parse_conflict_warnings(&output))
}

/// Command-backed Windows [`Platform`] implementation.
pub struct WindowsPlatform<R = SystemRunner> {
    runner: R,
    interface_alias: Option<String>,
    physical_alias: Option<String>,
    physical_gateway_v4: Option<IpAddr>,
    physical_gateway_v6: Option<IpAddr>,
    saved_firewall_profiles: Option<Vec<(String, String)>>,
    tunnel_address: Option<String>,
    bypass_prefixes: Vec<String>,
    private_direct: bool,
    profile_switch_paused: bool,
    strict_route: bool,
    wfp: Box<dyn WfpBackend>,
    state: PlatformState,
}

impl WindowsPlatform<SystemRunner> {
    /// A platform backed by real absolute Windows commands and the native WFP backend.
    pub fn new() -> Self {
        #[cfg(target_os = "windows")]
        let wfp: Box<dyn WfpBackend> = Box::new(NativeWfpBackend::new());
        #[cfg(not(target_os = "windows"))]
        let wfp: Box<dyn WfpBackend> = Box::new(UnavailableWfpBackend);
        Self::with_runner_and_wfp(SystemRunner, wfp)
    }
}

impl Default for WindowsPlatform<SystemRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> WindowsPlatform<R> {
    /// Build the platform with an injected command runner and the unsupported WFP
    /// placeholder backend (use [`Self::with_runner_and_wfp`] for guard tests).
    pub fn with_runner(runner: R) -> Self {
        Self::with_runner_and_wfp(runner, Box::new(UnavailableWfpBackend))
    }

    /// Build the platform with an injected command runner and WFP backend.
    pub fn with_runner_and_wfp(runner: R, wfp: Box<dyn WfpBackend>) -> Self {
        Self {
            runner,
            interface_alias: None,
            physical_alias: None,
            physical_gateway_v4: None,
            physical_gateway_v6: None,
            saved_firewall_profiles: None,
            tunnel_address: None,
            bypass_prefixes: Vec::new(),
            private_direct: false,
            profile_switch_paused: false,
            strict_route: false,
            wfp,
            state: PlatformState {
                enabled_families: vec![Family::V4, Family::V6],
                ipv6: Ipv6Policy::Block,
                ..PlatformState::default()
            },
        }
    }

    /// Bind the Wintun adapter alias used by routes and DNS.
    pub fn set_interface(&mut self, alias: &str) {
        self.interface_alias = Some(alias.to_string());
    }

    /// Bind the physical adapter alias used by the server permit route.
    pub fn set_physical_interface(&mut self, alias: &str) {
        self.physical_alias = Some(alias.to_string());
    }

    /// Bind the physical default gateways used for server and direct permit routes.
    pub fn set_physical_gateways(&mut self, ipv4: Option<IpAddr>, ipv6: Option<IpAddr>) {
        self.physical_gateway_v4 = ipv4.filter(IpAddr::is_ipv4);
        self.physical_gateway_v6 = ipv6.filter(IpAddr::is_ipv6);
    }

    /// Assign one CIDR address to the bound Wintun interface (idempotent).
    ///
    /// # Errors
    ///
    /// Returns a refusal when no interface is bound, the CIDR is invalid or the command fails.
    pub fn apply_address(&mut self, cidr: &str) -> Result<(), PlatformError> {
        let alias = self.interface()?;
        self.run_script(address_script("add", &alias, cidr))?;
        self.tunnel_address = Some(cidr.to_string());
        Ok(())
    }

    /// Remove one CIDR address from the bound Wintun interface.
    ///
    /// # Errors
    ///
    /// Returns a refusal when no interface is bound, the CIDR is invalid or the command fails.
    pub fn remove_address(&mut self, cidr: &str) -> Result<(), PlatformError> {
        let alias = self.interface()?;
        self.run_script(address_script("delete", &alias, cidr))?;
        if self.tunnel_address.as_deref() == Some(cidr) {
            self.tunnel_address = None;
        }
        Ok(())
    }

    /// Install the Windows baseline default tunnel route with IPv6 blocked.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the route or IPv6 blackhole script cannot be applied.
    pub fn install_baseline_routes(&mut self) -> Result<(), PlatformError> {
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([127, 0, 0, 1], 53)),
            ipv6: Ipv6Policy::Block,
        };
        self.apply_routes(&plan)
    }

    fn interface(&self) -> Result<String, PlatformError> {
        self.interface_alias.clone().ok_or_else(|| {
            PlatformError::Refused("Windows Wintun interface alias is not bound yet".to_string())
        })
    }

    fn physical(&self) -> Result<String, PlatformError> {
        self.physical_alias.clone().ok_or_else(|| {
            PlatformError::Refused(
                "Windows physical interface alias is not set for the server permit".to_string(),
            )
        })
    }

    fn run_script(&self, script: io::Result<String>) -> Result<(), PlatformError> {
        let script = script.map_err(|error| PlatformError::Refused(error.to_string()))?;
        let args = powershell_args(&script);
        let _ = self
            .runner
            .run("powershell", &args, None)
            .map_err(|error| PlatformError::Refused(format!("powershell: {error}")))?;
        Ok(())
    }

    fn run_scripts(&self, scripts: Vec<String>) -> Result<(), PlatformError> {
        let mut parts = Vec::new();
        for script in scripts {
            let body = script_body(&script);
            if !body.is_empty() {
                parts.push(body);
            }
        }
        if parts.is_empty() {
            return Ok(());
        }
        parts.push("exit 0".to_string());
        self.run_script(Ok(parts.join("; ")))
    }

    /// Remove every permit route in one PowerShell invocation and release WFP permits.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the permit-route cleanup or WFP update fails.
    pub fn remove_all_permits(&mut self) -> Result<(), PlatformError> {
        let servers = self.state.permits.clone();
        let mut scripts = Vec::new();
        for server in &servers {
            if !server.ip().is_loopback() {
                scripts.push(
                    self.permit_route_script("delete", *server)
                        .map_err(|error| PlatformError::Refused(error.to_string()))?,
                );
            }
        }
        self.run_scripts(scripts)?;
        self.wfp
            .replace_permits(&[])
            .map_err(|error| PlatformError::Refused(format!("WFP clear permits: {error}")))?;
        self.state.permits.clear();
        self.state.transport_protected = false;
        Ok(())
    }

    fn permit_route_script(
        &self,
        action: &str,
        server: SocketAddr,
    ) -> Result<String, PlatformError> {
        if server.ip().is_loopback() {
            // Loopback stays on the loopback table and is already permitted by the guard's
            // loopback allow rule; never install a physical host route for it.
            return Ok("exit 0".to_string());
        }
        let physical = self.physical()?;
        let alias = validated_alias(&physical)
            .map_err(|error| PlatformError::Refused(error.to_string()))?;
        let prefix = format!(
            "{}/{}",
            server.ip(),
            if server.is_ipv4() { 32 } else { 128 }
        );
        let gateway = if server.is_ipv4() {
            self.physical_gateway_v4
        } else {
            self.physical_gateway_v6
        };
        let script = match action {
            "add" => {
                let mut command =
                    format!("New-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias}");
                if let Some(gateway) = gateway {
                    command.push_str(&format!(" -NextHop '{gateway}'"));
                }
                command.push_str(
                    " -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; exit 0",
                );
                command
            }
            "delete" => format!(
                "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; exit 0"
            ),
            other => {
                return Err(PlatformError::Refused(format!(
                    "unsupported permit route action `{other}`"
                )));
            }
        };
        Ok(script)
    }

    /// Clear the global ordonnanz NRPT DNS capture rule without touching tunnel routes.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the command fails.
    pub fn clear_dns_capture(&mut self) -> Result<(), PlatformError> {
        self.run_script(Ok(dns_capture_script(&[])))?;
        self.state.dns_capture.clear();
        self.state.resolver = None;
        Ok(())
    }

    /// Replace explicit split-DNS NRPT rules while keeping the global capture rule.
    ///
    /// # Errors
    ///
    /// Returns a refusal when a namespace has no servers or the command fails.
    pub fn install_split_dns(
        &mut self,
        rules: &[(String, Vec<IpAddr>)],
    ) -> Result<(), PlatformError> {
        let script = split_dns_script(rules);
        self.run_script(script)
    }

    /// Snapshot the product-owned state currently applied by this platform for journaling.
    #[must_use]
    pub fn recovery_state(&self) -> WindowsRecoveryState {
        WindowsRecoveryState {
            schema: crate::windows_recovery::WINDOWS_RECOVERY_SCHEMA,
            adapter_alias: self.interface_alias.clone(),
            physical_alias: self.physical_alias.clone(),
            address: self.tunnel_address.clone(),
            routed_families: self
                .state
                .routed_families
                .iter()
                .map(|family| match family {
                    Family::V4 => "v4".to_string(),
                    Family::V6 => "v6".to_string(),
                })
                .collect(),
            ipv6_blocked: self.state.blocked_families.contains(&Family::V6),
            dns_capture: !self.state.dns_capture.is_empty(),
            permits: self.state.permits.clone(),
            firewall_guard: false,
            firewall_profiles: None,
            wfp_guard: self.wfp.is_active(),
            kill_switch: false,
            bypass_prefixes: self.bypass_prefixes.clone(),
            strict_route: self.strict_route,
        }
    }

    /// Enable or disable strict-route WFP blocking for outbound port 53/853 traffic.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the guard is not installed or the filter update fails.
    pub fn set_strict_route(&mut self, enabled: bool) -> Result<(), PlatformError> {
        self.wfp
            .set_strict_route(enabled)
            .map_err(|error| PlatformError::Refused(format!("WFP strict route: {error}")))?;
        self.strict_route = enabled;
        Ok(())
    }

    fn validated_bypass_prefix(&self, prefix: &str) -> Result<(IpAddr, u8), PlatformError> {
        let (address, length, _) =
            validated_cidr(prefix).map_err(|error| PlatformError::Refused(error.to_string()))?;
        if length == 0 {
            return Err(PlatformError::Refused(
                "bypass prefix must be more specific than /0".to_string(),
            ));
        }
        Ok((address, length))
    }

    fn bypass_route_script(&self, action: &str, prefix: &str) -> Result<String, PlatformError> {
        let (address, _) = self.validated_bypass_prefix(prefix)?;
        let physical = validated_alias(&self.physical()?)
            .map_err(|error| PlatformError::Refused(error.to_string()))?;
        let gateway = if address.is_ipv4() {
            self.physical_gateway_v4
        } else {
            self.physical_gateway_v6
        };
        let script = match action {
            "add" => {
                let mut command = format!(
                    "New-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {physical}"
                );
                if let Some(gateway) = gateway {
                    command.push_str(&format!(" -NextHop '{gateway}'"));
                }
                command.push_str(
                    " -RouteMetric 0 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null; exit 0",
                );
                command
            }
            "delete" => format!(
                "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {physical} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; exit 0"
            ),
            other => {
                return Err(PlatformError::Refused(format!(
                    "unsupported bypass route action `{other}`"
                )));
            }
        };
        Ok(script)
    }

    /// Replace the optional OS bypass prefixes routed outside the tunnel.
    ///
    /// When `private_direct` is enabled, built-in private network ranges are added to the WFP
    /// permit set without installing physical routes. On-link LAN traffic already leaves the
    /// physical interface, so this lets the system route it directly instead of dropping it at
    /// the fail-closed guard; other private destinations keep flowing through the router.
    ///
    /// # Errors
    ///
    /// Returns a refusal when a prefix is invalid, no physical interface is known or a route
    /// or WFP permit update fails; previous bypass routes are restored on failure.
    pub fn apply_bypass_prefixes(
        &mut self,
        prefixes: &[String],
        private_direct: bool,
    ) -> Result<(), PlatformError> {
        if prefixes.len() > 128 {
            return Err(PlatformError::Refused(
                "at most 128 Windows bypass prefixes are allowed".to_string(),
            ));
        }
        let mut normalized: Vec<String> = Vec::new();
        for prefix in prefixes {
            self.validated_bypass_prefix(prefix)?;
            if !normalized.contains(prefix) {
                normalized.push(prefix.to_string());
            }
        }
        let previous = self.bypass_prefixes.clone();
        let previous_wfp = effective_bypass_prefixes(&previous, self.private_direct);
        for prefix in &previous {
            let script = self.bypass_route_script("delete", prefix)?;
            self.run_script(Ok(script))?;
        }
        self.bypass_prefixes.clear();
        let mut added: Vec<String> = Vec::new();
        for prefix in &normalized {
            let script = self.bypass_route_script("add", prefix)?;
            if let Err(error) = self.run_script(Ok(script)) {
                for added_prefix in added.iter().rev() {
                    if let Ok(rollback) = self.bypass_route_script("delete", added_prefix) {
                        let _ = self.run_script(Ok(rollback));
                    }
                }
                for old in &previous {
                    if let Ok(restore) = self.bypass_route_script("add", old) {
                        let _ = self.run_script(Ok(restore));
                    }
                }
                return Err(error);
            }
            added.push(prefix.to_string());
        }
        if self.wfp.is_active() {
            let next_wfp = effective_bypass_prefixes(&normalized, private_direct);
            if let Err(error) = self.wfp.replace_bypass_prefixes(&next_wfp) {
                for added_prefix in added.iter().rev() {
                    if let Ok(rollback) = self.bypass_route_script("delete", added_prefix) {
                        let _ = self.run_script(Ok(rollback));
                    }
                }
                for old in &previous {
                    if let Ok(restore) = self.bypass_route_script("add", old) {
                        let _ = self.run_script(Ok(restore));
                    }
                }
                let _ = self.wfp.replace_bypass_prefixes(&previous_wfp);
                return Err(PlatformError::Refused(format!(
                    "WFP bypass prefixes: {error}"
                )));
            }
        }
        self.bypass_prefixes = normalized;
        self.private_direct = private_direct;
        Ok(())
    }

    /// Whether the persistent WFP guard backend reports an installed guard.
    #[must_use]
    pub fn wfp_guard_active(&self) -> bool {
        self.wfp.is_active()
    }

    /// Revoke one explicit server/direct permit by endpoint (idempotent if absent).
    ///
    /// # Errors
    ///
    /// Returns a refusal when the permit route or WFP filter update fails.
    pub fn remove_permit_destination(
        &mut self,
        destination: SocketAddr,
    ) -> Result<(), PlatformError> {
        let Some(index) = self
            .state
            .permits
            .iter()
            .position(|permit| *permit == destination)
        else {
            return Ok(());
        };
        let mut next = self.state.permits.clone();
        next.remove(index);
        if !destination.ip().is_loopback() {
            let script = self.permit_route_script("delete", destination)?;
            self.run_script(Ok(script))?;
        }
        self.wfp
            .replace_permits(&next)
            .map_err(|error| PlatformError::Refused(format!("WFP revoke permit: {error}")))?;
        self.state.permits = next;
        self.state.transport_protected = !self.state.permits.is_empty();
        Ok(())
    }

    /// Temporarily suppress the current bypass filters while retaining their route ownership.
    ///
    /// # Errors
    ///
    /// Returns an error if the firewall is inactive or cannot remove the bypass filters.
    pub fn pause_profile_switch_bypass(&mut self) -> Result<(), PlatformError> {
        if !self.state.drop_rule {
            return Err(PlatformError::Refused(
                "the Windows tunnel firewall is unavailable".into(),
            ));
        }
        self.wfp.replace_bypass_prefixes(&[]).map_err(|error| {
            PlatformError::Refused(format!("WFP profile switch bypass: {error}"))
        })?;
        self.wfp.replace_permits(&[]).map_err(|error| {
            PlatformError::Refused(format!("WFP profile switch permits: {error}"))
        })?;
        self.profile_switch_paused = true;
        Ok(())
    }

    /// Keep a disconnected guard before removing routes or closing the Wintun adapter.
    ///
    /// # Errors
    ///
    /// Returns an error if WFP cannot replace the old tunnel filters atomically.
    pub fn hold_disconnected_guard(&mut self) -> Result<(), PlatformError> {
        let wfp_prefixes = effective_bypass_prefixes(&self.bypass_prefixes, self.private_direct);
        self.wfp
            .retain_idle_guard(&self.state.permits, &wfp_prefixes)
            .map_err(|error| PlatformError::Refused(format!("WFP disconnected guard: {error}")))?;
        // Route cleanup still needs the old destinations, but must never re-add their permits.
        self.profile_switch_paused = true;
        self.state.drop_rule = true;
        self.state.drop_rule_persistent = true;
        self.state.transport_protected = false;
        Ok(())
    }

    /// Explicitly remove all ordonnanz firewall rules and restore default egress.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the reset command fails.
    pub fn restore_host_firewall(&mut self) -> Result<(), PlatformError> {
        self.wfp
            .remove_guard()
            .map_err(|error| PlatformError::Refused(format!("WFP guard release: {error}")))?;
        if let Some(profiles) = self.saved_firewall_profiles.take() {
            self.run_script(Ok(restore_firewall_profile_script(&profiles)))?;
        }
        self.state.drop_rule = false;
        self.state.drop_rule_persistent = false;
        Ok(())
    }
}

impl<R: CommandRunner> Platform for WindowsPlatform<R> {
    fn install_drop_rule(&mut self) -> Result<(), PlatformError> {
        if self.state.drop_rule {
            return Ok(());
        }
        self.wfp
            .ensure_guard(self.interface_alias.as_deref())
            .map_err(|error| PlatformError::Refused(format!("WFP guard: {error}")))?;
        self.state.drop_rule = true;
        self.state.drop_rule_persistent = true;
        Ok(())
    }

    fn apply_routes(&mut self, plan: &TunnelPlan) -> Result<(), PlatformError> {
        let alias = self.interface()?;
        if plan.ipv6 == Ipv6Policy::Nat64 {
            return Err(PlatformError::Refused(
                "Windows does not support NAT64 mode; choose IPv6 block or tunnel".to_string(),
            ));
        }
        let mut routed = Vec::new();
        let mut scripts = Vec::new();
        if plan.families.contains(&Family::V4) {
            scripts.extend(
                split_default_route_scripts("add", Family::V4, &alias)
                    .map_err(|error| PlatformError::Refused(error.to_string()))?,
            );
            routed.push(Family::V4);
        }
        if plan.ipv6 == Ipv6Policy::Tunnel {
            scripts.extend(
                split_default_route_scripts("add", Family::V6, &alias)
                    .map_err(|error| PlatformError::Refused(error.to_string()))?,
            );
            routed.push(Family::V6);
        } else if plan.ipv6 == Ipv6Policy::Block {
            scripts.push(
                blackhole_route_script("add")
                    .map_err(|error| PlatformError::Refused(error.to_string()))?,
            );
        }
        self.run_scripts(scripts)?;
        if plan.ipv6 == Ipv6Policy::Block && !self.state.blocked_families.contains(&Family::V6) {
            self.state.blocked_families.push(Family::V6);
        }
        self.state.routed_families = routed;
        self.state.ipv6 = plan.ipv6;
        Ok(())
    }

    fn install_dns_capture(&mut self, ports: &[u16]) -> Result<(), PlatformError> {
        if ports.iter().any(|port| *port != 53) {
            return Err(PlatformError::Refused(
                "Windows NRPT cannot capture a port other than 53 without a VPN plug-in"
                    .to_string(),
            ));
        }
        let servers = if ports.is_empty() {
            Vec::new()
        } else {
            vec![IpAddr::from([127, 0, 0, 1])]
        };
        self.run_script(Ok(dns_capture_script(&servers)))?;
        self.state.dns_capture = ports.to_vec();
        self.state.resolver = servers.first().copied();
        Ok(())
    }

    fn install_permit(&mut self, server: SocketAddr) -> Result<(), PlatformError> {
        if self.state.permits.contains(&server) {
            self.state.transport_protected = true;
            return Ok(());
        }
        if self.state.permits.len() >= MAX_WINDOWS_WFP_PERMITS {
            return Err(PlatformError::Refused(format!(
                "at most {MAX_WINDOWS_WFP_PERMITS} Windows server/direct permits are allowed"
            )));
        }
        if !server.ip().is_loopback() {
            let script = self.permit_route_script("add", server)?;
            self.run_script(Ok(script))?;
        }
        let mut next = self.state.permits.clone();
        next.push(server);
        if let Err(error) = self.wfp.replace_permits(&next) {
            if !server.ip().is_loopback() {
                if let Ok(rollback) = self.permit_route_script("delete", server) {
                    let _ = self.run_script(Ok(rollback));
                }
            }
            return Err(PlatformError::Refused(format!("WFP permit: {error}")));
        }
        self.state.permits = next;
        self.state.transport_protected = true;
        Ok(())
    }

    fn remove_routes(&mut self) -> Result<(), PlatformError> {
        let alias = self.interface()?;
        let mut scripts = Vec::new();
        for prefix in self.bypass_prefixes.clone() {
            scripts.push(self.bypass_route_script("delete", &prefix)?);
        }
        for family in self.state.routed_families.clone() {
            scripts.extend(
                split_default_route_scripts("delete", family, &alias)
                    .map_err(|error| PlatformError::Refused(error.to_string()))?,
            );
        }
        if self.state.blocked_families.contains(&Family::V6) {
            scripts.push(
                blackhole_route_script("delete")
                    .map_err(|error| PlatformError::Refused(error.to_string()))?,
            );
        }
        if !self.state.dns_capture.is_empty() {
            scripts.push(dns_capture_script(&[]));
        }
        self.run_scripts(scripts)?;
        if !self.bypass_prefixes.is_empty() || self.private_direct {
            self.bypass_prefixes.clear();
            self.private_direct = false;
            if self.wfp.is_active() {
                self.wfp.replace_bypass_prefixes(&[]).map_err(|error| {
                    PlatformError::Refused(format!("WFP bypass clear: {error}"))
                })?;
            }
        }
        self.state.blocked_families.clear();
        self.state.dns_capture.clear();
        self.state.resolver = None;
        self.state.routed_families.clear();
        Ok(())
    }

    fn remove_permit(&mut self) -> Result<(), PlatformError> {
        let Some(server) = self.state.permits.last().copied() else {
            self.state.transport_protected = false;
            return Ok(());
        };
        let mut next = self.state.permits.clone();
        next.pop();
        if !server.ip().is_loopback() {
            let script = self.permit_route_script("delete", server)?;
            self.run_script(Ok(script))?;
        }
        self.wfp
            .replace_permits(if self.profile_switch_paused {
                &[]
            } else {
                &next
            })
            .map_err(|error| PlatformError::Refused(format!("WFP remove permit: {error}")))?;
        self.state.permits = next;
        self.state.transport_protected = !self.state.permits.is_empty();
        Ok(())
    }

    fn state(&self) -> &PlatformState {
        &self.state
    }
}

fn effective_bypass_prefixes(prefixes: &[String], private_direct: bool) -> Vec<String> {
    let mut effective = prefixes.to_vec();
    if private_direct {
        for prefix in crate::PRIVATE_NETWORK_CIDRS {
            if !effective.iter().any(|existing| existing == prefix) {
                effective.push(prefix.to_string());
            }
        }
    }
    effective
}

fn script_body(script: &str) -> String {
    let trimmed = script
        .trim()
        .trim_end_matches("exit 0")
        .trim_end_matches(';')
        .trim();
    trimmed.to_string()
}

fn permit_route_delete_script(physical: &str, server: SocketAddr) -> io::Result<String> {
    let alias = validated_alias(physical)?;
    let prefix = format!(
        "{}/{}",
        server.ip(),
        if server.is_ipv4() { 32 } else { 128 }
    );
    Ok(format!(
        "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue"
    ))
}

/// Reconcile stale product-owned Windows state recorded by a crashed helper.
///
/// Only product-owned firewall rules (`ordonnanz-*`), the recorded adapter, its routes and
/// address, `ordonnanz`-tagged NRPT rules and the recorded permit routes are removed. Foreign
/// adapters, routes, firewall rules and NRPT rules are never touched.
///
/// # Errors
///
/// Returns a refusal when the journal state is invalid or the cleanup command cannot run.
pub fn reconcile_windows_recovery<R: CommandRunner>(
    runner: &R,
    state: &WindowsRecoveryState,
) -> Result<(), PlatformError> {
    #[cfg(target_os = "windows")]
    let mut wfp = NativeWfpBackend::new();
    #[cfg(not(target_os = "windows"))]
    let mut wfp = UnavailableWfpBackend;
    reconcile_windows_recovery_with_wfp(runner, &mut wfp, state)
}

/// Reconcile stale product-owned Windows state with injected command and WFP backends.
///
/// # Errors
///
/// Returns a refusal when the journal state is invalid, a command fails or WFP cleanup fails.
pub fn reconcile_windows_recovery_with_wfp<R: CommandRunner>(
    runner: &R,
    wfp: &mut dyn WfpBackend,
    state: &WindowsRecoveryState,
) -> Result<(), PlatformError> {
    state
        .validate()
        .map_err(|error| PlatformError::Refused(error.to_string()))?;
    if state.kill_switch {
        wfp.retain_idle_guard(&state.permits, &state.bypass_prefixes)
            .map_err(|error| PlatformError::Refused(format!("WFP guarded recovery: {error}")))?;
    } else if state.wfp_guard || !state.permits.is_empty() || !state.bypass_prefixes.is_empty() {
        wfp.reconcile(&state.permits, &state.bypass_prefixes)
            .map_err(|error| PlatformError::Refused(format!("WFP recovery: {error}")))?;
    }
    let mut parts = vec![
        "$ErrorActionPreference='SilentlyContinue'".to_string(),
        "Get-NetFirewallRule -DisplayName 'ordonnanz-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue".to_string(),
    ];
    if state.firewall_guard {
        match &state.firewall_profiles {
            Some(profiles) => parts.push(script_body(&restore_firewall_profile_script(profiles))),
            None => parts.push(script_body(&restore_firewall_script())),
        }
    }
    if let Some(adapter) = &state.adapter_alias {
        for family in &state.routed_families {
            let family = match family.as_str() {
                "v4" => Family::V4,
                "v6" => Family::V6,
                other => {
                    return Err(PlatformError::Refused(format!(
                        "unknown recovery route family `{other}`"
                    )));
                }
            };
            for script in split_default_route_scripts("delete", family, adapter)
                .map_err(|error| PlatformError::Refused(error.to_string()))?
            {
                parts.push(script_body(&script));
            }
        }
        if let Some(address) = &state.address {
            let script = address_script("delete", adapter, address)
                .map_err(|error| PlatformError::Refused(error.to_string()))?;
            parts.push(script_body(&script));
        }
    }
    if let Some(physical) = &state.physical_alias {
        let alias =
            validated_alias(physical).map_err(|error| PlatformError::Refused(error.to_string()))?;
        for permit in &state.permits {
            if permit.ip().is_loopback() {
                continue;
            }
            let script = permit_route_delete_script(physical, *permit)
                .map_err(|error| PlatformError::Refused(error.to_string()))?;
            parts.push(script);
        }
        for prefix in &state.bypass_prefixes {
            validated_cidr(prefix).map_err(|error| PlatformError::Refused(error.to_string()))?;
            parts.push(format!(
                "$ErrorActionPreference='SilentlyContinue'; Get-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias {alias} -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue"
            ));
        }
    }
    let blackhole = blackhole_route_script("delete")
        .map_err(|error| PlatformError::Refused(error.to_string()))?;
    parts.push(script_body(&blackhole));
    parts.push(
        "$ErrorActionPreference='SilentlyContinue'; Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'ordonnanz' -or $_.Comment -eq 'ordonnanz-split' -or ($_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1') } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue".to_string(),
    );
    parts.push(script_body(&dns_capture_script(&[])));
    let split_clear =
        split_dns_script(&[]).map_err(|error| PlatformError::Refused(error.to_string()))?;
    parts.push(script_body(&split_clear));
    parts.push(
        "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -contains '127.0.0.1' } | ForEach-Object { Set-DnsClientServerAddress -InterfaceAlias $_.InterfaceAlias -ResetServerAddresses -ErrorAction SilentlyContinue }".to_string(),
    );
    parts.push(
        "& (Join-Path $env:SystemRoot 'System32\\ipconfig.exe') /flushdns | Out-Null".to_string(),
    );
    parts.push(
        "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'ordnzt*' -or $_.Name -like 'ordonnanz*' } | ForEach-Object { $alias = $_.Name; Get-NetRoute -InterfaceAlias $alias -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue; Disable-NetAdapter -Name $alias -Confirm:$false -ErrorAction SilentlyContinue }".to_string(),
    );
    parts.push(
        "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { ($_.Name -like 'ordnzt*' -or $_.Name -like 'ordonnanz*') -and $_.InterfaceDescription -match 'Wintun|Ordonnanz' } | Remove-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue".to_string(),
    );
    if let Some(adapter) = &state.adapter_alias {
        let alias =
            validated_alias(adapter).map_err(|error| PlatformError::Refused(error.to_string()))?;
        parts.push(format!(
            "Get-NetAdapter -Name {alias} -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceDescription -match 'Wintun|Ordonnanz' }} | Remove-NetAdapter -Confirm:$false -ErrorAction SilentlyContinue"
        ));
    }
    parts.push("exit 0".to_string());
    let script = parts.join("; ");
    let args = powershell_args(&script);
    runner
        .run("powershell", &args, None)
        .map_err(|error| PlatformError::Refused(format!("powershell: {error}")))?;
    Ok(())
}

/// Reconcile stale Ordonnanz-owned Windows state when no recovery journal is available.
///
/// # Errors
///
/// Returns a refusal when the WFP guard cleanup or recovery script cannot run.
pub fn reconcile_windows_orphaned_state<R: CommandRunner>(runner: &R) -> Result<(), PlatformError> {
    #[cfg(target_os = "windows")]
    let mut wfp = NativeWfpBackend::new();
    #[cfg(not(target_os = "windows"))]
    let mut wfp = UnavailableWfpBackend;
    reconcile_windows_orphaned_state_with_wfp(runner, &mut wfp)
}

/// Reconcile stale Ordonnanz-owned Windows state without a journal using injected backends.
///
/// # Errors
///
/// Returns a refusal when the WFP guard cleanup or recovery script cannot run.
pub fn reconcile_windows_orphaned_state_with_wfp<R: CommandRunner>(
    runner: &R,
    wfp: &mut dyn WfpBackend,
) -> Result<(), PlatformError> {
    wfp.remove_guard()
        .map_err(|error| PlatformError::Refused(format!("WFP orphaned recovery: {error}")))?;
    let mut state = WindowsRecoveryState::empty();
    state.firewall_guard = true;
    reconcile_windows_recovery_with_wfp(runner, wfp, &state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<WindowsCommandCall>>>,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[String], _stdin: Option<&str>) -> io::Result<String> {
            self.calls.lock().expect("lock").push(WindowsCommandCall {
                program: program.to_string(),
                args: args.to_vec(),
            });
            Ok(String::new())
        }
    }

    #[derive(Default)]
    struct RecordingWfp {
        calls: Arc<Mutex<Vec<String>>>,
        active: bool,
        fail_guard: bool,
        fail_permits: bool,
    }

    impl RecordingWfp {
        fn new(calls: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                calls,
                ..Self::default()
            }
        }
    }

    impl WfpBackend for RecordingWfp {
        fn ensure_guard(&mut self, tun_alias: Option<&str>) -> io::Result<()> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("guard:{}", tun_alias.unwrap_or("-")));
            if self.fail_guard {
                return Err(io::Error::other("guard failed"));
            }
            self.active = true;
            Ok(())
        }

        fn replace_permits(&mut self, permits: &[SocketAddr]) -> io::Result<()> {
            let mut sorted: Vec<String> = permits.iter().map(ToString::to_string).collect();
            sorted.sort();
            self.calls
                .lock()
                .expect("lock")
                .push(format!("permits:{}", sorted.join(",")));
            if self.fail_permits {
                return Err(io::Error::other("permit failed"));
            }
            Ok(())
        }

        fn replace_bypass_prefixes(&mut self, prefixes: &[String]) -> io::Result<()> {
            let mut sorted = prefixes.to_vec();
            sorted.sort();
            self.calls
                .lock()
                .expect("lock")
                .push(format!("bypass:{}", sorted.join(",")));
            Ok(())
        }

        fn set_strict_route(&mut self, enabled: bool) -> io::Result<()> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("strict:{enabled}"));
            Ok(())
        }

        fn remove_guard(&mut self) -> io::Result<()> {
            self.calls.lock().expect("lock").push("release".to_string());
            self.active = false;
            Ok(())
        }

        fn reconcile(
            &mut self,
            recorded_permits: &[SocketAddr],
            recorded_bypass_prefixes: &[String],
        ) -> io::Result<()> {
            let mut sorted: Vec<String> =
                recorded_permits.iter().map(ToString::to_string).collect();
            sorted.sort();
            let mut prefixes = recorded_bypass_prefixes.to_vec();
            prefixes.sort();
            self.calls.lock().expect("lock").push(format!(
                "reconcile:{}|{}",
                sorted.join(","),
                prefixes.join(",")
            ));
            self.active = false;
            Ok(())
        }

        fn retain_idle_guard(
            &mut self,
            permits: &[SocketAddr],
            prefixes: &[String],
        ) -> io::Result<()> {
            self.calls
                .lock()
                .expect("lock")
                .push(format!("hold:{permits:?}|{prefixes:?}"));
            self.active = true;
            Ok(())
        }

        fn is_active(&self) -> bool {
            self.active
        }
    }

    struct MockWintunBackend {
        receive: Vec<Option<Vec<u8>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        closed: Arc<Mutex<bool>>,
    }

    impl WintunBackend for MockWintunBackend {
        fn receive_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
            if self.receive.is_empty() {
                Ok(None)
            } else {
                Ok(self.receive.remove(0))
            }
        }

        fn send_packet(&mut self, packet: &[u8]) -> io::Result<WintunSend> {
            if packet.len() > 1000 {
                return Ok(WintunSend::DroppedRingFull);
            }
            self.sent.lock().expect("lock").push(packet.to_vec());
            Ok(WintunSend::Sent)
        }

        fn close(&mut self) {
            *self.closed.lock().expect("lock") = true;
        }
    }

    #[cfg(unix)]
    #[test]
    fn command_runner_returns_output_and_terminates_timed_out_commands() {
        let output = SystemRunner
            .run("sh", &["-c".to_string(), "printf ready".to_string()], None)
            .expect("short command");
        assert_eq!(output, "ready");

        let mut child = Command::new("sh")
            .args(["-c", "exec sleep 5"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sleep");
        let started = Instant::now();
        let error = wait_child_with_timeout(&mut child, Duration::from_millis(100))
            .expect_err("sleep must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "timeout did not terminate the child promptly"
        );
        assert!(child.try_wait().expect("wait").is_some());
    }

    #[test]
    fn privileged_commands_use_absolute_paths() {
        assert_eq!(
            windows_program("powershell"),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        );
        assert_eq!(windows_program("sc"), r"C:\Windows\System32\sc.exe");
        assert_eq!(windows_program("custom"), "custom");
        let call = powershell_call("Get-Date");
        assert_eq!(call.program, "powershell");
        assert!(call.args.iter().any(|argument| argument == "Get-Date"));
        assert!(
            call.args
                .iter()
                .any(|argument| argument == "-NonInteractive")
        );
    }

    #[test]
    fn route_firewall_dns_and_service_scripts_are_explicit() {
        let v4 = split_default_route_scripts("add", Family::V4, "ordonnanz").expect("v4 route");
        assert_eq!(v4.len(), 2);
        assert!(
            v4[0].contains("Set-NetIPInterface -InterfaceAlias 'ordonnanz' -InterfaceMetric 1")
        );
        assert!(v4[0].contains("New-NetRoute -DestinationPrefix '0.0.0.0/1'"));
        assert!(v4[1].contains("New-NetRoute -DestinationPrefix '128.0.0.0/1'"));
        assert!(v4[0].contains("-InterfaceAlias 'ordonnanz'"));
        assert!(v4[0].contains("-NextHop '0.0.0.0'"));
        let v6 = split_default_route_scripts("delete", Family::V6, "ordonnanz").expect("v6 route");
        assert!(v6[0].contains("Get-NetRoute -DestinationPrefix '::/1'"));
        assert!(v6[1].contains("Get-NetRoute -DestinationPrefix '8000::/1'"));
        assert!(v6[0].contains("Remove-NetRoute"));
        assert!(v6[0].contains("-InterfaceAlias 'ordonnanz'"));
        assert_eq!(
            split_default_prefixes(Family::V4),
            ["0.0.0.0/1", "128.0.0.0/1"]
        );
        assert_eq!(split_default_prefixes(Family::V6), ["::/1", "8000::/1"]);
        assert!(split_default_route_scripts("add", Family::V4, "bad\nalias").is_err());
        assert!(
            split_default_route_scripts("add", Family::V4, "it's").expect("quoted")[0]
                .contains("'it''s'")
        );
        assert!(split_default_route_scripts("replace", Family::V4, "x").is_err());
        let blackhole = blackhole_route_script("add").expect("blackhole");
        assert!(blackhole.contains("New-NetRoute -DestinationPrefix '::/0'"));
        assert!(blackhole.contains("-InterfaceIndex 1"));
        assert!(
            blackhole_route_script("delete")
                .expect("delete")
                .contains("Remove-NetRoute")
        );
        assert!(blackhole_route_script("nope").is_err());

        let drop = drop_rule_script();
        assert!(drop.contains("Set-NetFirewallProfile"));
        assert!(drop.contains("-DefaultOutboundAction Block"));
        assert!(drop.contains("Get-NetFirewallRule -DisplayName 'ordonnanz-*'"));
        assert!(
            !drop.contains("New-NetFirewallRule -DisplayName 'ordonnanz-allow-loopback'"),
            "Windows Firewall rejects loopback address rules"
        );
        let guarded = drop_rule_script_for_interface("ordnzt0").expect("guarded drop script");
        assert!(guarded.contains("-DisplayName 'ordonnanz-allow-tun'"));
        assert!(guarded.contains("-InterfaceAlias 'ordnzt0'"));
        assert!(guarded.contains("-DefaultOutboundAction Block"));
        assert!(drop_rule_script_for_interface("bad\nalias").is_err());
        let permit = permit_firewall_script(&[SocketAddr::from(([203, 0, 113, 9], 443))]);
        assert!(permit.contains("ordonnanz-allow-server-0"));
        assert!(permit.contains("-RemoteAddress '203.0.113.9'"));
        assert!(permit.contains("-RemotePort '443'"));
        assert!(restore_firewall_script().contains("-DefaultOutboundAction Allow"));

        let dns = dns_capture_script(&[IpAddr::from([127, 0, 0, 1])]);
        assert!(dns.contains("Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1'"));
        assert!(dns_capture_script(&[]).contains("Remove-DnsClientNrptRule"));
        let split = split_dns_script(&[(
            ".example.ir".to_string(),
            vec![IpAddr::from([10, 0, 0, 53])],
        )])
        .expect("split dns");
        assert!(split.contains("-Namespace '.example.ir'"));
        assert!(split.contains("-NameServers '10.0.0.53'"));
        assert!(split_dns_script(&[("bad\n".to_string(), vec![])]).is_err());

        let call = service_install_call(
            Path::new(r"C:\Program Files\Ordonnanz\ordonnanzd.exe"),
            Path::new(r"C:\ProgramData\Ordonnanz\state"),
        )
        .expect("service install");
        assert_eq!(call.program, "sc");
        assert_eq!(call.args[0], "create");
        assert!(call.args[3].contains(r#""C:\Program Files\Ordonnanz\ordonnanzd.exe" serve"#));
        assert_eq!(call.args[4], "start=");
        assert_eq!(call.args[5], "auto");
        assert!(service_install_call(Path::new(""), Path::new("state")).is_err());
        assert!(service_install_call(Path::new("a\"b"), Path::new("state")).is_err());
        assert_eq!(
            service_control_call("start").expect("start").args,
            vec!["start", "ordonnanzd"]
        );
        assert!(service_control_call("restart").is_err());
    }

    #[test]
    fn profile_switch_removes_old_permits_without_releasing_the_wfp_guard() {
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            RecordingRunner {
                calls: Arc::new(Mutex::new(Vec::new())),
            },
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordonnanz");
        platform.set_physical_interface("Ethernet");
        platform.install_drop_rule().expect("guard");
        for endpoint in ["192.0.2.2:443", "192.0.2.3:443"] {
            platform
                .install_permit(endpoint.parse().unwrap())
                .expect("permit");
        }
        let start = wfp_calls.lock().unwrap().len();
        platform.pause_profile_switch_bypass().expect("pause");
        platform.remove_permit().expect("remove one old permit");
        platform
            .remove_permit()
            .expect("remove the remaining permit");
        assert!(platform.wfp_guard_active());
        assert_eq!(
            &wfp_calls.lock().unwrap()[start..],
            ["bypass:", "permits:", "permits:", "permits:"]
        );
    }

    #[test]
    fn platform_bring_up_and_tear_down_issue_commands_and_record_state() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let platform_runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            platform_runner,
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordonnanz");
        platform.set_physical_interface("Ethernet");
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        ordonnanz_client_core::platform::bring_up(&mut platform, &plan).expect("bring up");
        let state = platform.state();
        assert!(state.drop_rule);
        assert!(state.drop_rule_persistent);
        assert!(platform.wfp_guard_active());
        assert_eq!(state.routed_families, vec![Family::V4]);
        assert_eq!(state.blocked_families, vec![Family::V6]);
        assert_eq!(state.dns_capture, vec![53]);
        assert_eq!(state.permits, vec![plan.server]);
        assert!(state.transport_protected);
        assert_eq!(state.resolver, Some(IpAddr::from([127, 0, 0, 1])));
        assert_eq!(
            *wfp_calls.lock().expect("wfp"),
            vec![
                "guard:ordonnanz".to_string(),
                "permits:203.0.113.9:443".to_string(),
            ]
        );

        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 3);
        assert!(recorded.iter().all(|call| call.program == "powershell"));
        let scripts: Vec<&str> = recorded
            .iter()
            .map(|call| call.args.last().expect("script").as_str())
            .collect();
        assert!(scripts[0].contains("New-NetRoute -DestinationPrefix '0.0.0.0/1'"));
        assert!(scripts[0].contains("New-NetRoute -DestinationPrefix '128.0.0.0/1'"));
        assert!(scripts[0].contains("-InterfaceIndex 1"));
        assert!(scripts[1].contains("Add-DnsClientNrptRule"));
        assert!(scripts[2].contains("-DestinationPrefix '203.0.113.9/32'"));
        for script in &scripts {
            assert!(!script.contains("Set-NetFirewallProfile"));
            assert!(!script.contains("New-NetFirewallRule"));
        }
        drop(recorded);

        platform
            .install_split_dns(&[(".ir".to_string(), vec![IpAddr::from([127, 0, 0, 1])])])
            .expect("split dns");
        {
            let recorded = calls.lock().expect("lock");
            assert!(
                recorded
                    .last()
                    .expect("split")
                    .args
                    .last()
                    .expect("script")
                    .contains("-Namespace '.ir'")
            );
        }

        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();
        ordonnanz_client_core::platform::tear_down(&mut platform).expect("tear down");
        let state = platform.state();
        assert!(state.drop_rule);
        assert!(state.routed_families.is_empty());
        assert!(state.blocked_families.is_empty());
        assert!(state.dns_capture.is_empty());
        assert!(state.permits.is_empty());
        assert!(!state.transport_protected);
        assert_eq!(
            *wfp_calls.lock().expect("wfp"),
            vec!["permits:".to_string()]
        );
        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 2);
        let scripts: Vec<&str> = recorded
            .iter()
            .map(|call| call.args.last().expect("script").as_str())
            .collect();
        assert!(scripts[0].contains("Get-NetRoute -DestinationPrefix '0.0.0.0/1'"));
        assert!(scripts[0].contains("Get-NetRoute -DestinationPrefix '128.0.0.0/1'"));
        assert!(scripts[0].contains("Get-NetRoute -DestinationPrefix '::/0'"));
        assert!(scripts[0].contains("Remove-DnsClientNrptRule"));
        assert!(scripts[1].contains("Get-NetRoute -DestinationPrefix '203.0.113.9/32'"));
        for script in &scripts {
            assert!(!script.contains("Set-NetFirewallProfile"));
            assert!(!script.contains("New-NetFirewallRule"));
        }
        drop(recorded);

        // Releasing the guard is explicit and happens only after routes/DNS/permits.
        wfp_calls.lock().expect("wfp").clear();
        platform.restore_host_firewall().expect("restore guard");
        assert!(!platform.state().drop_rule);
        assert!(!platform.wfp_guard_active());
        assert_eq!(*wfp_calls.lock().expect("wfp"), vec!["release".to_string()]);
    }

    #[test]
    fn remove_all_permits_batches_route_cleanup_into_one_script() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            RecordingRunner {
                calls: Arc::clone(&calls),
            },
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_physical_interface("Ethernet");
        let first = SocketAddr::from(([203, 0, 113, 9], 443));
        let second = SocketAddr::from(([198, 51, 100, 10], 8443));
        platform.install_permit(first).expect("first permit");
        platform.install_permit(second).expect("second permit");
        assert_eq!(platform.state().permits, vec![first, second]);
        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();

        platform.remove_all_permits().expect("remove permits");

        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        let script = recorded[0].args.last().expect("script");
        assert!(script.contains("DestinationPrefix '203.0.113.9/32'"));
        assert!(script.contains("DestinationPrefix '198.51.100.10/32'"));
        assert!(platform.state().permits.is_empty());
        assert_eq!(
            *wfp_calls.lock().expect("wfp"),
            vec!["permits:".to_string()]
        );
    }

    #[test]
    fn platform_rolls_back_permit_route_when_wfp_permit_update_fails() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut wfp = RecordingWfp::new(Arc::clone(&wfp_calls));
        wfp.fail_permits = true;
        let mut platform = WindowsPlatform::with_runner_and_wfp(runner, Box::new(wfp));
        platform.set_interface("ordnzt0");
        platform.set_physical_interface("Ethernet");
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        assert!(ordonnanz_client_core::platform::bring_up(&mut platform, &plan).is_err());
        assert!(platform.state().permits.is_empty());
        let recorded = calls.lock().expect("lock");
        let scripts: Vec<&str> = recorded
            .iter()
            .map(|call| call.args.last().expect("script").as_str())
            .collect();
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("New-NetRoute -DestinationPrefix '203.0.113.9/32'"))
        );
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("Get-NetRoute -DestinationPrefix '203.0.113.9/32'"))
        );
    }

    #[test]
    fn platform_deduplicates_bounds_and_revokes_direct_permits() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            runner,
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordnzt0");
        platform.set_physical_interface("Ethernet");
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        ordonnanz_client_core::platform::bring_up(&mut platform, &plan).expect("bring up");
        platform
            .install_permit(SocketAddr::from(([203, 0, 113, 9], 443)))
            .expect("duplicate permit is idempotent");
        assert_eq!(platform.state().permits.len(), 1);
        platform
            .install_permit(SocketAddr::from(([198, 51, 100, 7], 8443)))
            .expect("direct permit");
        assert_eq!(platform.state().permits.len(), 2);
        let scripts = calls
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|call| call.args.last().cloned())
            .collect::<Vec<_>>();
        let add_count = scripts
            .iter()
            .filter(|script| script.contains("New-NetRoute -DestinationPrefix '203.0.113.9/32'"))
            .count();
        assert_eq!(
            add_count, 1,
            "duplicate server permit route is not duplicated"
        );

        platform
            .remove_permit_destination(SocketAddr::from(([198, 51, 100, 7], 8443)))
            .expect("revoke direct permit");
        assert_eq!(
            platform.state().permits,
            vec![SocketAddr::from(([203, 0, 113, 9], 443))]
        );
        platform
            .remove_permit_destination(SocketAddr::from(([198, 51, 100, 7], 8443)))
            .expect("revoke is idempotent");
        let wfp = wfp_calls.lock().expect("wfp");
        assert!(
            wfp.iter()
                .any(|call| call == "permits:198.51.100.7:8443,203.0.113.9:443")
        );
        assert!(wfp.iter().any(|call| call == "permits:203.0.113.9:443"));
        drop(wfp);

        let mut too_many = WindowsPlatform::with_runner_and_wfp(
            RecordingRunner {
                calls: Arc::new(Mutex::new(Vec::new())),
            },
            Box::new(RecordingWfp::new(Arc::new(Mutex::new(Vec::new())))),
        );
        too_many.set_interface("ordnzt0");
        too_many.set_physical_interface("Ethernet");
        ordonnanz_client_core::platform::bring_up(&mut too_many, &plan).expect("guard");
        for index in 0..(MAX_WINDOWS_WFP_PERMITS - 1) {
            too_many
                .install_permit(SocketAddr::from(([198, 51, 100, 10], 1000 + index as u16)))
                .expect("within cap");
        }
        assert!(
            too_many
                .install_permit(SocketAddr::from(([198, 51, 100, 10], 9999)))
                .is_err()
        );
    }

    #[test]
    fn platform_rejects_unsupported_dns_ports_and_missing_interfaces() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let mut platform = WindowsPlatform::with_runner(runner);
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![5353],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Block,
        };
        assert!(matches!(
            platform.apply_routes(&plan),
            Err(PlatformError::Refused(_))
        ));
        assert!(matches!(
            platform.install_permit(plan.server),
            Err(PlatformError::Refused(_))
        ));
        assert!(matches!(
            platform.install_dns_capture(&[5353]),
            Err(PlatformError::Refused(_))
        ));
        platform.set_interface("ordonnanz");
        assert!(platform.install_dns_capture(&[53]).is_ok());
        assert!(platform.install_dns_capture(&[53, 853]).is_err());
        assert!(calls.lock().expect("lock").len() == 1);
    }

    #[test]
    fn address_permit_gateway_and_physical_route_helpers_are_validated() {
        let add = address_script("add", "ordnzt0", "10.0.0.2/24").expect("address add");
        assert!(add.contains("New-NetIPAddress -InterfaceAlias 'ordnzt0'"));
        assert!(add.contains("-IPAddress '10.0.0.2'"));
        assert!(add.contains("-PrefixLength 24"));
        let v6 = address_script("delete", "ordnzt0", "fd00::2/64").expect("address delete");
        assert!(v6.contains("-AddressFamily IPv6"));
        assert!(address_script("add", "ordnzt0", "10.0.0.2").is_err());
        assert!(address_script("add", "ordnzt0", "10.0.0.2/33").is_err());
        assert!(address_script("add", "bad\nalias", "10.0.0.2/24").is_err());
        assert!(address_script("noop", "ordnzt0", "10.0.0.2/24").is_err());

        let server =
            parse_permit_server(&["ip daddr 203.0.113.9 tcp dport 443 accept".to_string()])
                .expect("permit server");
        assert_eq!(server, SocketAddr::from(([203, 0, 113, 9], 443)));
        assert!(parse_permit_server(&["counter".to_string()]).is_none());

        let route =
            parse_physical_default_route("0.0.0.0/0|Ethernet|10.211.55.1\n::/0|Ethernet|fe80::1\n")
                .expect("physical route");
        let script = physical_default_route_script();
        assert!(script.contains("Get-NetAdapter"));
        assert!(script.contains("HardwareInterface"));
        assert!(script.contains("Wintun|TAP-Windows|WireGuard|Tailscale|OpenVPN|VPN|Tunnel"));
        assert!(script.contains("InterfaceAlias -in $physical"));
        assert!(script.contains("$physicalRoutes.Count -gt 0"));
        assert!(script.contains("InterfaceAlias -notin $virtual"));
        assert!(script.contains("(^|[-_ ])tun($|[-_ ])"));
        assert_eq!(route.interface.as_deref(), Some("Ethernet"));
        assert_eq!(route.gateway_v4, Some(IpAddr::from([10, 211, 55, 1])));
        assert_eq!(
            route.gateway_v6,
            Some("fe80::1".parse().expect("v6 gateway"))
        );
        assert!(parse_physical_default_route("0.0.0.0/0|bad\nalias|10.0.0.1").is_err());
        assert!(parse_physical_default_route("0.0.0.0/0|Ethernet|not-an-ip").is_err());
        assert!(parse_physical_default_route("10.0.0.0/8|Ethernet|10.0.0.1").is_err());

        let profiles =
            parse_firewall_profiles("Domain|NotConfigured\nPrivate|Block\nPublic|Allow\n")
                .expect("firewall snapshot");
        assert_eq!(profiles.len(), 3);
        assert_eq!(
            profiles[0],
            ("Domain".to_string(), "NotConfigured".to_string())
        );
        let restore = restore_firewall_profile_script(&profiles);
        assert!(restore.contains(
            "Set-NetFirewallProfile -Profile 'Domain' -DefaultOutboundAction NotConfigured"
        ));
        assert!(
            restore
                .contains("Set-NetFirewallProfile -Profile 'Private' -DefaultOutboundAction Block")
        );
        assert!(parse_firewall_profiles("Domain|NotConfigured\n").is_some());
        assert!(parse_firewall_profiles("Domain|bogus\n").is_none());
        assert!(parse_firewall_profiles("bad\n").is_none());
        assert!(parse_firewall_profiles("").is_none());

        {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let runner = RecordingRunner {
                calls: Arc::clone(&calls),
            };
            let wfp_calls = Arc::new(Mutex::new(Vec::new()));
            let mut platform = WindowsPlatform::with_runner_and_wfp(
                runner,
                Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
            );
            platform.set_interface("ordnzt0");
            platform.set_physical_interface("Ethernet");
            platform
                .install_drop_rule()
                .expect("WFP guard without firewall profile mutation");
            platform
                .install_permit(SocketAddr::from(([127, 0, 0, 1], 5353)))
                .expect("loopback permit");
            let recorded = calls.lock().expect("lock");
            assert!(
                recorded.is_empty(),
                "loopback permit and WFP guard must not run route or firewall scripts"
            );
            assert!(
                wfp_calls
                    .lock()
                    .expect("wfp")
                    .iter()
                    .any(|call| call == "permits:127.0.0.1:5353"),
                "loopback permit is passed to the WFP backend"
            );
        }

        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            runner,
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordnzt0");
        platform.set_physical_interface("Ethernet");
        platform.set_physical_gateways(
            Some(IpAddr::from([10, 211, 55, 1])),
            Some("fe80::1".parse().expect("v6 gateway")),
        );
        platform.apply_address("10.0.0.2/24").expect("address");
        platform
            .remove_address("10.0.0.2/24")
            .expect("address delete");
        platform.install_drop_rule().expect("WFP guard");
        platform
            .install_permit(SocketAddr::from(([203, 0, 113, 9], 443)))
            .expect("permit");
        // Repeating the same permit never duplicates the route or firewall rule.
        platform
            .install_permit(SocketAddr::from(([203, 0, 113, 9], 443)))
            .expect("permit idempotent");
        assert_eq!(platform.state().permits.len(), 1);
        let recorded = calls.lock().expect("lock");
        assert!(
            recorded
                .iter()
                .any(|call| call.args.last().is_some_and(|script| {
                    script.contains("New-NetRoute -DestinationPrefix '203.0.113.9/32'")
                        && script.contains("-NextHop '10.211.55.1'")
                }))
        );
        let install_count = recorded
            .iter()
            .filter(|call| {
                call.args
                    .last()
                    .is_some_and(|script| script.contains("-DestinationPrefix '203.0.113.9/32'"))
            })
            .count();
        assert_eq!(install_count, 1);
    }

    #[test]
    fn interface_conflict_and_primary_address_helpers_are_bounded_and_typed() {
        let runner = DnsOutputRunner("10.211.55.8\r\nfe80::1\r\n".to_string());
        assert_eq!(
            primary_interface_address_with_runner(&runner, "Ethernet", false)
                .expect("v4 source address"),
            "10.211.55.8".parse::<IpAddr>().expect("v4")
        );
        let v6_runner = DnsOutputRunner("fe80::1\r\n2001:db8::8\r\n".to_string());
        let script = primary_interface_address_script("Ethernet", true).expect("script");
        assert!(script.contains("Where-Object { $_.IPAddress -notlike 'fe80*' }"));
        assert!(primary_interface_address_script("bad\nalias", false).is_err());
        let _ = v6_runner;

        let warnings = parse_conflict_warnings(
            "weak-host|ordnzt0|send=Enabled|receive=Disabled\nhotspot|Local Area Connection* 1|Microsoft Wi-Fi Direct Virtual Adapter\nbogus\n",
        );
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("weak host send/receive"));
        assert!(warnings[0].contains("ordnzt0"));
        assert!(warnings[1].contains("Mobile Hotspot/ICS"));
        assert!(parse_conflict_warnings("").is_empty());
        let script = conflict_check_script("ordnzt0", "Ethernet").expect("conflict script");
        assert!(script.contains("WeakHostSend"));
        assert!(script.contains("Wi-Fi Direct|Mobile Hotspot"));
        assert!(conflict_check_script("bad\nalias", "Ethernet").is_err());
        let conflict_runner =
            DnsOutputRunner("weak-host|Ethernet|send=Enabled|receive=Enabled\n".to_string());
        assert_eq!(
            detect_interface_conflicts_with_runner(&conflict_runner, "ordnzt0", "Ethernet")
                .expect("conflicts")
                .len(),
            1
        );
    }

    #[test]
    fn platform_uses_split_routes_ipv6_tunnel_and_optional_bypass_prefixes() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            runner,
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordnzt0");
        platform.set_physical_interface("Ethernet");
        platform.set_physical_gateways(
            Some(IpAddr::from([10, 211, 55, 1])),
            Some("fe80::1".parse().expect("v6 gateway")),
        );
        let plan = TunnelPlan {
            families: vec![Family::V4],
            dns_capture: vec![53],
            server: SocketAddr::from(([203, 0, 113, 9], 443)),
            ipv6: Ipv6Policy::Tunnel,
        };
        ordonnanz_client_core::platform::bring_up(&mut platform, &plan).expect("bring up");
        assert_eq!(
            platform.state().routed_families,
            vec![Family::V4, Family::V6]
        );
        assert!(platform.state().blocked_families.is_empty());
        {
            let recorded = calls.lock().expect("lock");
            let scripts = recorded
                .iter()
                .filter_map(|call| call.args.last())
                .collect::<Vec<_>>();
            for prefix in ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
                assert!(
                    scripts
                        .iter()
                        .any(|script| script.contains(&format!("DestinationPrefix '{prefix}'"))),
                    "split route {prefix} is installed"
                );
            }
            assert!(
                !scripts
                    .iter()
                    .any(|script| script.contains("InterfaceIndex 1"))
            );
        }

        platform
            .apply_bypass_prefixes(
                &["192.168.0.0/16".to_string(), "fd00::/8".to_string()],
                false,
            )
            .expect("bypass prefixes");
        assert_eq!(
            platform.recovery_state().bypass_prefixes,
            vec!["192.168.0.0/16".to_string(), "fd00::/8".to_string()]
        );
        {
            let recorded = calls.lock().expect("lock");
            let scripts = recorded
                .iter()
                .filter_map(|call| call.args.last())
                .collect::<Vec<_>>();
            assert!(scripts.iter().any(|script| {
                script.contains("DestinationPrefix '192.168.0.0/16'")
                    && script.contains("-NextHop '10.211.55.1'")
            }));
            assert!(scripts.iter().any(|script| {
                script.contains("DestinationPrefix 'fd00::/8'")
                    && script.contains("-NextHop 'fe80::1'")
            }));
        }
        assert!(
            wfp_calls
                .lock()
                .expect("wfp")
                .iter()
                .any(|call| call == "bypass:192.168.0.0/16,fd00::/8")
        );
        assert!(
            platform
                .apply_bypass_prefixes(&["0.0.0.0/0".to_string()], false)
                .is_err()
        );

        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();
        platform.remove_routes().expect("remove routes");
        assert!(platform.recovery_state().bypass_prefixes.is_empty());
        let recorded = calls.lock().expect("lock");
        let scripts = recorded
            .iter()
            .filter_map(|call| call.args.last())
            .collect::<Vec<_>>();
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("DestinationPrefix '192.168.0.0/16'"))
        );
        assert!(
            scripts
                .iter()
                .any(|script| script.contains("DestinationPrefix 'fd00::/8'"))
        );
        assert!(
            wfp_calls
                .lock()
                .expect("wfp")
                .iter()
                .any(|call| call == "bypass:")
        );

        let mut nat64 = plan.clone();
        nat64.ipv6 = Ipv6Policy::Nat64;
        assert!(platform.apply_routes(&nat64).is_err());
    }

    #[test]
    fn platform_private_direct_permits_private_networks_without_os_bypass_routes() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut platform = WindowsPlatform::with_runner_and_wfp(
            runner,
            Box::new(RecordingWfp::new(Arc::clone(&wfp_calls))),
        );
        platform.set_interface("ordnzt0");
        platform.set_physical_interface("Ethernet");
        platform.set_physical_gateways(
            Some(IpAddr::from([10, 211, 55, 1])),
            Some("fe80::1".parse().expect("v6 gateway")),
        );
        platform.install_drop_rule().expect("guard");
        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();

        platform
            .apply_bypass_prefixes(&[], true)
            .expect("automatic private direct");
        {
            let recorded = calls.lock().expect("lock");
            let scripts = recorded
                .iter()
                .filter_map(|call| call.args.last())
                .collect::<Vec<_>>();
            assert!(
                !scripts.iter().any(|script| script.contains("New-NetRoute")),
                "automatic private direct must not install OS bypass routes"
            );
        }
        let mut expected = crate::PRIVATE_NETWORK_CIDRS
            .iter()
            .map(|prefix| (*prefix).to_string())
            .collect::<Vec<_>>();
        expected.sort();
        assert!(
            wfp_calls
                .lock()
                .expect("wfp")
                .iter()
                .any(|call| call == &format!("bypass:{}", expected.join(",")))
        );
        assert!(platform.recovery_state().bypass_prefixes.is_empty());

        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();
        platform
            .apply_bypass_prefixes(&["203.0.113.0/24".to_string()], true)
            .expect("custom and private");
        let mut combined = vec!["203.0.113.0/24".to_string()];
        combined.extend(
            crate::PRIVATE_NETWORK_CIDRS
                .iter()
                .map(|prefix| (*prefix).to_string()),
        );
        combined.sort();
        assert!(
            wfp_calls
                .lock()
                .expect("wfp")
                .iter()
                .any(|call| call == &format!("bypass:{}", combined.join(",")))
        );
        {
            let recorded = calls.lock().expect("lock");
            let scripts = recorded
                .iter()
                .filter_map(|call| call.args.last())
                .collect::<Vec<_>>();
            assert!(
                scripts
                    .iter()
                    .any(|script| { script.contains("DestinationPrefix '203.0.113.0/24'") })
            );
            assert!(
                !scripts
                    .iter()
                    .any(|script| script.contains("DestinationPrefix '192.168.0.0/16'")),
                "private ranges must not become explicit OS bypass routes"
            );
        }

        calls.lock().expect("lock").clear();
        wfp_calls.lock().expect("wfp").clear();
        platform
            .apply_bypass_prefixes(&["203.0.113.0/24".to_string()], false)
            .expect("disable private direct");
        assert!(
            wfp_calls
                .lock()
                .expect("wfp")
                .iter()
                .any(|call| call == "bypass:203.0.113.0/24")
        );
        assert_eq!(
            platform.recovery_state().bypass_prefixes,
            vec!["203.0.113.0/24".to_string()]
        );
        platform.remove_routes().expect("remove routes");
    }

    #[tokio::test]
    async fn wintun_device_moves_packets_and_drops_when_ring_is_full() {
        assert_eq!(
            WintunConfig::default().session_capacity,
            WINTUN_SESSION_CAPACITY
        );
        let sent = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(Mutex::new(false));
        let backend = MockWintunBackend {
            receive: vec![Some(b"inbound".to_vec()), Some(vec![1; 2000]), None],
            sent: Arc::clone(&sent),
            closed: Arc::clone(&closed),
        };
        let config = WintunConfig::default();
        let mut device = WintunDevice::new(&config, backend).expect("device");
        assert_eq!(device.name(), "ordonnanz");
        assert_eq!(device.mtu(), config.mtu);

        let mut buffer = [0_u8; 1500];
        assert_eq!(device.read_packet(&mut buffer).await.expect("read"), 7);
        assert_eq!(&buffer[..7], b"inbound");
        let mut small = [0_u8; 64];
        assert!(device.read_packet(&mut small).await.is_err());
        let mut empty = [0_u8; 64];
        assert_eq!(device.read_packet(&mut empty).await.expect("eof"), 0);

        device.write_packet(b"outbound").await.expect("send");
        assert_eq!(
            sent.lock().expect("lock").as_slice(),
            &[b"outbound".to_vec()]
        );
        // Oversized packet exceeds MTU and is rejected before the ring.
        assert!(device.write_packet(&vec![0_u8; 2000]).await.is_err());
        // Ring-full drops are silently accepted (never backpressure the engine).
        device
            .write_packet(&vec![0_u8; 1200])
            .await
            .expect("ring full drop");
        assert_eq!(
            sent.lock().expect("lock").len(),
            1,
            "dropped packet not queued"
        );
        drop(device);
        assert!(*closed.lock().expect("lock"), "device drop closes session");

        assert!(
            WintunConfig {
                adapter_name: String::new(),
                ..WintunConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            WintunConfig {
                session_capacity: 12345,
                ..WintunConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            WintunConfig {
                mtu: 100,
                ..WintunConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    struct DnsOutputRunner(String);

    impl CommandRunner for DnsOutputRunner {
        fn run(
            &self,
            _program: &str,
            _args: &[String],
            _stdin: Option<&str>,
        ) -> io::Result<String> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn windows_system_dns_servers_parse_and_filter_interface_addresses() {
        let runner = DnsOutputRunner(
            "192.168.1.1\r\n127.0.0.53\r\n\r\n2606:4700:4700::1111\r\nfe80::1\r\n".to_string(),
        );
        let parsed = query_system_dns_servers_with_runner(&runner, "Ethernet 2").expect("query");
        assert_eq!(
            parsed,
            vec![
                "192.168.1.1".parse::<IpAddr>().expect("v4"),
                "2606:4700:4700::1111".parse::<IpAddr>().expect("v6"),
            ]
        );
        let script = system_dns_servers_script("Ethernet 2").expect("script");
        assert!(script.contains("Get-DnsClientServerAddress -InterfaceAlias 'Ethernet 2'"));
        assert!(system_dns_servers_script("bad\nwired").is_err());
        assert_eq!(
            parse_windows_dns_servers("10.0.0.1 10.0.0.1\n0.0.0.0 224.0.0.251\n"),
            vec!["10.0.0.1".parse::<IpAddr>().expect("v4")]
        );
        let empty = DnsOutputRunner(String::new());
        assert!(
            query_system_dns_servers_with_runner(&empty, "Ethernet")
                .expect("empty query")
                .is_empty()
        );
    }

    #[test]
    fn guarded_windows_recovery_replaces_the_guard_without_releasing_it() {
        let runner = RecordingRunner {
            calls: Arc::new(Mutex::new(Vec::new())),
        };
        let mut wfp = RecordingWfp::new(Arc::new(Mutex::new(Vec::new())));
        let mut state = WindowsRecoveryState {
            wfp_guard: true,
            kill_switch: true,
            permits: vec!["203.0.113.9:443".parse().expect("permit")],
            bypass_prefixes: vec!["192.0.2.0/24".into()],
            ..WindowsRecoveryState::empty()
        };
        reconcile_windows_recovery_with_wfp(&runner, &mut wfp, &state).expect("retain guard");
        assert!(wfp.is_active());
        assert_eq!(
            *wfp.calls.lock().expect("wfp"),
            ["hold:[203.0.113.9:443]|[\"192.0.2.0/24\"]"]
        );
        state.kill_switch = false;
        reconcile_windows_recovery_with_wfp(&runner, &mut wfp, &state).expect("release guard");
        assert!(!wfp.is_active());
        assert_eq!(
            wfp.calls.lock().expect("wfp").last().expect("release"),
            "reconcile:203.0.113.9:443|192.0.2.0/24"
        );
    }

    #[test]
    fn recovery_reconciliation_removes_only_recorded_product_owned_state() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let state = WindowsRecoveryState {
            schema: crate::windows_recovery::WINDOWS_RECOVERY_SCHEMA,
            adapter_alias: Some("ordnzt0".to_string()),
            physical_alias: Some("Ethernet".to_string()),
            address: Some("10.0.0.2/30".to_string()),
            routed_families: vec!["v4".to_string()],
            ipv6_blocked: true,
            dns_capture: true,
            permits: vec!["203.0.113.9:443".parse().expect("permit")],
            firewall_guard: true,
            firewall_profiles: Some(vec![
                ("Domain".to_string(), "NotConfigured".to_string()),
                ("Private".to_string(), "Allow".to_string()),
                ("Public".to_string(), "Block".to_string()),
            ]),
            wfp_guard: true,
            kill_switch: false,
            bypass_prefixes: vec!["192.168.0.0/16".to_string()],
            strict_route: true,
        };
        let mut wfp = RecordingWfp::new(Arc::new(Mutex::new(Vec::new())));
        reconcile_windows_recovery_with_wfp(&runner, &mut wfp, &state).expect("reconcile");
        assert_eq!(
            *wfp.calls.lock().expect("wfp"),
            vec!["reconcile:203.0.113.9:443|192.168.0.0/16".to_string()]
        );
        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        let script = recorded[0].args.last().expect("script");
        assert!(script.contains("Get-NetFirewallRule -DisplayName 'ordonnanz-*'"));
        assert!(script.contains("Remove-NetFirewallRule"));
        assert!(script.contains(
            "Set-NetFirewallProfile -Profile 'Domain' -DefaultOutboundAction NotConfigured"
        ));
        assert!(
            script
                .contains("Set-NetFirewallProfile -Profile 'Private' -DefaultOutboundAction Allow")
        );
        assert!(script.contains("Get-NetRoute -DestinationPrefix '0.0.0.0/1'"));
        assert!(script.contains("Get-NetRoute -DestinationPrefix '128.0.0.0/1'"));
        assert!(script.contains("-InterfaceAlias 'ordnzt0' -NextHop '0.0.0.0'"));
        assert!(script.contains("Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex 1"));
        assert!(script.contains("Remove-NetIPAddress"));
        assert!(script.contains(
            "Get-NetRoute -DestinationPrefix '203.0.113.9/32' -InterfaceAlias 'Ethernet'"
        ));
        assert!(script.contains(
            "Get-NetRoute -DestinationPrefix '192.168.0.0/16' -InterfaceAlias 'Ethernet'"
        ));
        assert!(script.contains("Comment -eq 'ordonnanz'"));
        assert!(script.contains("Comment -eq 'ordonnanz-split'"));
        assert!(script.contains("Get-NetAdapter -Name 'ordnzt0'"));
        assert!(script.contains("InterfaceDescription -match 'Wintun|Ordonnanz'"));
        assert!(script.contains("Remove-NetAdapter"));
        assert!(script.ends_with("exit 0"));
        drop(recorded);

        let mut invalid = state.clone();
        invalid.adapter_alias = Some("bad'; Remove-NetRoute; '".to_string());
        assert!(reconcile_windows_recovery(&runner, &invalid).is_err());
    }

    #[test]
    fn orphaned_recovery_cleans_product_state_without_a_journal() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let runner = RecordingRunner {
            calls: Arc::clone(&calls),
        };
        let wfp_calls = Arc::new(Mutex::new(Vec::new()));
        let mut wfp = RecordingWfp::new(Arc::clone(&wfp_calls));
        reconcile_windows_orphaned_state_with_wfp(&runner, &mut wfp).expect("orphan cleanup");
        assert_eq!(*wfp_calls.lock().expect("wfp"), ["release"]);
        let recorded = calls.lock().expect("lock");
        assert_eq!(recorded.len(), 1);
        let script = recorded[0].args.last().expect("script");
        assert!(script.contains(
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction Allow"
        ));
        assert!(script.contains("Get-NetRoute -DestinationPrefix '::/0' -InterfaceIndex 1"));
        assert!(script.contains("$_.Name -like 'ordnzt*'"));
        assert!(script.contains("$_.Name -like 'ordonnanz*'"));
        assert!(script.contains(
            "Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue"
        ));
        assert!(script.contains(
            "Set-DnsClientServerAddress -InterfaceAlias $_.InterfaceAlias -ResetServerAddresses"
        ));
        assert!(script.contains("System32\\ipconfig.exe') /flushdns"));
        assert!(
            script.contains("$_.Namespace -contains '.' -and $_.NameServers -contains '127.0.0.1'")
        );
        assert!(script.contains("Remove-NetAdapter"));
        assert!(script.ends_with("exit 0"));
    }
}
