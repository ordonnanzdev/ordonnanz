//! macOS libproc socket and process table adapters.
//!
//! Invariants: libproc calls read only process metadata, every raw pointer is backed by a
//! sized stack/heap buffer for the duration of the call, and C strings are bounded before
//! conversion. Lookups report permission failures as explicit misses rather than guesses.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use libc::c_int;

use super::{
    AttributionTableError, ProcessIdentity, ProcessIdentityTable, SocketOwnerTable,
    SocketTransport, normalize_socket_addr, socket_tuple_matches,
};

const PROC_ALL_PIDS: u32 = 1;
const PROC_PIDLISTFDS: c_int = 1;
const PROC_PIDFDSOCKETINFO: c_int = 3;
const PROX_FDTYPE_SOCKET: u32 = 2;
const AF_INET: c_int = 2;
const AF_INET6: c_int = 30;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const INI_IPV4: u8 = 0x1;
const INI_IPV6: u8 = 0x2;
const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;
const PROC_PIDLISTFDS_RETRIES: usize = 2;
const SOCKET_SNAPSHOT_TTL: Duration = Duration::from_millis(750);
const MAX_SOCKET_SNAPSHOT_ROWS: usize = 16_384;

// Byte offsets inside struct socket_info for the fields used by attribution.
const PSI_TYPE: usize = 152;
const PSI_FAMILY: usize = 160;
const PSI_PROTO: usize = 240;
const INSI_FPORT: usize = 0;
const INSI_LPORT: usize = 4;
const INSI_VFLAG: usize = 24;
const INSI_FADDR: usize = 32;
const INSI_LADDR: usize = 48;
const IN4IN6_ADDR_OFFSET: usize = 12;

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

type CFAllocatorRef = *const c_void;
type CFURLRef = *const c_void;
type CFBundleRef = *const c_void;
type CFStringRef = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: CFAllocatorRef,
        buffer: *const u8,
        buf_len: isize,
        is_directory: u8,
    ) -> CFURLRef;
    fn CFBundleCreate(allocator: CFAllocatorRef, bundle_url: CFURLRef) -> CFBundleRef;
    fn CFBundleGetIdentifier(bundle: CFBundleRef) -> CFStringRef;
    fn CFStringGetLength(string: CFStringRef) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut u8,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFRelease(value: *const c_void);
}

unsafe extern "C" {
    fn proc_listpids(kind: u32, info: u32, buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    fn proc_pidfdinfo(
        pid: c_int,
        fd: c_int,
        flavor: c_int,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    fn proc_name(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
}

/// Faithful prefix of struct proc_fileinfo from sys/proc_info.h.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    open_flags: u32,
    status: u32,
    offset: i64,
    kind: i32,
    guard_flags: u32,
}

/// struct proc_fdinfo from sys/proc_info.h.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

/// struct socket_fdinfo with the socket_info bytes accessed at fixed verified offsets.
#[repr(C)]
#[derive(Clone, Copy)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: [u8; 768],
}

impl SocketFdInfo {
    fn zeroed() -> Self {
        Self {
            pfi: ProcFileInfo {
                open_flags: 0,
                status: 0,
                offset: 0,
                kind: 0,
                guard_flags: 0,
            },
            psi: [0_u8; 768],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SocketRow {
    transport: SocketTransport,
    local: SocketAddr,
    remote: SocketAddr,
    pid: u32,
}

struct SocketSnapshot {
    at: Instant,
    rows: Vec<SocketRow>,
    permission_denied: bool,
}

/// Snapshot-based macOS libproc socket owner table with a short cache window.
pub(super) struct MacosSocketTable {
    snapshot: Mutex<Option<SocketSnapshot>>,
}

impl MacosSocketTable {
    pub(super) fn new() -> Self {
        Self {
            snapshot: Mutex::new(None),
        }
    }

    fn lock_snapshot(&self) -> std::sync::MutexGuard<'_, Option<SocketSnapshot>> {
        match self.snapshot.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl SocketOwnerTable for MacosSocketTable {
    fn owner_pid(
        &self,
        transport: SocketTransport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, AttributionTableError> {
        let local = normalize_socket_addr(local);
        let remote = normalize_socket_addr(remote);
        let mut snapshot = self.lock_snapshot();
        let refresh = match snapshot.as_ref() {
            Some(existing) => existing.at.elapsed() >= SOCKET_SNAPSHOT_TTL,
            None => true,
        };
        if refresh {
            *snapshot = Some(scan_sockets()?);
        }
        let Some(existing) = snapshot.as_ref() else {
            return Ok(None);
        };
        if let Some(row) = existing.rows.iter().find(|row| {
            row.transport == transport
                && socket_tuple_matches(
                    row.local,
                    row.remote,
                    local,
                    remote,
                    transport == SocketTransport::Udp,
                )
        }) {
            return Ok(Some(row.pid));
        }
        if existing.permission_denied {
            Err(AttributionTableError::PermissionDenied)
        } else {
            Ok(None)
        }
    }
}

fn scan_sockets() -> Result<SocketSnapshot, AttributionTableError> {
    let pids = list_pids()?;
    let mut rows = Vec::new();
    let mut permission_denied = false;
    for pid in pids {
        let fds = match list_fds(pid) {
            Ok(fds) => fds,
            Err(AttributionTableError::PermissionDenied) => {
                permission_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        for fd in fds {
            if fd.proc_fdtype != PROX_FDTYPE_SOCKET {
                continue;
            }
            match read_socket_fd(pid, fd.proc_fd) {
                Ok(Some(row)) => {
                    if rows.len() < MAX_SOCKET_SNAPSHOT_ROWS {
                        rows.push(row);
                    }
                }
                Ok(None) => {}
                Err(AttributionTableError::PermissionDenied) => permission_denied = true,
                Err(_) => {}
            }
        }
    }
    Ok(SocketSnapshot {
        at: Instant::now(),
        rows,
        permission_denied,
    })
}

fn list_pids() -> Result<Vec<u32>, AttributionTableError> {
    // SAFETY: probing with a null buffer and zero size is documented to return the needed
    // byte count without writing through the pointer.
    let needed = unsafe { proc_listpids(PROC_ALL_PIDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(AttributionTableError::Failed);
    }
    let capacity = usize::try_from(needed)
        .map_err(|_| AttributionTableError::Failed)?
        .saturating_div(4)
        .saturating_add(64);
    let mut pids = vec![0_u32; capacity];
    let bytes_len = capacity
        .checked_mul(4)
        .and_then(|bytes| c_int::try_from(bytes).ok())
        .ok_or(AttributionTableError::Failed)?;
    // SAFETY: pids is a writable buffer of bytes_len bytes and stays alive across the call.
    let written = unsafe {
        proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr().cast::<c_void>(),
            bytes_len,
        )
    };
    if written < 0 {
        return Err(AttributionTableError::Failed);
    }
    let count = usize::try_from(written)
        .map_err(|_| AttributionTableError::Failed)?
        .saturating_div(4)
        .min(pids.len());
    pids.truncate(count);
    pids.retain(|pid| *pid != 0);
    Ok(pids)
}

fn list_fds(pid: u32) -> Result<Vec<ProcFdInfo>, AttributionTableError> {
    let pid_raw = c_int::try_from(pid).map_err(|_| AttributionTableError::Failed)?;
    for _ in 0..PROC_PIDLISTFDS_RETRIES {
        // SAFETY: null buffer with zero size probes the required byte count.
        let needed = unsafe { proc_pidinfo(pid_raw, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if needed <= 0 {
            return Err(map_libproc_error());
        }
        let capacity = usize::try_from(needed)
            .map_err(|_| AttributionTableError::Failed)?
            .saturating_div(std::mem::size_of::<ProcFdInfo>())
            .saturating_add(16);
        let mut fds = vec![
            ProcFdInfo {
                proc_fd: 0,
                proc_fdtype: 0,
            };
            capacity
        ];
        let bytes_len = capacity
            .checked_mul(std::mem::size_of::<ProcFdInfo>())
            .and_then(|bytes| c_int::try_from(bytes).ok())
            .ok_or(AttributionTableError::Failed)?;
        // SAFETY: fds is a writable buffer of bytes_len bytes and matches proc_fdinfo layout.
        let written = unsafe {
            proc_pidinfo(
                pid_raw,
                PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast::<c_void>(),
                bytes_len,
            )
        };
        if written < 0 {
            return Err(map_libproc_error());
        }
        let count = usize::try_from(written)
            .map_err(|_| AttributionTableError::Failed)?
            .saturating_div(std::mem::size_of::<ProcFdInfo>())
            .min(fds.len());
        if written > 0 {
            fds.truncate(count);
            return Ok(fds);
        }
    }
    Ok(Vec::new())
}

fn read_socket_fd(pid: u32, fd: i32) -> Result<Option<SocketRow>, AttributionTableError> {
    let pid_raw = c_int::try_from(pid).map_err(|_| AttributionTableError::Failed)?;
    let mut info = SocketFdInfo::zeroed();
    let size = c_int::try_from(std::mem::size_of::<SocketFdInfo>())
        .map_err(|_| AttributionTableError::Failed)?;
    // SAFETY: info is zeroed, writable and exactly size bytes for PROC_PIDFDSOCKETINFO.
    let written = unsafe {
        proc_pidfdinfo(
            pid_raw,
            fd,
            PROC_PIDFDSOCKETINFO,
            (&mut info as *mut SocketFdInfo).cast::<c_void>(),
            size,
        )
    };
    if written <= 0 {
        return match map_libproc_error() {
            AttributionTableError::PermissionDenied => Err(AttributionTableError::PermissionDenied),
            _ => Ok(None),
        };
    }
    Ok(parse_socket_info(pid, &info.psi))
}

fn parse_socket_info(pid: u32, psi: &[u8]) -> Option<SocketRow> {
    let family = read_i32(psi, PSI_FAMILY)?;
    let socket_type = read_i32(psi, PSI_TYPE)?;
    let transport = match socket_type {
        SOCK_STREAM => SocketTransport::Tcp,
        SOCK_DGRAM => SocketTransport::Udp,
        _ => return None,
    };
    let vflag = *psi.get(PSI_PROTO + INSI_VFLAG)?;
    let local_port = read_port(psi, PSI_PROTO + INSI_LPORT)?;
    let remote_port = read_port(psi, PSI_PROTO + INSI_FPORT)?;
    let local_ip = read_ip(psi, PSI_PROTO + INSI_LADDR, family, vflag)?;
    let remote_ip = read_ip(psi, PSI_PROTO + INSI_FADDR, family, vflag)?;
    Some(SocketRow {
        transport,
        local: SocketAddr::new(local_ip, local_port),
        remote: SocketAddr::new(remote_ip, remote_port),
        pid,
    })
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    let array: [u8; 4] = slice.try_into().ok()?;
    Some(i32::from_ne_bytes(array))
}

fn read_port(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    let array: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_be_bytes(array))
}

fn read_ip(bytes: &[u8], union_offset: usize, family: c_int, vflag: u8) -> Option<IpAddr> {
    if family == AF_INET6 && vflag & INI_IPV6 != 0 {
        let slice = bytes.get(union_offset..union_offset.checked_add(16)?)?;
        let array: [u8; 16] = slice.try_into().ok()?;
        return Some(IpAddr::V6(Ipv6Addr::from(array)));
    }
    if family == AF_INET && vflag & INI_IPV4 != 0 {
        let offset = union_offset.checked_add(IN4IN6_ADDR_OFFSET)?;
        let slice = bytes.get(offset..offset.checked_add(4)?)?;
        let array: [u8; 4] = slice.try_into().ok()?;
        return Some(IpAddr::V4(Ipv4Addr::from(array)));
    }
    None
}

fn map_libproc_error() -> AttributionTableError {
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => AttributionTableError::PermissionDenied,
        Some(libc::ESRCH | libc::ENOENT) => AttributionTableError::Unavailable,
        _ => match error.kind() {
            std::io::ErrorKind::PermissionDenied => AttributionTableError::PermissionDenied,
            std::io::ErrorKind::NotFound => AttributionTableError::Unavailable,
            _ => AttributionTableError::Failed,
        },
    }
}

/// macOS libproc process identity table.
pub(super) struct MacosProcessTable;

impl ProcessIdentityTable for MacosProcessTable {
    fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
        let pid_raw = c_int::try_from(pid).map_err(|_| AttributionTableError::Failed)?;
        let mut path_buffer = [0_u8; PROC_PIDPATHINFO_MAXSIZE];
        let buffer_len =
            u32::try_from(path_buffer.len()).map_err(|_| AttributionTableError::Failed)?;
        // SAFETY: path_buffer is writable and buffer_len matches its size.
        let path_len = unsafe {
            proc_pidpath(
                pid_raw,
                path_buffer.as_mut_ptr().cast::<c_void>(),
                buffer_len,
            )
        };
        if path_len <= 0 {
            return match map_libproc_error() {
                AttributionTableError::Unavailable => Ok(None),
                other => Err(other),
            };
        }
        let path_len = usize::try_from(path_len)
            .map_err(|_| AttributionTableError::Failed)?
            .min(path_buffer.len());
        let end = path_buffer[..path_len]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(path_len);
        let executable_path = String::from_utf8_lossy(&path_buffer[..end]).into_owned();
        if executable_path.is_empty() {
            return Ok(None);
        }

        let mut name_buffer = [0_u8; 64];
        // SAFETY: name_buffer is writable and its length is passed exactly.
        let name_len = unsafe {
            proc_name(
                pid_raw,
                name_buffer.as_mut_ptr().cast::<c_void>(),
                u32::try_from(name_buffer.len()).unwrap_or(64),
            )
        };
        let proc_name_value = if name_len > 0 {
            let len = usize::try_from(name_len)
                .unwrap_or(0)
                .min(name_buffer.len());
            let end = name_buffer[..len]
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(len);
            String::from_utf8_lossy(&name_buffer[..end])
                .trim()
                .to_string()
        } else {
            String::new()
        };
        let name = if proc_name_value.is_empty() {
            Path::new(&executable_path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            proc_name_value
        };
        if name.is_empty() {
            return Ok(None);
        }
        let bundle_id = bundle_id_for_executable(&executable_path);
        Ok(Some(ProcessIdentity {
            name,
            executable_path: Some(executable_path),
            bundle_id,
            pid,
        }))
    }
}

fn bundle_id_for_executable(executable_path: &str) -> Option<String> {
    let bundle_path = app_bundle_path(executable_path)?;
    bundle_id_for_bundle_path(&bundle_path)
}

fn app_bundle_path(executable_path: &str) -> Option<PathBuf> {
    Path::new(executable_path)
        .ancestors()
        .skip(1)
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.to_ascii_lowercase().ends_with(".app"))
        })
        .map(Path::to_path_buf)
}

fn bundle_id_for_bundle_path(bundle_path: &Path) -> Option<String> {
    let bytes = bundle_path.to_str()?.as_bytes();
    let len = isize::try_from(bytes.len()).ok()?;
    // SAFETY: bytes is a valid filesystem path for the call duration; CoreFoundation
    // returns retained objects released below with matching CFRelease calls.
    unsafe {
        let url = CFURLCreateFromFileSystemRepresentation(std::ptr::null(), bytes.as_ptr(), len, 1);
        if url.is_null() {
            return None;
        }
        let bundle = CFBundleCreate(std::ptr::null(), url);
        CFRelease(url);
        if bundle.is_null() {
            return None;
        }
        let identifier = CFBundleGetIdentifier(bundle);
        let result = if identifier.is_null() {
            None
        } else {
            cf_string_to_string(identifier)
        };
        CFRelease(bundle);
        result
    }
}

fn cf_string_to_string(string: CFStringRef) -> Option<String> {
    // SAFETY: string is a non-null CFStringRef owned by the bundle; the buffer size comes
    // from CFStringGetMaximumSizeForEncoding and is checked before allocation.
    unsafe {
        let length = CFStringGetLength(string);
        if length <= 0 {
            return None;
        }
        let max_size = CFStringGetMaximumSizeForEncoding(length, CF_STRING_ENCODING_UTF8);
        if max_size <= 0 || max_size > 1_048_576 {
            return None;
        }
        let mut buffer = vec![0_u8; usize::try_from(max_size).ok()?.saturating_add(1)];
        let capacity = isize::try_from(buffer.len()).ok()?;
        let copied = CFStringGetCString(
            string,
            buffer.as_mut_ptr(),
            capacity,
            CF_STRING_ENCODING_UTF8,
        );
        if copied == 0 {
            return None;
        }
        let end = buffer
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(buffer.len());
        Some(String::from_utf8_lossy(&buffer[..end]).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::net::UdpSocket;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn libproc_struct_layout_matches_sdk_offsets() {
        assert_eq!(std::mem::size_of::<ProcFileInfo>(), 24);
        assert_eq!(std::mem::size_of::<SocketFdInfo>(), 792);
        assert_eq!(std::mem::size_of::<SocketFdInfo>(), 24 + 768);
    }

    #[test]
    fn app_bundle_path_and_corefoundation_bundle_id_are_resolved() {
        assert_eq!(
            app_bundle_path("/Applications/Example.app/Contents/MacOS/Example")
                .as_deref()
                .and_then(|path| path.to_str()),
            Some("/Applications/Example.app")
        );
        assert!(app_bundle_path("/usr/bin/example").is_none());

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "ordonnanz-attribution-test-{}-{unique}",
            std::process::id()
        ));
        let bundle = root.join("Example.app");
        let macos_dir = bundle.join("Contents").join("MacOS");
        fs::create_dir_all(&macos_dir).expect("create synthetic app");
        fs::write(
            bundle.join("Contents").join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.example.attribution</string></dict></plist>
"#,
        )
        .expect("write synthetic Info.plist");
        let executable = macos_dir.join("Example");
        let executable_text = executable.to_string_lossy().into_owned();
        assert_eq!(
            bundle_id_for_executable(&executable_text).as_deref(),
            Some("org.example.attribution")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn self_process_identity_resolves_via_libproc() {
        let identity = MacosProcessTable
            .identity(std::process::id())
            .expect("self lookup succeeds")
            .expect("self process exists");
        assert_eq!(identity.pid, std::process::id());
        assert!(!identity.name.is_empty());
        assert!(
            identity
                .executable_path
                .as_deref()
                .is_some_and(|path| !path.is_empty())
        );
    }

    #[test]
    fn socket_scan_maps_a_local_udp_socket_to_this_process() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind udp socket");
        let local = socket.local_addr().expect("local addr");
        let remote: SocketAddr = "127.0.0.1:9".parse().expect("remote");
        socket.connect(remote).expect("connect udp socket");
        let table = MacosSocketTable::new();
        let owner = table
            .owner_pid(SocketTransport::Udp, local, remote)
            .expect("socket table readable")
            .expect("local socket matched");
        assert_eq!(owner, std::process::id());
    }
}
