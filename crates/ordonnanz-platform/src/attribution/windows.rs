//! Windows IP Helper socket-owner table and executable image-path adapters.
//!
//! Invariants: lookups are read-only and local-only; socket tables come from
//! `GetExtendedTcpTable` / `GetExtendedUdpTable` and process identities from
//! `QueryFullProcessImageNameW`. A table or process access denial is reported as an explicit
//! miss, never guessed from a port or destination. Injectable table and image-path sources
//! keep the matching logic hermetic and testable on every host.

use std::net::{Ipv4Addr, SocketAddr};

use super::{
    AttributionTableError, ProcessIdentity, ProcessIdentityTable, SocketOwnerTable,
    SocketTransport, is_unspecified_endpoint, normalize_socket_addr, process_file_name,
    socket_tuple_matches,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TcpOwnerRow {
    pub(super) local: SocketAddr,
    pub(super) remote: SocketAddr,
    pub(super) pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UdpOwnerRow {
    pub(super) local: SocketAddr,
    pub(super) pid: u32,
}

/// Injectable source for Windows TCP/UDP owner tables.
pub(super) trait WindowsTableSource: Send + Sync {
    fn tcp_owners(&self) -> Result<Vec<TcpOwnerRow>, AttributionTableError>;
    fn udp_owners(&self) -> Result<Vec<UdpOwnerRow>, AttributionTableError>;
}

/// Injectable source for Windows process executable paths.
pub(super) trait ProcessImageSource: Send + Sync {
    fn image_path(&self, pid: u32) -> Result<Option<String>, AttributionTableError>;
}

/// Windows socket-owner table backed by IP Helper or an injected test source.
pub(super) struct WindowsSocketTable<S> {
    source: S,
}

#[cfg(test)]
impl<S: WindowsTableSource> WindowsSocketTable<S> {
    pub(super) fn with_source(source: S) -> Self {
        Self { source }
    }
}

#[cfg(target_os = "windows")]
impl WindowsSocketTable<NativeWindowsTables> {
    pub(super) fn new() -> Self {
        Self {
            source: NativeWindowsTables,
        }
    }
}

impl<S: WindowsTableSource> SocketOwnerTable for WindowsSocketTable<S> {
    fn owner_pid(
        &self,
        transport: SocketTransport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, AttributionTableError> {
        let local = normalize_socket_addr(local);
        let remote = normalize_socket_addr(remote);
        match transport {
            SocketTransport::Tcp => {
                let rows = self.source.tcp_owners()?;
                Ok(rows
                    .iter()
                    .find(|row| socket_tuple_matches(row.local, row.remote, local, remote, false))
                    .map(|row| row.pid))
            }
            SocketTransport::Udp => {
                let rows = self.source.udp_owners()?;
                Ok(rows
                    .iter()
                    .find(|row| udp_row_matches(row.local, local))
                    .map(|row| row.pid))
            }
        }
    }
}

/// Windows UDP owner tables only carry the local endpoint; unconnected sockets may be
/// bound to the wildcard address, so match the port and either the exact address or an
/// unspecified row address.
fn udp_row_matches(row_local: SocketAddr, local: SocketAddr) -> bool {
    let row_local = normalize_socket_addr(row_local);
    let local = normalize_socket_addr(local);
    row_local.port() == local.port()
        && (row_local.ip() == local.ip()
            || (row_local.ip().is_unspecified() && !is_unspecified_endpoint(local)))
}

/// Windows process identity lookup using `QueryFullProcessImageNameW` or an injected source.
pub(super) struct WindowsProcessTable<I> {
    source: I,
}

#[cfg(test)]
impl<I: ProcessImageSource> WindowsProcessTable<I> {
    pub(super) fn with_source(source: I) -> Self {
        Self { source }
    }
}

#[cfg(target_os = "windows")]
impl WindowsProcessTable<NativeProcessImages> {
    pub(super) fn new() -> Self {
        Self {
            source: NativeProcessImages,
        }
    }
}

impl<I: ProcessImageSource> ProcessIdentityTable for WindowsProcessTable<I> {
    fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
        let Some(path) = self.source.image_path(pid)? else {
            return Ok(None);
        };
        if path.trim().is_empty() {
            return Ok(None);
        }
        let Some(name) = process_file_name(&path) else {
            return Ok(None);
        };
        let name = name.to_string();
        Ok(Some(ProcessIdentity {
            name,
            executable_path: Some(path),
            bundle_id: None,
            pid,
        }))
    }
}

/// Decode a `MIB_*ROW_OWNER_PID` IPv4 address field (network byte order) into an address.
fn decode_ipv4_address(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(raw))
}

/// Decode a `MIB_*ROW_OWNER_PID` port field (low 16 bits in network byte order).
fn decode_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

#[cfg(target_os = "windows")]
mod native {
    use std::ffi::c_void;
    use std::mem::{offset_of, size_of};
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    use super::{
        ProcessImageSource, TcpOwnerRow, UdpOwnerRow, WindowsTableSource, decode_ipv4_address,
        decode_port,
    };
    use crate::attribution::AttributionTableError as TableError;

    const MAX_IMAGE_PATH_CHARS: usize = 32_768;

    fn map_win32_error(code: u32) -> TableError {
        if code == ERROR_ACCESS_DENIED {
            TableError::PermissionDenied
        } else {
            TableError::Failed
        }
    }

    fn fetch_table(
        mut call: impl FnMut(*mut c_void, *mut u32) -> u32,
    ) -> Result<Vec<usize>, TableError> {
        let mut size = 0_u32;
        // SAFETY: a null table pointer asks the IP Helper API only for the required byte
        // size and does not write to the table pointer.
        let first = call(ptr::null_mut(), &mut size);
        if first != 0 && first != ERROR_INSUFFICIENT_BUFFER {
            return Err(map_win32_error(first));
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        for _ in 0..3 {
            let words = (size as usize).div_ceil(size_of::<usize>());
            let mut buffer = vec![0_usize; words];
            let mut actual = size;
            // SAFETY: `buffer` is pointer-aligned and writable for at least `size` bytes;
            // Windows writes at most `actual` (initialized to `size`) bytes.
            let code = call(buffer.as_mut_ptr().cast(), &mut actual);
            if code == 0 {
                return Ok(buffer);
            }
            if code != ERROR_INSUFFICIENT_BUFFER {
                return Err(map_win32_error(code));
            }
            size = actual;
        }
        Err(TableError::Failed)
    }

    fn buffer_bytes(buffer: &[usize]) -> usize {
        buffer.len().saturating_mul(size_of::<usize>())
    }

    fn parse_tcp_v4(buffer: &[usize]) -> Vec<TcpOwnerRow> {
        if buffer.is_empty() {
            return Vec::new();
        }
        let base = buffer.as_ptr().cast::<u8>();
        let bytes = buffer_bytes(buffer);
        // SAFETY: the IP Helper call succeeded with at least a DWORD count header in the
        // aligned buffer; unaligned read is safe for any byte alignment.
        let count = unsafe { ptr::read_unaligned(base.cast::<u32>()) } as usize;
        let offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let stride = size_of::<MIB_TCPROW_OWNER_PID>();
        let mut rows = Vec::new();
        for index in 0..count {
            let at = offset + index.saturating_mul(stride);
            if at + stride > bytes {
                break;
            }
            // SAFETY: bounds were checked against the allocated buffer and the entry is a
            // plain-old-data MIB row read unaligned from its byte offset.
            let row = unsafe { ptr::read_unaligned(base.add(at).cast::<MIB_TCPROW_OWNER_PID>()) };
            rows.push(TcpOwnerRow {
                local: SocketAddr::new(
                    IpAddr::V4(decode_ipv4_address(row.dwLocalAddr)),
                    decode_port(row.dwLocalPort),
                ),
                remote: SocketAddr::new(
                    IpAddr::V4(decode_ipv4_address(row.dwRemoteAddr)),
                    decode_port(row.dwRemotePort),
                ),
                pid: row.dwOwningPid,
            });
        }
        rows
    }

    fn parse_tcp_v6(buffer: &[usize]) -> Vec<TcpOwnerRow> {
        if buffer.is_empty() {
            return Vec::new();
        }
        let base = buffer.as_ptr().cast::<u8>();
        let bytes = buffer_bytes(buffer);
        // SAFETY: the IP Helper call succeeded with at least a DWORD count header.
        let count = unsafe { ptr::read_unaligned(base.cast::<u32>()) } as usize;
        let offset = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        let stride = size_of::<MIB_TCP6ROW_OWNER_PID>();
        let mut rows = Vec::new();
        for index in 0..count {
            let at = offset + index.saturating_mul(stride);
            if at + stride > bytes {
                break;
            }
            // SAFETY: bounds were checked and the MIB IPv6 row is plain old data.
            let row = unsafe { ptr::read_unaligned(base.add(at).cast::<MIB_TCP6ROW_OWNER_PID>()) };
            rows.push(TcpOwnerRow {
                local: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                    decode_port(row.dwLocalPort),
                ),
                remote: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                    decode_port(row.dwRemotePort),
                ),
                pid: row.dwOwningPid,
            });
        }
        rows
    }

    fn parse_udp_v4(buffer: &[usize]) -> Vec<UdpOwnerRow> {
        if buffer.is_empty() {
            return Vec::new();
        }
        let base = buffer.as_ptr().cast::<u8>();
        let bytes = buffer_bytes(buffer);
        // SAFETY: the IP Helper call succeeded with at least a DWORD count header.
        let count = unsafe { ptr::read_unaligned(base.cast::<u32>()) } as usize;
        let offset = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        let stride = size_of::<MIB_UDPROW_OWNER_PID>();
        let mut rows = Vec::new();
        for index in 0..count {
            let at = offset + index.saturating_mul(stride);
            if at + stride > bytes {
                break;
            }
            // SAFETY: bounds were checked and the MIB UDP row is plain old data.
            let row = unsafe { ptr::read_unaligned(base.add(at).cast::<MIB_UDPROW_OWNER_PID>()) };
            rows.push(UdpOwnerRow {
                local: SocketAddr::new(
                    IpAddr::V4(decode_ipv4_address(row.dwLocalAddr)),
                    decode_port(row.dwLocalPort),
                ),
                pid: row.dwOwningPid,
            });
        }
        rows
    }

    fn parse_udp_v6(buffer: &[usize]) -> Vec<UdpOwnerRow> {
        if buffer.is_empty() {
            return Vec::new();
        }
        let base = buffer.as_ptr().cast::<u8>();
        let bytes = buffer_bytes(buffer);
        // SAFETY: the IP Helper call succeeded with at least a DWORD count header.
        let count = unsafe { ptr::read_unaligned(base.cast::<u32>()) } as usize;
        let offset = offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
        let stride = size_of::<MIB_UDP6ROW_OWNER_PID>();
        let mut rows = Vec::new();
        for index in 0..count {
            let at = offset + index.saturating_mul(stride);
            if at + stride > bytes {
                break;
            }
            // SAFETY: bounds were checked and the MIB IPv6 UDP row is plain old data.
            let row = unsafe { ptr::read_unaligned(base.add(at).cast::<MIB_UDP6ROW_OWNER_PID>()) };
            rows.push(UdpOwnerRow {
                local: SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                    decode_port(row.dwLocalPort),
                ),
                pid: row.dwOwningPid,
            });
        }
        rows
    }

    fn fetch_tcp_family(af: u16) -> Result<Vec<usize>, TableError> {
        fetch_table(|table, size| {
            // SAFETY: `table`/`size` are valid pointers supplied by `fetch_table`; the
            // remaining arguments are fixed IP Helper TCP table selectors.
            unsafe {
                GetExtendedTcpTable(table, size, 0, u32::from(af), TCP_TABLE_OWNER_PID_ALL, 0)
            }
        })
    }

    fn fetch_udp_family(af: u16) -> Result<Vec<usize>, TableError> {
        fetch_table(|table, size| {
            // SAFETY: `table`/`size` are valid pointers supplied by `fetch_table`; the
            // remaining arguments are fixed IP Helper UDP table selectors.
            unsafe { GetExtendedUdpTable(table, size, 0, u32::from(af), UDP_TABLE_OWNER_PID, 0) }
        })
    }

    pub(crate) struct NativeWindowsTables;

    impl WindowsTableSource for NativeWindowsTables {
        fn tcp_owners(&self) -> Result<Vec<TcpOwnerRow>, TableError> {
            let mut rows = Vec::new();
            let mut first_error = None;
            match fetch_tcp_family(AF_INET) {
                Ok(buffer) => rows.extend(parse_tcp_v4(&buffer)),
                Err(error) => first_error = Some(error),
            }
            match fetch_tcp_family(AF_INET6) {
                Ok(buffer) => rows.extend(parse_tcp_v6(&buffer)),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
            if rows.is_empty()
                && let Some(error) = first_error
            {
                return Err(error);
            }
            Ok(rows)
        }

        fn udp_owners(&self) -> Result<Vec<UdpOwnerRow>, TableError> {
            let mut rows = Vec::new();
            let mut first_error = None;
            match fetch_udp_family(AF_INET) {
                Ok(buffer) => rows.extend(parse_udp_v4(&buffer)),
                Err(error) => first_error = Some(error),
            }
            match fetch_udp_family(AF_INET6) {
                Ok(buffer) => rows.extend(parse_udp_v6(&buffer)),
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
            if rows.is_empty()
                && let Some(error) = first_error
            {
                return Err(error);
            }
            Ok(rows)
        }
    }

    pub(crate) struct NativeProcessImages;

    impl ProcessImageSource for NativeProcessImages {
        fn image_path(&self, pid: u32) -> Result<Option<String>, TableError> {
            // SAFETY: OpenProcess only requests query-limited access for a live PID and
            // returns null on failure; the handle is closed below before any return path.
            let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if process.is_null() {
                let code = std::io::Error::last_os_error()
                    .raw_os_error()
                    .map(|value| value as u32);
                if code == Some(ERROR_INVALID_PARAMETER) {
                    return Ok(None);
                }
                if code == Some(ERROR_ACCESS_DENIED) {
                    return Err(TableError::PermissionDenied);
                }
                return Err(TableError::Failed);
            }
            let mut buffer = vec![0_u16; MAX_IMAGE_PATH_CHARS];
            let mut length = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            // SAFETY: `process` is a live process handle, `buffer` is writable for
            // `length` UTF-16 code units, and `length` is a valid out pointer.
            let ok =
                unsafe { QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut length) };
            let error_code = if ok == 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .map(|value| value as u32)
            } else {
                None
            };
            // SAFETY: the process handle was returned by OpenProcess and is closed once.
            unsafe {
                CloseHandle(process);
            }
            if let Some(code) = error_code {
                if code == ERROR_INVALID_PARAMETER {
                    return Ok(None);
                }
                if code == ERROR_ACCESS_DENIED {
                    return Err(TableError::PermissionDenied);
                }
                return Err(TableError::Failed);
            }
            let written = usize::try_from(length).unwrap_or(0).min(buffer.len());
            if written == 0 {
                return Ok(None);
            }
            Ok(Some(String::from_utf16_lossy(&buffer[..written])))
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) use native::{NativeProcessImages, NativeWindowsTables};

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::attribution::{
        AttributionMiss, AttributionOutcome, AttributionResolver, AttributionTableError,
    };

    #[derive(Clone)]
    struct FakeWindowsTables {
        tcp: Arc<Mutex<Result<Vec<TcpOwnerRow>, AttributionTableError>>>,
        udp: Arc<Mutex<Result<Vec<UdpOwnerRow>, AttributionTableError>>>,
    }

    impl Default for FakeWindowsTables {
        fn default() -> Self {
            Self {
                tcp: Arc::new(Mutex::new(Ok(Vec::new()))),
                udp: Arc::new(Mutex::new(Ok(Vec::new()))),
            }
        }
    }

    impl WindowsTableSource for FakeWindowsTables {
        fn tcp_owners(&self) -> Result<Vec<TcpOwnerRow>, AttributionTableError> {
            self.tcp.lock().expect("tcp lock").clone()
        }

        fn udp_owners(&self) -> Result<Vec<UdpOwnerRow>, AttributionTableError> {
            self.udp.lock().expect("udp lock").clone()
        }
    }

    struct FakeImages {
        result: Mutex<Result<Option<String>, AttributionTableError>>,
    }

    impl FakeImages {
        fn new(result: Result<Option<String>, AttributionTableError>) -> Self {
            Self {
                result: Mutex::new(result),
            }
        }
    }

    impl ProcessImageSource for FakeImages {
        fn image_path(&self, _pid: u32) -> Result<Option<String>, AttributionTableError> {
            self.result.lock().expect("image lock").clone()
        }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    #[test]
    fn decodes_ipv4_and_port_network_order() {
        assert_eq!(
            decode_ipv4_address(0x0100_007f),
            Ipv4Addr::new(127, 0, 0, 1)
        );
        assert_eq!(
            decode_ipv4_address(0x0a00_000a),
            Ipv4Addr::new(10, 0, 0, 10)
        );
        assert_eq!(decode_port(0xbb01), 443);
        assert_eq!(decode_port(0x0000_901f), 8080);
    }

    #[test]
    fn injected_tcp_rows_cover_ipv4_ipv6_and_mapped_endpoints() {
        let tables = FakeWindowsTables::default();
        *tables.tcp.lock().expect("tcp") = Ok(vec![
            TcpOwnerRow {
                local: addr("10.0.31.0:40000"),
                remote: addr("203.1.113.10:443"),
                pid: 100,
            },
            TcpOwnerRow {
                local: addr("[2001:db8::10]:40001"),
                remote: addr("[2001:db8::20]:8443"),
                pid: 200,
            },
        ]);
        let table = WindowsSocketTable::with_source(tables);
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Tcp,
                    addr("10.0.31.0:40000"),
                    addr("203.1.113.10:443")
                )
                .expect("ipv4"),
            Some(100)
        );
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Tcp,
                    addr("[2001:db8::10]:40001"),
                    addr("[2001:db8::20]:8443")
                )
                .expect("ipv6"),
            Some(200)
        );
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Tcp,
                    addr("[::ffff:10.0.31.0]:40000"),
                    addr("[::ffff:203.1.113.10]:443")
                )
                .expect("mapped"),
            Some(100)
        );
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Tcp,
                    addr("10.0.31.0:40002"),
                    addr("203.1.113.10:443")
                )
                .expect("miss"),
            None
        );
    }

    #[test]
    fn injected_udp_rows_cover_wildcard_local_ipv6_and_misses() {
        let tables = FakeWindowsTables::default();
        *tables.udp.lock().expect("udp") = Ok(vec![
            UdpOwnerRow {
                local: addr("0.0.0.0:5353"),
                pid: 300,
            },
            UdpOwnerRow {
                local: addr("[::1]:5354"),
                pid: 400,
            },
        ]);
        let table = WindowsSocketTable::with_source(tables);
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Udp,
                    addr("192.0.2.5:5353"),
                    addr("0.0.0.0:0")
                )
                .expect("wildcard"),
            Some(300)
        );
        assert_eq!(
            table
                .owner_pid(SocketTransport::Udp, addr("[::1]:5354"), addr("[::]:0"))
                .expect("ipv6"),
            Some(400)
        );
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Udp,
                    addr("192.0.2.5:5355"),
                    addr("0.0.0.0:0")
                )
                .expect("miss"),
            None
        );
    }

    #[test]
    fn injected_table_and_process_permission_errors_are_explicit() {
        let tables = FakeWindowsTables::default();
        *tables.tcp.lock().expect("tcp") = Err(AttributionTableError::PermissionDenied);
        let table = WindowsSocketTable::with_source(tables);
        assert_eq!(
            table
                .owner_pid(
                    SocketTransport::Tcp,
                    addr("10.0.0.2:1"),
                    addr("203.0.113.10:443")
                )
                .expect_err("denied"),
            AttributionTableError::PermissionDenied
        );
        let processes = WindowsProcessTable::with_source(FakeImages::new(Err(
            AttributionTableError::PermissionDenied,
        )));
        assert_eq!(
            processes.identity(42).expect_err("denied"),
            AttributionTableError::PermissionDenied
        );
        let missing = WindowsProcessTable::with_source(FakeImages::new(Ok(None)));
        assert_eq!(missing.identity(42).expect("missing"), None);
    }

    #[test]
    fn process_table_resolves_name_and_full_executable_path() {
        let table = WindowsProcessTable::with_source(FakeImages::new(Ok(Some(
            r"C:\Program Files\Example App\Example.exe".to_string(),
        ))));
        let identity = table.identity(4242).expect("identity").expect("resolved");
        assert_eq!(identity.name, "Example.exe");
        assert_eq!(
            identity.executable_path.as_deref(),
            Some(r"C:\Program Files\Example App\Example.exe")
        );
        assert_eq!(identity.pid, 4242);
        assert_eq!(identity.bundle_id, None);
    }

    #[test]
    fn resolver_integrates_windows_tables_and_handles_pending_to_resolved() {
        let local = addr("10.0.0.2:50000");
        let remote = addr("203.0.113.10:443");
        let tables = FakeWindowsTables::default();
        let tables_for_source = tables.clone();
        let resolver = AttributionResolver::new(
            Arc::new(WindowsSocketTable::with_source(tables_for_source)) as _,
            Arc::new(WindowsProcessTable::with_source(FakeImages::new(Ok(Some(
                r"C:\Program Files\Example\Example.exe".to_string(),
            ))))) as _,
        );
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, local, remote),
            AttributionOutcome::Unknown(AttributionMiss::NoMatchingSocket)
        );
        *tables.tcp.lock().expect("tcp") = Ok(vec![TcpOwnerRow {
            local,
            remote,
            pid: 100,
        }]);
        match resolver.resolve(SocketTransport::Tcp, local, remote) {
            AttributionOutcome::Resolved(identity) => {
                assert_eq!(identity.name, "Example.exe");
                assert_eq!(identity.pid, 100);
            }
            other => panic!("expected resolved after table update, got {other:?}"),
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn self_process_identity_and_missing_process_are_explicit_on_windows() {
        let table = WindowsProcessTable::new();
        let identity = table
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
        let missing = table.identity(u32::MAX).expect("missing PID is explicit");
        assert!(missing.is_none(), "nonexistent PID resolves to no identity");
        let system = table.identity(4);
        assert!(
            matches!(
                system,
                Ok(_)
                    | Err(AttributionTableError::PermissionDenied)
                    | Err(AttributionTableError::Failed)
            ),
            "protected process path lookup is explicit: {system:?}"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_windows_tables_map_local_tcp_and_udp_sockets_to_this_process() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let table = WindowsSocketTable::new();
        let listener = TcpListener::bind("127.0.0.1:0").expect("tcp listener binds");
        let target = listener.local_addr().expect("listener address");
        let client = TcpStream::connect(target).expect("tcp client connects");
        let (server, _) = listener.accept().expect("tcp server accepts");
        let local = client.local_addr().expect("tcp local address");
        let remote = target;
        assert_eq!(
            table
                .owner_pid(SocketTransport::Tcp, local, remote)
                .expect("tcp table readable"),
            Some(std::process::id())
        );
        drop(client);
        drop(server);
        drop(listener);

        let socket = UdpSocket::bind("127.0.0.1:0").expect("udp socket binds");
        let local = socket.local_addr().expect("udp local address");
        let remote: SocketAddr = "127.0.0.1:9".parse().expect("udp remote");
        socket.connect(remote).expect("udp socket connects");
        assert_eq!(
            table
                .owner_pid(SocketTransport::Udp, local, remote)
                .expect("udp table readable"),
            Some(std::process::id())
        );

        let resolver = super::super::default_resolver();
        assert!(
            matches!(
                resolver.resolve(SocketTransport::Udp, local, remote),
                AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
            ),
            "default resolver resolves the live socket owner and excludes self"
        );
    }

    #[test]
    fn resolver_excludes_self_and_ordonnanz_exe_names() {
        let local = addr("10.0.0.2:50001");
        let remote = addr("203.0.113.10:443");
        let tables = FakeWindowsTables::default();
        *tables.tcp.lock().expect("tcp") = Ok(vec![
            TcpOwnerRow {
                local,
                remote,
                pid: std::process::id(),
            },
            TcpOwnerRow {
                local: addr("10.0.0.2:50002"),
                remote,
                pid: 333,
            },
        ]);
        let resolver = AttributionResolver::new(
            Arc::new(WindowsSocketTable::with_source(tables)),
            Arc::new(WindowsProcessTable::with_source(FakeImages::new(Ok(Some(
                r"C:\Program Files\Ordonnanz\OrdonnanzD.EXE".to_string(),
            ))))),
        );
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, local, remote),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );
        assert_eq!(
            resolver.resolve(SocketTransport::Tcp, addr("10.0.0.2:50002"), remote),
            AttributionOutcome::Unknown(AttributionMiss::ExcludedProcess)
        );
    }
}
