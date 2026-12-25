//! Windows Filtering Platform (WFP) fail-closed outbound guard for ordonnanz.
//!
//! Invariants: guard and permit filters live in a dedicated persistent WFP sublayer keyed by
//! a fixed ordonnanz GUID with deterministic filter keys, so a helper crash leaves the guard
//! installed and startup/repair can remove only ordonnanz-owned filters. The guard blocks
//! outbound IPv4/IPv6 ALE connect authorizations and permits only loopback, DHCP, traffic
//! through the Wintun adapter (by interface LUID) and explicit server/direct permits; Windows
//! Firewall profile defaults are never modified. Backend operations are transactional and
//! roll back on any partial failure; recovery may commit known filter removal when unknown
//! residual allow filters keep the empty sublayer in use.

use std::io;
use std::net::SocketAddr;

/// Maximum number of distinct server/direct permit endpoints accepted by the Windows guard.
pub const MAX_WINDOWS_WFP_PERMITS: usize = 256;

/// Injectable WFP guard backend used by the Windows platform and hermetic tests.
pub trait WfpBackend: Send {
    /// Install the fail-closed guard plus always-on loopback/DHCP/Wintun permits.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the guard cannot be installed; no partial filters remain.
    fn ensure_guard(&mut self, tun_alias: Option<&str>) -> io::Result<()>;

    /// Replace the explicit server/direct permit filter set with `permits`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the permit filters cannot be updated transactionally.
    fn replace_permits(&mut self, permits: &[SocketAddr]) -> io::Result<()>;

    /// Replace the optional OS bypass CIDR permit filters.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when prefix filters cannot be updated transactionally.
    fn replace_bypass_prefixes(&mut self, prefixes: &[String]) -> io::Result<()>;

    /// Enable or disable strict-route WFP blocking of outbound port 53/853 traffic.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the strict-route filters cannot be updated.
    fn set_strict_route(&mut self, enabled: bool) -> io::Result<()>;

    /// Remove permit filters and release the guard sublayer/filters (clean disconnect).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when owned filters cannot be removed.
    fn remove_guard(&mut self) -> io::Result<()>;

    /// Remove all ordonnanz-owned WFP filters, including permits and bypass prefixes
    /// recorded in a recovery journal after a crash, without touching foreign filters.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when cleanup cannot be committed.
    fn reconcile(
        &mut self,
        recorded_permits: &[SocketAddr],
        recorded_bypass_prefixes: &[String],
    ) -> io::Result<()>;

    /// Reconcile the previous tunnel while keeping the disconnected guard in place.
    ///
    /// # Errors
    ///
    /// Returns an error when the backend cannot perform the guarded replacement.
    fn retain_idle_guard(
        &mut self,
        _recorded_permits: &[SocketAddr],
        _recorded_bypass_prefixes: &[String],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "persistent WFP guard unavailable",
        ))
    }

    /// Whether this backend currently believes the guard is installed.
    fn is_active(&self) -> bool;
}

/// Fallback backend used on non-Windows hosts; never silently pretends WFP is installed.
#[derive(Debug, Default)]
pub struct UnavailableWfpBackend;

impl WfpBackend for UnavailableWfpBackend {
    fn ensure_guard(&mut self, _tun_alias: Option<&str>) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform guard is only available on Windows",
        ))
    }

    fn replace_permits(&mut self, _permits: &[SocketAddr]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform guard is only available on Windows",
        ))
    }

    fn replace_bypass_prefixes(&mut self, _prefixes: &[String]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform guard is only available on Windows",
        ))
    }

    fn set_strict_route(&mut self, _enabled: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Filtering Platform guard is only available on Windows",
        ))
    }

    fn remove_guard(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn reconcile(
        &mut self,
        _recorded_permits: &[SocketAddr],
        _recorded_bypass_prefixes: &[String],
    ) -> io::Result<()> {
        Ok(())
    }

    fn is_active(&self) -> bool {
        false
    }
}

#[cfg(target_os = "windows")]
mod native {
    use super::{MAX_WINDOWS_WFP_PERMITS, WfpBackend};
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
        FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
        FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
        FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
        FWP_VALUE0_0, FWPM_ACTION0, FWPM_ACTION0_0, FWPM_CONDITION_ALE_APP_ID,
        FWPM_CONDITION_FLAGS, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_LOCAL_PORT,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE, FWPM_CONDITION_IP_PROTOCOL,
        FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
        FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_PERSISTENT,
        FWPM_FILTER0, FWPM_FILTER0_0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
        FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
        FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
        FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0,
        FwpmTransactionBegin0, FwpmTransactionCommit0,
    };
    use windows_sys::core::{GUID, PWSTR};

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
    const FWP_E_IN_USE: u32 = 0x8032_000A;

    const SUBLAYER_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0001);
    const GUARD_V4_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0002);
    const GUARD_V6_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0003);
    const LOOPBACK_V4_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0004);
    const LOOPBACK_V6_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0005);
    const TUN_V4_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0006);
    const TUN_V6_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0007);
    const DHCP_V4_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0008);
    const DHCP_V6_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0009);
    const STRICT_V4_DNS_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0010);
    const STRICT_V4_DOT_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0011);
    const STRICT_V6_DNS_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0012);
    const STRICT_V6_DOT_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0013);
    const STRICT_V4_DNS_TCP_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0014);
    const STRICT_V4_DOT_TCP_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0015);
    const STRICT_V6_DNS_TCP_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0016);
    const STRICT_V6_DOT_TCP_KEY: GUID = GUID::from_u128(0x7a6e_6164_6e6f_7264_0000_0000_0000_0017);

    const FIXED_FILTER_KEYS: [GUID; 16] = [
        GUARD_V4_KEY,
        GUARD_V6_KEY,
        LOOPBACK_V4_KEY,
        LOOPBACK_V6_KEY,
        TUN_V4_KEY,
        TUN_V6_KEY,
        DHCP_V4_KEY,
        DHCP_V6_KEY,
        STRICT_V4_DNS_KEY,
        STRICT_V4_DOT_KEY,
        STRICT_V6_DNS_KEY,
        STRICT_V6_DOT_KEY,
        STRICT_V4_DNS_TCP_KEY,
        STRICT_V4_DOT_TCP_KEY,
        STRICT_V6_DNS_TCP_KEY,
        STRICT_V6_DOT_TCP_KEY,
    ];

    const STRICT_ROUTE_KEYS: [GUID; 8] = [
        STRICT_V4_DNS_KEY,
        STRICT_V4_DOT_KEY,
        STRICT_V6_DNS_KEY,
        STRICT_V6_DOT_KEY,
        STRICT_V4_DNS_TCP_KEY,
        STRICT_V4_DOT_TCP_KEY,
        STRICT_V6_DNS_TCP_KEY,
        STRICT_V6_DOT_TCP_KEY,
    ];

    const WEIGHT_BLOCK: u8 = 1;
    const WEIGHT_DHCP: u8 = 4;
    const WEIGHT_ALWAYS: u8 = 8;
    const WEIGHT_STRICT: u8 = 11;
    const WEIGHT_PERMIT: u8 = 13;
    const WEIGHT_LOOPBACK: u8 = 14;

    struct EngineHandle(HANDLE);

    impl Drop for EngineHandle {
        fn drop(&mut self) {
            // SAFETY: the handle came from FwpmEngineOpen0 and is closed once.
            unsafe {
                FwpmEngineClose0(self.0);
            }
        }
    }

    fn fwpm_error(operation: &str, status: u32) -> io::Error {
        io::Error::other(format!("{operation} failed with WFP status 0x{status:08x}"))
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn open_engine() -> io::Result<EngineHandle> {
        open_session(0)
    }

    fn open_session(flags: u32) -> io::Result<EngineHandle> {
        let session = FWPM_SESSION0 {
            flags,
            ..Default::default()
        };
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: null server name, WinNT auth, no auth identity, a valid session pointer and a
        // writable handle out pointer are passed to FwpmEngineOpen0.
        let status = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        };
        if status != 0 || engine.is_null() {
            return Err(fwpm_error("FwpmEngineOpen0", status));
        }
        Ok(EngineHandle(engine))
    }

    fn begin_transaction(engine: HANDLE) -> io::Result<()> {
        // SAFETY: engine is a live WFP engine handle.
        let status = unsafe { FwpmTransactionBegin0(engine, 0) };
        if status != 0 {
            return Err(fwpm_error("FwpmTransactionBegin0", status));
        }
        Ok(())
    }

    fn commit_transaction(engine: HANDLE) -> io::Result<()> {
        // SAFETY: engine is a live WFP engine handle with an open transaction.
        let status = unsafe { FwpmTransactionCommit0(engine) };
        if status != 0 {
            return Err(fwpm_error("FwpmTransactionCommit0", status));
        }
        Ok(())
    }

    fn abort_transaction(engine: HANDLE) {
        // SAFETY: engine is a live WFP engine handle; aborting a closed transaction is safe.
        let _ = unsafe { FwpmTransactionAbort0(engine) };
    }

    fn ensure_sublayer(engine: HANDLE) -> io::Result<()> {
        let mut existing: *mut FWPM_SUBLAYER0 = ptr::null_mut();
        // SAFETY: engine is live and `existing` is a writable out pointer.
        let status = unsafe { FwpmSubLayerGetByKey0(engine, &SUBLAYER_KEY, &mut existing) };
        if status == 0 {
            if !existing.is_null() {
                // SAFETY: FwpmSubLayerGetByKey0 allocated this object for us; FwpmFreeMemory0
                // accepts a pointer to the owning pointer.
                unsafe {
                    FwpmFreeMemory0((&mut existing as *mut *mut FWPM_SUBLAYER0).cast());
                }
            }
            return Ok(());
        }
        let name = wide("Ordonnanz");
        let description = wide("ordonnanz fail-closed outbound guard");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_KEY,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_ptr() as PWSTR,
                description: description.as_ptr() as PWSTR,
            },
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: ptr::null_mut(),
            providerData: Default::default(),
            weight: 0xFFFF,
        };
        // SAFETY: `sublayer` and its display strings remain valid for the call.
        let status = unsafe { FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut()) };
        if status == 0 || status == FWP_E_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(fwpm_error("FwpmSubLayerAdd0", status))
        }
    }

    fn delete_filter_key(engine: HANDLE, key: &GUID) -> io::Result<()> {
        // SAFETY: engine is live and key is a valid GUID pointer.
        let status = unsafe { FwpmFilterDeleteByKey0(engine, key) };
        if status == 0 || status == FWP_E_FILTER_NOT_FOUND {
            Ok(())
        } else {
            Err(fwpm_error("FwpmFilterDeleteByKey0", status))
        }
    }

    fn delete_sublayer(engine: HANDLE) -> io::Result<()> {
        // SAFETY: engine is live and SUBLAYER_KEY is a valid GUID pointer.
        let status = unsafe { FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_KEY) };
        // FWP_E_IN_USE means an unknown residual permit/bypass filter still references the
        // sublayer. All blocking guard and strict-route keys were already deleted, so commit
        // their removal instead of rolling the guard back on this fail-closed recovery path.
        if status == 0 || status == FWP_E_SUBLAYER_NOT_FOUND || status == FWP_E_IN_USE {
            Ok(())
        } else {
            Err(fwpm_error("FwpmSubLayerDeleteByKey0", status))
        }
    }

    fn hash_guid(namespace: &[u8], socket: SocketAddr, protocol: u8) -> GUID {
        let mut first: u64 = 0xcbf2_9ce4_8422_2325;
        let mut second: u64 = 0x8422_2325_cbf2_9ce4;
        for byte in namespace
            .iter()
            .copied()
            .chain(socket.ip().to_string().bytes())
            .chain(socket.port().to_be_bytes())
            .chain(std::iter::once(protocol))
        {
            first ^= u64::from(byte);
            first = first.wrapping_mul(0x0000_0100_0000_01b3);
            second = second.rotate_left(5) ^ u64::from(byte);
            second = second.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        GUID::from_u128((u128::from(first) << 64) | u128::from(second))
    }

    fn permit_key(socket: SocketAddr, protocol: u8) -> GUID {
        hash_guid(b"ordonnanz:wfp:permit:v1:", socket, protocol)
    }

    fn permit_filter_keys(socket: SocketAddr) -> [GUID; 2] {
        [permit_key(socket, 6), permit_key(socket, 17)]
    }

    fn bypass_key(prefix: &str) -> GUID {
        let mut first: u64 = 0xcbf2_9ce4_8422_2325;
        let mut second: u64 = 0x8422_2325_cbf2_9ce4;
        for byte in b"ordonnanz:wfp:bypass:v1:"
            .iter()
            .copied()
            .chain(prefix.bytes())
        {
            first ^= u64::from(byte);
            first = first.wrapping_mul(0x0000_0100_0000_01b3);
            second = second.rotate_left(5) ^ u64::from(byte);
            second = second.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        }
        GUID::from_u128((u128::from(first) << 64) | u128::from(second))
    }

    fn delete_private_direct_filters(engine: HANDLE) -> io::Result<()> {
        for prefix in crate::PRIVATE_NETWORK_CIDRS {
            delete_filter_key(engine, &bypass_key(prefix))?;
        }
        Ok(())
    }

    fn parse_bypass_prefix(prefix: &str) -> io::Result<(IpAddr, u8)> {
        let (address, length) = prefix.split_once('/').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bypass prefix `{prefix}` must be CIDR form"),
            )
        })?;
        let address: IpAddr = address.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bypass prefix `{prefix}` has an invalid address"),
            )
        })?;
        let length: u8 = length.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bypass prefix `{prefix}` has an invalid prefix length"),
            )
        })?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if length == 0 || length > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bypass prefix `{prefix}` is outside the valid prefix range"),
            ));
        }
        Ok((address, length))
    }

    fn add_bypass_filter(engine: HANDLE, prefix: &str) -> io::Result<()> {
        let (address, length) = parse_bypass_prefix(prefix)?;
        let key = bypass_key(prefix);
        let (layer, spec, name) = match address {
            IpAddr::V4(ip) => {
                let mask = if length == 0 {
                    0_u32
                } else {
                    !0_u32 << (32 - u32::from(length))
                };
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    ConditionSpec {
                        field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        match_type: FWP_MATCH_EQUAL,
                        value: ConditionValue::V4 {
                            addr: u32::from_be_bytes(ip.octets()) & mask,
                            mask,
                        },
                    },
                    "IPv4",
                )
            }
            IpAddr::V6(ip) => (
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                ConditionSpec {
                    field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    value: ConditionValue::V6 {
                        addr: ip.octets(),
                        prefix_length: length,
                    },
                },
                "IPv6",
            ),
        };
        add_filter(
            engine,
            key,
            &format!("bypass {prefix} {name}"),
            layer,
            FWP_ACTION_PERMIT,
            WEIGHT_ALWAYS,
            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            &[spec],
        )
    }

    enum ConditionValue {
        Uint8(u8),
        Uint16(u16),
        Uint64(u64),
        FlagsUint32(u32),
        AppId(*mut FWP_BYTE_BLOB),
        V4 { addr: u32, mask: u32 },
        V6 { addr: [u8; 16], prefix_length: u8 },
    }

    struct ConditionSpec {
        field: GUID,
        match_type: i32,
        value: ConditionValue,
    }

    #[allow(clippy::too_many_arguments)]
    fn add_filter(
        engine: HANDLE,
        key: GUID,
        name: &str,
        layer: GUID,
        action: u32,
        weight: u8,
        flags: u32,
        specs: &[ConditionSpec],
    ) -> io::Result<()> {
        add_filter_with_lifetime(
            engine,
            key,
            name,
            layer,
            action,
            weight,
            FWPM_FILTER_FLAG_PERSISTENT | flags,
            specs,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn add_filter_with_lifetime(
        engine: HANDLE,
        key: GUID,
        name: &str,
        layer: GUID,
        action: u32,
        weight: u8,
        flags: u32,
        specs: &[ConditionSpec],
    ) -> io::Result<()> {
        let wide_name = wide(&format!("ordonnanz: {name}"));
        let mut keep_alive: Vec<Box<dyn std::any::Any>> = Vec::new();
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(specs.len());
        for spec in specs {
            let (kind, value) = match &spec.value {
                ConditionValue::AppId(blob) => (
                    FWP_BYTE_BLOB_TYPE,
                    FWP_CONDITION_VALUE0_0 { byteBlob: *blob },
                ),
                ConditionValue::Uint8(value) => {
                    (FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: *value })
                }
                ConditionValue::Uint16(value) => {
                    (FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: *value })
                }
                ConditionValue::Uint64(value) => {
                    let boxed = Box::new(*value);
                    let pointer = (&*boxed) as *const u64 as *mut u64;
                    keep_alive.push(boxed);
                    (FWP_UINT64, FWP_CONDITION_VALUE0_0 { uint64: pointer })
                }
                ConditionValue::FlagsUint32(value) => {
                    (FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: *value })
                }
                ConditionValue::V4 { addr, mask } => {
                    let mut boxed = Box::new(FWP_V4_ADDR_AND_MASK {
                        addr: *addr,
                        mask: *mask,
                    });
                    let pointer = (&mut *boxed) as *mut FWP_V4_ADDR_AND_MASK;
                    keep_alive.push(boxed);
                    (
                        FWP_V4_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: pointer,
                        },
                    )
                }
                ConditionValue::V6 {
                    addr,
                    prefix_length,
                } => {
                    let mut boxed = Box::new(FWP_V6_ADDR_AND_MASK {
                        addr: *addr,
                        prefixLength: *prefix_length,
                    });
                    let pointer = (&mut *boxed) as *mut FWP_V6_ADDR_AND_MASK;
                    keep_alive.push(boxed);
                    (
                        FWP_V6_ADDR_MASK,
                        FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: pointer,
                        },
                    )
                }
            };
            let match_type = match &spec.value {
                ConditionValue::FlagsUint32(_) => FWP_MATCH_FLAGS_ALL_SET,
                _ => spec.match_type,
            };
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: spec.field,
                matchType: match_type,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: kind,
                    Anonymous: value,
                },
            });
        }
        let filter = FWPM_FILTER0 {
            filterKey: key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: wide_name.as_ptr() as PWSTR,
                description: ptr::null_mut(),
            },
            flags,
            providerKey: ptr::null_mut(),
            providerData: Default::default(),
            layerKey: layer,
            subLayerKey: SUBLAYER_KEY,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: action,
                Anonymous: FWPM_ACTION0_0 {
                    filterType: GUID::from_u128(0),
                },
            },
            Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
            reserved: ptr::null_mut(),
            filterId: 0,
            effectiveWeight: FWP_VALUE0::default(),
        };
        let mut filter_id = 0_u64;
        // SAFETY: engine is live, the filter and every pointed-to condition value stay alive
        // for the duration of the call, and filter_id is writable.
        let status = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), &mut filter_id) };
        drop(conditions);
        drop(keep_alive);
        if status == 0 {
            Ok(())
        } else {
            Err(fwpm_error("FwpmFilterAdd0", status))
        }
    }

    fn interface_luid(alias: &str) -> io::Result<u64> {
        if alias.is_empty() || alias.len() > 128 || alias.chars().any(char::is_control) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows interface alias is invalid",
            ));
        }
        let name = wide(alias);
        let mut luid = NET_LUID_LH::default();
        // SAFETY: `name` is NUL-terminated and `luid` is writable.
        let status = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // SAFETY: ConvertInterfaceAliasToLuid initialized the LUID union value.
        Ok(unsafe { luid.Value })
    }

    fn add_permit_filters(engine: HANDLE, socket: SocketAddr, protocol: u8) -> io::Result<()> {
        add_endpoint_permit(engine, socket, protocol, None)
    }

    fn add_endpoint_permit(
        engine: HANDLE,
        socket: SocketAddr,
        protocol: u8,
        scope: Option<(u16, *mut FWP_BYTE_BLOB)>,
    ) -> io::Result<()> {
        let (layer, address_spec, address_name) = match socket.ip() {
            IpAddr::V4(ip) => (
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                ConditionSpec {
                    field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    value: ConditionValue::V4 {
                        addr: u32::from_be_bytes(ip.octets()),
                        mask: u32::MAX,
                    },
                },
                "IPv4",
            ),
            IpAddr::V6(ip) => (
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                ConditionSpec {
                    field: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    match_type: FWP_MATCH_EQUAL,
                    value: ConditionValue::V6 {
                        addr: ip.octets(),
                        prefix_length: 128,
                    },
                },
                "IPv6",
            ),
        };
        let mut specs = vec![
            address_spec,
            ConditionSpec {
                field: FWPM_CONDITION_IP_PROTOCOL,
                match_type: FWP_MATCH_EQUAL,
                value: ConditionValue::Uint8(protocol),
            },
            ConditionSpec {
                field: FWPM_CONDITION_IP_REMOTE_PORT,
                match_type: FWP_MATCH_EQUAL,
                value: ConditionValue::Uint16(socket.port()),
            },
        ];
        if let Some((port, app_id)) = scope {
            specs.push(ConditionSpec {
                field: FWPM_CONDITION_ALE_APP_ID,
                match_type: FWP_MATCH_EQUAL,
                value: ConditionValue::AppId(app_id),
            });
            specs.push(ConditionSpec {
                field: FWPM_CONDITION_IP_LOCAL_PORT,
                match_type: FWP_MATCH_EQUAL,
                value: ConditionValue::Uint16(port),
            });
        }
        let (key, flags) = if scope.is_some() {
            (GUID::from_u128(0), FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT)
        } else {
            (
                permit_key(socket, protocol),
                FWPM_FILTER_FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            )
        };
        add_filter_with_lifetime(
            engine,
            key,
            &format!("permit endpoint {protocol} {address_name}"),
            layer,
            FWP_ACTION_PERMIT,
            WEIGHT_PERMIT,
            flags,
            &specs,
        )
    }

    /// Temporary permit limited to one local port, remote endpoint and transport.
    /// Dropping this value closes its dynamic WFP session and removes the filter.
    pub struct WfpSocketPermit {
        _engine: EngineHandle,
    }

    // SAFETY: the owned RPC handle is used only to close its session when dropped.
    unsafe impl Send for WfpSocketPermit {}

    impl WfpSocketPermit {
        /// Permit a bound TCP or UDP socket for as long as this value is held.
        ///
        /// # Errors
        ///
        /// Returns an error if WFP refuses the dynamic filter.
        pub fn install(
            image: &OsStr,
            source_port: u16,
            destination: SocketAddr,
            udp: bool,
        ) -> io::Result<Self> {
            let engine = open_session(FWPM_SESSION_FLAG_DYNAMIC)?;
            let path: Vec<u16> = image.encode_wide().chain(std::iter::once(0)).collect();
            let mut app_id = ptr::null_mut();
            // SAFETY: the path is NUL terminated, and app_id is a writable out pointer.
            let status = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id) };
            if status != 0 || app_id.is_null() {
                return Err(fwpm_error("FwpmGetAppIdFromFileName0", status));
            }
            let result = add_endpoint_permit(
                engine.0,
                destination,
                if udp { 17 } else { 6 },
                Some((source_port, app_id)),
            );
            // SAFETY: FwpmGetAppIdFromFileName0 allocated this blob; FwpmFilterAdd0
            // copies the filter conditions before returning.
            unsafe { FwpmFreeMemory0((&mut app_id as *mut *mut FWP_BYTE_BLOB).cast()) };
            result?;
            Ok(Self { _engine: engine })
        }
    }

    /// Native persistent WFP backend for the Windows helper.
    #[derive(Debug, Default)]
    pub struct NativeWfpBackend {
        active: bool,
        strict_route: bool,
        permits: BTreeSet<SocketAddr>,
        bypass_prefixes: BTreeSet<String>,
    }

    impl NativeWfpBackend {
        /// Create an inactive native WFP backend.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }
        fn replace_guard(
            &mut self,
            tun_alias: Option<&str>,
            stale_permits: &[SocketAddr],
            stale_prefixes: &[String],
        ) -> io::Result<()> {
            let tun_luid = match tun_alias {
                Some(alias) => Some(interface_luid(alias)?),
                None => None,
            };
            let engine = open_engine()?;
            begin_transaction(engine.0)?;
            let outcome = (|| -> io::Result<()> {
                ensure_sublayer(engine.0)?;
                for permit in stale_permits {
                    for key in permit_filter_keys(*permit) {
                        delete_filter_key(engine.0, &key)?;
                    }
                }
                for prefix in stale_prefixes {
                    delete_filter_key(engine.0, &bypass_key(prefix))?;
                }
                delete_private_direct_filters(engine.0)?;
                for key in FIXED_FILTER_KEYS {
                    delete_filter_key(engine.0, &key)?;
                }
                add_filter(
                    engine.0,
                    GUARD_V4_KEY,
                    "block outbound IPv4 by default",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWP_ACTION_BLOCK,
                    WEIGHT_BLOCK,
                    0,
                    &[],
                )?;
                add_filter(
                    engine.0,
                    GUARD_V6_KEY,
                    "block outbound IPv6 by default",
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWP_ACTION_BLOCK,
                    WEIGHT_BLOCK,
                    0,
                    &[],
                )?;
                for (key, layer, name) in [
                    (LOOPBACK_V4_KEY, FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                    (LOOPBACK_V6_KEY, FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
                ] {
                    let specs = [ConditionSpec {
                        field: FWPM_CONDITION_FLAGS,
                        match_type: FWP_MATCH_FLAGS_ALL_SET,
                        value: ConditionValue::FlagsUint32(FWP_CONDITION_FLAG_IS_LOOPBACK),
                    }];
                    add_filter(
                        engine.0,
                        key,
                        &format!("permit loopback {name}"),
                        layer,
                        FWP_ACTION_PERMIT,
                        WEIGHT_LOOPBACK,
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        &specs,
                    )?;
                }
                for (key, layer, local_port, remote_port, name) in [
                    (DHCP_V4_KEY, FWPM_LAYER_ALE_AUTH_CONNECT_V4, 68, 67, "IPv4"),
                    (
                        DHCP_V6_KEY,
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        546,
                        547,
                        "IPv6",
                    ),
                ] {
                    let specs = [
                        ConditionSpec {
                            field: FWPM_CONDITION_IP_PROTOCOL,
                            match_type: FWP_MATCH_EQUAL,
                            value: ConditionValue::Uint8(17),
                        },
                        ConditionSpec {
                            field: FWPM_CONDITION_IP_LOCAL_PORT,
                            match_type: FWP_MATCH_EQUAL,
                            value: ConditionValue::Uint16(local_port),
                        },
                        ConditionSpec {
                            field: FWPM_CONDITION_IP_REMOTE_PORT,
                            match_type: FWP_MATCH_EQUAL,
                            value: ConditionValue::Uint16(remote_port),
                        },
                    ];
                    add_filter(
                        engine.0,
                        key,
                        &format!("permit DHCP {name}"),
                        layer,
                        FWP_ACTION_PERMIT,
                        WEIGHT_DHCP,
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        &specs,
                    )?;
                }
                if let Some(luid) = tun_luid {
                    for (key, layer, name) in [
                        (TUN_V4_KEY, FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
                        (TUN_V6_KEY, FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
                    ] {
                        let specs = [
                            ConditionSpec {
                                field: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                                match_type: FWP_MATCH_EQUAL,
                                value: ConditionValue::Uint64(luid),
                            },
                            ConditionSpec {
                                field: FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                                match_type: FWP_MATCH_EQUAL,
                                value: ConditionValue::Uint64(luid),
                            },
                        ];
                        add_filter(
                            engine.0,
                            key,
                            &format!("permit through Wintun {name}"),
                            layer,
                            FWP_ACTION_PERMIT,
                            WEIGHT_ALWAYS,
                            FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                            &specs,
                        )?;
                    }
                }
                Ok(())
            })();
            match outcome {
                Ok(()) => match commit_transaction(engine.0) {
                    Ok(()) => {
                        self.active = true;
                        self.strict_route = false;
                        self.permits.clear();
                        self.bypass_prefixes.clear();
                        Ok(())
                    }
                    Err(error) => {
                        abort_transaction(engine.0);
                        Err(error)
                    }
                },
                Err(error) => {
                    abort_transaction(engine.0);
                    Err(error)
                }
            }
        }
    }

    impl WfpBackend for NativeWfpBackend {
        fn ensure_guard(&mut self, tun_alias: Option<&str>) -> io::Result<()> {
            if self.active {
                return Ok(());
            }
            self.replace_guard(tun_alias, &[], &[])
        }

        fn retain_idle_guard(
            &mut self,
            recorded_permits: &[SocketAddr],
            recorded_bypass_prefixes: &[String],
        ) -> io::Result<()> {
            self.replace_guard(None, recorded_permits, recorded_bypass_prefixes)
        }

        fn replace_permits(&mut self, permits: &[SocketAddr]) -> io::Result<()> {
            if !self.active {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "WFP guard must be installed before permits are applied",
                ));
            }
            let next: BTreeSet<SocketAddr> = permits
                .iter()
                .copied()
                .filter(|permit| !permit.ip().is_loopback())
                .collect();
            if next.len() > MAX_WINDOWS_WFP_PERMITS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("at most {MAX_WINDOWS_WFP_PERMITS} Windows WFP permits are allowed"),
                ));
            }
            let engine = open_engine()?;
            begin_transaction(engine.0)?;
            let outcome = (|| -> io::Result<()> {
                for removed in self.permits.difference(&next) {
                    for key in permit_filter_keys(*removed) {
                        delete_filter_key(engine.0, &key)?;
                    }
                }
                for added in next.difference(&self.permits) {
                    for protocol in [6_u8, 17_u8] {
                        add_permit_filters(engine.0, *added, protocol)?;
                    }
                }
                Ok(())
            })();
            match outcome {
                Ok(()) => match commit_transaction(engine.0) {
                    Ok(()) => {
                        self.permits = next;
                        Ok(())
                    }
                    Err(error) => {
                        abort_transaction(engine.0);
                        Err(error)
                    }
                },
                Err(error) => {
                    abort_transaction(engine.0);
                    Err(error)
                }
            }
        }

        fn replace_bypass_prefixes(&mut self, prefixes: &[String]) -> io::Result<()> {
            if !self.active {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "WFP guard must be installed before bypass prefixes are applied",
                ));
            }
            let next: BTreeSet<String> = prefixes.iter().cloned().collect();
            for prefix in &next {
                parse_bypass_prefix(prefix)?;
            }
            let engine = open_engine()?;
            begin_transaction(engine.0)?;
            let outcome = (|| -> io::Result<()> {
                for removed in self.bypass_prefixes.difference(&next) {
                    delete_filter_key(engine.0, &bypass_key(removed))?;
                }
                for added in next.difference(&self.bypass_prefixes) {
                    add_bypass_filter(engine.0, added)?;
                }
                Ok(())
            })();
            match outcome {
                Ok(()) => match commit_transaction(engine.0) {
                    Ok(()) => {
                        self.bypass_prefixes = next;
                        Ok(())
                    }
                    Err(error) => {
                        abort_transaction(engine.0);
                        Err(error)
                    }
                },
                Err(error) => {
                    abort_transaction(engine.0);
                    Err(error)
                }
            }
        }

        fn set_strict_route(&mut self, enabled: bool) -> io::Result<()> {
            if !self.active {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "WFP guard must be installed before strict route is configured",
                ));
            }
            if self.strict_route == enabled {
                return Ok(());
            }
            let engine = open_engine()?;
            begin_transaction(engine.0)?;
            let outcome = (|| -> io::Result<()> {
                if enabled {
                    let entries = [
                        (
                            STRICT_V4_DNS_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            17_u8,
                            53_u16,
                        ),
                        (
                            STRICT_V4_DOT_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            17_u8,
                            853_u16,
                        ),
                        (
                            STRICT_V6_DNS_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            17_u8,
                            53_u16,
                        ),
                        (
                            STRICT_V6_DOT_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            17_u8,
                            853_u16,
                        ),
                        (
                            STRICT_V4_DNS_TCP_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            6_u8,
                            53_u16,
                        ),
                        (
                            STRICT_V4_DOT_TCP_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                            6_u8,
                            853_u16,
                        ),
                        (
                            STRICT_V6_DNS_TCP_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            6_u8,
                            53_u16,
                        ),
                        (
                            STRICT_V6_DOT_TCP_KEY,
                            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                            6_u8,
                            853_u16,
                        ),
                    ];
                    for (key, layer, protocol, port) in entries {
                        let specs = [
                            ConditionSpec {
                                field: FWPM_CONDITION_IP_PROTOCOL,
                                match_type: FWP_MATCH_EQUAL,
                                value: ConditionValue::Uint8(protocol),
                            },
                            ConditionSpec {
                                field: FWPM_CONDITION_IP_REMOTE_PORT,
                                match_type: FWP_MATCH_EQUAL,
                                value: ConditionValue::Uint16(port),
                            },
                        ];
                        add_filter(
                            engine.0,
                            key,
                            &format!(
                                "strict route block {} port {port}",
                                if protocol == 6 { "TCP" } else { "UDP" }
                            ),
                            layer,
                            FWP_ACTION_BLOCK,
                            WEIGHT_STRICT,
                            0,
                            &specs,
                        )?;
                    }
                } else {
                    for key in STRICT_ROUTE_KEYS {
                        delete_filter_key(engine.0, &key)?;
                    }
                }
                Ok(())
            })();
            match outcome {
                Ok(()) => match commit_transaction(engine.0) {
                    Ok(()) => {
                        self.strict_route = enabled;
                        Ok(())
                    }
                    Err(error) => {
                        abort_transaction(engine.0);
                        Err(error)
                    }
                },
                Err(error) => {
                    abort_transaction(engine.0);
                    Err(error)
                }
            }
        }

        fn remove_guard(&mut self) -> io::Result<()> {
            self.reconcile(&[], &[])
        }

        fn reconcile(
            &mut self,
            recorded_permits: &[SocketAddr],
            recorded_bypass_prefixes: &[String],
        ) -> io::Result<()> {
            let engine = open_engine()?;
            begin_transaction(engine.0)?;
            let outcome = (|| -> io::Result<()> {
                for key in FIXED_FILTER_KEYS {
                    delete_filter_key(engine.0, &key)?;
                }
                let mut all_permits: BTreeSet<SocketAddr> = self.permits.clone();
                all_permits.extend(recorded_permits.iter().copied());
                for permit in all_permits {
                    if permit.ip().is_loopback() {
                        continue;
                    }
                    for key in permit_filter_keys(permit) {
                        delete_filter_key(engine.0, &key)?;
                    }
                }
                let mut all_prefixes = self.bypass_prefixes.clone();
                all_prefixes.extend(recorded_bypass_prefixes.iter().cloned());
                for prefix in all_prefixes {
                    if parse_bypass_prefix(&prefix).is_ok() {
                        delete_filter_key(engine.0, &bypass_key(&prefix))?;
                    }
                }
                delete_private_direct_filters(engine.0)?;
                delete_sublayer(engine.0)?;
                Ok(())
            })();
            match outcome {
                Ok(()) => match commit_transaction(engine.0) {
                    Ok(()) => {
                        self.active = false;
                        self.strict_route = false;
                        self.permits.clear();
                        self.bypass_prefixes.clear();
                        Ok(())
                    }
                    Err(error) => {
                        abort_transaction(engine.0);
                        Err(error)
                    }
                },
                Err(error) => {
                    abort_transaction(engine.0);
                    Err(error)
                }
            }
        }

        fn is_active(&self) -> bool {
            self.active
        }
    }
}

#[cfg(target_os = "windows")]
pub use native::{NativeWfpBackend, WfpSocketPermit};
