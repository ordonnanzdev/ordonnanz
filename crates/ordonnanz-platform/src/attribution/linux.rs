//! Linux /proc socket and process table adapters.
//!
//! Invariants: parsing is pure over procfs text; lookups read only world-readable procfs
//! metadata, never open process memory or command lines, and report permission failures
//! instead of guessing an identity.

use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use super::{
    AttributionTableError, ProcessIdentity, ProcessIdentityTable, SocketOwnerTable,
    SocketTransport, is_unspecified_endpoint, normalize_socket_addr, same_endpoint,
};

/// Parse one procfs hex address pair (address:port).
fn parse_proc_address(raw: &str, ipv6: bool) -> Option<SocketAddr> {
    let (address, port) = raw.split_once(':')?;
    if port.len() != 4 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    if ipv6 {
        if address.len() != 32 {
            return None;
        }
        let mut bytes = [0_u8; 16];
        for (index, chunk) in address.as_bytes().chunks_exact(8).enumerate() {
            let word = std::str::from_utf8(chunk).ok()?;
            let word = u32::from_str_radix(word, 16).ok()?;
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        Some(SocketAddr::new(
            std::net::IpAddr::V6(Ipv6Addr::from(bytes)),
            port,
        ))
    } else {
        if address.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(address, 16).ok()?;
        Some(SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::from(word.to_le_bytes())),
            port,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcNetSocket {
    local: SocketAddr,
    remote: SocketAddr,
    inode: u64,
}

fn parse_proc_net(content: &str, ipv6: bool) -> Vec<ProcNetSocket> {
    let mut rows = Vec::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 || fields[0] == "sl" {
            continue;
        }
        let Some(local) = parse_proc_address(fields[1], ipv6) else {
            continue;
        };
        let Some(remote) = parse_proc_address(fields[2], ipv6) else {
            continue;
        };
        let Ok(inode) = fields[9].parse::<u64>() else {
            continue;
        };
        if inode == 0 {
            continue;
        }
        rows.push(ProcNetSocket {
            local,
            remote,
            inode,
        });
    }
    rows
}

fn row_matches(
    row: &ProcNetSocket,
    transport: SocketTransport,
    local: SocketAddr,
    remote: SocketAddr,
) -> bool {
    same_endpoint(row.local, local)
        && (same_endpoint(row.remote, remote)
            || (transport == SocketTransport::Udp && is_unspecified_endpoint(row.remote)))
}

fn map_read_dir_error(error: &std::io::Error) -> AttributionTableError {
    match error.kind() {
        ErrorKind::PermissionDenied => AttributionTableError::PermissionDenied,
        ErrorKind::NotFound => AttributionTableError::Unavailable,
        _ => AttributionTableError::Failed,
    }
}

fn find_inode_owner(root: &Path, inode: u64) -> Result<Option<u32>, AttributionTableError> {
    let wanted = format!("socket:[{inode}]");
    let mut permission_denied = false;
    let entries = fs::read_dir(root).map_err(|error| map_read_dir_error(&error))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(pid_text) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let fd_dir = root.join(pid_text).join("fd");
        let fds = match fs::read_dir(&fd_dir) {
            Ok(fds) => fds,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                permission_denied = true;
                continue;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(_) => continue,
        };
        for fd in fds {
            let Ok(fd) = fd else {
                continue;
            };
            let Ok(target) = fs::read_link(fd.path()) else {
                continue;
            };
            if target.to_string_lossy() == wanted {
                return Ok(Some(pid));
            }
        }
    }
    if permission_denied {
        Err(AttributionTableError::PermissionDenied)
    } else {
        Ok(None)
    }
}

/// Linux socket table reading /proc/net and /proc/<pid>/fd inode links.
pub(super) struct LinuxSocketTable {
    root: PathBuf,
}

impl LinuxSocketTable {
    pub(super) fn new() -> Self {
        Self {
            root: PathBuf::from("/proc"),
        }
    }
}

impl SocketOwnerTable for LinuxSocketTable {
    fn owner_pid(
        &self,
        transport: SocketTransport,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Option<u32>, AttributionTableError> {
        let local = normalize_socket_addr(local);
        let remote = normalize_socket_addr(remote);
        let files: [(&str, bool); 2] = match transport {
            SocketTransport::Tcp => [("net/tcp", false), ("net/tcp6", true)],
            SocketTransport::Udp => [("net/udp", false), ("net/udp6", true)],
        };
        let mut rows = Vec::new();
        let mut permission_denied = false;
        for (relative, ipv6) in files {
            match fs::read_to_string(self.root.join(relative)) {
                Ok(content) => rows.extend(parse_proc_net(&content, ipv6)),
                Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                    permission_denied = true;
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(_) => return Err(AttributionTableError::Failed),
            }
        }
        let Some(row) = rows
            .iter()
            .find(|row| row_matches(row, transport, local, remote))
        else {
            return if permission_denied {
                Err(AttributionTableError::PermissionDenied)
            } else {
                Ok(None)
            };
        };
        find_inode_owner(&self.root, row.inode)
    }
}

/// Linux process table reading /proc/<pid>/exe and /proc/<pid>/comm.
pub(super) struct LinuxProcessTable {
    root: PathBuf,
}

impl LinuxProcessTable {
    pub(super) fn new() -> Self {
        Self {
            root: PathBuf::from("/proc"),
        }
    }
}

impl ProcessIdentityTable for LinuxProcessTable {
    fn identity(&self, pid: u32) -> Result<Option<ProcessIdentity>, AttributionTableError> {
        let pid_dir = self.root.join(pid.to_string());
        let exe = match fs::read_link(pid_dir.join("exe")) {
            Ok(path) => Some(path.to_string_lossy().into_owned()),
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return Err(AttributionTableError::PermissionDenied);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(AttributionTableError::Failed),
        };
        let comm_name = fs::read_to_string(pid_dir.join("comm"))
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|name| !name.is_empty());
        let exe_name = exe.as_deref().and_then(|path| {
            Path::new(path)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        let name = match comm_name.or(exe_name) {
            Some(name) => name,
            None => return Ok(None),
        };
        Ok(Some(ProcessIdentity {
            name,
            executable_path: exe,
            bundle_id: None,
            pid,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_proc_net_rows() {
        let ipv4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0200000A:9C40 0A7100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 42424 1\n";
        let rows = parse_proc_net(ipv4, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0],
            ProcNetSocket {
                local: "10.0.0.2:40000".parse().expect("local"),
                remote: "203.0.113.10:443".parse().expect("remote"),
                inode: 42424,
            }
        );

        let ipv6 = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 77 1\n";
        let rows = parse_proc_net(ipv6, true);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].local,
            "[::1]:8080".parse::<SocketAddr>().expect("loopback")
        );
        assert_eq!(rows[0].remote, "[::]:0".parse().expect("unspecified"));
        assert_eq!(rows[0].inode, 77);

        assert!(parse_proc_address("not-hex:0050", false).is_none());
        assert!(parse_proc_address("0100007F:005", false).is_none());
    }

    #[test]
    fn proc_net_row_matching_honors_transport_and_unspecified_udp_remote() {
        let row = ProcNetSocket {
            local: "10.0.0.2:40000".parse().expect("local"),
            remote: "203.0.113.10:443".parse().expect("remote"),
            inode: 5,
        };
        assert!(row_matches(
            &row,
            SocketTransport::Tcp,
            "10.0.0.2:40000".parse().expect("local"),
            "203.0.113.10:443".parse().expect("remote")
        ));
        assert!(!row_matches(
            &row,
            SocketTransport::Tcp,
            "10.0.0.2:40000".parse().expect("local"),
            "198.51.100.1:443".parse().expect("remote")
        ));
        let udp_unconnected = ProcNetSocket {
            local: "10.0.0.2:40001".parse().expect("local"),
            remote: "0.0.0.0:0".parse().expect("remote"),
            inode: 6,
        };
        assert!(row_matches(
            &udp_unconnected,
            SocketTransport::Udp,
            "10.0.0.2:40001".parse().expect("local"),
            "203.0.113.10:53".parse().expect("remote")
        ));
        assert!(!row_matches(
            &udp_unconnected,
            SocketTransport::Tcp,
            "10.0.0.2:40001".parse().expect("local"),
            "203.0.113.10:53".parse().expect("remote")
        ));
    }

    #[test]
    fn self_process_identity_resolves_on_linux() {
        let identity = LinuxProcessTable::new()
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
}
