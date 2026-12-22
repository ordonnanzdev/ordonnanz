//! Crash-recovery journal for the Windows helper's product-owned network state.
//!
//! Invariants: the journal stores only non-secret network identifiers and product-owned
//! state (adapter alias, routes, permits, DNS capture flag, firewall guard/profile snapshot);
//! it never stores profile credentials, packet payloads or user paths. Loads reject an
//! unknown schema or malformed state, saves use a backup step so a crash during a write does
//! not destroy the previous state, and clearing is idempotent.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Schema version for [`WindowsRecoveryState`].
pub const WINDOWS_RECOVERY_SCHEMA: u32 = 1;

/// Product-owned Windows session state needed to reconcile stale routes, DNS, firewall and
/// Wintun state after a helper crash or restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsRecoveryState {
    /// Journal schema version.
    pub schema: u32,
    /// Wintun adapter alias created by the helper, when one was opened.
    #[serde(default)]
    pub adapter_alias: Option<String>,
    /// Physical interface alias used for server/direct permit routes.
    #[serde(default)]
    pub physical_alias: Option<String>,
    /// Tunnel address CIDR applied to the adapter, when one was assigned.
    #[serde(default)]
    pub address: Option<String>,
    /// Tunnel route families (`v4`/`v6`) installed on the adapter.
    #[serde(default)]
    pub routed_families: Vec<String>,
    /// Whether the IPv6 guard blackhole route is installed.
    #[serde(default)]
    pub ipv6_blocked: bool,
    /// Whether DNS capture (NRPT global rule) was installed.
    #[serde(default)]
    pub dns_capture: bool,
    /// Server/direct permit endpoints installed by the helper.
    #[serde(default)]
    pub permits: Vec<SocketAddr>,
    /// Whether the legacy Windows Firewall profile guard was installed.
    #[serde(default)]
    pub firewall_guard: bool,
    /// Snapshot of the firewall profile outbound actions before a legacy guard was installed.
    #[serde(default)]
    pub firewall_profiles: Option<Vec<(String, String)>>,
    /// Whether the persistent Windows Filtering Platform guard filters were installed.
    #[serde(default)]
    pub wfp_guard: bool,
    /// Keep a disconnected guard when recovering the previous tunnel.
    #[serde(default)]
    pub kill_switch: bool,
    /// Optional Windows OS bypass prefixes routed outside the tunnel.
    #[serde(default)]
    pub bypass_prefixes: Vec<String>,
    /// Whether strict-route port 53/853 WFP blocking was enabled.
    #[serde(default)]
    pub strict_route: bool,
}

impl WindowsRecoveryState {
    /// Build an empty schema-1 state.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema: WINDOWS_RECOVERY_SCHEMA,
            adapter_alias: None,
            physical_alias: None,
            address: None,
            routed_families: Vec::new(),
            ipv6_blocked: false,
            dns_capture: false,
            permits: Vec::new(),
            firewall_guard: false,
            firewall_profiles: None,
            wfp_guard: false,
            kill_switch: false,
            bypass_prefixes: Vec::new(),
            strict_route: false,
        }
    }

    /// Validate schema, product-owned aliases and bounded firewall profile snapshots.
    ///
    /// # Errors
    ///
    /// Returns an invalid-data error for an unknown schema, malformed family or unsafe
    /// alias/profile value.
    pub fn validate(&self) -> io::Result<()> {
        if self.schema != WINDOWS_RECOVERY_SCHEMA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "Windows recovery journal schema {} is not supported",
                    self.schema
                ),
            ));
        }
        for alias in [&self.adapter_alias, &self.physical_alias]
            .into_iter()
            .flatten()
        {
            if alias.is_empty()
                || alias.len() > 128
                || alias.chars().any(|character| {
                    character.is_control() || character == '\'' || character == '"'
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows recovery journal contains an invalid interface alias",
                ));
            }
        }
        if let Some(address) = &self.address {
            validate_cidr(address)?;
        }
        if self.bypass_prefixes.len() > 128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows recovery journal bypass prefix list is too long",
            ));
        }
        for prefix in &self.bypass_prefixes {
            validate_cidr(prefix)?;
        }
        if self
            .routed_families
            .iter()
            .any(|family| !matches!(family.as_str(), "v4" | "v6"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows recovery journal contains an invalid route family",
            ));
        }
        if let Some(profiles) = &self.firewall_profiles {
            if profiles.is_empty() || profiles.len() > 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Windows recovery journal firewall snapshot is out of bounds",
                ));
            }
            for (name, action) in profiles {
                if name.is_empty()
                    || name.len() > 32
                    || !name.chars().all(|character| {
                        character.is_ascii_alphanumeric() || matches!(character, ' ' | '_' | '-')
                    })
                    || !matches!(action.as_str(), "NotConfigured" | "Allow" | "Block")
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows recovery journal contains an invalid firewall profile snapshot",
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_cidr(cidr: &str) -> io::Result<()> {
    let (address, prefix) = cidr.split_once('/').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows recovery journal address must be CIDR form",
        )
    })?;
    let ip: std::net::IpAddr = address.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows recovery journal address is not an IP address",
        )
    })?;
    let prefix: u8 = prefix.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows recovery journal address prefix is not a number",
        )
    })?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Windows recovery journal address prefix is out of range",
        ));
    }
    Ok(())
}

/// Atomic-ish file-backed recovery journal for one Windows helper service state.
#[derive(Debug, Clone)]
pub struct WindowsRecoveryJournal {
    path: PathBuf,
}

impl WindowsRecoveryJournal {
    /// Create a journal stored at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Path of the primary journal file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn backup_path(&self) -> PathBuf {
        let Some(name) = self.path.file_name().and_then(|name| name.to_str()) else {
            return self.path.with_extension("bak");
        };
        self.path.with_file_name(format!("{name}.bak"))
    }

    fn temporary_path(&self) -> PathBuf {
        let Some(name) = self.path.file_name().and_then(|name| name.to_str()) else {
            return self.path.with_extension("tmp");
        };
        self.path.with_file_name(format!("{name}.tmp"))
    }

    /// Load and validate the journal, falling back to its backup copy after an interrupted
    /// save. Returns `Ok(None)` when no journal exists.
    ///
    /// # Errors
    ///
    /// Returns an I/O or invalid-data error when a present journal cannot be read or fails
    /// validation.
    pub fn load(&self) -> io::Result<Option<WindowsRecoveryState>> {
        let path = if self.path.is_file() {
            &self.path
        } else if self.backup_path().is_file() {
            &self.backup_path()
        } else {
            return Ok(None);
        };
        let bytes = fs::read(path)?;
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows recovery journal is empty",
            ));
        }
        let state: WindowsRecoveryState = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Windows recovery journal is malformed: {error}"),
            )
        })?;
        state.validate()?;
        Ok(Some(state))
    }

    /// Save a validated state, keeping the previous file as a temporary backup while
    /// replacing it.
    ///
    /// # Errors
    ///
    /// Returns an invalid-data error for invalid state or an I/O error when writing fails.
    pub fn save(&self, state: &WindowsRecoveryState) -> io::Result<()> {
        state.validate()?;
        let bytes = serde_json::to_vec(state).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("cannot encode Windows recovery journal: {error}"),
            )
        })?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temporary = self.temporary_path();
        fs::write(&temporary, &bytes)?;
        let backup = self.backup_path();
        if self.path.exists() {
            let _ = fs::remove_file(&backup);
            if let Err(error) = fs::rename(&self.path, &backup) {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        }
        if let Err(error) = fs::rename(&temporary, &self.path) {
            let _ = fs::remove_file(&temporary);
            if backup.exists() && !self.path.exists() {
                let _ = fs::rename(&backup, &self.path);
            }
            return Err(error);
        }
        let _ = fs::remove_file(&backup);
        Ok(())
    }

    /// Remove the primary journal, backup and temporary files (idempotent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when an existing owned journal file cannot be removed.
    pub fn clear(&self) -> io::Result<()> {
        for path in [
            self.path().to_path_buf(),
            self.backup_path(),
            self.temporary_path(),
        ] {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_journal(name: &str) -> (WindowsRecoveryJournal, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "ordonnanz-windows-recovery-{name}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        let journal = WindowsRecoveryJournal::new(dir.join("helper-recovery.json"));
        (journal, dir)
    }

    #[test]
    fn journal_round_trips_and_clears_owned_files() {
        let (journal, dir) = temp_journal("roundtrip");
        assert!(journal.load().expect("load empty").is_none());
        let state = WindowsRecoveryState {
            schema: WINDOWS_RECOVERY_SCHEMA,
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
                ("Private".to_string(), "Block".to_string()),
                ("Public".to_string(), "Allow".to_string()),
            ]),
            wfp_guard: true,
            kill_switch: true,
            bypass_prefixes: vec!["192.168.0.0/16".to_string()],
            strict_route: true,
        };
        journal.save(&state).expect("save");
        assert_eq!(journal.load().expect("load"), Some(state.clone()));
        journal.save(&state).expect("replace");
        assert_eq!(journal.load().expect("load replaced"), Some(state));
        journal.clear().expect("clear");
        journal.clear().expect("clear idempotent");
        assert!(journal.load().expect("load cleared").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn journal_recovers_from_backup_when_primary_is_missing() {
        let (journal, dir) = temp_journal("backup");
        let state = WindowsRecoveryState::empty();
        journal.save(&state).expect("save");
        fs::rename(journal.path(), journal.backup_path()).expect("move to backup");
        assert_eq!(journal.load().expect("backup load"), Some(state));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn journal_rejects_malformed_unknown_schema_and_unsafe_values() {
        let (journal, dir) = temp_journal("invalid");
        fs::create_dir_all(journal.path().parent().expect("parent")).expect("parent");
        fs::write(journal.path(), b"not json").expect("write bad");
        assert_eq!(
            journal.load().expect_err("malformed").kind(),
            io::ErrorKind::InvalidData
        );
        fs::write(journal.path(), br#"{"schema":2}"#).expect("write schema");
        assert!(journal.load().is_err());

        let mut unsafe_state = WindowsRecoveryState::empty();
        unsafe_state.adapter_alias = Some("ordnzt0'; Remove-NetRoute; '".to_string());
        assert!(unsafe_state.validate().is_err());
        unsafe_state.adapter_alias = Some("ordnzt0".to_string());
        unsafe_state.routed_families = vec!["v9".to_string()];
        assert!(unsafe_state.validate().is_err());
        unsafe_state.routed_families.clear();
        unsafe_state.address = Some("10.0.0.2/99".to_string());
        assert!(unsafe_state.validate().is_err());
        unsafe_state.address = None;
        unsafe_state.firewall_profiles = Some(vec![("Domain".to_string(), "Nope".to_string())]);
        assert!(unsafe_state.validate().is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
