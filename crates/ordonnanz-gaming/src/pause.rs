//! G-06/G-07 background traffic pause: capabilities, restore tokens, bounded windows,
//! automatic expiry/restore and Windows/macOS/Linux command backends.

use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

pub use crate::profile::PauseTarget as Target;

/// Background-control capability bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Caps(u16);

impl Caps {
    /// Bounded operating-system update deferral exists.
    pub const PAUSE_OS_UPDATE: Self = Self(0b0000_0001);
    /// Updater priority or bandwidth limit exists.
    pub const THROTTLE_UPDATER: Self = Self(0b0000_0010);
    /// Application-level launcher pause exists.
    pub const PAUSE_LAUNCHER: Self = Self(0b0000_0100);
    /// Operation requires administrator privileges.
    pub const REQUIRES_ADMIN: Self = Self(0b0000_1000);
    /// Token + timer automatic restore is supported.
    pub const AUTO_RESTORE: Self = Self(0b0001_0000);
    /// Read-back verification after restore is supported.
    pub const VERIFY_STATE: Self = Self(0b0010_0000);
    /// Security updates can be excluded from pausing.
    pub const SECURITY_EXEMPT: Self = Self(0b0100_0000);

    /// Raw bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Build from raw bits.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// Whether every bit in `other` is present.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Union of two capability sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Persisted restore token written before any background mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreToken {
    /// Schema version.
    pub schema: u32,
    /// Platform name (`windows`, `macos`, `linux`).
    pub platform: String,
    /// Creation time (Unix seconds).
    pub created_at: u64,
    /// Expiry time (Unix seconds).
    pub expires_at: u64,
    /// Paused targets.
    pub targets: Vec<Target>,
    /// Previous values read before mutating.
    pub snapshot: BTreeMap<String, String>,
    /// Whether restore already completed.
    pub restored: bool,
}

/// Why a background pause operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackgroundError {
    /// Platform does not support the requested target.
    #[error("background pause is unsupported: {0}")]
    Unsupported(String),
    /// The requested window is outside the policy range.
    #[error("invalid pause window: {0}")]
    InvalidWindow(String),
    /// External command failed.
    #[error("background command failed: {0}")]
    Command(String),
    /// Restore token storage failed.
    #[error("restore token error: {0}")]
    Token(String),
    /// Read-back verification failed.
    #[error("restore verification failed: {0}")]
    Verification(String),
}

/// Command runner used by pause backends (injectable for tests).
pub trait PauseRunner: Send + Sync {
    /// Run a command key with arguments and optional stdin.
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String, String>;
}

/// System command runner with explicit platform paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemPauseRunner;

impl PauseRunner for SystemPauseRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String, String> {
        let executable = match program {
            "powershell" => r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "softwareupdate" => "/usr/sbin/softwareupdate",
            "systemctl" => "/usr/bin/systemctl",
            "cat" => "/bin/cat",
            "tee" => "/usr/bin/tee",
            other => other,
        };
        let mut command = std::process::Command::new(executable);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command.args(args);
        if stdin.is_some() {
            command.stdin(std::process::Stdio::piped());
        }
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = command.spawn().map_err(|error| error.to_string())?;
        if let Some(input) = stdin {
            use std::io::Write as _;
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(input.as_bytes())
                    .map_err(|error| error.to_string())?;
            }
        }
        let output = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

/// Background pause backend contract.
pub trait BackgroundControl {
    /// Capability bits.
    fn caps(&self) -> Caps;
    /// Persisted platform name.
    fn platform(&self) -> &'static str;
    /// Read previous state and build a token for `targets`, expiring at `until`.
    fn snapshot(
        &self,
        targets: &[Target],
        now: u64,
        until: u64,
    ) -> Result<RestoreToken, BackgroundError>;
    /// Apply the pause for a token.
    fn pause(&self, token: &RestoreToken) -> Result<(), BackgroundError>;
    /// Restore the previous state; idempotent.
    fn restore(&self, token: &RestoreToken) -> Result<(), BackgroundError>;
    /// Read back and compare current state to the token snapshot.
    fn verify(&self, token: &RestoreToken) -> Result<bool, BackgroundError> {
        let _ = token;
        Ok(true)
    }
}

/// Persistence seam for restore tokens.
pub trait TokenStore {
    /// Load the last token, when one exists.
    fn load(&self) -> Result<Option<RestoreToken>, BackgroundError>;
    /// Persist a token before mutation or after restore.
    fn save(&self, token: &RestoreToken) -> Result<(), BackgroundError>;
}

/// In-memory token store for tests and simple hosts.
#[derive(Debug, Default)]
pub struct MemoryTokenStore {
    token: Mutex<Option<RestoreToken>>,
    history: Mutex<Vec<RestoreToken>>,
}

impl MemoryTokenStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every token saved in order.
    pub fn history(&self) -> Vec<RestoreToken> {
        self.history
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl TokenStore for MemoryTokenStore {
    fn load(&self) -> Result<Option<RestoreToken>, BackgroundError> {
        self.token
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| BackgroundError::Token("token store lock poisoned".to_string()))
    }

    fn save(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        self.token
            .lock()
            .map_err(|_| BackgroundError::Token("token store lock poisoned".to_string()))?
            .replace(token.clone());
        self.history
            .lock()
            .map_err(|_| BackgroundError::Token("token store lock poisoned".to_string()))?
            .push(token.clone());
        Ok(())
    }
}

fn target_capability(target: Target) -> Caps {
    match target {
        Target::OsUpdate => Caps::PAUSE_OS_UPDATE,
        Target::Launcher => Caps::PAUSE_LAUNCHER,
        Target::Updater => Caps::THROTTLE_UPDATER,
    }
}

/// Begin a bounded pause: validate caps/window, snapshot, persist token, then mutate.
///
/// # Errors
///
/// Fails closed when the target is unsupported, the window is outside 15..=240 minutes, or
/// any snapshot/store/pause command fails. On a pause failure the prior state is restored.
pub fn begin_pause<C: BackgroundControl, S: TokenStore>(
    control: &C,
    store: &S,
    targets: &[Target],
    now: u64,
    minutes: u32,
) -> Result<RestoreToken, BackgroundError> {
    if !(15..=240).contains(&minutes) {
        return Err(BackgroundError::InvalidWindow(minutes.to_string()));
    }
    if targets.is_empty() {
        return Err(BackgroundError::Unsupported("no pause targets".to_string()));
    }
    let caps = control.caps();
    for target in targets {
        let required = target_capability(*target);
        if !caps.contains(required) {
            return Err(BackgroundError::Unsupported(format!("{target:?}")));
        }
    }
    let until = now.saturating_add(u64::from(minutes) * 60);
    let token = control.snapshot(targets, now, until)?;
    store.save(&token)?;
    if let Err(error) = control.pause(&token) {
        let _ = control.restore(&token);
        return Err(error);
    }
    Ok(token)
}

/// Restore a paused state idempotently, verifying read-back when supported.
///
/// # Errors
///
/// Returns command or verification failures; a successful restore marks the token saved.
pub fn restore_pause<C: BackgroundControl, S: TokenStore>(
    control: &C,
    store: &S,
    token: &RestoreToken,
) -> Result<RestoreToken, BackgroundError> {
    if token.restored {
        return Ok(token.clone());
    }
    control.restore(token)?;
    if control.caps().contains(Caps::VERIFY_STATE) && !control.verify(token)? {
        return Err(BackgroundError::Verification(
            "state does not match the pre-pause snapshot".to_string(),
        ));
    }
    let mut restored = token.clone();
    restored.restored = true;
    store.save(&restored)?;
    Ok(restored)
}

/// Restore automatically only once the token reaches its expiry.
///
/// # Errors
///
/// Propagates store, restore or verification failures.
pub fn restore_if_due<C: BackgroundControl, S: TokenStore>(
    control: &C,
    store: &S,
    now: u64,
) -> Result<Option<RestoreToken>, BackgroundError> {
    let Some(token) = store.load()? else {
        return Ok(None);
    };
    if token.restored || now < token.expires_at {
        return Ok(None);
    }
    restore_pause(control, store, &token).map(Some)
}

/// Crash recovery: restore any un-restored token regardless of expiry.
///
/// # Errors
///
/// Propagates store, restore or verification failures.
pub fn recover_pending<C: BackgroundControl, S: TokenStore>(
    control: &C,
    store: &S,
) -> Result<Option<RestoreToken>, BackgroundError> {
    let Some(token) = store.load()? else {
        return Ok(None);
    };
    if token.restored {
        return Ok(None);
    }
    restore_pause(control, store, &token).map(Some)
}

fn powershell_args(script: &str) -> (String, Vec<String>) {
    (
        "powershell".to_string(),
        vec![
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-Command".to_string(),
            script.to_string(),
        ],
    )
}

fn run_powershell<R: PauseRunner>(runner: &R, script: &str) -> Result<String, BackgroundError> {
    let (program, args) = powershell_args(script);
    runner
        .run(&program, &args, None)
        .map_err(BackgroundError::Command)
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Windows background control: WUfB pause value, Delivery Optimization/BITS throttling and
/// launcher session marker.
pub struct WindowsBackground<R = SystemPauseRunner> {
    runner: R,
}

impl WindowsBackground<SystemPauseRunner> {
    /// Real system backend.
    pub fn new() -> Self {
        Self {
            runner: SystemPauseRunner,
        }
    }
}

impl Default for WindowsBackground<SystemPauseRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: PauseRunner> WindowsBackground<R> {
    /// Build with an injected runner.
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    fn update_query() -> &'static str {
        "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings' -Name PauseUpdatesExpiryTime -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PauseUpdatesExpiryTime"
    }

    fn do_query() -> &'static str {
        "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DODownloadMode"
    }

    fn bits_query() -> &'static str {
        "Get-BitsTransfer -AllUsers | Select-Object -First 1 -ExpandProperty Priority"
    }
}

impl<R: PauseRunner> BackgroundControl for WindowsBackground<R> {
    fn caps(&self) -> Caps {
        Caps::PAUSE_OS_UPDATE
            .union(Caps::THROTTLE_UPDATER)
            .union(Caps::PAUSE_LAUNCHER)
            .union(Caps::REQUIRES_ADMIN)
            .union(Caps::AUTO_RESTORE)
            .union(Caps::VERIFY_STATE)
            .union(Caps::SECURITY_EXEMPT)
    }

    fn platform(&self) -> &'static str {
        "windows"
    }

    fn snapshot(
        &self,
        targets: &[Target],
        now: u64,
        until: u64,
    ) -> Result<RestoreToken, BackgroundError> {
        let mut snapshot = BTreeMap::new();
        for target in targets {
            match target {
                Target::OsUpdate => {
                    let value = run_powershell(&self.runner, Self::update_query())?;
                    snapshot.insert("windows.update_pause".to_string(), value.trim().to_string());
                }
                Target::Updater => {
                    let do_value = run_powershell(&self.runner, Self::do_query())?;
                    let bits_value = run_powershell(&self.runner, Self::bits_query())?;
                    snapshot.insert(
                        "windows.do_download_mode".to_string(),
                        do_value.trim().to_string(),
                    );
                    snapshot.insert(
                        "windows.bits_priority".to_string(),
                        bits_value.trim().to_string(),
                    );
                }
                Target::Launcher => {
                    snapshot.insert("windows.launcher".to_string(), "session-marker".to_string());
                }
            }
        }
        Ok(RestoreToken {
            schema: 1,
            platform: "windows".to_string(),
            created_at: now,
            expires_at: until,
            targets: targets.to_vec(),
            snapshot,
            restored: false,
        })
    }

    fn pause(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        for target in &token.targets {
            match target {
                Target::OsUpdate => {
                    let script = format!(
                        "$expiry=[DateTimeOffset]::FromUnixTimeSeconds({}).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ'); New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings' -Name PauseUpdatesExpiryTime -Value $expiry -PropertyType String -Force | Out-Null",
                        token.expires_at
                    );
                    run_powershell(&self.runner, &script)?;
                }
                Target::Updater => {
                    let script = "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -Value 1 -PropertyType DWord -Force | Out-Null; Get-BitsTransfer -AllUsers | Set-BitsTransfer -Priority Low".to_string();
                    run_powershell(&self.runner, &script)?;
                }
                Target::Launcher => {}
            }
        }
        Ok(())
    }

    fn restore(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        for target in &token.targets {
            match target {
                Target::OsUpdate => {
                    let previous = token
                        .snapshot
                        .get("windows.update_pause")
                        .map(String::as_str)
                        .unwrap_or("");
                    let script = if previous.is_empty() || previous == "unset" {
                        "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings' -Name PauseUpdatesExpiryTime -ErrorAction SilentlyContinue".to_string()
                    } else {
                        format!(
                            "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\WindowsUpdate\\UX\\Settings' -Name PauseUpdatesExpiryTime -Value {} -PropertyType String -Force | Out-Null",
                            ps_quote(previous)
                        )
                    };
                    run_powershell(&self.runner, &script)?;
                }
                Target::Updater => {
                    let previous_mode = token
                        .snapshot
                        .get("windows.do_download_mode")
                        .map(String::as_str)
                        .filter(|value| !value.is_empty() && *value != "unset");
                    let mode_script = match previous_mode {
                        Some(value) if value.chars().all(|character| character.is_ascii_digit()) => format!(
                            "New-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -Value {value} -PropertyType DWord -Force | Out-Null"
                        ),
                        _ => "Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization' -Name DODownloadMode -ErrorAction SilentlyContinue".to_string(),
                    };
                    let previous_priority = token
                        .snapshot
                        .get("windows.bits_priority")
                        .map(String::as_str)
                        .filter(|value| !value.is_empty())
                        .unwrap_or("Normal");
                    let script = format!(
                        "{mode_script}; Get-BitsTransfer -AllUsers | Set-BitsTransfer -Priority {}",
                        ps_quote(previous_priority)
                    );
                    run_powershell(&self.runner, &script)?;
                }
                Target::Launcher => {}
            }
        }
        Ok(())
    }

    fn verify(&self, token: &RestoreToken) -> Result<bool, BackgroundError> {
        for target in &token.targets {
            match target {
                Target::OsUpdate => {
                    let current = run_powershell(&self.runner, Self::update_query())?;
                    let expected = token
                        .snapshot
                        .get("windows.update_pause")
                        .map_or("", String::as_str);
                    let expected = if expected == "unset" { "" } else { expected };
                    if current.trim() != expected {
                        return Ok(false);
                    }
                }
                Target::Updater => {
                    let current_do = run_powershell(&self.runner, Self::do_query())?;
                    let current_bits = run_powershell(&self.runner, Self::bits_query())?;
                    let expected_do = token
                        .snapshot
                        .get("windows.do_download_mode")
                        .map_or("", String::as_str);
                    let expected_do = if expected_do == "unset" {
                        ""
                    } else {
                        expected_do
                    };
                    let expected_bits = token
                        .snapshot
                        .get("windows.bits_priority")
                        .map_or("", String::as_str);
                    if current_do.trim() != expected_do || current_bits.trim() != expected_bits {
                        return Ok(false);
                    }
                }
                Target::Launcher => {}
            }
        }
        Ok(true)
    }
}

/// macOS background control using `softwareupdate --schedule` snapshotting/restore.
pub struct MacosBackground<R = SystemPauseRunner> {
    runner: R,
}

impl MacosBackground<SystemPauseRunner> {
    /// Real system backend.
    pub fn new() -> Self {
        Self {
            runner: SystemPauseRunner,
        }
    }
}

impl Default for MacosBackground<SystemPauseRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: PauseRunner> MacosBackground<R> {
    /// Build with an injected runner.
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    fn read_schedule(&self) -> Result<String, BackgroundError> {
        let output = self
            .runner
            .run("softwareupdate", &["--schedule".to_string()], None)
            .map_err(BackgroundError::Command)?;
        if output.contains("Automatic check is on") {
            Ok("on".to_string())
        } else if output.contains("Automatic check is off") {
            Ok("off".to_string())
        } else {
            Err(BackgroundError::Unsupported(
                "cannot determine macOS automatic update schedule; refusing to flip unknown state"
                    .to_string(),
            ))
        }
    }
}

impl<R: PauseRunner> BackgroundControl for MacosBackground<R> {
    fn caps(&self) -> Caps {
        Caps::PAUSE_OS_UPDATE
            .union(Caps::PAUSE_LAUNCHER)
            .union(Caps::REQUIRES_ADMIN)
            .union(Caps::AUTO_RESTORE)
            .union(Caps::VERIFY_STATE)
    }

    fn platform(&self) -> &'static str {
        "macos"
    }

    fn snapshot(
        &self,
        targets: &[Target],
        now: u64,
        until: u64,
    ) -> Result<RestoreToken, BackgroundError> {
        let mut snapshot = BTreeMap::new();
        for target in targets {
            match target {
                Target::OsUpdate => {
                    snapshot.insert("macos.update_schedule".to_string(), self.read_schedule()?);
                }
                Target::Launcher => {
                    snapshot.insert("macos.launcher".to_string(), "session-marker".to_string());
                }
                Target::Updater => {
                    return Err(BackgroundError::Unsupported("updater".to_string()));
                }
            }
        }
        Ok(RestoreToken {
            schema: 1,
            platform: "macos".to_string(),
            created_at: now,
            expires_at: until,
            targets: targets.to_vec(),
            snapshot,
            restored: false,
        })
    }

    fn pause(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        for target in &token.targets {
            match target {
                Target::OsUpdate => {
                    self.runner
                        .run(
                            "softwareupdate",
                            &["--schedule".to_string(), "off".to_string()],
                            None,
                        )
                        .map_err(BackgroundError::Command)?;
                }
                Target::Launcher => {}
                Target::Updater => {
                    return Err(BackgroundError::Unsupported("updater".to_string()));
                }
            }
        }
        Ok(())
    }

    fn restore(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        for target in &token.targets {
            match target {
                Target::OsUpdate => {
                    let previous = token
                        .snapshot
                        .get("macos.update_schedule")
                        .map_or("on", String::as_str);
                    self.runner
                        .run(
                            "softwareupdate",
                            &["--schedule".to_string(), previous.to_string()],
                            None,
                        )
                        .map_err(BackgroundError::Command)?;
                }
                Target::Launcher => {}
                Target::Updater => {}
            }
        }
        Ok(())
    }

    fn verify(&self, token: &RestoreToken) -> Result<bool, BackgroundError> {
        for target in &token.targets {
            if *target == Target::OsUpdate {
                let expected = token
                    .snapshot
                    .get("macos.update_schedule")
                    .map_or("on", String::as_str);
                if self.read_schedule()? != expected {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

/// Linux background control: systemd apt timers plus unattended-upgrades configuration.
pub struct LinuxBackground<R = SystemPauseRunner> {
    runner: R,
}

impl LinuxBackground<SystemPauseRunner> {
    /// Real system backend.
    pub fn new() -> Self {
        Self {
            runner: SystemPauseRunner,
        }
    }
}

impl Default for LinuxBackground<SystemPauseRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: PauseRunner> LinuxBackground<R> {
    /// Build with an injected runner.
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    fn timer_units() -> Vec<String> {
        vec![
            "apt-daily.timer".to_string(),
            "apt-daily-upgrade.timer".to_string(),
        ]
    }

    fn query_timers(&self) -> Result<String, BackgroundError> {
        let mut args = vec!["is-active".to_string()];
        args.extend(Self::timer_units());
        self.runner
            .run("systemctl", &args, None)
            .map_err(BackgroundError::Command)
            .map(|output| output.trim().to_string())
    }

    fn read_auto_upgrades(&self) -> Result<String, BackgroundError> {
        self.runner
            .run(
                "cat",
                &["/etc/apt/apt.conf.d/20auto-upgrades".to_string()],
                None,
            )
            .map_err(BackgroundError::Command)
    }
}

impl<R: PauseRunner> BackgroundControl for LinuxBackground<R> {
    fn caps(&self) -> Caps {
        Caps::PAUSE_OS_UPDATE
            .union(Caps::REQUIRES_ADMIN)
            .union(Caps::AUTO_RESTORE)
            .union(Caps::VERIFY_STATE)
            .union(Caps::SECURITY_EXEMPT)
    }

    fn platform(&self) -> &'static str {
        "linux"
    }

    fn snapshot(
        &self,
        targets: &[Target],
        now: u64,
        until: u64,
    ) -> Result<RestoreToken, BackgroundError> {
        let mut snapshot = BTreeMap::new();
        for target in targets {
            match target {
                Target::OsUpdate => {
                    snapshot.insert("linux.apt_timers".to_string(), self.query_timers()?);
                    snapshot.insert(
                        "linux.auto_upgrades".to_string(),
                        self.read_auto_upgrades()?,
                    );
                }
                _ => return Err(BackgroundError::Unsupported(format!("{target:?}"))),
            }
        }
        Ok(RestoreToken {
            schema: 1,
            platform: "linux".to_string(),
            created_at: now,
            expires_at: until,
            targets: targets.to_vec(),
            snapshot,
            restored: false,
        })
    }

    fn pause(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        if !token.targets.contains(&Target::OsUpdate) {
            return Ok(());
        }
        let mut args = vec!["stop".to_string()];
        args.extend(Self::timer_units());
        self.runner
            .run("systemctl", &args, None)
            .map_err(BackgroundError::Command)?;
        self.runner
            .run(
                "tee",
                &["/etc/apt/apt.conf.d/20auto-upgrades".to_string()],
                Some("APT::Periodic::Update-Package-Lists \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"),
            )
            .map_err(BackgroundError::Command)?;
        Ok(())
    }

    fn restore(&self, token: &RestoreToken) -> Result<(), BackgroundError> {
        if !token.targets.contains(&Target::OsUpdate) {
            return Ok(());
        }
        if let Some(previous) = token.snapshot.get("linux.auto_upgrades") {
            self.runner
                .run(
                    "tee",
                    &["/etc/apt/apt.conf.d/20auto-upgrades".to_string()],
                    Some(previous),
                )
                .map_err(BackgroundError::Command)?;
        }
        let previous_states: Vec<&str> = token
            .snapshot
            .get("linux.apt_timers")
            .map(|text| text.lines().collect())
            .unwrap_or_default();
        for (index, unit) in Self::timer_units().into_iter().enumerate() {
            let action = if previous_states
                .get(index)
                .is_some_and(|state| *state == "active")
            {
                "start"
            } else {
                "stop"
            };
            self.runner
                .run("systemctl", &[action.to_string(), unit], None)
                .map_err(BackgroundError::Command)?;
        }
        Ok(())
    }

    fn verify(&self, token: &RestoreToken) -> Result<bool, BackgroundError> {
        if token.targets.contains(&Target::OsUpdate) {
            if let Some(expected) = token.snapshot.get("linux.apt_timers") {
                if self.query_timers()? != *expected {
                    return Ok(false);
                }
            }
            if let Some(expected) = token.snapshot.get("linux.auto_upgrades") {
                if self.read_auto_upgrades()? != *expected {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}
