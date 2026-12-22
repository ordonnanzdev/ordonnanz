//! XDG base-directory resolution for the CLI (spec 45, "XDG paths").
//!
//! Every writable path is derived from the XDG variables with the specification defaults;
//! relative XDG values are ignored as the Base Directory specification requires. The
//! resolver takes an environment lookup so tests stay hermetic, and only the binary edge
//! reads the real process environment.

use std::fmt;
use std::path::{Path, PathBuf};

/// One row of the documented path table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEntry {
    /// What the path is for.
    pub purpose: String,
    /// Absolute path.
    pub path: PathBuf,
    /// Octal mode the path must carry.
    pub mode: &'static str,
}

/// Why the XDG paths could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathsError {
    /// Neither `HOME` nor the XDG directory variables are usable.
    MissingHome,
    /// A directory the user must control is relative.
    RelativeHome(String),
}

impl fmt::Display for PathsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHome => formatter.write_str(
                "cannot resolve XDG paths: set HOME (or the XDG_*_HOME variables) to an absolute directory",
            ),
            Self::RelativeHome(value) => {
                write!(formatter, "home directory `{value}` must be an absolute path")
            }
        }
    }
}

impl std::error::Error for PathsError {}

/// Resolved XDG base directories for ordonnanz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdgPaths {
    /// `$XDG_CONFIG_HOME/ordonnanz`
    pub config_dir: PathBuf,
    /// `$XDG_DATA_HOME/ordonnanz`
    pub data_dir: PathBuf,
    /// `$XDG_STATE_HOME/ordonnanz`
    pub state_dir: PathBuf,
    /// `$XDG_CACHE_HOME/ordonnanz`
    pub cache_dir: PathBuf,
    /// Each `$XDG_CONFIG_DIRS` entry with `ordonnanz` appended.
    pub vendor_config_files: Vec<PathBuf>,
    /// `$XDG_RUNTIME_DIR/ordonnanz`, or the fallback under the state directory.
    pub runtime_dir: PathBuf,
    /// Whether the runtime directory is the state fallback because `XDG_RUNTIME_DIR` is unset.
    pub runtime_fallback: bool,
    /// Value of `ORDONNANZ_CONFIG`, when set to an absolute path.
    pub config_override: Option<PathBuf>,
}

fn absolute_from(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<PathBuf> {
    let value = get(key)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if path.is_absolute() { Some(path) } else { None }
}

impl XdgPaths {
    /// Resolve from a lookup closure, which lets tests drive the environment.
    ///
    /// # Errors
    ///
    /// Returns [`PathsError`] when a required base directory cannot be made absolute.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, PathsError> {
        let home = match get("HOME") {
            Some(value) if !value.trim().is_empty() => {
                let path = PathBuf::from(value.trim());
                if !path.is_absolute() {
                    return Err(PathsError::RelativeHome(value));
                }
                Some(path)
            }
            _ => None,
        };

        let config_home = absolute_from(&get, "XDG_CONFIG_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".config")))
            .ok_or(PathsError::MissingHome)?;
        let data_home = absolute_from(&get, "XDG_DATA_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".local/share")))
            .ok_or(PathsError::MissingHome)?;
        let state_home = absolute_from(&get, "XDG_STATE_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".local/state")))
            .ok_or(PathsError::MissingHome)?;
        let cache_home = absolute_from(&get, "XDG_CACHE_HOME")
            .or_else(|| home.as_ref().map(|home| home.join(".cache")))
            .ok_or(PathsError::MissingHome)?;

        let mut config_dirs: Vec<PathBuf> = get("XDG_CONFIG_DIRS")
            .map(|value| {
                std::env::split_paths(&value)
                    .filter(|path| path.is_absolute())
                    .collect()
            })
            .unwrap_or_default();
        if config_dirs.is_empty() {
            config_dirs.push(PathBuf::from("/etc/xdg"));
        }

        let config_dir = config_home.join("ordonnanz");
        let data_dir = data_home.join("ordonnanz");
        let state_dir = state_home.join("ordonnanz");
        let cache_dir = cache_home.join("ordonnanz");
        let vendor_config_files = config_dirs
            .iter()
            .map(|dir| dir.join("ordonnanz/config.toml"))
            .collect();

        let (runtime_dir, runtime_fallback) = match absolute_from(&get, "XDG_RUNTIME_DIR") {
            Some(dir) => (dir.join("ordonnanz"), false),
            None => (state_dir.join("run"), true),
        };

        Ok(Self {
            config_dir,
            data_dir,
            state_dir,
            cache_dir,
            vendor_config_files,
            runtime_dir,
            runtime_fallback,
            config_override: absolute_from(&get, "ORDONNANZ_CONFIG"),
        })
    }

    /// Resolve from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`PathsError`] when the paths cannot be resolved.
    pub fn from_env() -> Result<Self, PathsError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// User configuration file: `$XDG_CONFIG_HOME/ordonnanz/config.toml`.
    pub fn user_config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Profile directory.
    pub fn profiles_dir(&self) -> PathBuf {
        self.config_dir.join("profiles")
    }

    /// Keyring-fallback directory.
    pub fn keys_dir(&self) -> PathBuf {
        self.data_dir.join("keys")
    }

    /// Control socket.
    pub fn control_socket(&self) -> PathBuf {
        self.runtime_dir.join("control.sock")
    }

    /// Autostart entry.
    pub fn autostart_entry(&self) -> PathBuf {
        self.config_dir
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join("autostart/ordonnanz.desktop")
    }

    /// Configuration search order: `ORDONNANZ_CONFIG`, the user file, then each vendor
    /// `$XDG_CONFIG_DIRS` entry, then the system path.
    pub fn config_search(&self) -> Vec<PathBuf> {
        let mut search = Vec::new();
        if let Some(override_path) = &self.config_override {
            search.push(override_path.clone());
        }
        search.push(self.user_config_file());
        search.extend(self.vendor_config_files.iter().cloned());
        search.push(PathBuf::from("/etc/ordonnanz/config.toml"));
        search
    }

    /// The path table from the specification, in a stable order.
    pub fn table(&self) -> Vec<PathEntry> {
        let mut entries = vec![PathEntry {
            purpose: "Config (user)".to_string(),
            path: self.user_config_file(),
            mode: "0644",
        }];
        for vendor in &self.vendor_config_files {
            entries.push(PathEntry {
                purpose: "Config (vendor default)".to_string(),
                path: vendor.clone(),
                mode: "0644",
            });
        }
        entries.extend([
            PathEntry {
                purpose: "Profiles".to_string(),
                path: self.profiles_dir(),
                mode: "0600",
            },
            PathEntry {
                purpose: "State, history, counters".to_string(),
                path: self.state_dir.clone(),
                mode: "0700",
            },
            PathEntry {
                purpose: "Keyring fallback".to_string(),
                path: self.keys_dir(),
                mode: "0600",
            },
            PathEntry {
                purpose: "Cache (geo data, rule sets)".to_string(),
                path: self.cache_dir.clone(),
                mode: "0700",
            },
            PathEntry {
                purpose: "Control socket".to_string(),
                path: self.control_socket(),
                mode: "0600",
            },
            PathEntry {
                purpose: "Autostart entry".to_string(),
                path: self.autostart_entry(),
                mode: "0644",
            },
            PathEntry {
                purpose: "System config".to_string(),
                path: PathBuf::from("/etc/ordonnanz/config.toml"),
                mode: "0644",
            },
            PathEntry {
                purpose: "System state".to_string(),
                path: PathBuf::from("/var/lib/ordonnanz"),
                mode: "0700",
            },
        ]);
        entries
    }
}

/// Render the table for a human reader.
pub fn render_table(paths: &XdgPaths) -> String {
    let entries = paths.table();
    let purpose_width = entries
        .iter()
        .map(|entry| entry.purpose.len())
        .max()
        .unwrap_or(0)
        .max("PURPOSE".len());
    let mut output = format!("{:<purpose_width$}  {:<6}  PATH\n", "PURPOSE", "MODE");
    for entry in entries {
        output.push_str(&format!(
            "{:<purpose_width$}  {:<6}  {}\n",
            entry.purpose,
            entry.mode,
            entry.path.display()
        ));
    }
    output
}

/// Render the JSON document (`paths --json`).
pub fn render_json(paths: &XdgPaths) -> serde_json::Value {
    let table: Vec<serde_json::Value> = paths
        .table()
        .into_iter()
        .map(|entry| {
            serde_json::json!({
                "purpose": entry.purpose,
                "path": entry.path.to_string_lossy(),
                "mode": entry.mode,
            })
        })
        .collect();
    serde_json::json!({
        "paths": table,
        "config_search": paths
            .config_search()
            .iter()
            .map(|path| path.to_string_lossy().to_string())
            .collect::<Vec<_>>(),
        "runtime_fallback": paths.runtime_fallback,
    })
}

#[cfg(test)]
#[path = "../tests/support/paths.rs"]
mod fixtures;

#[cfg(test)]
mod tests {
    use super::fixtures::{fixture_path, fixture_value};
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), fixture_value(key, value)))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn defaults_match_the_documented_table() {
        let paths = XdgPaths::from_lookup(lookup(&[("HOME", "/home/tester")])).expect("paths");
        assert_eq!(
            paths.user_config_file(),
            PathBuf::from(fixture_path("/home/tester/.config/ordonnanz/config.toml"))
        );
        assert_eq!(
            paths.vendor_config_files,
            vec![PathBuf::from(fixture_path(
                "/etc/xdg/ordonnanz/config.toml"
            ))]
        );
        assert_eq!(
            paths.profiles_dir(),
            PathBuf::from(fixture_path("/home/tester/.config/ordonnanz/profiles"))
        );
        assert_eq!(
            paths.state_dir,
            PathBuf::from(fixture_path("/home/tester/.local/state/ordonnanz"))
        );
        assert_eq!(
            paths.keys_dir(),
            PathBuf::from(fixture_path("/home/tester/.local/share/ordonnanz/keys"))
        );
        assert_eq!(
            paths.cache_dir,
            PathBuf::from(fixture_path("/home/tester/.cache/ordonnanz"))
        );
        assert!(paths.runtime_fallback);
        assert_eq!(
            paths.control_socket(),
            PathBuf::from(fixture_path(
                "/home/tester/.local/state/ordonnanz/run/control.sock"
            ))
        );
        assert_eq!(
            paths.autostart_entry(),
            PathBuf::from(fixture_path(
                "/home/tester/.config/autostart/ordonnanz.desktop"
            ))
        );
    }

    #[test]
    fn custom_and_relative_values_are_handled_per_the_specification() {
        let paths = XdgPaths::from_lookup(lookup(&[
            ("HOME", "/home/tester"),
            ("XDG_CONFIG_HOME", "/x/cfg"),
            ("XDG_DATA_HOME", "relative/data"),
            ("XDG_STATE_HOME", "/x/state"),
            ("XDG_CACHE_HOME", "/x/cache"),
            ("XDG_CONFIG_DIRS", "/opt/a:relative:/opt/b"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("ORDONNANZ_CONFIG", "/custom/config.toml"),
        ]))
        .expect("paths");
        assert_eq!(
            paths.user_config_file(),
            PathBuf::from(fixture_path("/x/cfg/ordonnanz/config.toml"))
        );
        assert_eq!(
            paths.keys_dir(),
            PathBuf::from(fixture_path("/home/tester/.local/share/ordonnanz/keys")),
            "relative XDG_DATA_HOME is ignored"
        );
        assert_eq!(
            paths.cache_dir,
            PathBuf::from(fixture_path("/x/cache/ordonnanz"))
        );
        assert_eq!(
            paths.vendor_config_files,
            vec![
                PathBuf::from(fixture_path("/opt/a/ordonnanz/config.toml")),
                PathBuf::from(fixture_path("/opt/b/ordonnanz/config.toml")),
            ]
        );
        assert!(!paths.runtime_fallback);
        assert_eq!(
            paths.control_socket(),
            PathBuf::from(fixture_path("/run/user/1000/ordonnanz/control.sock"))
        );
        assert_eq!(
            paths.config_search(),
            vec![
                PathBuf::from(fixture_path("/custom/config.toml")),
                PathBuf::from(fixture_path("/x/cfg/ordonnanz/config.toml")),
                PathBuf::from(fixture_path("/opt/a/ordonnanz/config.toml")),
                PathBuf::from(fixture_path("/opt/b/ordonnanz/config.toml")),
                PathBuf::from(fixture_path("/etc/ordonnanz/config.toml")),
            ]
        );
    }

    #[test]
    fn missing_or_relative_home_is_refused() {
        assert_eq!(
            XdgPaths::from_lookup(lookup(&[])).expect_err("no home"),
            PathsError::MissingHome
        );
        assert!(matches!(
            XdgPaths::from_lookup(lookup(&[("HOME", "relative")])),
            Err(PathsError::RelativeHome(_))
        ));
    }

    #[test]
    fn the_table_has_every_documented_row_and_mode() {
        let paths = XdgPaths::from_lookup(lookup(&[("HOME", "/home/tester")])).expect("paths");
        let table = paths.table();
        let rows: Vec<(&str, &str)> = table
            .iter()
            .map(|entry| (entry.purpose.as_str(), entry.mode))
            .collect();
        assert_eq!(
            rows,
            vec![
                ("Config (user)", "0644"),
                ("Config (vendor default)", "0644"),
                ("Profiles", "0600"),
                ("State, history, counters", "0700"),
                ("Keyring fallback", "0600"),
                ("Cache (geo data, rule sets)", "0700"),
                ("Control socket", "0600"),
                ("Autostart entry", "0644"),
                ("System config", "0644"),
                ("System state", "0700"),
            ]
        );
        let human = render_table(&paths);
        assert!(human.starts_with("PURPOSE"), "{human}");
        assert!(
            human
                .replace(std::path::MAIN_SEPARATOR, "/")
                .contains(&fixture_path("/home/tester/.config/ordonnanz/config.toml"))
        );
        let json = render_json(&paths);
        assert_eq!(json["paths"].as_array().map(Vec::len), Some(10));
        assert_eq!(json["runtime_fallback"], true);
    }
}
