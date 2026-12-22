//! Save explicitly requested log exports to Downloads through the desktop host.

use serde::Deserialize;
use std::io::{ErrorKind, Write as _};
use std::path::Path;
use tauri::Manager as _;

use crate::bridge::BridgeError;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogScope {
    Logs,
    Routing,
    Events,
    All,
    Diagnostics,
}

impl LogScope {
    fn file_group(self) -> &'static str {
        match self {
            Self::Logs => "core",
            Self::Routing => "routing",
            Self::Events => "events",
            Self::All => "all",
            Self::Diagnostics => "diagnostics",
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum LogFormat {
    Txt,
    Csv,
    Json,
}

impl LogFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::Csv => "csv",
            Self::Json => "json",
        }
    }
}

fn save_error(message: &'static str) -> BridgeError {
    BridgeError::transport("api", "EIO", message, 1)
}

/// Save one log file and return its generated filename.
#[tauri::command]
pub(crate) async fn save_log_export(
    window: tauri::WebviewWindow,
    scope: LogScope,
    format: LogFormat,
    content: String,
) -> Result<String, BridgeError> {
    if window.label() != "main" {
        return Err(BridgeError::invalid(
            "Log export is available in the main window.",
        ));
    }
    if content.is_empty() || content.len() > 64 * 1024 * 1024 {
        return Err(BridgeError::invalid(
            "The export is empty or larger than 64 MiB. Narrow the log filters and try again.",
        ));
    }
    let directory = window
        .path()
        .download_dir()
        .map_err(|_| save_error("Could not find Downloads."))?;
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| save_error("Could not read the system clock."))?
        .as_secs();
    let stem = match scope {
        LogScope::Diagnostics => format!("ordonnanz-diagnostics-{timestamp}"),
        _ => format!("ordonnanz-logs-{}-{timestamp}", scope.file_group()),
    };
    tokio::task::spawn_blocking(move || {
        save(&directory, &stem, format.extension(), content.as_bytes())
    })
    .await
    .map_err(|_| save_error("Could not finish saving the log export."))?
}

fn save(
    directory: &Path,
    stem: &str,
    extension: &str,
    bytes: &[u8],
) -> Result<String, BridgeError> {
    let mut temporary = tempfile::NamedTempFile::new_in(directory)
        .map_err(|_| save_error("Could not create a log file in Downloads."))?;
    temporary
        .write_all(bytes)
        .and_then(|()| temporary.as_file().sync_all())
        .map_err(|_| save_error("Could not write the log file."))?;
    for suffix in 0..100 {
        let filename = if suffix == 0 {
            format!("{stem}.{extension}")
        } else {
            format!("{stem}-{suffix}.{extension}")
        };
        match temporary.persist_noclobber(directory.join(&filename)) {
            Ok(_) => return Ok(filename),
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => temporary = error.file,
            Err(_) => return Err(save_error("Could not save the log file in Downloads.")),
        }
    }
    Err(save_error(
        "Could not choose a unique log filename. Try again in a moment.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_export_preserves_original_files_and_writes_complete_bytes() {
        let downloads = tempfile::tempdir().unwrap();
        let original = downloads.path().join("ordonnanz-logs-all-1.txt");
        std::fs::write(&original, b"original").unwrap();
        let expected = "UTC [Core & app] Started\nUTC [Events] Ready\n";
        let filename = save(
            downloads.path(),
            "ordonnanz-logs-all-1",
            "txt",
            expected.as_bytes(),
        )
        .unwrap();
        assert_eq!(filename, "ordonnanz-logs-all-1-1.txt");
        assert_eq!(std::fs::read(&original).unwrap(), b"original");
        assert_eq!(
            std::fs::read_to_string(downloads.path().join(filename)).unwrap(),
            expected
        );
    }
}
