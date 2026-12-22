//! Native Windows helper service setup through the Windows UAC elevation prompt.
//!
//! Invariants: the desktop host only launches the sibling `ordonnanz-helper.exe` with fixed
//! lifecycle arguments through `ShellExecuteExW("runas")`; no terminal, PowerShell or command
//! window is shown to the user. Cancelled UAC approval, a missing sibling binary and a
//! non-running service are reported as actionable errors without changing unrelated state.

use serde::{Deserialize, Serialize};

#[cfg(not(target_os = "windows"))]
use crate::bridge::BridgeError;

/// Result returned to the webview for the Windows helper service card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsHelperStatus {
    /// `running`, `stopped`, `missing` or `unsupported`.
    pub state: String,
    /// Bounded plain-language status description.
    pub message: String,
}

#[cfg(not(target_os = "windows"))]
pub fn status() -> Result<WindowsHelperStatus, BridgeError> {
    Ok(WindowsHelperStatus {
        state: "unsupported".to_string(),
        message: "Windows helper setup is only available on Windows.".to_string(),
    })
}

#[cfg(not(target_os = "windows"))]
pub fn install() -> Result<String, BridgeError> {
    Err(BridgeError::transport(
        "auth",
        "EAUTH",
        "Windows helper setup is only available on Windows.",
        77,
    ))
}

#[cfg(not(target_os = "windows"))]
pub fn start() -> Result<String, BridgeError> {
    Err(BridgeError::transport(
        "auth",
        "EAUTH",
        "Windows helper setup is only available on Windows.",
        77,
    ))
}

#[cfg(target_os = "windows")]
mod native {
    use std::path::{Path, PathBuf};

    use ordonnanz_platform::windows::{SystemRunner, run_elevated_hidden};
    use ordonnanz_platform::windows_helper::{
        HELPER_DEFAULT_PIPE, HelperServiceManager, HelperServiceStatus, current_process_user_sid,
    };

    use super::WindowsHelperStatus;
    use crate::bridge::BridgeError;

    const HELPER_BINARY: &str = "ordonnanz-helper.exe";
    const WINTUN_DLL: &str = "wintun.dll";
    const ERROR_CANCELLED: i32 = 1223;

    fn auth_error(message: impl Into<String>) -> BridgeError {
        BridgeError::transport("auth", "EAUTH", message, 77)
    }

    fn describe_status(status: HelperServiceStatus) -> WindowsHelperStatus {
        match status {
            HelperServiceStatus::Running => WindowsHelperStatus {
                state: "running".to_string(),
                message: "The Windows helper service is installed and running. TUN modes can use it without another administrator prompt.".to_string(),
            },
            HelperServiceStatus::Stopped => WindowsHelperStatus {
                state: "stopped".to_string(),
                message: "The Windows helper service is installed but stopped. Start it to use TUN modes; Windows asks for administrator approval if needed.".to_string(),
            },
            HelperServiceStatus::Missing => WindowsHelperStatus {
                state: "missing".to_string(),
                message: "The Windows helper service is not installed yet. Install it once; Windows shows its own administrator approval prompt and no terminal is needed.".to_string(),
            },
        }
    }

    fn helper_path() -> Result<(PathBuf, PathBuf), BridgeError> {
        let directory = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .ok_or_else(|| {
                auth_error("cannot locate the installed ordonnanz desktop directory.")
            })?;
        let helper = directory.join(HELPER_BINARY);
        if !helper.is_file() {
            return Err(auth_error(
                "the Windows helper binary is missing beside the desktop app; reinstall ordonnanz.",
            ));
        }
        let wintun = directory.join(WINTUN_DLL);
        if !wintun.is_file() {
            return Err(auth_error(
                "the Wintun DLL is missing beside the desktop app; reinstall ordonnanz before installing the helper service.",
            ));
        }
        Ok((helper, wintun))
    }

    fn quote_argument(value: &str) -> String {
        if !value.is_empty()
            && !value
                .chars()
                .any(|character| character.is_whitespace() || character == '"')
        {
            return value.to_string();
        }
        format!("\"{}\"", value.replace('"', "\\\""))
    }

    fn run_elevated(action: &str) -> Result<String, BridgeError> {
        let (helper, wintun) = helper_path()?;
        let parameters = match action {
            "install" => {
                let sid = current_process_user_sid().map_err(|error| {
                    auth_error(format!(
                        "cannot determine the current Windows user for the helper service: {error}"
                    ))
                })?;
                let helper_text = helper.to_string_lossy().into_owned();
                let wintun_text = wintun.to_string_lossy().into_owned();
                format!(
                    "install --binary {} --pipe {} --owner-sid {} --wintun-dll {}",
                    quote_argument(&helper_text),
                    quote_argument(HELPER_DEFAULT_PIPE),
                    quote_argument(&sid),
                    quote_argument(&wintun_text),
                )
            }
            "start" => "start".to_string(),
            other => {
                return Err(BridgeError::invalid(format!(
                    "unsupported Windows helper action `{other}`"
                )));
            }
        };
        let exit_code = match run_elevated_hidden(&helper, &parameters) {
            Ok(code) => code,
            Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED) => {
                return Err(auth_error(
                    "Windows administrator approval was cancelled or denied. The helper service was not changed; you can try again anytime.",
                ));
            }
            Err(error) => {
                return Err(auth_error(format!(
                    "cannot open the native Windows administrator prompt: {error}"
                )));
            }
        };
        if exit_code != 0 {
            return Err(auth_error(format!(
                "Windows helper {} exited with code {exit_code}. Nothing else was changed; open Windows Services or reinstall ordonnanz and try again.",
                if action == "install" {
                    "installation"
                } else {
                    "start"
                }
            )));
        }
        let manager = HelperServiceManager::new(SystemRunner);
        let current = manager.status().map_err(|error| {
            BridgeError::transport(
                "api",
                "EHELPER",
                format!("cannot read Windows helper service status: {error}"),
                1,
            )
        })?;
        if current != HelperServiceStatus::Running {
            let detail = describe_status(current);
            return Err(auth_error(format!(
                "The Windows helper action finished but the service is not running: {}",
                detail.message
            )));
        }
        Ok(match action {
            "install" => "Windows helper service installed and running. Future TUN connections reuse it without another administrator prompt.".to_string(),
            _ => "Windows helper service started. TUN modes are ready.".to_string(),
        })
    }

    pub fn status() -> Result<WindowsHelperStatus, BridgeError> {
        let manager = HelperServiceManager::new(SystemRunner);
        manager.status().map(describe_status).map_err(|error| {
            BridgeError::transport(
                "api",
                "EHELPER",
                format!("cannot read Windows helper service status: {error}"),
                1,
            )
        })
    }

    pub fn install() -> Result<String, BridgeError> {
        run_elevated("install")
    }

    pub fn start() -> Result<String, BridgeError> {
        run_elevated("start")
    }
}

#[cfg(target_os = "windows")]
pub use native::{install, start, status};
