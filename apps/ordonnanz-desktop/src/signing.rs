//! In-app signing helper for the installed macOS app.
//!
//! The helper stages a copy of the installed `ordonnanz.app`, embeds the user's own
//! provisioning profiles, signs nested extensions/binaries and the host app with a
//! user-selected keychain identity, verifies the staged bundle, then replaces the
//! installed app and reopens it. Secrets and identity labels are never written to
//! repository files or logs; failure text is redacted before it returns to the UI.

#[cfg(target_os = "macos")]
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// One codesigning identity available in the login keychain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningIdentity {
    /// SHA-1 hash accepted by `codesign --sign`.
    pub id: String,
    /// Human-readable certificate label shown only in the signing dialog.
    pub label: String,
}

/// User-supplied signing request from the Permissions dialog or `--sign-self`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    /// Keychain identity hash or name.
    pub identity: String,
    /// Host app provisioning profile path (selected by the user).
    pub app_profile: String,
    /// Network Extension provisioning profile path (selected by the user).
    pub extension_profile: String,
}

/// Auto-detected local signing setup (identities and matching standard-location profiles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SigningSetup {
    /// Codesigning identities available in the login keychain.
    pub identities: Vec<SigningIdentity>,
    /// Provisioning profile paths matching the host app bundle identifier.
    pub app_profiles: Vec<String>,
    /// Provisioning profile paths matching the Network Extension bundle identifier.
    pub extension_profiles: Vec<String>,
}

/// Result returned to the webview after a signed copy is staged for relaunch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningResult {
    /// Safe progress message (no identity or personal path).
    pub message: String,
}

/// Paths for one verified staged app ready to replace the installed bundle.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
pub struct StagedSigning {
    staging_root: PathBuf,
    staging_app: PathBuf,
    install_app: PathBuf,
}

#[cfg(target_os = "macos")]
mod imp {
    use std::env;
    use std::fs;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use serde::{Deserialize, Serialize};

    use super::{SignRequest, SigningIdentity, SigningResult, SigningSetup, StagedSigning};

    const HOST_ENTITLEMENTS: &str = include_str!("../macos/ordonnanz-desktop.entitlements");
    const EXTENSION_ENTITLEMENTS: &str =
        include_str!("../macos/NetworkExtension/PacketTunnelProvider.entitlements");
    const WIDGET_ENTITLEMENTS: &str =
        include_str!("../macos/Widgets/OrdonnanzWidgets.entitlements");
    const EXTENSION_BUNDLE: &str =
        "Contents/Library/SystemExtensions/org.ordonnanz.desktop.packet-tunnel.systemextension";
    const WIDGET_BUNDLE: &str = "Contents/PlugIns/OrdonnanzWidgets.appex";
    const DESKTOP_BINARY: &str = "ordonnanz-desktop";
    const DAEMON_BINARY: &str = "ordonnanzd";
    const HELPER_BINARY: &str = "ordonnanz-helper";

    #[derive(Debug, Serialize, Deserialize)]
    struct InstallHelperRequest {
        staging_root: PathBuf,
        staging_app: PathBuf,
        install_app: PathBuf,
    }

    struct Redactor {
        values: Vec<String>,
        home: Option<String>,
    }

    impl Redactor {
        fn new(request: &SignRequest, labels: Vec<String>) -> Self {
            let mut values = vec![
                request.identity.trim().to_string(),
                request.app_profile.trim().to_string(),
                request.extension_profile.trim().to_string(),
            ];
            values.extend(labels);
            values.retain(|value| value.len() >= 4);
            let home = env::var("HOME").ok().filter(|value| !value.is_empty());
            Self { values, home }
        }

        fn apply(&self, text: &str) -> String {
            let mut redacted = text.to_string();
            for value in &self.values {
                redacted = redacted.replace(value, "<redacted>");
            }
            if let Some(home) = &self.home {
                redacted = redacted.replace(home, "~");
            }
            redacted
        }
    }

    /// List valid codesigning identities from the user's login keychain.
    ///
    /// # Errors
    ///
    /// Returns a redacted error when the keychain cannot be queried.
    pub fn list_signing_identities() -> Result<Vec<SigningIdentity>, String> {
        let output = Command::new("/usr/bin/security")
            .args(["find-identity", "-v", "-p", "codesigning"])
            .output()
            .map_err(|error| format!("cannot run the keychain query: {error}"))?;
        if !output.status.success() {
            return Err("cannot read codesigning identities from the login keychain".to_string());
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(parse_security_identities(&text))
    }

    /// Parse `security find-identity -v -p codesigning` lines into hash/label pairs.
    pub(super) fn parse_security_identities(text: &str) -> Vec<SigningIdentity> {
        let mut identities = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            let Some((_, entry)) = trimmed.split_once(") ") else {
                continue;
            };
            let entry = entry.trim();
            let Some((hash, quoted)) = entry.split_once(' ') else {
                continue;
            };
            let hash = hash.trim();
            if hash.len() < 40 || !hash.chars().all(|character| character.is_ascii_hexdigit()) {
                continue;
            }
            let label = quoted.trim().trim_matches('"').trim().to_string();
            if label.is_empty() {
                continue;
            }
            identities.push(SigningIdentity {
                id: hash.to_string(),
                label,
            });
        }
        identities
    }

    pub(super) fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
        let marker = format!("<key>{key}</key>");
        let after = xml.split_once(&marker)?.1;
        let start = after.find("<string>")? + "<string>".len();
        let end = after[start..].find("</string>")?;
        let value = after[start..start + end].trim();
        if value.is_empty() {
            None
        } else {
            Some(value.to_string())
        }
    }

    pub(super) fn profile_kind_for_identifier(identifier: &str) -> Option<bool> {
        if identifier.ends_with(".org.ordonnanz.desktop.packet-tunnel") {
            Some(true)
        } else if identifier.ends_with(".org.ordonnanz.desktop") {
            Some(false)
        } else {
            None
        }
    }

    fn standard_profile_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
            dirs.push(home.join("Library/MobileDevice/Provisioning Profiles"));
            dirs.push(home.join("Library/Developer/Xcode/UserData/Provisioning Profiles"));
        }
        dirs.push(PathBuf::from("/Library/MobileDevice/Provisioning Profiles"));
        dirs
    }

    fn scan_provisioning_profiles() -> (Vec<String>, Vec<String>) {
        let mut app_profiles = Vec::new();
        let mut extension_profiles = Vec::new();
        for directory in standard_profile_dirs() {
            let Ok(entries) = fs::read_dir(&directory) else {
                continue;
            };
            let mut paths: Vec<PathBuf> = entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.is_file()
                        && matches!(
                            path.extension().and_then(|value| value.to_str()),
                            Some("mobileprovision" | "provisionprofile")
                        )
                })
                .collect();
            paths.sort();
            for path in paths.into_iter().take(100) {
                let Ok(output) = Command::new("/usr/bin/security")
                    .args(["cms", "-D", "-i"])
                    .arg(&path)
                    .output()
                else {
                    continue;
                };
                if !output.status.success() {
                    continue;
                }
                let xml = String::from_utf8_lossy(&output.stdout);
                let Some(identifier) = extract_plist_string(&xml, "application-identifier") else {
                    continue;
                };
                let Some(is_extension) = profile_kind_for_identifier(&identifier) else {
                    continue;
                };
                let Some(path_text) = path.to_str().map(str::to_string) else {
                    continue;
                };
                if is_extension {
                    extension_profiles.push(path_text);
                } else {
                    app_profiles.push(path_text);
                }
            }
        }
        app_profiles.sort();
        app_profiles.dedup();
        extension_profiles.sort();
        extension_profiles.dedup();
        (app_profiles, extension_profiles)
    }

    /// Detect the user's identities and matching local provisioning profiles automatically.
    ///
    /// # Errors
    ///
    /// Returns a redacted error when the keychain cannot be queried.
    pub fn scan_signing_setup() -> Result<SigningSetup, String> {
        let identities = list_signing_identities()?;
        let (app_profiles, extension_profiles) = scan_provisioning_profiles();
        Ok(SigningSetup {
            identities,
            app_profiles,
            extension_profiles,
        })
    }

    fn unix_stamp() -> String {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs().to_string())
            .unwrap_or_else(|_| "0".to_string())
    }

    fn current_app_bundle() -> Result<PathBuf, String> {
        let executable = env::current_exe()
            .and_then(|path| path.canonicalize())
            .map_err(|_| "cannot locate the running ordonnanz app executable".to_string())?;
        let bundle = executable
            .ancestors()
            .find(|path| path.extension().and_then(|value| value.to_str()) == Some("app"))
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                "signing helper must run from an installed ordonnanz.app bundle".to_string()
            })?;
        if !bundle.is_dir() {
            return Err("installed ordonnanz.app bundle was not found".to_string());
        }
        let plist = fs::read_to_string(bundle.join("Contents/Info.plist"))
            .map_err(|_| "installed app Info.plist cannot be read".to_string())?;
        if !plist.contains("org.ordonnanz.desktop") {
            return Err("installed app is not the ordonnanz desktop bundle".to_string());
        }
        Ok(bundle)
    }

    fn normalize_request(request: &SignRequest) -> Result<SignRequest, String> {
        let identity = request.identity.trim().to_string();
        if identity.is_empty() || identity.len() > 512 || identity.chars().any(char::is_control) {
            return Err("select a valid codesigning identity".to_string());
        }
        let app_profile = request.app_profile.trim().to_string();
        let extension_profile = request.extension_profile.trim().to_string();
        if app_profile.is_empty() || app_profile.len() > 2048 || app_profile.contains('\0') {
            return Err("choose the app provisioning profile".to_string());
        }
        if extension_profile.is_empty()
            || extension_profile.len() > 2048
            || extension_profile.contains('\0')
        {
            return Err("choose the Network Extension provisioning profile".to_string());
        }
        if !Path::new(&app_profile).is_file() {
            return Err("the selected app provisioning profile file was not found".to_string());
        }
        if !Path::new(&extension_profile).is_file() {
            return Err(
                "the selected Network Extension provisioning profile file was not found"
                    .to_string(),
            );
        }
        Ok(SignRequest {
            identity,
            app_profile,
            extension_profile,
        })
    }

    fn sign_path(
        identity: &str,
        target: &Path,
        entitlements: Option<&Path>,
        label: &str,
        redactor: &Redactor,
    ) -> Result<(), String> {
        let mut command = Command::new("/usr/bin/codesign");
        command.args(["--force", "--sign", identity, "--timestamp=none"]);
        if let Some(entitlements) = entitlements {
            command.arg("--entitlements").arg(entitlements);
        }
        command.arg(target);
        let output = command.output().map_err(|error| {
            format!(
                "failed to run codesign for {label}: {}",
                redactor.apply(&error.to_string())
            )
        })?;
        if !output.status.success() {
            let stderr = redactor.apply(&String::from_utf8_lossy(&output.stderr));
            return Err(format!("codesigning {label} failed: {}", stderr.trim()));
        }
        Ok(())
    }

    fn verify_bundle(app: &Path, redactor: &Redactor) -> Result<(), String> {
        let output = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "--verbose=2"])
            .arg(app)
            .output()
            .map_err(|error| {
                format!(
                    "failed to verify the signed app: {}",
                    redactor.apply(&error.to_string())
                )
            })?;
        if !output.status.success() {
            let stderr = redactor.apply(&String::from_utf8_lossy(&output.stderr));
            return Err(format!("signed app verification failed: {}", stderr.trim()));
        }
        Ok(())
    }

    fn embed_profile(
        source: &Path,
        destination: &Path,
        label: &str,
        redactor: &Redactor,
    ) -> Result<(), String> {
        fs::copy(source, destination).map_err(|error| {
            format!(
                "cannot embed the {label} provisioning profile: {}",
                redactor.apply(&error.to_string())
            )
        })?;
        Ok(())
    }

    fn stage_inner(
        install_app: &Path,
        staging_root: &Path,
        request: &SignRequest,
        redactor: &Redactor,
    ) -> Result<PathBuf, String> {
        fs::create_dir_all(staging_root).map_err(|error| {
            format!(
                "cannot create signing staging folder: {}",
                redactor.apply(&error.to_string())
            )
        })?;
        let app_name = install_app
            .file_name()
            .ok_or_else(|| "installed app path has no bundle name".to_string())?;
        let staged_app = staging_root.join(app_name);
        let copy = Command::new("/usr/bin/ditto")
            .arg(install_app)
            .arg(&staged_app)
            .output()
            .map_err(|error| {
                format!(
                    "failed to copy the installed app: {}",
                    redactor.apply(&error.to_string())
                )
            })?;
        if !copy.status.success() {
            let stderr = redactor.apply(&String::from_utf8_lossy(&copy.stderr));
            return Err(format!(
                "copying the installed app failed: {}",
                stderr.trim()
            ));
        }

        let entitlements = staging_root.join("entitlements");
        fs::create_dir_all(&entitlements).map_err(|error| {
            format!(
                "cannot create entitlements folder: {}",
                redactor.apply(&error.to_string())
            )
        })?;
        let host_entitlements = entitlements.join("host.plist");
        let extension_entitlements = entitlements.join("extension.plist");
        let widget_entitlements = entitlements.join("widgets.plist");
        for (path, text) in [
            (&host_entitlements, HOST_ENTITLEMENTS),
            (&extension_entitlements, EXTENSION_ENTITLEMENTS),
            (&widget_entitlements, WIDGET_ENTITLEMENTS),
        ] {
            fs::write(path, text)
                .map_err(|_| "cannot prepare entitlement templates".to_string())?;
        }

        let extension_bundle = staged_app.join(EXTENSION_BUNDLE);
        if !extension_bundle.is_dir() {
            return Err(
                "the installed app does not contain its Network Extension bundle".to_string(),
            );
        }
        embed_profile(
            Path::new(&request.app_profile),
            &staged_app.join("Contents/embedded.provisionprofile"),
            "app",
            redactor,
        )?;
        embed_profile(
            Path::new(&request.extension_profile),
            &extension_bundle.join("Contents/embedded.provisionprofile"),
            "Network Extension",
            redactor,
        )?;

        let widget_bundle = staged_app.join(WIDGET_BUNDLE);
        if widget_bundle.is_dir() {
            sign_path(
                &request.identity,
                &widget_bundle,
                Some(&widget_entitlements),
                "widgets extension",
                redactor,
            )?;
        }
        sign_path(
            &request.identity,
            &extension_bundle,
            Some(&extension_entitlements),
            "Network Extension",
            redactor,
        )?;
        for binary_name in [DAEMON_BINARY, HELPER_BINARY, DESKTOP_BINARY] {
            let binary = staged_app.join("Contents/MacOS").join(binary_name);
            if !binary.is_file() {
                return Err(format!(
                    "the installed app is missing its {binary_name} binary"
                ));
            }
            sign_path(&request.identity, &binary, None, binary_name, redactor)?;
        }
        sign_path(
            &request.identity,
            &staged_app,
            Some(&host_entitlements),
            "host app",
            redactor,
        )?;
        verify_bundle(&staged_app, redactor)?;
        Ok(staged_app)
    }

    /// Sign a staged copy of the installed app and return it after deep verification.
    ///
    /// # Errors
    ///
    /// Returns a redacted error without touching the installed bundle.
    pub fn stage_signed_app(request: &SignRequest) -> Result<StagedSigning, String> {
        let request = normalize_request(request)?;
        let labels = list_signing_identities()
            .map(|identities| {
                identities
                    .into_iter()
                    .map(|identity| identity.label)
                    .collect()
            })
            .unwrap_or_default();
        let redactor = Redactor::new(&request, labels);
        let install_app = current_app_bundle()?;
        let staging_root = env::temp_dir().join(format!(
            "ordonnanz-sign-stage-{}-{}",
            std::process::id(),
            unix_stamp()
        ));
        match stage_inner(&install_app, &staging_root, &request, &redactor) {
            Ok(staging_app) => Ok(StagedSigning {
                staging_root,
                staging_app,
                install_app,
            }),
            Err(error) => {
                let _ = fs::remove_dir_all(&staging_root);
                Err(error)
            }
        }
    }

    fn write_helper_executable() -> Result<PathBuf, String> {
        let current = env::current_exe()
            .map_err(|_| "cannot locate the desktop helper executable".to_string())?;
        let helper_path = env::temp_dir().join(format!(
            "ordonnanz-sign-helper-{}-{}",
            std::process::id(),
            unix_stamp()
        ));
        fs::copy(&current, &helper_path)
            .map_err(|error| format!("cannot prepare the signing helper: {error}"))?;
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(&helper_path)
            .map_err(|_| "cannot inspect the signing helper".to_string())?
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&helper_path, permissions)
            .map_err(|_| "cannot mark the signing helper executable".to_string())?;
        Ok(helper_path)
    }

    fn spawn_install_helper(staged: &StagedSigning) -> Result<(), String> {
        let helper_path = write_helper_executable()?;
        let request = InstallHelperRequest {
            staging_root: staged.staging_root.clone(),
            staging_app: staged.staging_app.clone(),
            install_app: staged.install_app.clone(),
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|_| "cannot encode signing helper request".to_string())?;
        let mut child = Command::new(&helper_path)
            .arg("--sign-helper-install")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("cannot start the signing helper: {error}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(&payload).is_err() {
                let _ = child.kill();
                let _ = fs::remove_file(&helper_path);
                return Err("cannot pass the staged app to the signing helper".to_string());
            }
        }
        Ok(())
    }

    /// Stage, sign and hand off to the detached helper that swaps and reopens the app.
    ///
    /// # Errors
    ///
    /// Returns a redacted error when staging or signing fails; the installed app stays intact.
    pub fn sign_and_relaunch(request: &SignRequest) -> Result<SigningResult, String> {
        let staged = stage_signed_app(request)?;
        if let Err(error) = spawn_install_helper(&staged) {
            let _ = fs::remove_dir_all(&staged.staging_root);
            return Err(error);
        }
        Ok(SigningResult {
            message: "Signed a verified copy of ordonnanz. Relaunching the signed app…".to_string(),
        })
    }

    /// Read an install-helper request from stdin, replace the installed app and reopen it.
    ///
    /// # Errors
    ///
    /// Returns an error when the request is malformed or the bundle swap fails.
    pub fn run_install_helper() -> Result<(), String> {
        use std::io::Read as _;
        let mut input = String::new();
        std::io::stdin()
            .read_to_string(&mut input)
            .map_err(|_| "cannot read signing helper request".to_string())?;
        let request: InstallHelperRequest = serde_json::from_str(&input)
            .map_err(|_| "invalid signing helper request".to_string())?;
        if !request.staging_app.is_dir() || !request.install_app.is_dir() {
            return Err("staged or installed app bundle is missing".to_string());
        }
        // Allow the UI response to be delivered before the old app is terminated.
        std::thread::sleep(Duration::from_millis(1000));
        let result = install_and_reopen(&request);
        if result.is_err() {
            let _ = Command::new("/usr/bin/open")
                .arg("-a")
                .arg(&request.install_app)
                .status();
        }
        result
    }

    pub(super) fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\\''"))
    }

    pub(super) fn apple_script_quote(value: &str) -> String {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn run_ditto(from: &Path, to: &Path) -> Result<(), String> {
        let output = Command::new("/usr/bin/ditto")
            .arg(from)
            .arg(to)
            .output()
            .map_err(|_| "cannot copy app bundle".to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err("cannot copy app bundle".to_string())
        }
    }

    fn install_dir_writable(install_app: &Path) -> bool {
        let Some(directory) = install_app.parent() else {
            return false;
        };
        let probe = directory.join(format!(
            ".ordonnanz-sign-write-check-{}",
            std::process::id()
        ));
        match fs::write(&probe, b"") {
            Ok(()) => {
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }

    fn install_normal(request: &InstallHelperRequest) -> Result<(), String> {
        let backup_root = env::temp_dir().join(format!("ordonnanz-sign-backup-{}", unix_stamp()));
        fs::create_dir_all(&backup_root).map_err(|_| "cannot create backup folder".to_string())?;
        let app_name = request
            .install_app
            .file_name()
            .ok_or_else(|| "installed app path has no bundle name".to_string())?;
        let backup_app = backup_root.join(app_name);
        let mut had_existing = false;
        if request.install_app.exists() {
            if fs::rename(&request.install_app, &backup_app).is_err() {
                run_ditto(&request.install_app, &backup_app)?;
                if fs::remove_dir_all(&request.install_app).is_err() {
                    return Err("cannot replace the existing app bundle".to_string());
                }
            }
            had_existing = true;
        }
        if fs::rename(&request.staging_app, &request.install_app).is_err() {
            let copied = run_ditto(&request.staging_app, &request.install_app).is_ok();
            if !copied {
                let _ = fs::remove_dir_all(&request.install_app);
                if had_existing && fs::rename(&backup_app, &request.install_app).is_err() {
                    let _ = run_ditto(&backup_app, &request.install_app);
                }
                return Err("cannot move the signed app bundle into place".to_string());
            }
        }
        Ok(())
    }

    fn install_with_admin(request: &InstallHelperRequest) -> Result<(), String> {
        let backup_root = env::temp_dir().join(format!("ordonnanz-sign-backup-{}", unix_stamp()));
        fs::create_dir_all(&backup_root).map_err(|_| "cannot create backup folder".to_string())?;
        let app_name = request
            .install_app
            .file_name()
            .ok_or_else(|| "installed app path has no bundle name".to_string())?;
        let backup_app = backup_root.join(app_name);
        let install = request.install_app.to_string_lossy();
        let staging = request.staging_app.to_string_lossy();
        let backup = backup_app.to_string_lossy();
        let script = format!(
            "set -e\nif [ -e {install} ]; then /bin/mv {install} {backup}; fi\nif ! /bin/mv {staging} {install}; then /usr/bin/ditto {staging} {install} || {{ [ -e {backup} ] && /bin/mv {backup} {install}; exit 1; }}; fi\n",
            install = shell_quote(&install),
            staging = shell_quote(&staging),
            backup = shell_quote(&backup)
        );
        let apple_script = format!(
            "do shell script {} with administrator privileges",
            apple_script_quote(&script)
        );
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", &apple_script])
            .output()
            .map_err(|_| "cannot request administrator authorization".to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err("administrator authorization was cancelled or the signed app could not be installed".to_string())
        }
    }

    fn install_and_reopen(request: &InstallHelperRequest) -> Result<(), String> {
        let desktop = request
            .install_app
            .join("Contents/MacOS")
            .join(DESKTOP_BINARY);
        let daemon = request
            .install_app
            .join("Contents/MacOS")
            .join(DAEMON_BINARY);
        terminate_matching(&[desktop], Duration::from_secs(8));
        terminate_matching(&[daemon], Duration::from_secs(8));
        if install_dir_writable(&request.install_app) {
            install_normal(request)?;
        } else {
            install_with_admin(request)?;
        }
        let _ = fs::remove_dir_all(&request.staging_root);
        let lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
        if Path::new(lsregister).is_file() {
            let _ = Command::new(lsregister)
                .arg("-f")
                .arg(&request.install_app)
                .status();
        }
        Command::new("/usr/bin/open")
            .arg("-a")
            .arg(&request.install_app)
            .status()
            .map_err(|_| "cannot reopen the signed app".to_string())?;
        Ok(())
    }

    fn matching_pids(paths: &[PathBuf]) -> Vec<u32> {
        let Ok(output) = Command::new("/bin/ps")
            .args(["-axo", "pid=,command="])
            .output()
        else {
            return Vec::new();
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let mut pids = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            let Some((pid_text, command)) = trimmed.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(pid) = pid_text.trim().parse::<u32>() else {
                continue;
            };
            if pid == std::process::id() {
                continue;
            }
            let command = command.trim();
            for path in paths {
                let Some(path_text) = path.to_str() else {
                    continue;
                };
                if command == path_text || command.starts_with(&format!("{path_text} ")) {
                    pids.push(pid);
                    break;
                }
            }
        }
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    fn process_alive(pid: u32) -> bool {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|status| status.success())
    }

    fn terminate_matching(paths: &[PathBuf], grace: Duration) {
        let pids = matching_pids(paths);
        if pids.is_empty() {
            return;
        }
        for pid in &pids {
            let _ = Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
        let deadline = Instant::now() + grace;
        loop {
            let alive: Vec<u32> = pids
                .iter()
                .copied()
                .filter(|pid| process_alive(*pid))
                .collect();
            if alive.is_empty() {
                return;
            }
            if Instant::now() >= deadline {
                for pid in alive {
                    let _ = Command::new("/bin/kill")
                        .args(["-KILL", &pid.to_string()])
                        .status();
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Open an allowlisted signing-guide destination: the Apple Developer pages, Xcode, or
    /// the local provisioning-profile folder.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown targets or when the destination cannot be opened.
    pub fn open_signing_helper_target(target: &str) -> Result<(), String> {
        match target {
            "identifiers" => {
                open_url("https://developer.apple.com/account/resources/identifiers/list")
            }
            "profiles" => open_url("https://developer.apple.com/account/resources/profiles/list"),
            "xcode" => {
                let status = Command::new("/usr/bin/open")
                    .args(["-a", "Xcode"])
                    .status()
                    .map_err(|_| "cannot open Xcode".to_string())?;
                if status.success() {
                    Ok(())
                } else {
                    Err("Xcode is not installed or could not be opened".to_string())
                }
            }
            "profiles_folder" => {
                let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
                    return Err("cannot locate the user home folder".to_string());
                };
                let folder = home.join("Library/MobileDevice/Provisioning Profiles");
                fs::create_dir_all(&folder)
                    .map_err(|_| "cannot create the provisioning profiles folder".to_string())?;
                let status = Command::new("/usr/bin/open")
                    .arg(&folder)
                    .status()
                    .map_err(|_| "cannot open the provisioning profiles folder".to_string())?;
                if status.success() {
                    Ok(())
                } else {
                    Err("cannot open the provisioning profiles folder".to_string())
                }
            }
            _ => Err("unknown signing helper target".to_string()),
        }
    }

    fn open_url(url: &str) -> Result<(), String> {
        let status = Command::new("/usr/bin/open")
            .arg(url)
            .status()
            .map_err(|_| "cannot open the developer portal in the browser".to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err("cannot open the developer portal in the browser".to_string())
        }
    }

    /// Sign the current installed app using operator environment variables and relaunch.
    ///
    /// # Errors
    ///
    /// Returns a redacted error when environment values are missing or signing fails.
    pub fn sign_self_from_env() -> Result<String, String> {
        let identity = env::var("APPLE_SIGNING_IDENTITY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "APPLE_SIGNING_IDENTITY is not set".to_string())?;
        let app_profile = env::var("APPLE_APP_PROVISIONING_PROFILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "APPLE_APP_PROVISIONING_PROFILE is not set".to_string())?;
        let extension_profile = env::var("APPLE_EXTENSION_PROVISIONING_PROFILE")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| "APPLE_EXTENSION_PROVISIONING_PROFILE is not set".to_string())?;
        let request = SignRequest {
            identity,
            app_profile,
            extension_profile,
        };
        let result = sign_and_relaunch(&request)?;
        Ok(result.message)
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::{SignRequest, SigningIdentity, SigningResult, SigningSetup};

    /// Signing is implemented for macOS app bundles only.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn list_signing_identities() -> Result<Vec<SigningIdentity>, String> {
        Err("app signing is only available on macOS".to_string())
    }

    /// Setup scanning is implemented for macOS app bundles only.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn scan_signing_setup() -> Result<SigningSetup, String> {
        Err("app signing is only available on macOS".to_string())
    }

    /// Signing is implemented for macOS app bundles only.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn sign_and_relaunch(_request: &SignRequest) -> Result<SigningResult, String> {
        Err("app signing is only available on macOS".to_string())
    }

    /// The install helper is only available on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn run_install_helper() -> Result<(), String> {
        Err("app signing is only available on macOS".to_string())
    }

    /// Signing is implemented for macOS app bundles only.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn sign_self_from_env() -> Result<String, String> {
        Err("app signing is only available on macOS".to_string())
    }

    /// Signing-guide actions are only available on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn open_signing_helper_target(_target: &str) -> Result<(), String> {
        Err("signing helper actions are only available on macOS".to_string())
    }
}

pub use imp::{
    list_signing_identities, open_signing_helper_target, run_install_helper, scan_signing_setup,
    sign_and_relaunch, sign_self_from_env,
};

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn parses_security_identity_output_without_extra_lines() {
        let hash = "A".repeat(40);
        let output = format!(
            "  1) {hash} \"Apple Development: Example Signer (TEAMID)\"\n     1 valid identities found\n"
        );
        let parsed = imp::parse_security_identities(&output);
        assert_eq!(
            parsed,
            vec![SigningIdentity {
                id: hash,
                label: "Apple Development: Example Signer (TEAMID)".to_string(),
            }]
        );
        assert!(imp::parse_security_identities("     0 valid identities found").is_empty());
    }

    #[test]
    fn rejects_blank_identity_and_missing_profiles() {
        let request = SignRequest {
            identity: "  ".to_string(),
            app_profile: "/nonexistent/app.mobileprovision".to_string(),
            extension_profile: "/nonexistent/ext.mobileprovision".to_string(),
        };
        assert!(imp::stage_signed_app(&request).is_err());
    }

    #[test]
    fn extracts_profile_identifiers_and_classifies_bundle_ids() {
        let xml = r#"<plist><dict><key>Entitlements</key><dict>
            <key>application-identifier</key>
            <string>TEAMID.org.ordonnanz.desktop.packet-tunnel</string>
        </dict></dict></plist>"#;
        let identifier = imp::extract_plist_string(xml, "application-identifier").expect("id");
        assert_eq!(identifier, "TEAMID.org.ordonnanz.desktop.packet-tunnel");
        assert_eq!(imp::profile_kind_for_identifier(&identifier), Some(true));
        assert_eq!(
            imp::profile_kind_for_identifier("TEAMID.org.ordonnanz.desktop"),
            Some(false)
        );
        assert_eq!(
            imp::profile_kind_for_identifier("TEAMID.com.example.other"),
            None
        );
    }

    #[test]
    fn quotes_paths_for_shell_and_applescript() {
        assert_eq!(
            imp::shell_quote("/Applications/ordonnanz.app"),
            "'/Applications/ordonnanz.app'"
        );
        assert_eq!(imp::shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(imp::apple_script_quote("a\"b"), "\"a\\\"b\"");
    }
}
