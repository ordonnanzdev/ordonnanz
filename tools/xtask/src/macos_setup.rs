//! Contributor-local macOS setup and verification automation.
//!
//! `cargo xtask macos-setup --check` runs credential-free checks on any Mac. Without
//! `--check` the command builds the frontend, daemon and Tauri app bundle, signs nested
//! bundles ad-hoc (or with the operator's own environment credentials when `--signed` is
//! passed), verifies the bundle, installs it, and prints identity-free next steps.
//!
//! Invariants: signing identity values come only from operator environment variables and
//! are never printed, stored in repository files, or included in captured logs/errors;
//! captured output is redacted for identity, team id and personal home path. The command
//! never requires the project owner's Apple account or Developer ID.

#[cfg(target_os = "macos")]
use std::env;
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::process::{Command, Stdio};

#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{Result, bail};

#[cfg(target_os = "macos")]
const APP_NAME: &str = "ordonnanz.app";
#[cfg(target_os = "macos")]
const DAEMON_BINARY: &str = "ordonnanzd";
#[cfg(target_os = "macos")]
const HELPER_BINARY: &str = "ordonnanz-helper";
#[cfg(target_os = "macos")]
const DESKTOP_BINARY: &str = "ordonnanz-desktop";
#[cfg(target_os = "macos")]
const IDENTITY_ENV: &str = "APPLE_SIGNING_IDENTITY";
#[cfg(target_os = "macos")]
const TEAM_ENV: &str = "APPLE_TEAM_ID";
#[cfg(target_os = "macos")]
const APP_PROFILE_ENV: &str = "APPLE_APP_PROVISIONING_PROFILE";
#[cfg(target_os = "macos")]
const EXTENSION_PROFILE_ENV: &str = "APPLE_EXTENSION_PROVISIONING_PROFILE";

/// Parsed command-line options for `macos-setup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetupOptions {
    /// Run credential-free checks only; do not build or install.
    pub(crate) check_only: bool,
    /// Sign nested bundles with operator-supplied environment credentials.
    pub(crate) signed: bool,
    /// Destination directory for `ordonnanz.app`.
    pub(crate) install_dir: PathBuf,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            check_only: false,
            signed: false,
            install_dir: PathBuf::from("/Applications"),
        }
    }
}

/// Operator signing credentials, read from environment variables only.
#[cfg(target_os = "macos")]
struct SigningCredentials {
    identity: String,
    team_id: String,
}

/// Run the macOS setup flow.
pub fn run(arguments: &[String]) -> Result<()> {
    let options = parse_options(arguments)?;
    #[cfg(target_os = "macos")]
    {
        run_macos(&options)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = options;
        bail!("macos-setup is available only on macOS")
    }
}

/// Parse `macos-setup` arguments (the first element is the command name).
pub(crate) fn parse_options(arguments: &[String]) -> Result<SetupOptions> {
    let mut options = SetupOptions::default();
    let mut index = 1;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        match argument {
            "--check" => options.check_only = true,
            "--signed" => options.signed = true,
            "--install-dir" => {
                let Some(value) = arguments.get(index + 1) else {
                    bail!("missing value for --install-dir");
                };
                options.install_dir = PathBuf::from(value);
                index += 1;
            }
            other if other.starts_with("--install-dir=") => {
                let value = other.trim_start_matches("--install-dir=");
                if value.is_empty() {
                    bail!("missing value for --install-dir");
                }
                options.install_dir = PathBuf::from(value);
            }
            other => bail!("unknown macos-setup option `{other}`"),
        }
        index += 1;
    }
    if !options.install_dir.is_absolute() {
        bail!("--install-dir must be an absolute path");
    }
    Ok(options)
}

/// Replace sensitive values and the personal home path in captured output.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn redact_output(
    text: &str,
    identity: Option<&str>,
    team_id: Option<&str>,
    home: Option<&Path>,
) -> String {
    let mut redacted = text.to_string();
    if let Some(identity) = identity.filter(|value| !value.is_empty()) {
        redacted = redacted.replace(identity, "<redacted-identity>");
    }
    if let Some(team_id) = team_id.filter(|value| !value.is_empty()) {
        redacted = redacted.replace(team_id, "<redacted-team>");
    }
    if let Some(home) = home {
        let home_text = home.to_string_lossy();
        if !home_text.is_empty() {
            redacted = redacted.replace(home_text.as_ref(), "~");
        }
    }
    redacted
}

/// Format a path for display with the personal home prefix replaced by `~`.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn display_path(path: &Path, home: Option<&Path>) -> String {
    let text = path.to_string_lossy().into_owned();
    match home {
        Some(home) => {
            let home_text = home.to_string_lossy();
            if !home_text.is_empty() && text.starts_with(home_text.as_ref()) {
                format!("~{}", &text[home_text.len()..])
            } else {
                text
            }
        }
        None => text,
    }
}

#[cfg(target_os = "macos")]
fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

#[cfg(target_os = "macos")]
fn redact_with_credentials(text: &str, credentials: Option<&SigningCredentials>) -> String {
    match credentials {
        Some(credentials) => redact_output(
            text,
            Some(&credentials.identity),
            Some(&credentials.team_id),
            home_dir().as_deref(),
        ),
        None => redact_output(text, None, None, home_dir().as_deref()),
    }
}

#[cfg(target_os = "macos")]
impl SigningCredentials {
    fn from_env() -> Result<Self> {
        let identity = env_nonempty(IDENTITY_ENV).with_context(|| {
            format!("--signed requires {IDENTITY_ENV} in your private environment")
        })?;
        let team_id = env_nonempty(TEAM_ENV)
            .with_context(|| format!("--signed requires {TEAM_ENV} in your private environment"))?;
        Ok(Self { identity, team_id })
    }
}

#[cfg(target_os = "macos")]
fn env_nonempty(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

#[cfg(target_os = "macos")]
fn run_macos(options: &SetupOptions) -> Result<()> {
    let root = crate::generate::workspace_root();
    let credentials = if options.signed {
        Some(SigningCredentials::from_env()?)
    } else {
        None
    };
    println!("==> running credential-free macOS checks");
    run_checks(&root, credentials.as_ref())?;
    if options.check_only {
        println!("macos-setup --check: ok (checks passed; no build or install performed)");
        return Ok(());
    }

    println!("==> building frontend");
    run_quiet(
        &root,
        "npm",
        &["--prefix", "ui/desktop", "run", "build"],
        credentials.as_ref(),
    )
    .context("frontend build failed")?;
    println!("==> building release core binaries (cli, daemon, helper, server, mcp)");
    run_quiet(
        &root,
        "cargo",
        &[
            "build",
            "--release",
            "-p",
            "ordonnanz-cli",
            "-p",
            "ordonnanz-daemon",
            "-p",
            "ordonnanz-helper",
            "-p",
            "ordonnanz-server",
            "-p",
            "ordonnanz-mcp",
        ],
        credentials.as_ref(),
    )
    .context("release core binaries build failed")?;
    println!("==> building Tauri app bundle");
    let app_dir = root.join("apps/ordonnanz-desktop");
    run_quiet_in(
        &app_dir,
        "cargo",
        &[
            "tauri",
            "build",
            "--bundles",
            "app",
            "--no-sign",
            "--config",
            "{\"build\":{\"beforeBuildCommand\":\"true\"}}",
        ],
        credentials.as_ref(),
    )
    .context("Tauri app bundle build failed")?;

    let bundle_app = root.join("target/release/bundle/macos").join(APP_NAME);
    if !bundle_app.is_dir() {
        bail!(
            "Tauri app bundle was not produced at {}",
            display_path(&bundle_app, home_dir().as_deref())
        );
    }
    let daemon = root.join("target/release").join(DAEMON_BINARY);
    if !daemon.is_file() {
        bail!(
            "daemon binary was not produced at {}",
            display_path(&daemon, home_dir().as_deref())
        );
    }
    let bundled_daemon = bundle_app.join("Contents/MacOS").join(DAEMON_BINARY);
    fs::copy(&daemon, &bundled_daemon)
        .with_context(|| format!("cannot embed {} into the app bundle", DAEMON_BINARY))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(&bundled_daemon)
            .context("cannot read embedded daemon metadata")?
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&bundled_daemon, permissions)
            .context("cannot mark embedded daemon executable")?;
    }

    let helper = root.join("target/release").join(HELPER_BINARY);
    if !helper.is_file() {
        bail!(
            "helper binary was not produced at {}",
            display_path(&helper, home_dir().as_deref())
        );
    }
    let bundled_helper = bundle_app.join("Contents/MacOS").join(HELPER_BINARY);
    fs::copy(&helper, &bundled_helper)
        .with_context(|| format!("cannot embed {} into the app bundle", HELPER_BINARY))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = fs::metadata(&bundled_helper)
            .context("cannot read embedded helper metadata")?
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&bundled_helper, permissions)
            .context("cannot mark embedded helper executable")?;
    }

    sign_and_verify(&root, &bundle_app, credentials.as_ref())?;
    let desktop_binary = bundle_app.join("Contents/MacOS").join(DESKTOP_BINARY);
    let smoke = run_capture(
        &root,
        desktop_binary.to_string_lossy().as_ref(),
        &["--smoke"],
        credentials.as_ref(),
    )
    .context("desktop smoke check failed")?;
    if !smoke.contains("smoke ok") {
        bail!("desktop smoke check did not report success");
    }

    let installed = install_bundle(
        &root,
        &bundle_app,
        &options.install_dir,
        credentials.as_ref(),
    )?;
    sign_verify_command(
        &root,
        "codesign",
        &[
            "--verify",
            "--deep",
            "--strict",
            "--verbose=2",
            installed.to_string_lossy().as_ref(),
        ],
        credentials.as_ref(),
    )
    .context("installed app signature verification failed")?;
    register_launch_services(&installed, credentials.as_ref());

    let home = home_dir();
    println!(
        "==> installed {}",
        display_path(&installed, home.as_deref())
    );
    let has_system_extension = system_extension_bundles(&installed)
        .map(|list| !list.is_empty())
        .unwrap_or(false);
    if has_system_extension {
        println!(
            "==> native Network Extension system extension is embedded; signed builds can activate and approve it from Permissions, while unsigned/ad-hoc builds report the signed-build requirement and keep system-proxy mode available"
        );
    } else {
        println!(
            "==> native macOS system extension bundle is missing from this build; local app, widget and Control Center surfaces are installed"
        );
    }
    println!(
        "==> quit and reopen ordonnanz from your user session to load the updated build; no signing identity or personal name was stored or printed"
    );
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_checks(root: &Path, credentials: Option<&SigningCredentials>) -> Result<()> {
    run_quiet(
        root,
        "cargo",
        &["test", "-p", "ordonnanz-desktop", "native_surfaces"],
        credentials,
    )
    .context("desktop native_surfaces tests failed")?;
    run_quiet(
        root,
        "cargo",
        &["test", "-p", "ordonnanz-desktop", "macos_surfaces_agent"],
        credentials,
    )
    .context("desktop macos_surfaces_agent tests failed")?;
    run_quiet(
        root,
        "cargo",
        &["test", "-p", "ordonnanz-desktop", "bridge::tests"],
        credentials,
    )
    .context("desktop bridge tests failed")?;
    run_quiet(
        root,
        "cargo",
        &["test", "-p", "ordonnanz-desktop", "ne_host"],
        credentials,
    )
    .context("desktop Network Extension host tests failed")?;
    run_quiet(
        root,
        "cargo",
        &["test", "-p", "ordonnanz-desktop", "network_extension"],
        credentials,
    )
    .context("desktop Network Extension contract test failed")?;
    let sdk = run_capture(
        root,
        "xcrun",
        &["--sdk", "macosx", "--show-sdk-path"],
        credentials,
    )?
    .trim()
    .to_string();
    if sdk.is_empty() {
        bail!("xcrun did not return a macOS SDK path");
    }
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => bail!("unsupported macOS architecture `{other}`"),
    };
    let shared_sources_dir = root.join("apps/ordonnanz-desktop/macos/Shared/Sources");
    let widget_sources_dir = root.join("apps/ordonnanz-desktop/macos/Widgets/Sources");
    let mut widget_sources: Vec<String> = Vec::new();
    for sources_dir in [&shared_sources_dir, &widget_sources_dir] {
        for entry in fs::read_dir(sources_dir).with_context(|| {
            format!(
                "cannot read {}",
                display_path(sources_dir, home_dir().as_deref())
            )
        })? {
            let path = entry.context("cannot read WidgetKit source entry")?.path();
            if path.extension().and_then(|value| value.to_str()) == Some("swift") {
                widget_sources.push(path.to_string_lossy().into_owned());
            }
        }
    }
    widget_sources.sort();
    if widget_sources.is_empty() {
        bail!("no WidgetKit Swift sources found");
    }
    let widget_target = format!("{arch}-apple-macos14.0");
    let mut widget_args = vec![
        "-parse-as-library",
        "-application-extension",
        "-typecheck",
        "-target",
        widget_target.as_str(),
        "-sdk",
        sdk.as_str(),
        "-module-name",
        "OrdonnanzWidgets",
    ];
    for source in &widget_sources {
        widget_args.push(source.as_str());
    }
    run_quiet(root, "swiftc", &widget_args, credentials)
        .context("WidgetKit Swift typecheck failed")?;
    let extension_dir = root.join("apps/ordonnanz-desktop/macos/NetworkExtension");
    let provider_sources = [
        extension_dir.join("PacketTunnelProvider.swift"),
        extension_dir.join("PacketTunnelXPC.swift"),
        extension_dir.join("NetworkExtensionIPC.swift"),
        extension_dir.join("main.swift"),
    ];
    let provider_target = format!("{arch}-apple-macos12.0");
    let provider_sources: Vec<String> = provider_sources
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let mut provider_args: Vec<&str> = vec![
        "-typecheck",
        "-application-extension",
        "-target",
        provider_target.as_str(),
        "-sdk",
        sdk.as_str(),
        "-module-name",
        "OrdonnanzPacketTunnel",
    ];
    provider_args.extend(provider_sources.iter().map(String::as_str));
    run_quiet(root, "swiftc", &provider_args, credentials)
        .context("Network Extension provider Swift typecheck failed")?;
    let bridge_sources = [
        extension_dir.join("TunnelManager.swift"),
        extension_dir.join("NetworkExtensionIPC.swift"),
        extension_dir.join("NetworkExtensionBridge.swift"),
        extension_dir.join("SystemExtensionManager.swift"),
    ];
    let bridge_sources: Vec<String> = bridge_sources
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let mut bridge_args: Vec<&str> = vec![
        "-typecheck",
        "-target",
        provider_target.as_str(),
        "-sdk",
        sdk.as_str(),
    ];
    bridge_args.extend(bridge_sources.iter().map(String::as_str));
    run_quiet(root, "swiftc", &bridge_args, credentials)
        .context("Network Extension host bridge Swift typecheck failed")?;
    let host_target = format!("{arch}-apple-macos12.0");
    run_quiet(
        root,
        "swiftc",
        &[
            "-typecheck",
            "-target",
            host_target.as_str(),
            "-sdk",
            sdk.as_str(),
            root.join("apps/ordonnanz-desktop/macos/Surfaces/SurfaceBridge.swift")
                .to_string_lossy()
                .as_ref(),
        ],
        credentials,
    )
    .context("host surface Swift typecheck failed")?;
    let widget_plist = root
        .join("apps/ordonnanz-desktop/macos/Widgets/Info.plist")
        .to_string_lossy()
        .into_owned();
    let widget_entitlements = root
        .join("apps/ordonnanz-desktop/macos/Widgets/OrdonnanzWidgets.entitlements")
        .to_string_lossy()
        .into_owned();
    let ne_plist = extension_dir
        .join("Info.plist")
        .to_string_lossy()
        .into_owned();
    let ne_entitlements = extension_dir
        .join("PacketTunnelProvider.entitlements")
        .to_string_lossy()
        .into_owned();
    let host_entitlements = root
        .join("apps/ordonnanz-desktop/macos/ordonnanz-desktop.entitlements")
        .to_string_lossy()
        .into_owned();
    run_quiet(
        root,
        "plutil",
        &[
            "-lint",
            &widget_plist,
            &widget_entitlements,
            &ne_plist,
            &ne_entitlements,
            &host_entitlements,
        ],
        credentials,
    )
    .context("WidgetKit/Network Extension plist and entitlements validation failed")?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn system_extension_bundles(app: &Path) -> Result<Vec<PathBuf>> {
    let directory = app.join("Contents/Library/SystemExtensions");
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let mut bundles = Vec::new();
    for entry in fs::read_dir(&directory).with_context(|| {
        format!(
            "cannot read {}",
            display_path(&directory, home_dir().as_deref())
        )
    })? {
        let path = entry.context("cannot read system extension entry")?.path();
        if path.extension().and_then(|value| value.to_str()) == Some("systemextension") {
            bundles.push(path);
        }
    }
    bundles.sort();
    Ok(bundles)
}

#[cfg(target_os = "macos")]
fn sign_and_verify(
    root: &Path,
    app: &Path,
    credentials: Option<&SigningCredentials>,
) -> Result<()> {
    let home = home_dir();
    let app_profile = env_nonempty(APP_PROFILE_ENV).map(PathBuf::from);
    let extension_profile = env_nonempty(EXTENSION_PROFILE_ENV).map(PathBuf::from);
    if let Some(profile) = &app_profile {
        if !profile.is_file() {
            bail!("{APP_PROFILE_ENV} does not point to an existing file");
        }
        let destination = app.join("Contents/embedded.provisionprofile");
        fs::copy(profile, &destination).context("cannot embed app provisioning profile")?;
    }

    let plugins = app.join("Contents/PlugIns");
    if plugins.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&plugins)
            .with_context(|| format!("cannot read {}", display_path(&plugins, home.as_deref())))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for entry in entries {
            if entry.extension().and_then(|value| value.to_str()) != Some("appex") {
                continue;
            }
            let entitlements = if entry
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|name| name.contains("OrdonnanzWidgets"))
            {
                Some(
                    root.join("apps/ordonnanz-desktop/macos/Widgets/OrdonnanzWidgets.entitlements"),
                )
            } else {
                None
            };
            if let Some(profile) = &extension_profile {
                copy_extension_profile(profile, &entry)?;
            }
            sign_bundle_path(credentials, &entry, entitlements.as_deref())?;
        }
    }

    for extension in system_extension_bundles(app)? {
        let entitlements = root.join(
            "apps/ordonnanz-desktop/macos/NetworkExtension/PacketTunnelProvider.entitlements",
        );
        if let Some(profile) = &extension_profile {
            copy_extension_profile(profile, &extension)?;
        }
        sign_bundle_path(
            credentials,
            &extension,
            (credentials.is_some() && entitlements.is_file()).then_some(entitlements.as_path()),
        )?;
    }

    for binary_name in [DAEMON_BINARY, HELPER_BINARY, DESKTOP_BINARY] {
        let binary = app.join("Contents/MacOS").join(binary_name);
        if binary.is_file() {
            sign_binary(credentials, &binary, None)?;
        }
    }
    let host_entitlements =
        root.join("apps/ordonnanz-desktop/macos/ordonnanz-desktop.entitlements");
    sign_bundle_path(
        credentials,
        app,
        (credentials.is_some() && host_entitlements.is_file())
            .then_some(host_entitlements.as_path()),
    )?;
    sign_verify_command(
        root,
        "codesign",
        &[
            "--verify",
            "--deep",
            "--strict",
            "--verbose=2",
            app.to_string_lossy().as_ref(),
        ],
        credentials,
    )
    .context("staged app signature verification failed")?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn copy_extension_profile(profile: &Path, bundle: &Path) -> Result<()> {
    if !profile.is_file() {
        bail!("{EXTENSION_PROFILE_ENV} does not point to an existing file");
    }
    let destination = bundle.join("Contents/embedded.provisionprofile");
    fs::copy(profile, &destination).with_context(|| {
        format!(
            "cannot embed extension provisioning profile in {}",
            bundle.display()
        )
    })?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn sign_binary(
    credentials: Option<&SigningCredentials>,
    binary: &Path,
    entitlements: Option<&Path>,
) -> Result<()> {
    let identity = credentials.map_or("-", |credentials| credentials.identity.as_str());
    let mut command = Command::new("codesign");
    command
        .args(["--force", "--sign", identity, "--timestamp=none"])
        .arg(binary);
    if let Some(entitlements) = entitlements {
        command.arg("--entitlements").arg(entitlements);
    }
    let output = command.output().context("failed to run codesign")?;
    if !output.status.success() {
        let stderr = redact_with_credentials(&String::from_utf8_lossy(&output.stderr), credentials);
        bail!("codesign failed for binary: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn sign_bundle_path(
    credentials: Option<&SigningCredentials>,
    bundle: &Path,
    entitlements: Option<&Path>,
) -> Result<()> {
    let identity = credentials.map_or("-", |credentials| credentials.identity.as_str());
    let mut command = Command::new("codesign");
    command
        .args(["--force", "--sign", identity, "--timestamp=none"])
        .arg(bundle);
    if let Some(entitlements) = entitlements {
        command.arg("--entitlements").arg(entitlements);
    }
    let output = command.output().context("failed to run codesign")?;
    if !output.status.success() {
        let stderr = redact_with_credentials(&String::from_utf8_lossy(&output.stderr), credentials);
        bail!("codesign failed for bundle: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn sign_verify_command(
    root: &Path,
    program: &str,
    arguments: &[&str],
    credentials: Option<&SigningCredentials>,
) -> Result<()> {
    run_quiet(root, program, arguments, credentials)
}

#[cfg(target_os = "macos")]
fn install_bundle(
    root: &Path,
    staged_app: &Path,
    install_dir: &Path,
    credentials: Option<&SigningCredentials>,
) -> Result<PathBuf> {
    let home = home_dir();
    fs::create_dir_all(install_dir).with_context(|| {
        format!(
            "cannot create {}",
            display_path(install_dir, home.as_deref())
        )
    })?;
    let target = install_dir.join(APP_NAME);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let stage = install_dir.join(format!(".{APP_NAME}.stage-{}", std::process::id()));
    if stage.exists() {
        fs::remove_dir_all(&stage).context("cannot clear stale setup staging directory")?;
    }
    run_tool(root, "ditto", &[staged_app, &stage], credentials)
        .context("cannot stage app bundle in install directory")?;
    let backup = if target.exists() {
        let backup_dir = env::temp_dir().join(format!("ordonnanz-macos-setup-backup-{stamp}"));
        fs::create_dir_all(&backup_dir).context("cannot create backup directory")?;
        let backup_app = backup_dir.join(APP_NAME);
        run_tool(root, "ditto", &[&target, &backup_app], credentials)
            .context("cannot back up existing app bundle")?;
        println!(
            "==> backed up existing app to {}",
            display_path(&backup_app, home.as_deref())
        );
        if let Err(error) = fs::remove_dir_all(&target) {
            let _ = fs::remove_dir_all(&stage);
            return Err(error).context("cannot replace existing app bundle");
        }
        Some(backup_app)
    } else {
        None
    };
    if let Err(error) = fs::rename(&stage, &target) {
        let _ = fs::remove_dir_all(&stage);
        if let Some(backup) = &backup {
            let _ = run_tool(root, "ditto", &[backup, &target], credentials);
        }
        return Err(error).context("cannot move staged app bundle into place");
    }
    Ok(target)
}

#[cfg(target_os = "macos")]
fn register_launch_services(app: &Path, credentials: Option<&SigningCredentials>) {
    let root = crate::generate::workspace_root();
    let lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    if Path::new(lsregister).is_file() {
        let _ = run_quiet(
            &root,
            lsregister,
            &["-f", app.to_string_lossy().as_ref()],
            credentials,
        );
    }
}

#[cfg(target_os = "macos")]
fn run_tool(
    root: &Path,
    program: &str,
    arguments: &[&Path],
    credentials: Option<&SigningCredentials>,
) -> Result<()> {
    let mut command = Command::new(program);
    command.current_dir(root);
    for argument in arguments {
        command.arg(argument);
    }
    let output = command
        .output()
        .with_context(|| format!("failed to run {program}"))?;
    if !output.status.success() {
        let stderr = redact_with_credentials(&String::from_utf8_lossy(&output.stderr), credentials);
        bail!("{program} failed: {}", stderr.trim());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_quiet(
    root: &Path,
    program: &str,
    arguments: &[&str],
    credentials: Option<&SigningCredentials>,
) -> Result<()> {
    run_quiet_in(root, program, arguments, credentials)
}

#[cfg(target_os = "macos")]
fn run_quiet_in(
    directory: &Path,
    program: &str,
    arguments: &[&str],
    credentials: Option<&SigningCredentials>,
) -> Result<()> {
    let mut command = Command::new(program);
    command.current_dir(directory).args(arguments);
    let output = command
        .output()
        .with_context(|| format!("failed to start {program}"))?;
    if !output.status.success() {
        let mut combined = String::from_utf8_lossy(&output.stderr).into_owned();
        if combined.trim().is_empty() {
            combined = String::from_utf8_lossy(&output.stdout).into_owned();
        }
        let redacted = redact_with_credentials(combined.trim(), credentials);
        bail!(
            "{program} {} failed: {redacted}",
            arguments.first().copied().unwrap_or("")
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn run_capture(
    directory: &Path,
    program: &str,
    arguments: &[&str],
    credentials: Option<&SigningCredentials>,
) -> Result<String> {
    let mut command = Command::new(program);
    command
        .current_dir(directory)
        .args(arguments)
        .stdin(Stdio::null());
    let output = command
        .output()
        .with_context(|| format!("failed to start {program}"))?;
    if !output.status.success() {
        let stderr = redact_with_credentials(&String::from_utf8_lossy(&output.stderr), credentials);
        bail!("{program} failed: {}", stderr.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_override_options() {
        let options = parse_options(&["macos-setup".to_string()]).expect("defaults");
        assert!(!options.check_only);
        assert!(!options.signed);
        assert_eq!(options.install_dir, PathBuf::from("/Applications"));

        let options = parse_options(&[
            "macos-setup".to_string(),
            "--check".to_string(),
            "--signed".to_string(),
            "--install-dir".to_string(),
            "/tmp/ordennanz".to_string(),
        ])
        .expect("flags");
        assert!(options.check_only);
        assert!(options.signed);
        assert_eq!(options.install_dir, PathBuf::from("/tmp/ordennanz"));

        let options = parse_options(&[
            "macos-setup".to_string(),
            "--install-dir=/tmp/x".to_string(),
        ])
        .expect("equals flag");
        assert_eq!(options.install_dir, PathBuf::from("/tmp/x"));
        assert!(parse_options(&["macos-setup".to_string(), "--bogus".to_string()]).is_err());
        assert!(parse_options(&["macos-setup".to_string(), "--install-dir".to_string()]).is_err());
        assert!(
            parse_options(&[
                "macos-setup".to_string(),
                "--install-dir".to_string(),
                "relative".to_string()
            ])
            .is_err()
        );
    }

    #[test]
    fn redacts_identity_team_and_home_path() {
        let text = "signer Example Signer (TEAM123456) failed in /Users/example/project";
        let redacted = redact_output(
            text,
            Some("Example Signer"),
            Some("TEAM123456"),
            Some(Path::new("/Users/example")),
        );
        assert!(!redacted.contains("Example Signer"));
        assert!(!redacted.contains("TEAM123456"));
        assert!(!redacted.contains("/Users/example"));
        assert!(redacted.contains("~"));
        assert!(redacted.contains("<redacted-identity>"));
        assert!(redacted.contains("<redacted-team>"));
    }

    #[test]
    fn displays_home_relative_paths_with_tilde() {
        let home = Path::new("/Users/example");
        assert_eq!(
            display_path(
                Path::new("/Users/example/Applications/ordonnanz.app"),
                Some(home)
            ),
            "~/Applications/ordonnanz.app"
        );
        assert_eq!(
            display_path(Path::new("/Applications/ordonnanz.app"), Some(home)),
            "/Applications/ordonnanz.app"
        );
    }
}
