//! X-07 packaging: definition validation, Debian package staging/creation and
//! deterministic static tar.gz archives with artifact metadata.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail};
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

#[derive(Debug, Clone, Deserialize)]
struct PackagingMetadata {
    schema: u32,
    name: String,
    version: String,
    license: String,
    formats: Vec<String>,
    binaries: Vec<BinarySpec>,
    files: Vec<FileSpec>,
    #[serde(default)]
    systemd_files: Vec<FileSpec>,
    #[serde(default)]
    openrc_files: Vec<FileSpec>,
    services: Vec<String>,
    users: Vec<UserSpec>,
    config_dirs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct BinarySpec {
    name: String,
    package: String,
    path: String,
}

#[derive(Debug, Clone, Deserialize)]
struct FileSpec {
    source: String,
    path: String,
    mode: String,
}

#[derive(Debug, Clone, Deserialize)]
struct UserSpec {
    name: String,
    group: String,
    system: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ArtifactDescriptor {
    schema: u32,
    name: String,
    version: String,
    format: String,
    architecture: String,
    file: String,
    bytes: u64,
    sha256: String,
    binaries: Vec<String>,
    metadata_source: String,
}

struct StaticEntry {
    mode: u32,
    data: Option<Vec<u8>>,
}

impl PackagingMetadata {
    fn all_files(&self) -> impl Iterator<Item = &FileSpec> {
        self.files
            .iter()
            .chain(self.systemd_files.iter())
            .chain(self.openrc_files.iter())
    }

    fn systemd_package_files(&self) -> impl Iterator<Item = &FileSpec> {
        self.files.iter().chain(self.systemd_files.iter())
    }
}

fn metadata_path(root: &Path) -> PathBuf {
    root.join("packaging/artifacts.json")
}

fn load_metadata(root: &Path) -> Result<PackagingMetadata> {
    let path = metadata_path(root);
    let bytes = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("invalid {}", path.display()))
}

fn parse_mode(text: &str) -> Result<u32> {
    u32::from_str_radix(text, 8).with_context(|| format!("invalid octal file mode `{text}`"))
}

fn safe_relative(path: &str) -> Result<String> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed
            .split('/')
            .any(|component| component.is_empty() || component == "." || component == "..")
    {
        bail!("unsafe package path `{path}`");
    }
    Ok(trimmed.to_string())
}

fn set_file_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("cannot set mode on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn copy_file_with_mode(source: &Path, destination: &Path, mode: u32) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let bytes = fs::read(source).with_context(|| format!("cannot read {}", source.display()))?;
    fs::write(destination, bytes)
        .with_context(|| format!("cannot write {}", destination.display()))?;
    set_file_mode(destination, mode)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn sha256_path(path: &Path) -> Result<(u64, String)> {
    let bytes = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let length = bytes.len() as u64;
    Ok((length, sha256_bytes(&bytes)))
}

fn validate_metadata(root: &Path, metadata: &PackagingMetadata) -> Result<Vec<String>> {
    if metadata.schema != 1 {
        bail!("unsupported packaging metadata schema {}", metadata.schema);
    }
    if metadata.name != "ordonnanz" {
        bail!("packaging metadata name must be `ordonnanz`");
    }
    if metadata.version != env!("CARGO_PKG_VERSION") {
        bail!(
            "packaging metadata version {} does not match workspace {}",
            metadata.version,
            env!("CARGO_PKG_VERSION")
        );
    }
    if metadata.license.is_empty() {
        bail!("packaging metadata license is empty");
    }
    let expected_formats: BTreeSet<&str> = ["deb", "rpm", "apk", "arch", "nix", "static"]
        .into_iter()
        .collect();
    let formats: BTreeSet<&str> = metadata.formats.iter().map(String::as_str).collect();
    if formats.len() != metadata.formats.len() || formats != expected_formats {
        bail!("packaging metadata must list deb, rpm, apk, arch, nix and static once each");
    }
    let mut binary_names = BTreeSet::new();
    for binary in &metadata.binaries {
        if !binary_names.insert(binary.name.as_str()) {
            bail!("duplicate binary `{}` in metadata", binary.name);
        }
        let destination = safe_relative(&binary.path)?;
        if !destination.starts_with("usr/bin/") && !destination.starts_with("usr/libexec/") {
            bail!(
                "binary `{}` must install under /usr/bin or /usr/libexec",
                binary.name
            );
        }
        if binary.package.is_empty() {
            bail!("binary `{}` has an empty package", binary.name);
        }
    }
    for required in [
        "ordonnanz",
        "ordonnanzd",
        "ordonnanz-server",
        "ordonnanz-mcp",
        "ordonnanz-helper",
    ] {
        if !binary_names.contains(required) {
            bail!("packaging metadata lacks binary `{required}`");
        }
    }
    let mut file_paths = BTreeSet::new();
    for file in metadata.all_files() {
        if !root.join(&file.source).is_file() {
            bail!("packaging source file `{}` is missing", file.source);
        }
        let destination = safe_relative(&file.path)?;
        if !file_paths.insert(destination.clone()) {
            bail!("duplicate packaged file `{destination}`");
        }
        parse_mode(&file.mode)?;
    }
    if metadata.services.is_empty() || metadata.users.is_empty() || metadata.config_dirs.is_empty()
    {
        bail!("packaging metadata must describe services, users and config directories");
    }
    for user in &metadata.users {
        if user.name.is_empty() || user.group.is_empty() || !user.system {
            bail!("packaging users must be named system accounts");
        }
    }
    for directory in &metadata.config_dirs {
        safe_relative(directory)?;
    }
    Ok(metadata.formats.clone())
}

fn required_text(root: &Path, relative: &str, needles: &[&str]) -> Result<()> {
    let path = root.join(relative);
    let text =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    for needle in needles {
        if !text.contains(needle) {
            bail!("{} lacks required content `{needle}`", path.display());
        }
    }
    Ok(())
}

/// Validate all packaging definitions and artifact metadata.
pub fn check_packaging(root: &Path) -> Result<Vec<String>> {
    let metadata = load_metadata(root)?;
    let formats = validate_metadata(root, &metadata)?;
    required_text(
        root,
        "packaging/debian/control.in",
        &[
            "Package: ordonnanz",
            "Version: @VERSION@",
            "Architecture: @ARCH@",
            "Depends: libc6 (>= 2.34), iproute2, nftables",
            "Recommends: polkitd | policykit-1",
        ],
    )?;
    required_text(
        root,
        "packaging/debian/postinst",
        &[
            "ordonnanz-helper",
            "ordonnanz",
            "/etc/ordonnanz/profiles",
            "/var/lib/ordonnanz",
            "/var/lib/ordonnanz-helper",
        ],
    )?;
    required_text(
        root,
        "packaging/debian/prerm",
        &["ordonnanz-helper.service", "stop"],
    )?;
    required_text(
        root,
        "packaging/debian/postrm",
        &["purge", "/etc/ordonnanz", "userdel ordonnanz"],
    )?;
    let mut spec_needles = vec![
        "Name:           ordonnanz",
        "Version:        @VERSION@",
        "Requires:       (iproute2 or iproute)",
        "Requires:       nftables",
        "Requires(pre):  (shadow-utils or shadow)",
        "Recommends:     polkit",
        "%build",
        "cargo build --release --locked -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp",
        "%install",
        "%files",
    ];
    for binary in &metadata.binaries {
        spec_needles.push(binary.path.as_str().trim_start_matches('/'));
    }
    for file in metadata.systemd_package_files() {
        spec_needles.push(file.path.as_str().trim_start_matches('/'));
    }
    required_text(root, "packaging/rpm/ordonnanz.spec", &spec_needles)?;
    required_text(
        root,
        "packaging/apk/APKBUILD",
        &[
            "pkgname=ordonnanz",
            "pkgver=@VERSION@",
            "package()",
            "arch=\"x86_64 aarch64\"",
            "depends=\"iproute2 nftables openresolv ca-certificates libcap-setcap openrc\"",
            "makedepends=\"cargo rust musl-dev gcc pkgconf\"",
            "install=\"$pkgname.pre-install $pkgname.post-install $pkgname.pre-deinstall\"",
            "sha512sums=",
            "cargo build --release --locked --offline -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp",
            "usr/libexec/ordonnanz-helper",
            "etc/init.d/ordonnanzd",
            "etc/init.d/ordonnanz-helper",
            "usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules",
        ],
    )?;
    for install_script in [
        "packaging/apk/ordonnanz.pre-install",
        "packaging/apk/ordonnanz.post-install",
        "packaging/apk/ordonnanz.pre-deinstall",
    ] {
        if !root.join(install_script).is_file() {
            bail!("missing Alpine install script `{install_script}`");
        }
    }
    required_text(
        root,
        "packaging/arch/PKGBUILD",
        &[
            "pkgname=ordonnanz",
            "pkgver=@VERSION@",
            "arch=(",
            "options=('!lto')",
            "depends=('glibc' 'iproute2' 'nftables')",
            "install='ordonnanz.install'",
            "cargo build --release --locked -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp",
            "package()",
            "usr/libexec/ordonnanz-helper",
            "usr/lib/systemd/system/ordonnanz-helper.service",
            "usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules",
        ],
    )?;
    required_text(
        root,
        "packaging/arch/ordonnanz.install",
        &[
            "post_install",
            "useradd --system",
            "/etc/ordonnanz/profiles",
            "pre_remove",
            "systemctl disable",
        ],
    )?;
    let mut nix_needles = vec![
        "pname = \"ordonnanz\"",
        "version = \"@VERSION@\"",
        "buildRustPackage",
        "installPhase",
        "packaging/polkit/50-ordonnanz-helper.rules",
    ];
    for binary in &metadata.binaries {
        nix_needles.push(binary.name.as_str());
    }
    required_text(root, "packaging/nix/flake.nix", &nix_needles)?;
    required_text(
        root,
        "packaging/static/README.md",
        &[
            "cargo xtask package --format static",
            "usr/libexec/ordonnanz-helper",
        ],
    )?;
    validate_windows_packaging(root)?;
    let desktop: serde_json::Value = serde_json::from_slice(&fs::read(
        root.join("apps/ordonnanz-desktop/tauri.conf.json"),
    )?)?;
    let linux = &desktop["bundle"]["linux"];
    for field in ["postInstallScript", "preRemoveScript", "postRemoveScript"] {
        if linux["deb"][field].is_null() || linux["deb"][field] != linux["rpm"][field] {
            bail!("desktop DEB and RPM must share {field}");
        }
    }
    let deb_files = linux["deb"]["files"]
        .as_object()
        .context("desktop DEB files must be a map")?;
    let rpm_files = linux["rpm"]["files"]
        .as_object()
        .context("desktop RPM files must be a map")?;
    if deb_files.len() != rpm_files.len()
        || deb_files
            .iter()
            .any(|(destination, source)| rpm_files.get(&format!("/{destination}")) != Some(source))
    {
        bail!("desktop DEB and RPM must install the same files");
    }
    for binary in &metadata.binaries {
        let path = format!("../../target/release/{}", binary.name);
        if !deb_files.values().any(|value| value == &path) {
            bail!("missing desktop Linux binary {}", binary.name);
        }
        if !linux["appimage"]["files"]
            .as_object()
            .context("desktop AppImage files must be a map")?
            .values()
            .any(|value| value == &path)
        {
            bail!("missing desktop AppImage binary {}", binary.name);
        }
    }
    let desktop_targets: Vec<&str> = desktop["bundle"]["targets"]
        .as_array()
        .context("desktop Tauri config must declare bundle.targets")?
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    if !desktop_targets.contains(&"appimage") {
        bail!("desktop Tauri config must include the AppImage bundle target");
    }
    required_text(
        root,
        "apps/ordonnanz-desktop/linux/org.ordonnanz.desktop.metainfo.xml",
        &[
            "<id>org.ordonnanz.desktop</id>",
            "type=\"desktop-id\">ordonnanz.desktop",
            "AGPL-3.0-or-later",
        ],
    )?;
    required_text(
        root,
        "packaging/macos/scripts/postinstall",
        &[
            "/Library/PrivilegedHelperTools/org.ordonnanz.tun-helper",
            "/var/run/ordonnanz/helper-$uid.sock",
            "launchctl bootstrap system",
        ],
    )?;
    Ok(formats)
}

fn validate_windows_packaging(root: &Path) -> Result<()> {
    let package_path = root.join("packaging/windows/package.json");
    let package: serde_json::Value = serde_json::from_slice(
        &fs::read(&package_path)
            .with_context(|| format!("cannot read {}", package_path.display()))?,
    )
    .with_context(|| format!("invalid {}", package_path.display()))?;
    if package["schema"].as_u64() != Some(1)
        || package["platform"].as_str() != Some("windows")
        || package["installer"].as_str() != Some("nsis")
    {
        bail!("packaging/windows/package.json must describe the schema 1 Windows NSIS package");
    }
    let payload: BTreeSet<&str> = package["payload"]
        .as_array()
        .context("Windows package payload must be an array")?
        .iter()
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    for required in [
        "ordonnanz-desktop.exe",
        "ordonnanz.exe",
        "ordonnanzd.exe",
        "ordonnanz-helper.exe",
        "ordonnanz-server.exe",
        "ordonnanz-mcp.exe",
        "wintun.dll",
        "configure-path.ps1",
    ] {
        if !payload.contains(required) {
            bail!("Windows package manifest lacks payload `{required}`");
        }
    }
    let license_files = package["license_files"]
        .as_array()
        .context("Windows package license_files must be an array")?;
    for license in license_files {
        let source = license["source"]
            .as_str()
            .context("Windows package license source must be a string")?;
        if !root.join(source).is_file() {
            bail!("Windows package license source `{source}` is missing");
        }
    }

    let wintun_path = root.join("packaging/windows/wintun.json");
    let wintun: serde_json::Value = serde_json::from_slice(
        &fs::read(&wintun_path)
            .with_context(|| format!("cannot read {}", wintun_path.display()))?,
    )
    .with_context(|| format!("invalid {}", wintun_path.display()))?;
    if wintun["schema"].as_u64() != Some(1) || wintun["version"].as_str().is_none() {
        bail!("packaging/windows/wintun.json must record schema 1 and a Wintun version");
    }
    for arch in ["amd64", "arm64"] {
        let sha = wintun["architectures"][arch]["sha256"]
            .as_str()
            .with_context(|| format!("wintun.json lacks {arch} sha256"))?;
        if sha.len() != 64 || !sha.chars().all(|character| character.is_ascii_hexdigit()) {
            bail!("wintun.json {arch} sha256 must be 64 hexadecimal characters");
        }
    }
    let license_file = wintun["license_file"]
        .as_str()
        .context("wintun.json lacks license_file")?;
    let license_text = fs::read_to_string(root.join(license_file))
        .with_context(|| format!("cannot read Wintun license `{license_file}`"))?;
    for needle in [
        "LICENSE GRANT",
        "WireGuard LLC",
        "Prebuilt Binaries License",
    ] {
        if !license_text.contains(needle) {
            bail!("Wintun license file lacks `{needle}`");
        }
    }

    required_text(
        root,
        "packaging/windows/installer.nsi",
        &[
            "RequestExecutionLevel admin",
            "InstallDir \"$PROGRAMFILES64\\Ordonnanz\"",
            "CurrentBuildNumber",
            "17763",
            "ORDONNANZ_INSTALL_SERVICE",
            "ORDONNANZ_UNINSTALL_SERVICE",
            "ORDONNANZ_REGISTER_SHELL",
            "ORDONNANZ_REGISTER_PATH",
            "CreateShortCut \"$SMPROGRAMS\\Ordonnanz\\ordonnanz.lnk\"",
            "DeleteRegKey HKLM \"${UNINSTALL_KEY}\"",
        ],
    )?;
    required_text(
        root,
        "apps/ordonnanz-desktop/windows/installer-hooks.nsh",
        &[
            "ORDONNANZ_INSTALL_SERVICE",
            "install --binary \"$INSTDIR\\ordonnanz-helper.exe\" --wintun-dll \"$INSTDIR\\wintun.dll\"",
            "ORDONNANZ_UNINSTALL_SERVICE",
            "uninstall",
            "URL:ordonnanz Protocol",
            "Software\\Classes\\ordonnanz",
            "configure-path.ps1",
            "NSIS_HOOK_POSTINSTALL",
            "NSIS_HOOK_PREUNINSTALL",
        ],
    )?;
    required_text(
        root,
        "packaging/windows/configure-path.ps1",
        &[
            "Session Manager\\Environment",
            "ValidateSet('add', 'remove')",
            "DoNotExpandEnvironmentNames",
            "OrdonnanzEnvironmentBroadcast",
        ],
    )?;
    required_text(
        root,
        "packaging/windows/stage-wintun.mjs",
        &[
            "packaging/windows/wintun.json",
            "hash mismatch",
            "ORDONNANZ_WINTUN_DLL",
            "createHash(\"sha256\")",
        ],
    )?;

    let windows_conf_path = root.join("apps/ordonnanz-desktop/tauri.windows.conf.json");
    let windows_conf: serde_json::Value = serde_json::from_slice(
        &fs::read(&windows_conf_path)
            .with_context(|| format!("cannot read {}", windows_conf_path.display()))?,
    )
    .with_context(|| format!("invalid {}", windows_conf_path.display()))?;
    let targets: Vec<&str> = windows_conf["bundle"]["targets"]
        .as_array()
        .context("Windows Tauri config must declare bundle.targets")?
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    if !targets.contains(&"nsis") {
        bail!("Windows Tauri config must declare the NSIS installer target");
    }
    let resources = windows_conf["bundle"]["resources"]
        .as_object()
        .context("Windows Tauri config must declare bundle.resources")?;
    let resource_targets: BTreeSet<&str> = resources
        .values()
        .filter_map(|value| value.as_str())
        .collect();
    for required in [
        "ordonnanz.exe",
        "ordonnanzd.exe",
        "ordonnanz-helper.exe",
        "ordonnanz-server.exe",
        "ordonnanz-mcp.exe",
        "wintun.dll",
        "configure-path.ps1",
        "wintun-LICENSE.txt",
        "LICENSE.txt",
    ] {
        if !resource_targets.contains(required) {
            bail!("Windows Tauri resources must bundle `{required}` beside the desktop app");
        }
    }
    if windows_conf["bundle"]["windows"]["nsis"]["installMode"].as_str() != Some("perMachine") {
        bail!("Windows NSIS installer must install per machine");
    }
    let hooks = windows_conf["bundle"]["windows"]["nsis"]["installerHooks"]
        .as_str()
        .context("Windows NSIS config must declare installerHooks")?;
    let hooks_path = root.join("apps/ordonnanz-desktop").join(hooks);
    if !hooks_path.is_file() {
        bail!("Windows NSIS installerHooks path `{hooks}` is missing");
    }
    let before_build = windows_conf["build"]["beforeBuildCommand"]["script"]
        .as_str()
        .context("Windows Tauri config must declare beforeBuildCommand")?;
    for needle in [
        "ordonnanz-cli",
        "ordonnanz-daemon",
        "ordonnanz-helper",
        "ordonnanz-mcp",
        "ordonnanz-server",
        "packaging/windows/stage-wintun.mjs",
    ] {
        if !before_build.contains(needle) {
            bail!("Windows beforeBuildCommand must build/stage `{needle}`");
        }
    }
    Ok(())
}

fn architecture(explicit: Option<&str>) -> Result<String> {
    if let Some(arch) = explicit {
        if arch.is_empty()
            || arch.chars().any(|character| {
                !character.is_ascii_alphanumeric() && character != '_' && character != '-'
            })
        {
            bail!("invalid package architecture `{arch}`");
        }
        return Ok(arch.to_string());
    }
    Ok(match std::env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    })
}

fn stage_deb(
    root: &Path,
    metadata: &PackagingMetadata,
    binary_dir: &Path,
    stage: &Path,
    version: &str,
    arch: &str,
) -> Result<()> {
    if stage.exists() {
        fs::remove_dir_all(stage)
            .with_context(|| format!("cannot clean staging dir {}", stage.display()))?;
    }
    fs::create_dir_all(stage.join("DEBIAN"))?;
    // Package directories must remain traversable even with a private build umask.
    set_file_mode(stage, 0o755)?;
    set_file_mode(&stage.join("DEBIAN"), 0o755)?;
    for binary in &metadata.binaries {
        let source = binary_dir.join(&binary.name);
        let destination = stage.join(safe_relative(&binary.path)?);
        copy_file_with_mode(&source, &destination, 0o755)?;
    }
    for file in metadata.systemd_package_files() {
        let destination = stage.join(safe_relative(&file.path)?);
        copy_file_with_mode(
            &root.join(&file.source),
            &destination,
            parse_mode(&file.mode)?,
        )?;
    }
    let documentation = stage.join("usr/share/doc/ordonnanz/artifacts.json");
    copy_file_with_mode(
        &root.join("packaging/artifacts.json"),
        &documentation,
        0o644,
    )?;
    let mut directories = vec![stage.join("usr")];
    while let Some(directory) = directories.pop() {
        set_file_mode(&directory, 0o755)?;
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                directories.push(entry.path());
            }
        }
    }
    let control = fs::read_to_string(root.join("packaging/debian/control.in"))
        .context("cannot read packaging/debian/control.in")?
        .replace("@VERSION@", version)
        .replace("@ARCH@", arch);
    let control_path = stage.join("DEBIAN/control");
    fs::write(&control_path, control).context("cannot write DEBIAN/control")?;
    set_file_mode(&control_path, 0o644)?;
    for script in ["postinst", "prerm", "postrm"] {
        let destination = stage.join("DEBIAN").join(script);
        copy_file_with_mode(
            &root.join("packaging/debian").join(script),
            &destination,
            0o755,
        )?;
    }
    Ok(())
}

struct DescriptorInput<'a> {
    format: &'a str,
    arch: &'a str,
    version: &'a str,
    file_name: &'a str,
    bytes: u64,
    sha256: String,
}

fn write_descriptor(
    output_dir: &Path,
    metadata: &PackagingMetadata,
    input: DescriptorInput<'_>,
) -> Result<PathBuf> {
    let descriptor = ArtifactDescriptor {
        schema: 1,
        name: metadata.name.clone(),
        version: input.version.to_string(),
        format: input.format.to_string(),
        architecture: input.arch.to_string(),
        file: input.file_name.to_string(),
        bytes: input.bytes,
        sha256: input.sha256,
        binaries: metadata
            .binaries
            .iter()
            .map(|binary| binary.name.clone())
            .collect(),
        metadata_source: "packaging/artifacts.json".to_string(),
    };
    let path = output_dir.join(format!(
        "{}-{}-{}-{}.metadata.json",
        metadata.name, input.version, input.arch, input.format
    ));
    fs::write(
        &path,
        serde_json::to_vec_pretty(&descriptor).context("serialize artifact metadata")?,
    )
    .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

fn package_deb(
    root: &Path,
    metadata: &PackagingMetadata,
    binary_dir: &Path,
    output_dir: &Path,
    version: &str,
    arch: &str,
) -> Result<PathBuf> {
    let deb_name = format!("{}_{}_{}.deb", metadata.name, version, arch);
    let deb_path = output_dir.join(&deb_name);
    let stage = output_dir.join(format!(".deb-stage-{}", std::process::id()));
    let result = (|| -> Result<()> {
        stage_deb(root, metadata, binary_dir, &stage, version, arch)?;
        let executable = std::env::var_os("DPKG_DEB").unwrap_or_else(|| "dpkg-deb".into());
        let output = Command::new(executable)
            .args(["--build", "--root-owner-group"])
            .arg(&stage)
            .arg(&deb_path)
            .output()
            .context("cannot run dpkg-deb (run packaging inside the Debian Linux container)")?;
        if !output.status.success() {
            bail!(
                "dpkg-deb failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let (bytes, sha256) = sha256_path(&deb_path)?;
        let descriptor = write_descriptor(
            output_dir,
            metadata,
            DescriptorInput {
                format: "deb",
                arch,
                version,
                file_name: &deb_name,
                bytes,
                sha256,
            },
        )?;
        println!(
            "built {} ({} bytes) and {}",
            deb_path.display(),
            bytes,
            descriptor.display()
        );
        Ok(())
    })();
    if stage.exists() {
        let _ = fs::remove_dir_all(&stage);
    }
    result.map(|()| deb_path)
}

fn insert_parent_directories(entries: &mut BTreeMap<String, StaticEntry>, path: &str) {
    let components: Vec<&str> = path.split('/').collect();
    for index in 1..components.len() {
        let directory = components[..index].join("/");
        entries.entry(directory).or_insert(StaticEntry {
            mode: 0o755,
            data: None,
        });
    }
}

fn build_static_bytes(
    root: &Path,
    metadata: &PackagingMetadata,
    binary_dir: &Path,
) -> Result<Vec<u8>> {
    let mut entries: BTreeMap<String, StaticEntry> = BTreeMap::new();
    for binary in &metadata.binaries {
        let relative = safe_relative(&binary.path)?;
        let source = binary_dir.join(&binary.name);
        let data = fs::read(&source)
            .with_context(|| format!("cannot read release binary {}", source.display()))?;
        insert_parent_directories(&mut entries, &relative);
        entries.insert(
            relative,
            StaticEntry {
                mode: 0o755,
                data: Some(data),
            },
        );
    }
    for file in metadata.all_files() {
        let relative = safe_relative(&file.path)?;
        let data = fs::read(root.join(&file.source))
            .with_context(|| format!("cannot read packaged source {}", file.source))?;
        insert_parent_directories(&mut entries, &relative);
        entries.insert(
            relative,
            StaticEntry {
                mode: parse_mode(&file.mode)?,
                data: Some(data),
            },
        );
    }
    let documentation_path = "usr/share/doc/ordonnanz/artifacts.json";
    let documentation = fs::read(root.join("packaging/artifacts.json"))?;
    insert_parent_directories(&mut entries, documentation_path);
    entries.insert(
        documentation_path.to_string(),
        StaticEntry {
            mode: 0o644,
            data: Some(documentation),
        },
    );

    let mut tar = Vec::new();
    for (path, entry) in &entries {
        tar.extend_from_slice(&tar_header(
            path,
            entry.mode,
            entry.data.as_ref().map_or(0, Vec::len),
            entry.data.is_none(),
        )?);
        if let Some(data) = &entry.data {
            tar.extend_from_slice(data);
            let padding = (512 - data.len() % 512) % 512;
            tar.resize(tar.len() + padding, 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    let mut encoder: GzEncoder<Vec<u8>> = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::default());
    encoder
        .write_all(&tar)
        .context("cannot compress static archive")?;
    encoder.finish().context("cannot finish static archive")
}

fn tar_header(path: &str, mode: u32, size: usize, directory: bool) -> Result<[u8; 512]> {
    let name = if directory {
        format!("{path}/")
    } else {
        path.to_string()
    };
    if name.len() > 100 {
        bail!("tar entry path `{name}` exceeds 100 bytes");
    }
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    let write_field = |header: &mut [u8; 512], start: usize, length: usize, value: String| {
        let bytes = value.as_bytes();
        header[start..start + length - 1].fill(b'0');
        header[start..start + bytes.len()].copy_from_slice(bytes);
        header[start + length - 1] = 0;
    };
    write_field(&mut header, 100, 8, format!("{mode:07o}"));
    write_field(&mut header, 108, 8, "0".to_string());
    write_field(&mut header, 116, 8, "0".to_string());
    write_field(&mut header, 124, 12, format!("{size:011o}"));
    write_field(&mut header, 136, 12, "0".to_string());
    header[148..156].fill(b' ');
    header[156] = if directory { b'5' } else { b'0' };
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_text = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_text.as_bytes());
    Ok(header)
}

fn package_static(
    root: &Path,
    metadata: &PackagingMetadata,
    binary_dir: &Path,
    output_dir: &Path,
    version: &str,
    arch: &str,
) -> Result<PathBuf> {
    let bytes = build_static_bytes(root, metadata, binary_dir)?;
    let file_name = format!("{}-{}-{}.tar.gz", metadata.name, version, arch);
    let path = output_dir.join(&file_name);
    fs::write(&path, &bytes).with_context(|| format!("cannot write {}", path.display()))?;
    let descriptor = write_descriptor(
        output_dir,
        metadata,
        DescriptorInput {
            format: "static",
            arch,
            version,
            file_name: &file_name,
            bytes: bytes.len() as u64,
            sha256: sha256_bytes(&bytes),
        },
    )?;
    println!(
        "built {} ({} bytes) and {}",
        path.display(),
        bytes.len(),
        descriptor.display()
    );
    Ok(path)
}

fn build_binaries(root: &Path, profile: &str) -> Result<PathBuf> {
    if !matches!(profile, "debug" | "release") {
        bail!("profile must be `debug` or `release`");
    }
    let binary_dir = root.join("target").join(profile);
    let metadata = load_metadata(root)?;
    for binary in &metadata.binaries {
        let path = binary_dir.join(&binary.name);
        if !path.is_file() {
            bail!(
                "missing built binary {}; build the apps before packaging",
                path.display()
            );
        }
    }
    Ok(binary_dir)
}

/// Handle `cargo xtask package ...`.
pub fn run(arguments: &[String]) -> Result<()> {
    let root = crate::generate::workspace_root();
    let check = arguments.iter().any(|argument| argument == "--check");
    let format = crate::flag_value(arguments, "--format")?;
    let output = crate::flag_value(arguments, "--output")?
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/packages"));
    let profile = crate::flag_value(arguments, "--profile")?.unwrap_or_else(|| "debug".to_string());
    let arch_override = crate::flag_value(arguments, "--arch")?;
    if check || format.is_none() {
        let formats = check_packaging(&root)?;
        let metadata = load_metadata(&root)?;
        println!(
            "packaging definitions: ok ({} formats, {} binaries, {} files)",
            formats.len(),
            metadata.binaries.len(),
            metadata.all_files().count()
        );
        if check {
            return Ok(());
        }
    }
    let Some(format) = format else {
        return Ok(());
    };
    check_packaging(&root)?;
    let metadata = load_metadata(&root)?;
    let arch = architecture(arch_override.as_deref())?;
    let version = env!("CARGO_PKG_VERSION");
    let binary_dir = build_binaries(&root, &profile)?;
    fs::create_dir_all(&output).with_context(|| format!("cannot create {}", output.display()))?;
    let formats: Vec<&str> = match format.as_str() {
        "all" => vec!["deb", "static"],
        "deb" => vec!["deb"],
        "static" => vec!["static"],
        "rpm" | "apk" | "arch" | "nix" => {
            bail!(
                "format `{format}` is defined under packaging/{format} and built with that distribution's tooling; `--format` builds deb/static"
            );
        }
        other => bail!("unknown package format `{other}`; use deb, static or all"),
    };
    for format in formats {
        match format {
            "deb" => {
                package_deb(&root, &metadata, &binary_dir, &output, version, &arch)?;
            }
            "static" => {
                package_static(&root, &metadata, &binary_dir, &output, version, &arch)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read as _;

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("ordonnanz-packaging-{name}-{}", std::process::id()));
        if directory.exists() {
            fs::remove_dir_all(&directory).expect("clean temp");
        }
        fs::create_dir_all(&directory).expect("create temp");
        directory
    }

    fn fake_binary_dir(directory: &Path, metadata: &PackagingMetadata) -> PathBuf {
        let binaries = directory.join("binaries");
        fs::create_dir_all(&binaries).expect("create binaries dir");
        for binary in &metadata.binaries {
            fs::write(
                binaries.join(&binary.name),
                format!("synthetic-{}", binary.name),
            )
            .expect("write fake binary");
        }
        binaries
    }

    #[test]
    fn repository_packaging_definitions_pass_check() {
        let root = repo_root();
        let formats = check_packaging(&root).expect("packaging definitions");
        assert_eq!(formats.len(), 6);
        let metadata = load_metadata(&root).expect("metadata");
        assert_eq!(metadata.name, "ordonnanz");
        assert_eq!(metadata.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(metadata.binaries.len(), 5);
        assert_eq!(metadata.all_files().count(), 6);
        assert_eq!(metadata.systemd_files.len(), 2);
        assert_eq!(metadata.openrc_files.len(), 2);
        assert_eq!(metadata.files.len(), 2);
    }

    #[test]
    fn cross_distro_package_contract_declares_dependencies_users_and_init_split() {
        let root = repo_root();
        let metadata = load_metadata(&root).expect("metadata");
        assert_eq!(
            metadata.files.len(),
            2,
            "common files are polkit policy and the helper connectivity-check rule only"
        );
        assert_eq!(metadata.systemd_files.len(), 2);
        assert_eq!(metadata.openrc_files.len(), 2);
        assert!(
            metadata
                .systemd_package_files()
                .all(|file| !file.path.starts_with("/etc/init.d/"))
        );
        let deb_control =
            fs::read_to_string(root.join("packaging/debian/control.in")).expect("control");
        assert!(deb_control.contains("Depends: libc6 (>= 2.34), iproute2, nftables"));
        assert!(deb_control.contains("Recommends: polkitd | policykit-1"));
        let deb_postinst =
            fs::read_to_string(root.join("packaging/debian/postinst")).expect("postinst");
        assert!(deb_postinst.contains("/etc/ordonnanz"));
        assert!(deb_postinst.contains("/etc/ordonnanz/profiles"));
        assert!(deb_postinst.contains("systemctl daemon-reload"));
        let deb_prerm = fs::read_to_string(root.join("packaging/debian/prerm")).expect("prerm");
        assert!(deb_prerm.contains("stop ordonnanz-helper.service"));
        let deb_postrm = fs::read_to_string(root.join("packaging/debian/postrm")).expect("postrm");
        assert!(deb_postrm.contains("purge"));
        assert!(deb_postrm.contains("userdel ordonnanz"));
        let rpm = fs::read_to_string(root.join("packaging/rpm/ordonnanz.spec"))
            .or_else(|_| fs::read_to_string(root.join("packaging/rpm/ordonnanz.spec")))
            .expect("rpm spec");
        assert!(rpm.contains("Requires:       (iproute2 or iproute)"));
        assert!(rpm.contains("Requires:       nftables"));
        assert!(rpm.contains("Requires(pre):  (shadow-utils or shadow)"));
        assert!(rpm.contains("Recommends:     polkit"));
        assert!(rpm.contains("usr/lib/systemd/system/ordonnanz-helper.service"));
        assert!(rpm.contains("%systemd_postun ordonnanz-helper.service"));
        assert!(!rpm.contains("%systemd_postun_with_restart"));
        assert!(!rpm.contains("/etc/init.d/"));
        let arch = fs::read_to_string(root.join("packaging/arch/PKGBUILD")).expect("PKGBUILD");
        assert!(arch.contains("options=('!lto')"));
        assert!(arch.contains("depends=('glibc' 'iproute2' 'nftables')"));
        assert!(arch.contains("optdepends=('polkit"));
        assert!(arch.contains("install='ordonnanz.install'"));
        assert!(
            arch.contains(
                "cargo build --release --locked -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp"
            ),
            "Arch package must build only the core binaries, not the Linux GUI"
        );
        assert!(!arch.contains("packaging/openrc"));
        let arch_install = fs::read_to_string(root.join("packaging/arch/ordonnanz.install"))
            .expect("arch install script");
        assert!(arch_install.contains("post_install"));
        assert!(arch_install.contains("post_upgrade"));
        assert!(arch_install.contains("try-restart ordonnanz-helper.service"));
        assert!(arch_install.contains("systemctl disable"));
        assert!(root.join("tests/e2e/distro-matrix.sh").is_file());
        for script in [
            "tests/e2e/distro/debian.sh",
            "tests/e2e/distro/rpm.sh",
            "tests/e2e/distro/arch.sh",
        ] {
            assert!(root.join(script).is_file(), "missing {script}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn linux_package_upgrade_hooks_leave_the_active_helper_running() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = tempfile::tempdir().expect("create synthetic packaging fixture");
        let trace = fixture.path().join("service-calls");
        for command in ["getent", "install", "systemctl", "deb-systemd-invoke"] {
            let script = fixture.path().join(command);
            fs::write(
                &script,
                "#!/bin/sh\nprintf '%s\\n' \"${0##*/} $*\" >> \"$ORDONNANZ_PACKAGING_TEST_TRACE\"\n",
            )
            .expect("write fixture command");
            fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
                .expect("make fixture command executable");
        }
        let run = |arguments: &[&std::ffi::OsStr]| {
            fs::write(&trace, b"").expect("clear fixture trace");
            let status = Command::new("/bin/sh")
                .args(arguments)
                .env("PATH", fixture.path())
                .env("ORDONNANZ_PACKAGING_TEST_TRACE", &trace)
                .status()
                .expect("run packaging hook");
            assert!(status.success());
            fs::read_to_string(&trace).expect("read service calls")
        };
        let root = repo_root();
        // Simulate a booted systemd host even on macOS and in containers.
        let deb = fixture.path().join("postinst");
        let hook = fs::read_to_string(root.join("packaging/debian/postinst")).expect("postinst");
        fs::write(&deb, hook.replace("/run/systemd/system", "/")).expect("stage hook");
        let upgrade = run(&[deb.as_os_str(), "configure".as_ref(), "0.1.0".as_ref()]);
        assert!(upgrade.contains("systemctl daemon-reload"));
        assert!(!upgrade.contains("enable ordonnanz-helper.service"));
        assert!(!upgrade.contains("start ordonnanz-helper.service"));
        assert!(!upgrade.contains("restart ordonnanz-helper.service"));
        let install = run(&[deb.as_os_str(), "configure".as_ref()]);
        assert!(install.contains("systemctl enable ordonnanz-helper.service"));
        assert!(install.contains("deb-systemd-invoke start ordonnanz-helper.service"));
        let rpm_install = run(&[deb.as_os_str(), "1".as_ref()]);
        assert!(rpm_install.contains("systemctl enable ordonnanz-helper.service"));
        assert!(rpm_install.contains("systemctl start ordonnanz-helper.service"));
        let rpm_upgrade = run(&[deb.as_os_str(), "2".as_ref()]);
        assert!(!rpm_upgrade.contains("enable ordonnanz-helper.service"));
        assert!(!rpm_upgrade.contains("start ordonnanz-helper.service"));
        let removal = root.join("packaging/debian/prerm");
        for (arg, remove) in [
            ("0", true),
            ("1", false),
            ("remove", true),
            ("upgrade", false),
        ] {
            let calls = run(&[removal.as_os_str(), arg.as_ref()]);
            assert_eq!(calls.contains("disable ordonnanz-helper.service"), remove);
            assert_eq!(calls.contains("stop ordonnanz-helper.service"), remove);
        }

        let arch = root.join("packaging/arch/ordonnanz.install");
        let upgrade = run(&[
            "-c".as_ref(),
            ". \"$1\"; post_upgrade".as_ref(),
            "arch".as_ref(),
            arch.as_os_str(),
        ]);
        assert!(upgrade.contains("systemctl daemon-reload"));
        assert!(!upgrade.contains("enable ordonnanz-helper.service"));
        assert!(!upgrade.contains("start ordonnanz-helper.service"));
        assert!(!upgrade.contains("restart ordonnanz-helper.service"));

        let rpm =
            fs::read_to_string(root.join("packaging/rpm/ordonnanz.spec")).expect("read rpm spec");
        let post = rpm
            .split_once("\n%post\n")
            .unwrap()
            .1
            .split_once("\n%preun")
            .unwrap()
            .0;
        let simulated = fixture.path().join("rpm-post");
        fs::write(
            &simulated,
            post.replace("%systemd_post ordonnanz-helper.service", ""),
        )
        .expect("write rpm hook with macro omitted");
        let upgrade = run(&[simulated.as_os_str(), "2".as_ref()]);
        assert!(!upgrade.contains("restart ordonnanz-helper.service"));
        let install = run(&[simulated.as_os_str(), "1".as_ref()]);
        assert!(install.contains("systemctl try-restart ordonnanz-helper.service"));
    }

    #[test]
    fn alpine_definition_carries_openrc_scripts_users_and_musl_contract() {
        let root = repo_root();
        let apkbuild =
            fs::read_to_string(root.join("packaging/apk/APKBUILD")).expect("read APKBUILD");
        assert!(apkbuild.contains("arch=\"x86_64 aarch64\""));
        assert!(apkbuild.contains(
            "depends=\"iproute2 nftables openresolv ca-certificates libcap-setcap openrc\""
        ));
        assert!(apkbuild.contains("makedepends=\"cargo rust musl-dev gcc pkgconf\""));
        assert!(apkbuild.contains(
            "install=\"$pkgname.pre-install $pkgname.post-install $pkgname.pre-deinstall\""
        ));
        assert!(apkbuild.contains("sha512sums="));
        assert!(apkbuild.contains(
            "cargo build --release --locked --offline -p ordonnanz-cli -p ordonnanz-daemon -p ordonnanz-helper -p ordonnanz-server -p ordonnanz-mcp"
        ));
        assert!(apkbuild.contains("etc/init.d/ordonnanzd"));
        assert!(apkbuild.contains("etc/init.d/ordonnanz-helper"));
        assert!(
            !apkbuild.contains("systemd"),
            "Alpine package must not install systemd units"
        );
        for script in ["pre-install", "post-install", "pre-deinstall"] {
            let path = root.join(format!("packaging/apk/ordonnanz.{script}"));
            let text = fs::read_to_string(&path).expect("install script exists");
            assert!(text.starts_with("#!/bin/sh\n"), "script must use /bin/sh");
            assert!(
                !text.contains("bash"),
                "install scripts must be BusyBox compatible"
            );
        }
        let pre = fs::read_to_string(root.join("packaging/apk/ordonnanz.pre-install"))
            .expect("pre-install");
        assert!(pre.contains("addgroup -S ordonnanz"));
        assert!(pre.contains("adduser -S -D -H"));
        assert!(pre.contains("ordonnanz-helper"));
        let post = fs::read_to_string(root.join("packaging/apk/ordonnanz.post-install"))
            .expect("post-install");
        assert!(post.contains("setcap cap_net_admin,cap_net_raw+ep /usr/libexec/ordonnanz-helper"));
        assert!(post.contains("/etc/ordonnanz/profiles"));
        assert!(post.contains("chmod 0700 /var/lib/ordonnanz"));
        assert!(post.contains("chmod 0700 /var/lib/ordonnanz-helper"));
        assert!(post.contains("rc-service \"$service\" restart"));
        let pre_deinstall = fs::read_to_string(root.join("packaging/apk/ordonnanz.pre-deinstall"))
            .expect("pre-deinstall");
        assert!(pre_deinstall.contains("rc-service"));
        assert!(pre_deinstall.contains("rc-update"));
        for service in [
            "packaging/openrc/ordonnanzd",
            "packaging/openrc/ordonnanz-helper",
        ] {
            let text = fs::read_to_string(root.join(service)).expect("openrc script");
            assert!(text.contains("supervisor=\"supervise-daemon\""));
            assert!(text.contains("#!/sbin/openrc-run"));
            assert!(text.contains("checkpath --directory"));
            assert!(!text.contains("bash"));
        }
    }

    #[test]
    fn deb_staging_writes_control_scripts_and_installed_paths() {
        let root = repo_root();
        let metadata = load_metadata(&root).expect("metadata");
        let directory = temp_dir("deb-stage");
        let binaries = fake_binary_dir(&directory, &metadata);
        let stage = directory.join("stage");
        stage_deb(&root, &metadata, &binaries, &stage, "9.8.7", "arm64").expect("stage");
        #[cfg(unix)]
        for relative in [
            "",
            "DEBIAN",
            "usr",
            "usr/bin",
            "usr/lib/systemd/system",
            "usr/share/doc/ordonnanz",
        ] {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(stage.join(relative))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755, "package directory {relative}");
        }
        let control = fs::read_to_string(stage.join("DEBIAN/control")).expect("control");
        assert!(control.contains("Package: ordonnanz"));
        assert!(control.contains("Version: 9.8.7"));
        assert!(control.contains("Architecture: arm64"));
        assert!(!control.contains("@VERSION@"));
        assert!(!control.contains("@ARCH@"));
        assert!(
            control.ends_with('\n'),
            "Debian control file must end with a newline"
        );
        for binary in &metadata.binaries {
            let path = stage.join(safe_relative(&binary.path).expect("path"));
            assert_eq!(
                fs::read(&path).expect("binary"),
                format!("synthetic-{}", binary.name).as_bytes()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(
                    fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
                    0o755
                );
            }
        }
        for file in metadata.systemd_package_files() {
            let path = stage.join(safe_relative(&file.path).expect("path"));
            assert!(path.is_file(), "missing {}", path.display());
        }
        for openrc in &metadata.openrc_files {
            let path = stage.join(safe_relative(&openrc.path).expect("path"));
            assert!(
                !path.exists(),
                "Debian package must not install OpenRC file {}",
                path.display()
            );
        }
        assert!(
            stage
                .join("usr/share/doc/ordonnanz/artifacts.json")
                .is_file()
        );
        for script in ["DEBIAN/postinst", "DEBIAN/prerm", "DEBIAN/postrm"] {
            let path = stage.join(script);
            assert!(path.is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(
                    fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
                    0o755
                );
            }
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn static_archive_is_deterministic_and_uses_fixed_tar_metadata() {
        let root = repo_root();
        let metadata = load_metadata(&root).expect("metadata");
        let directory = temp_dir("static");
        let binaries = fake_binary_dir(&directory, &metadata);
        let first = build_static_bytes(&root, &metadata, &binaries).expect("first");
        let second = build_static_bytes(&root, &metadata, &binaries).expect("second");
        assert_eq!(first, second, "static archive bytes must be deterministic");
        let mut decoder = GzDecoder::new(first.as_slice());
        let mut tar = Vec::new();
        decoder.read_to_end(&mut tar).expect("gunzip");
        assert!(tar.len() % 512 == 0);
        let header = &tar[..512];
        assert_eq!(header[136..148], *b"00000000000\0", "mtime fixed at zero");
        assert_eq!(&header[257..263], b"ustar\0");
        assert_eq!(header[108..116], *b"0000000\0", "uid fixed at zero");
        // The first entry is a parent directory (`etc` before `usr` lexically).
        assert_eq!(header[156], b'5');
        let mut names = Vec::new();
        let mut offset = 0_usize;
        while offset + 512 <= tar.len() {
            let block = &tar[offset..offset + 512];
            if block.iter().all(|byte| *byte == 0) {
                break;
            }
            let name_end = block[..100]
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(100);
            names.push(String::from_utf8_lossy(&block[..name_end]).to_string());
            let size_field = String::from_utf8_lossy(&block[124..136]);
            let size = usize::from_str_radix(size_field.trim_matches(char::from(0)).trim(), 8)
                .expect("size");
            offset += 512 + size.div_ceil(512) * 512;
        }
        for expected in [
            "usr/bin/ordonnanz",
            "usr/bin/ordonnanzd",
            "usr/bin/ordonnanz-server",
            "usr/bin/ordonnanz-mcp",
            "usr/libexec/ordonnanz-helper",
            "usr/lib/systemd/user/ordonnanzd.service",
            "usr/lib/systemd/system/ordonnanz-helper.service",
            "etc/init.d/ordonnanzd",
            "etc/init.d/ordonnanz-helper",
            "usr/share/polkit-1/actions/org.ordonnanz.Helper1.policy",
            "usr/share/polkit-1/rules.d/50-ordonnanz-helper.rules",
            "usr/share/doc/ordonnanz/artifacts.json",
        ] {
            assert!(
                names
                    .iter()
                    .any(|name| name.trim_end_matches('/') == expected),
                "missing {expected} in {names:?}"
            );
        }
        let _ = fs::remove_dir_all(&directory);
    }
}
