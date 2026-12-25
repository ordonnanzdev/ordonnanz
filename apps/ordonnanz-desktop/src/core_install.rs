//! Per-user installation of the ordonnanz core binaries, manual pages and documentation.
//!
//! Invariants: the installer only writes inside the user's bin/man/doc directories and the
//! marked block of the selected shell profile; it never deletes unrelated content, never
//! accesses the network, never interpolates user values into a shell command and reports
//! missing source binaries honestly instead of inventing a successful install.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

static INSTALL_LOCK: Mutex<()> = Mutex::new(());

/// Core executables copied by the desktop installer.
pub const CORE_BINARIES: &[&str] = &[
    "ordonnanz",
    "ordonnanzd",
    "ordonnanz-helper",
    "ordonnanz-server",
    "ordonnanz-mcp",
];

/// Start marker of the managed shell profile block.
#[cfg(not(windows))]
pub const PATH_BLOCK_START: &str = "# >>> ordonnanz core >>>";
/// End marker of the managed shell profile block.
#[cfg(not(windows))]
pub const PATH_BLOCK_END: &str = "# <<< ordonnanz core <<<";

/// Manual pages embedded in the desktop host and installed with the core.
pub const MAN_PAGES: &[(&str, &str, &str)] = &[
    (
        "man1",
        "ordonnanz.1",
        include_str!("../../../docs/man/man1/ordonnanz.1"),
    ),
    (
        "man1",
        "ordonnanz-mcp.1",
        include_str!("../../../docs/man/man1/ordonnanz-mcp.1"),
    ),
    (
        "man8",
        "ordonnanzd.8",
        include_str!("../../../docs/man/man8/ordonnanzd.8"),
    ),
    (
        "man8",
        "ordonnanz-helper.8",
        include_str!("../../../docs/man/man8/ordonnanz-helper.8"),
    ),
    (
        "man8",
        "ordonnanz-server.8",
        include_str!("../../../docs/man/man8/ordonnanz-server.8"),
    ),
];

/// Complete user documentation embedded in the desktop host and installed with the core.
pub const DOC_PAGES: &[(&str, &str)] = &[
    ("README.md", include_str!("../../../README.md")),
    (
        "book/SUMMARY.md",
        include_str!("../../../docs/book/src/SUMMARY.md"),
    ),
    (
        "book/introduction.md",
        include_str!("../../../docs/book/src/introduction.md"),
    ),
    (
        "book/install.md",
        include_str!("../../../docs/book/src/install.md"),
    ),
    (
        "book/quick-start.md",
        include_str!("../../../docs/book/src/quick-start.md"),
    ),
    (
        "book/configuration.md",
        include_str!("../../../docs/book/src/configuration.md"),
    ),
    (
        "book/diagnostics.md",
        include_str!("../../../docs/book/src/diagnostics.md"),
    ),
    (
        "book/routing-and-dns.md",
        include_str!("../../../docs/book/src/routing-and-dns.md"),
    ),
    (
        "book/operations.md",
        include_str!("../../../docs/book/src/operations.md"),
    ),
    (
        "book/design-tokens.md",
        include_str!("../../../docs/book/src/design-tokens.md"),
    ),
    (
        "book/desktop.md",
        include_str!("../../../docs/book/src/desktop.md"),
    ),
    (
        "book/desktop-distribution.md",
        include_str!("../../../docs/book/src/desktop-distribution.md"),
    ),
    (
        "book/gaming.md",
        include_str!("../../../docs/book/src/gaming.md"),
    ),
    (
        "book/mobile.md",
        include_str!("../../../docs/book/src/mobile.md"),
    ),
    (
        "book/quic.md",
        include_str!("../../../docs/book/src/quic.md"),
    ),
    (
        "book/architecture.md",
        include_str!("../../../docs/book/src/architecture.md"),
    ),
    (
        "book/editors.md",
        include_str!("../../../docs/book/src/editors.md"),
    ),
    (
        "book/release.md",
        include_str!("../../../docs/book/src/release.md"),
    ),
];

/// Installation status of one core executable in the per-user bin directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreBinaryStatus {
    /// Logical binary name, for example `ordonnanz`.
    pub name: String,
    /// Whether the binary exists in the managed per-user bin directory.
    pub installed: bool,
    /// Full managed destination path.
    pub path: String,
}

/// One shell profile (or Windows user environment) option for exposing the core on PATH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorePathTarget {
    /// Stable target id: `zsh`, `bash` or `windows`.
    pub id: String,
    /// Short label for the target.
    pub label: String,
    /// Profile file or environment location.
    pub file: String,
    /// Whether the target currently exposes the managed bin directory.
    pub configured: bool,
    /// Whether Ordonnanz can remove this PATH entry independently.
    pub can_remove: bool,
}

/// Complete core installation, documentation, manual and PATH status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreInstallStatus {
    /// Platform identifier: `macos`, `linux` or `windows`.
    pub platform: String,
    /// Managed per-user executable directory.
    pub binaries_dir: String,
    /// Managed per-user manual page root.
    pub man_dir: String,
    /// Managed documentation directory.
    pub docs_dir: String,
    /// State of every core executable in the managed directory.
    pub binaries: Vec<CoreBinaryStatus>,
    /// Names of executables missing from the managed directory.
    pub missing_binaries: Vec<String>,
    /// Whether every core executable is installed.
    pub installed: bool,
    /// Whether every manual page is installed.
    pub man_pages_installed: bool,
    /// Whether every documentation page is installed.
    pub docs_installed: bool,
    /// Installed manual page relative paths.
    pub man_pages: Vec<String>,
    /// Installed documentation page count.
    pub doc_count: usize,
    /// Directory the embedded installer payload is written to.
    pub path_entry: String,
    /// Whether any shell target currently exposes the bin directory.
    pub path_configured: bool,
    /// Per-shell PATH configuration targets for this platform.
    pub path_targets: Vec<CorePathTarget>,
    /// Source directory containing every executable, when found.
    pub source_dir: Option<String>,
    /// Names of executables not found in any source directory.
    pub source_missing: Vec<String>,
    /// Whether all source executables are available for installation.
    pub can_install: bool,
    /// Whether a per-user core file or managed PATH entry can be removed.
    pub can_uninstall: bool,
}

#[derive(Debug, Clone)]
struct CorePaths {
    platform: String,
    #[cfg(not(windows))]
    home: PathBuf,
    bin_dir: PathBuf,
    man_dir: PathBuf,
    docs_dir: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn default_paths() -> CorePaths {
    if cfg!(windows) {
        let home = env_path("USERPROFILE")
            .or_else(|| env_path("HOME"))
            .unwrap_or_else(|| PathBuf::from("."));
        let local = env_path("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"));
        let root = local.join("ordonnanz");
        CorePaths {
            platform: "windows".to_string(),
            #[cfg(not(windows))]
            home,
            bin_dir: root.join("bin"),
            man_dir: root.join("man"),
            docs_dir: root.join("docs"),
        }
    } else {
        let home = env_path("HOME").unwrap_or_else(|| PathBuf::from("."));
        let data = env_path("XDG_DATA_HOME")
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| home.join(".local").join("share"));
        CorePaths {
            platform: if cfg!(target_os = "macos") {
                "macos".to_string()
            } else {
                "linux".to_string()
            },
            bin_dir: home.join(".local").join("bin"),
            man_dir: data.join("man"),
            docs_dir: data.join("doc").join("ordonnanz"),
            #[cfg(not(windows))]
            home,
        }
    }
}

fn binary_file_name(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn default_source_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !path.as_os_str().is_empty() && !dirs.contains(&path) {
            dirs.push(path);
        }
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            push_unique(dir.to_path_buf());
            if dir.file_name().and_then(|name| name.to_str()) == Some("deps") {
                if let Some(parent) = dir.parent() {
                    push_unique(parent.to_path_buf());
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        push_unique(cwd.join("target").join("release"));
        push_unique(cwd.join("target").join("debug"));
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            push_unique(dir);
        }
    }
    if cfg!(target_os = "linux") {
        push_unique(PathBuf::from("/usr/libexec"));
    }
    dirs
}

fn source_for(source_dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    let file = binary_file_name(name);
    source_dirs
        .iter()
        .map(|dir| dir.join(&file))
        .find(|candidate| candidate.is_file())
}

#[cfg(not(windows))]
fn read_text(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

#[cfg(not(windows))]
fn strip_managed_block(content: &str) -> Result<String, String> {
    let mut output = String::new();
    let mut in_block = false;
    for line in content.split_inclusive('\n') {
        match (line.trim_end_matches(['\r', '\n']).trim(), in_block) {
            (PATH_BLOCK_START, false) => in_block = true,
            (PATH_BLOCK_END, true) => in_block = false,
            (PATH_BLOCK_START | PATH_BLOCK_END, _) => {
                return Err("The Ordonnanz PATH block has unmatched markers. Check the shell profile before retrying.".to_owned());
            }
            (_, false) => output.push_str(line),
            (_, true) => {}
        }
    }
    if in_block {
        return Err(
            "The Ordonnanz PATH block has no end marker. Check the shell profile before retrying."
                .to_owned(),
        );
    }
    Ok(output)
}

#[cfg(not(windows))]
fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(not(windows))]
fn profile_with_path_block(existing: &str, entry: &str) -> Result<String, String> {
    let mut base = strip_managed_block(existing)?;
    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }
    let quoted = shell_single_quote(entry);
    Ok(format!(
        "{base}{PATH_BLOCK_START}\n# Added by the ordonnanz desktop app. Remove this block to stop using the installed core.\nexport PATH={quoted}:\"$PATH\"\n{PATH_BLOCK_END}\n"
    ))
}

#[cfg(not(windows))]
fn profile_configures_path(content: &str, entry: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty() && !trimmed.starts_with('#') && trimmed.contains(entry)
    })
}

#[cfg(not(windows))]
fn existing_mode(path: &Path, default: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(metadata) = fs::metadata(path) {
            return metadata.permissions().mode();
        }
    }
    let _ = path;
    default
}

fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    #[cfg(not(unix))]
    let _ = mode;
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid installation path".to_owned())?;
    fs::create_dir_all(parent)
        .map_err(|error| format!("Cannot create the installation directory: {error}"))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("Cannot create a temporary installation file: {error}"))?;
    file.write_all(bytes)
        .map_err(|error| format!("Cannot write the installation file: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| format!("Cannot set installation file permissions: {error}"))?;
    }
    file.as_file()
        .sync_all()
        .map_err(|error| format!("Cannot save the installation file: {error}"))?;
    file.persist(path)
        .map_err(|error| format!("Cannot replace the installation file: {}", error.error))?;
    Ok(())
}

#[cfg(not(windows))]
fn unix_path_targets(paths: &CorePaths) -> Vec<CorePathTarget> {
    let entry = paths.bin_dir.display().to_string();
    let zsh_file = env_path("ZDOTDIR")
        .filter(|path| path.is_absolute())
        .map(|dir| dir.join(".zshrc"))
        .unwrap_or_else(|| paths.home.join(".zshrc"));
    let bash_file = if paths.platform == "macos" {
        paths.home.join(".bash_profile")
    } else {
        paths.home.join(".bashrc")
    };
    [("zsh", zsh_file), ("bash", bash_file)]
        .into_iter()
        .map(|(shell, file)| {
            let content = read_text(&file);
            let can_remove = regular_file(&file).is_ok_and(|metadata| metadata.is_some())
                && strip_managed_block(&content).is_ok_and(|updated| updated != content);
            CorePathTarget {
                id: shell.to_owned(),
                label: shell.to_owned(),
                file: file.display().to_string(),
                configured: profile_configures_path(&content, &entry),
                can_remove,
            }
        })
        .collect()
}

fn path_targets(paths: &CorePaths) -> Vec<CorePathTarget> {
    #[cfg(windows)]
    {
        let entry = paths.bin_dir.display().to_string();
        let configured = windows_user_path_contains(&entry).unwrap_or(false);
        vec![CorePathTarget {
            id: "windows".to_string(),
            label: "Windows user environment".to_string(),
            file: "User PATH (HKCU\\Environment)".to_string(),
            configured,
            can_remove: configured,
        }]
    }
    #[cfg(not(windows))]
    {
        unix_path_targets(paths)
    }
}

fn managed_files(paths: &CorePaths) -> impl Iterator<Item = PathBuf> + '_ {
    CORE_BINARIES
        .iter()
        .map(|name| paths.bin_dir.join(binary_file_name(name)))
        .chain(
            MAN_PAGES
                .iter()
                .map(|(section, file, _)| paths.man_dir.join(section).join(file)),
        )
        .chain(
            DOC_PAGES
                .iter()
                .map(|(relative, _)| paths.docs_dir.join(relative)),
        )
}

fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // Directory junctions are reparse points as well.
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn regular_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() && !is_link(&metadata) => Ok(Some(metadata)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn check_managed_parents(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("the managed path is not absolute"));
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || is_link(&metadata) {
            return Err(io::Error::other("the managed path uses a linked directory"));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn uninstall_path_with(paths: &CorePaths) -> Result<(), String> {
    for target in unix_path_targets(paths) {
        remove_unix_path_target(&target)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn remove_unix_path_target(target: &CorePathTarget) -> Result<(), String> {
    let file = PathBuf::from(&target.file);
    if regular_file(&file)
        .map_err(|error| format!("Cannot inspect the {} profile: {error}", target.id))?
        .is_none()
    {
        return Ok(());
    }
    let bytes = fs::read(&file)
        .map_err(|error| format!("Cannot read the {} profile: {error}", target.id))?;
    let marker = PATH_BLOCK_START.as_bytes();
    if !bytes.windows(marker.len()).any(|window| window == marker) {
        return Ok(());
    }
    let existing = std::str::from_utf8(&bytes)
        .map_err(|error| format!("Cannot read the {} PATH block: {error}", target.id))?;
    let updated = strip_managed_block(existing)?;
    if updated != existing {
        check_managed_parents(&file)
            .map_err(|error| format!("Cannot update the {} profile: {error}", target.id))?;
        let current = fs::read(&file)
            .map_err(|error| format!("Cannot recheck the {} profile: {error}", target.id))?;
        if current != bytes {
            return Err(format!(
                "The {} profile changed. Retry to remove the Ordonnanz PATH block.",
                target.id
            ));
        }
        write_atomic(&file, updated.as_bytes(), existing_mode(&file, 0o644))?;
    }
    Ok(())
}

#[cfg(windows)]
fn uninstall_path_with(paths: &CorePaths) -> Result<(), String> {
    let entry = paths.bin_dir.display().to_string();
    let current = windows_user_path_raw()?;
    let updated = remove_windows_path(&current, &entry);
    if updated != current {
        set_windows_user_path(&current, &updated)?;
    }
    Ok(())
}

fn uninstall_with(paths: &CorePaths) -> Result<(), String> {
    let mut files = Vec::new();
    for file in managed_files(paths) {
        if regular_file(&file)
            .map_err(|error| format!("Cannot inspect a core installation file: {error}"))?
            .is_some()
        {
            check_managed_parents(&file)
                .map_err(|error| format!("Cannot remove a core installation file: {error}"))?;
            files.push(file);
        }
    }
    uninstall_path_with(paths)?;
    for file in files {
        if let Err(error) = fs::remove_file(file) {
            if error.kind() != io::ErrorKind::NotFound {
                return Err(format!(
                    "Cannot remove a core installation file: {error}. Close any standalone core commands and retry."
                ));
            }
        }
    }
    Ok(())
}

fn status_with(paths: &CorePaths, source_dirs: &[PathBuf]) -> CoreInstallStatus {
    let binaries: Vec<CoreBinaryStatus> = CORE_BINARIES
        .iter()
        .map(|name| {
            let destination = paths.bin_dir.join(binary_file_name(name));
            CoreBinaryStatus {
                name: (*name).to_string(),
                installed: destination.is_file(),
                path: destination.display().to_string(),
            }
        })
        .collect();
    let missing_binaries: Vec<String> = binaries
        .iter()
        .filter(|binary| !binary.installed)
        .map(|binary| binary.name.clone())
        .collect();
    let installed = missing_binaries.is_empty();
    let source_missing: Vec<String> = CORE_BINARIES
        .iter()
        .filter(|name| source_for(source_dirs, name).is_none())
        .map(|name| (*name).to_string())
        .collect();
    let source_dir = source_dirs
        .iter()
        .find(|dir| {
            CORE_BINARIES
                .iter()
                .all(|name| dir.join(binary_file_name(name)).is_file())
        })
        .map(|dir| dir.display().to_string());
    let man_pages: Vec<String> = MAN_PAGES
        .iter()
        .filter(|(section, file, _)| paths.man_dir.join(section).join(file).is_file())
        .map(|(section, file, _)| format!("{section}/{file}"))
        .collect();
    let doc_count = DOC_PAGES
        .iter()
        .filter(|(relative, _)| paths.docs_dir.join(relative).is_file())
        .count();
    let docs_installed = doc_count == DOC_PAGES.len();
    let man_pages_installed = man_pages.len() == MAN_PAGES.len();
    let targets = path_targets(paths);
    let path_configured = targets.iter().any(|target| target.configured);
    let can_uninstall = targets.iter().any(|target| target.can_remove)
        || managed_files(paths)
            .any(|file| regular_file(&file).is_ok_and(|metadata| metadata.is_some()));
    let can_install = source_missing.is_empty();
    CoreInstallStatus {
        platform: paths.platform.clone(),
        binaries_dir: paths.bin_dir.display().to_string(),
        man_dir: paths.man_dir.display().to_string(),
        docs_dir: paths.docs_dir.display().to_string(),
        binaries,
        missing_binaries,
        installed,
        man_pages_installed,
        docs_installed,
        man_pages,
        doc_count,
        path_entry: paths.bin_dir.display().to_string(),
        path_configured,
        path_targets: targets,
        source_dir,
        source_missing,
        can_install,
        can_uninstall,
    }
}

fn install_with(paths: &CorePaths, source_dirs: &[PathBuf]) -> Result<(), String> {
    let mut sources: Vec<(&str, PathBuf)> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    for name in CORE_BINARIES {
        match source_for(source_dirs, name) {
            Some(path) => sources.push((name, path)),
            None => missing.push(name),
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "Cannot install core: missing core binaries: {}",
            missing.join(", ")
        ));
    }
    for (name, source) in &sources {
        let bytes = fs::read(source)
            .map_err(|error| format!("cannot read core binary {}: {error}", source.display()))?;
        let destination = paths.bin_dir.join(binary_file_name(name));
        write_atomic(&destination, &bytes, 0o755)?;
    }
    for (section, file, content) in MAN_PAGES {
        let destination = paths.man_dir.join(section).join(file);
        write_atomic(&destination, content.as_bytes(), 0o644)?;
    }
    for (relative, content) in DOC_PAGES {
        let destination = paths.docs_dir.join(relative);
        write_atomic(&destination, content.as_bytes(), 0o644)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn current_shell_id(platform: &str) -> Option<String> {
    let shell = env_path("SHELL")?;
    let name = shell.file_name()?.to_string_lossy().to_lowercase();
    if name.contains("zsh") {
        Some("zsh".to_string())
    } else if name.contains("bash") {
        Some("bash".to_string())
    } else if platform == "macos" {
        Some("zsh".to_string())
    } else {
        Some("bash".to_string())
    }
}

#[cfg(not(windows))]
fn configure_path_with(
    paths: &CorePaths,
    source_dirs: &[PathBuf],
    shell: Option<&str>,
) -> Result<(), String> {
    if !status_with(paths, source_dirs).installed {
        return Err("Install the core before adding it to PATH.".to_string());
    }
    let targets = unix_path_targets(paths);
    let chosen = match shell {
        Some(id) => {
            if !targets.iter().any(|target| target.id == id) {
                return Err(format!("Unsupported shell `{id}`; choose zsh or bash."));
            }
            id.to_string()
        }
        None => current_shell_id(&paths.platform).unwrap_or_else(|| {
            (if paths.platform == "macos" {
                "zsh"
            } else {
                "bash"
            })
            .to_string()
        }),
    };
    let target = targets
        .into_iter()
        .find(|target| target.id == chosen)
        .ok_or_else(|| format!("shell target `{chosen}` is unavailable"))?;
    let file = PathBuf::from(&target.file);
    let existing = read_text(&file);
    let entry = paths.bin_dir.display().to_string();
    let updated = profile_with_path_block(&existing, &entry)?;
    if updated != existing {
        let mode = existing_mode(&file, 0o644);
        write_atomic(&file, updated.as_bytes(), mode)?;
    }
    Ok(())
}

#[cfg(windows)]
fn configure_path_with(
    paths: &CorePaths,
    source_dirs: &[PathBuf],
    shell: Option<&str>,
) -> Result<(), String> {
    if !status_with(paths, source_dirs).installed {
        return Err("Install the core before adding it to PATH.".to_string());
    }
    if let Some(id) = shell {
        if !matches!(id, "windows" | "user" | "path") {
            return Err(format!("Unsupported PATH target `{id}` on Windows."));
        }
    }
    let entry = paths.bin_dir.display().to_string();
    add_windows_user_path(&entry)
}

#[cfg(any(windows, test))]
fn remove_windows_path(current: &str, entry: &str) -> String {
    let entry = entry.trim_end_matches(['\\', '/']);
    current
        .split(';')
        .filter(|part| {
            !part
                .trim()
                .trim_matches('"')
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(entry)
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Split a Windows user PATH value and append `entry` when missing.
#[cfg(any(windows, test))]
fn append_windows_path(current: &str, entry: &str) -> String {
    let normalized = entry.trim_end_matches('\\');
    let mut parts: Vec<&str> = current
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .filter(|part| !part.trim_end_matches('\\').eq_ignore_ascii_case(normalized))
        .collect();
    parts.push(entry);
    parts.join(";")
}

#[cfg(windows)]
fn powershell_path() -> PathBuf {
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    system_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(windows)]
fn run_powershell(script: &str, variables: &[(&str, &str)]) -> Result<String, String> {
    let mut command = std::process::Command::new(powershell_path());
    ordonnanz_platform::windows::hide_console_window(&mut command);
    command.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    for (key, value) in variables {
        command.env(key, value);
    }
    let output = command
        .output()
        .map_err(|error| format!("cannot run PowerShell: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "PowerShell failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(windows)]
fn windows_user_path_raw() -> Result<String, String> {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY_CURRENT_USER, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_path(
        size: &mut u32,
    ) -> Result<Option<String>, windows::Win32::Foundation::WIN32_ERROR> {
        let subkey = wide("Environment");
        let value = wide("Path");
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut bytes = *size;
        if bytes == 0 {
            // SAFETY: the strings are NUL-terminated UTF-16 and the size out pointer is valid.
            let status = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    windows::core::PCWSTR(subkey.as_ptr()),
                    windows::core::PCWSTR(value.as_ptr()),
                    flags,
                    None,
                    None,
                    Some(&mut bytes),
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(Some(String::new()));
            }
            if status != ERROR_SUCCESS {
                return Err(status);
            }
            *size = bytes;
            if bytes == 0 {
                return Ok(Some(String::new()));
            }
        }
        let units = (bytes as usize).div_ceil(2);
        let mut buffer = vec![0_u16; units];
        let mut data_bytes = (units * 2) as u32;
        // SAFETY: the strings are NUL-terminated UTF-16 and the buffer is writable for the
        // requested byte length.
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                windows::core::PCWSTR(subkey.as_ptr()),
                windows::core::PCWSTR(value.as_ptr()),
                flags,
                None,
                Some(buffer.as_mut_ptr().cast::<c_void>()),
                Some(&mut data_bytes),
            )
        };
        if status == ERROR_MORE_DATA {
            *size = data_bytes.max(2);
            return Ok(None);
        }
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(Some(String::new()));
        }
        if status != ERROR_SUCCESS {
            return Err(status);
        }
        let units = ((data_bytes as usize).min(buffer.len() * 2)) / 2;
        let mut text = String::from_utf16_lossy(&buffer[..units]);
        while text.ends_with('\0') {
            text.pop();
        }
        Ok(Some(text))
    }

    let mut size = 0_u32;
    for _ in 0..2 {
        match read_path(&mut size) {
            Ok(Some(text)) => return Ok(text),
            Ok(None) => continue,
            Err(status) => {
                return Err(format!(
                    "cannot read the Windows user PATH: {}",
                    std::io::Error::from_raw_os_error(status.0 as i32)
                ));
            }
        }
    }
    Err("cannot read the Windows user PATH: the value changed while reading".to_string())
}

#[cfg(windows)]
fn windows_user_path_contains(entry: &str) -> Result<bool, String> {
    let raw = windows_user_path_raw()?;
    Ok(remove_windows_path(&raw, entry) != raw)
}

#[cfg(windows)]
fn add_windows_user_path(entry: &str) -> Result<(), String> {
    if windows_user_path_contains(entry)? {
        return Ok(());
    }
    let raw = windows_user_path_raw()?;
    let updated = append_windows_path(&raw, entry);
    set_windows_user_path(&raw, &updated)
}

#[cfg(windows)]
fn set_windows_user_path(previous: &str, updated: &str) -> Result<(), String> {
    let script = "$keyPath = 'HKCU:\\Environment'; if (-not (Test-Path $keyPath)) { New-Item -Path $keyPath -Force | Out-Null }; $key = Get-Item $keyPath; $existing = $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames'); if ([string]$existing -cne [string]$env:ORDONNANZ_CORE_PREVIOUS_PATH) { throw 'User PATH changed. Refresh and retry.' }; $kind = if ($null -ne $existing) { $key.GetValueKind('Path').ToString() } else { 'ExpandString' }; Set-ItemProperty -Path $keyPath -Name 'Path' -Value ([string]$env:ORDONNANZ_CORE_UPDATED_PATH) -Type $kind; try { Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition '[DllImport(\"user32.dll\", SetLastError = true, CharSet = CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);' | Out-Null; $result = [UIntPtr]::Zero; [Win32.NativeMethods]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result) | Out-Null } catch { }";
    run_powershell(
        script,
        &[
            ("ORDONNANZ_CORE_PREVIOUS_PATH", previous),
            ("ORDONNANZ_CORE_UPDATED_PATH", updated),
        ],
    )
    .map(|_| ())
}

/// Return the current per-user core installation, documentation and PATH status.
pub fn status() -> CoreInstallStatus {
    status_with(&default_paths(), &default_source_dirs())
}

/// Install the core executables, manual pages and complete documentation for this user.
pub fn install() -> Result<CoreInstallStatus, String> {
    let _lock = INSTALL_LOCK
        .lock()
        .map_err(|_| "Core installation is unavailable".to_owned())?;
    let paths = default_paths();
    let source_dirs = default_source_dirs();
    install_with(&paths, &source_dirs)?;
    Ok(status_with(&paths, &source_dirs))
}

/// Remove the per-user files and managed PATH entries created by Core installation.
pub fn uninstall() -> Result<CoreInstallStatus, String> {
    let _lock = INSTALL_LOCK
        .lock()
        .map_err(|_| "Core installation is unavailable".to_owned())?;
    let paths = default_paths();
    uninstall_with(&paths)?;
    Ok(status_with(&paths, &default_source_dirs()))
}

/// Add the installed core directory to PATH for the selected shell profile or Windows user PATH.
pub fn configure_path(shell: Option<&str>) -> Result<CoreInstallStatus, String> {
    let _lock = INSTALL_LOCK
        .lock()
        .map_err(|_| "Core installation is unavailable".to_owned())?;
    let paths = default_paths();
    let source_dirs = default_source_dirs();
    configure_path_with(&paths, &source_dirs, shell)?;
    Ok(status_with(&paths, &source_dirs))
}

fn remove_path_with(paths: &CorePaths, shell: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        if shell != "windows" {
            return Err("Choose the Windows user PATH.".to_owned());
        }
        uninstall_path_with(paths)
    }
    #[cfg(not(windows))]
    {
        let target = unix_path_targets(paths)
            .into_iter()
            .find(|target| target.id == shell)
            .ok_or_else(|| "Choose the zsh or bash profile.".to_owned())?;
        remove_unix_path_target(&target)
    }
}

/// Remove the Ordonnanz PATH entry for the selected shell or Windows user environment.
pub fn remove_path(shell: &str) -> Result<CoreInstallStatus, String> {
    let _lock = INSTALL_LOCK
        .lock()
        .map_err(|_| "Core installation is unavailable".to_owned())?;
    let paths = default_paths();
    remove_path_with(&paths, shell)?;
    Ok(status_with(&paths, &default_source_dirs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static NEXT_ID: AtomicU32 = AtomicU32::new(1);

    fn temp_root(label: &str) -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-core-install-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("temp root");
        fs::canonicalize(directory).expect("canonical temp root")
    }

    fn test_paths(root: &Path) -> CorePaths {
        CorePaths {
            platform: "macos".to_string(),
            #[cfg(not(windows))]
            home: root.join("home"),
            bin_dir: root.join("home/.local/bin"),
            man_dir: root.join("home/.local/share/man"),
            docs_dir: root.join("home/.local/share/doc/ordonnanz"),
        }
    }

    fn fake_sources(root: &Path, names: &[&str]) -> PathBuf {
        let sources = root.join("sources");
        fs::create_dir_all(&sources).expect("sources");
        for name in names {
            fs::write(sources.join(binary_file_name(name)), b"#!/bin/sh\nexit 0\n")
                .expect("fake binary");
        }
        sources
    }

    #[test]
    fn installs_binaries_man_pages_and_docs() {
        let root = temp_root("install");
        let paths = test_paths(&root);
        let sources = fake_sources(&root, CORE_BINARIES);
        let status = status_with(&paths, std::slice::from_ref(&sources));
        assert!(!status.installed);
        assert!(status.can_install);
        assert!(status.source_missing.is_empty());
        install_with(&paths, std::slice::from_ref(&sources)).expect("install");
        let status = status_with(&paths, std::slice::from_ref(&sources));
        assert!(status.installed);
        assert!(status.missing_binaries.is_empty());
        assert!(status.man_pages_installed);
        assert!(status.docs_installed);
        assert_eq!(status.doc_count, DOC_PAGES.len());
        assert_eq!(status.man_pages.len(), MAN_PAGES.len());
        for name in CORE_BINARIES {
            assert!(paths.bin_dir.join(binary_file_name(name)).is_file());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(paths.bin_dir.join(binary_file_name("ordonnanz")))
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0o111);
        }
        assert!(paths.man_dir.join("man1/ordonnanz.1").is_file());
        assert!(paths.man_dir.join("man8/ordonnanzd.8").is_file());
        assert!(paths.docs_dir.join("README.md").is_file());
        assert!(paths.docs_dir.join("book/desktop.md").is_file());
        assert!(!status.path_configured);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn missing_source_binary_fails_without_writing_anything() {
        let root = temp_root("missing");
        let paths = test_paths(&root);
        let sources = fake_sources(&root, &["ordonnanz", "ordonnanzd"]);
        let error = install_with(&paths, &[sources]).expect_err("must fail");
        assert!(error.contains("ordonnanz-helper"), "{error}");
        assert!(!paths.bin_dir.exists());
        let status = status_with(&paths, &default_source_dirs());
        assert!(!status.installed);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(not(windows))]
    #[test]
    fn configures_zsh_and_bash_profiles_idempotently_and_preserves_content() {
        let root = temp_root("path");
        let paths = test_paths(&root);
        let sources = fake_sources(&root, CORE_BINARIES);
        let error = configure_path_with(&paths, std::slice::from_ref(&sources), Some("zsh"))
            .expect_err("path requires installed core");
        assert!(error.contains("Install the core"), "{error}");
        install_with(&paths, std::slice::from_ref(&sources)).expect("install");
        fs::create_dir_all(&paths.home).expect("home");
        fs::write(paths.home.join(".zshrc"), "alias ll='ls -la'\n").expect("zshrc");
        configure_path_with(&paths, std::slice::from_ref(&sources), Some("zsh")).expect("zsh");
        configure_path_with(&paths, std::slice::from_ref(&sources), Some("zsh"))
            .expect("zsh again");
        let zshrc = fs::read_to_string(paths.home.join(".zshrc")).expect("read zshrc");
        assert!(zshrc.contains("alias ll='ls -la'"));
        assert_eq!(zshrc.matches(PATH_BLOCK_START).count(), 1);
        assert!(zshrc.contains(&paths.bin_dir.display().to_string()));
        let status = status_with(&paths, std::slice::from_ref(&sources));
        let zsh = status
            .path_targets
            .iter()
            .find(|target| target.id == "zsh")
            .expect("zsh target");
        assert!(zsh.configured);
        assert!(status.path_configured);
        let bash = status
            .path_targets
            .iter()
            .find(|target| target.id == "bash")
            .expect("bash target");
        assert!(!bash.configured);
        configure_path_with(&paths, std::slice::from_ref(&sources), Some("bash")).expect("bash");
        assert!(
            fs::read_to_string(paths.home.join(".bash_profile"))
                .expect("bash profile")
                .contains(PATH_BLOCK_START)
        );
        let error = configure_path_with(&paths, &[sources], Some("fish")).expect_err("unknown");
        assert!(error.contains("Unsupported shell"), "{error}");
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(not(windows))]
    #[test]
    fn removes_only_the_requested_shell_block_and_leaves_core_installed() {
        let root = temp_root("remove-path");
        let paths = test_paths(&root);
        let source = fake_sources(&root, CORE_BINARIES);
        let sources = std::slice::from_ref(&source);
        install_with(&paths, sources).expect("install");
        let zsh = paths.home.join(".zshrc");
        let bash = paths.home.join(".bash_profile");
        let manual_path = format!("export PATH=\"{}:$PATH\"\n", paths.bin_dir.display());
        fs::write(&zsh, &manual_path).expect("manual zsh PATH");
        configure_path_with(&paths, sources, Some("zsh")).expect("managed zsh PATH");
        configure_path_with(&paths, sources, Some("bash")).expect("managed bash PATH");
        assert!(path_targets(&paths).iter().all(|target| target.can_remove));
        let bash_before = fs::read(&bash).expect("bash before");
        remove_path_with(&paths, "zsh").expect("remove only zsh");
        remove_path_with(&paths, "zsh").expect("repeat removal");
        assert_eq!(fs::read_to_string(&zsh).expect("zsh"), manual_path);
        assert_eq!(fs::read(&bash).expect("bash after"), bash_before);
        assert!(remove_path_with(&paths, ".bash_profile").is_err());
        let status = status_with(&paths, sources);
        assert!(status.installed && status.docs_installed && status.man_pages_installed);
        assert!(status.path_targets[0].configured && !status.path_targets[0].can_remove);
        assert!(status.path_targets[1].can_remove);
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[cfg(not(windows))]
    #[test]
    fn path_block_replacement_and_quoting_are_safe() {
        let existing = format!(
            "export FOO=1\n{PATH_BLOCK_START}\nexport PATH='/old':\"$PATH\"\n{PATH_BLOCK_END}\nexport BAR=2\n"
        );
        let updated =
            profile_with_path_block(&existing, "/home/user/my bin's core").expect("managed block");
        assert_eq!(updated.matches(PATH_BLOCK_START).count(), 1);
        assert!(updated.contains("export FOO=1"));
        assert!(updated.contains("export BAR=2"));
        assert!(!updated.contains("/old"));
        assert!(updated.contains("'/home/user/my bin'\\''s core'"));
    }

    #[test]
    fn uninstalls_only_managed_files_and_is_repeatable() {
        let root = temp_root("uninstall");
        let paths = test_paths(&root);
        let source = fake_sources(&root, CORE_BINARIES);
        let sources = std::slice::from_ref(&source);
        install_with(&paths, sources).expect("install");
        #[cfg(not(windows))]
        {
            let profile = paths.home.join(".bash_profile");
            fs::write(&profile, b"alias keep=echo\n").expect("profile");
            configure_path_with(&paths, sources, Some("bash")).expect("PATH");
        }
        let extra = paths.docs_dir.join("my-notes.md");
        let other_binary = paths.bin_dir.join("another-tool");
        fs::write(&extra, "keep my notes").expect("personal notes");
        fs::write(&other_binary, "unrelated binary").expect("unrelated binary");
        assert!(status_with(&paths, sources).can_uninstall);

        uninstall_with(&paths).expect("uninstall");
        uninstall_with(&paths).expect("uninstall again");

        assert!(managed_files(&paths).all(|file| !file.exists()));
        assert!(extra.is_file() && other_binary.is_file());
        assert_eq!(
            fs::read_to_string(extra).expect("personal notes"),
            "keep my notes"
        );
        assert!(source.join(binary_file_name("ordonnanz")).is_file());
        let status = status_with(&paths, sources);
        assert!(!status.can_uninstall);
        assert_eq!(status.doc_count, 0);
        assert!(status.man_pages.is_empty());
        #[cfg(not(windows))]
        assert_eq!(
            fs::read(paths.home.join(".bash_profile")).expect("profile"),
            b"alias keep=echo\n"
        );
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_refuses_linked_directories_and_preserves_a_malformed_profile() {
        use std::os::unix::fs::symlink;
        let root = temp_root("unsafe-uninstall-target");
        let paths = test_paths(&root);
        let source = fake_sources(&root, CORE_BINARIES);
        fs::create_dir_all(paths.bin_dir.parent().expect("parent")).expect("parent");
        symlink(&source, &paths.bin_dir).expect("linked bin");
        assert!(
            uninstall_with(&paths)
                .expect_err("must reject link")
                .contains("linked directory")
        );
        assert!(source.join(binary_file_name("ordonnanz")).is_file());
        fs::remove_file(&paths.bin_dir).expect("unlink");
        install_with(&paths, &[source]).expect("real install");

        let shell = paths.home.join(".bash_profile");
        let content = format!("{PATH_BLOCK_START}\nalias keep=echo\n");
        fs::write(&shell, &content).expect("malformed fixture");
        assert!(
            uninstall_with(&paths)
                .expect_err("must reject incomplete block")
                .contains("end marker")
        );
        assert_eq!(fs::read_to_string(&shell).expect("profile"), content);
        assert!(paths.bin_dir.join(binary_file_name("ordonnanz")).is_file());
        fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn windows_path_removal_keeps_other_entries_and_unexpanded_values() {
        let raw = r#" %USERPROFILE%\Tools ;"C:\User\ordonnanz\bin";C:\User\ordonnanz\bin-extra;C:\USER\ORDONNANZ\BIN\"#;
        assert_eq!(
            remove_windows_path(raw, r"C:\User\ordonnanz\bin"),
            r" %USERPROFILE%\Tools ;C:\User\ordonnanz\bin-extra"
        );
    }

    #[test]
    fn windows_path_append_is_idempotent_and_case_insensitive() {
        let first = append_windows_path(
            "C:\\Windows;C:\\Tools\\",
            "C:\\Users\\a\\AppData\\Local\\ordonnanz\\bin",
        );
        assert_eq!(
            first,
            "C:\\Windows;C:\\Tools\\;C:\\Users\\a\\AppData\\Local\\ordonnanz\\bin"
        );
        let second = append_windows_path(&first, "C:\\USERS\\A\\AppData\\Local\\ORDONNANZ\\BIN\\");
        let parts: Vec<&str> = second.split(';').collect();
        assert_eq!(parts.len(), 3);
        assert!(
            parts
                .iter()
                .filter(|part| part.to_lowercase().contains("ordonnanz"))
                .count()
                == 1
        );
        assert!(second.ends_with("BIN\\"));
    }
}
