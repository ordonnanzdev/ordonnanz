//! Import profiles from installed third-party VPN/proxy client data folders.
//!
//! Two sources are recognised: a Throne data folder (`throne.db`, SQLite, `profiles` table with
//! sing-box-shaped `outbound_json` rows) and a NekoRay/NekoBox data folder (`profiles/*.json`
//! ProxyEntity files). Sources are read-only: Throne's database is opened read-only, NekoRay
//! profile files are only removed when the caller explicitly opts in to deleting source files
//! after a successful import, and Throne's shared database is never deleted. Every conversion
//! goes through the existing share-link importer so validation and loss reporting stay in one
//! place, and credentials never appear in listings, notes or errors.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ordonnanz_config::{ImportError, RootConfig, import_share_link};
use ordonnanz_control::daemon::{
    ImportFromClientRequest, ImportFromClientResponse, ImportSourceProfileView, ImportSourceView,
    ImportSourcesResponse, ImportedClientProfileView,
};
use serde_json::{Value, json};

const MAX_PROFILE_FILE_BYTES: u64 = 512 * 1024;

/// Candidate data locations for importable third-party clients.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ImportRoots {
    /// Candidate Throne `throne.db` database paths.
    pub throne_databases: Vec<PathBuf>,
    /// Candidate NekoRay/NekoBox `profiles` directories.
    pub nekoray_profile_dirs: Vec<PathBuf>,
}

struct SourceProfile {
    view: ImportSourceProfileView,
    /// Share link built from the source profile; kept in memory only and never logged.
    link: Option<String>,
    /// Standalone source file that can be deleted after a successful import.
    source_file: Option<PathBuf>,
}

struct LoadedSource {
    profiles: Vec<SourceProfile>,
    /// Directory that owns `source_file` paths, when deletion is supported.
    source_directory: Option<PathBuf>,
}

/// Candidate data locations for the current user on this platform.
pub(crate) fn default_import_roots() -> ImportRoots {
    let Some(home) = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    else {
        return ImportRoots::default();
    };
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(unused_mut))]
    let mut roots = ImportRoots::default();
    #[cfg(target_os = "macos")]
    {
        roots
            .throne_databases
            .push(home.join("Library/Preferences/Throne/config/throne.db"));
        roots
            .nekoray_profile_dirs
            .push(home.join("Library/Application Support/nekoray/profiles"));
    }
    #[cfg(target_os = "linux")]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        roots
            .throne_databases
            .push(config.join("Throne/config/throne.db"));
        roots
            .nekoray_profile_dirs
            .push(config.join("nekoray/profiles"));
    }
    let _ = home;
    roots
}

/// Detect importable client data sources on this machine.
pub(crate) fn list_sources() -> ImportSourcesResponse {
    list_sources_in(&default_import_roots())
}

/// Detect importable client data sources under the given roots.
pub(crate) fn list_sources_in(roots: &ImportRoots) -> ImportSourcesResponse {
    let mut response = ImportSourcesResponse::default();
    for database in &roots.throne_databases {
        if !database.is_file() {
            continue;
        }
        match load_throne(database) {
            Ok(loaded) => response.sources.push(ImportSourceView {
                id: "throne".to_string(),
                name: "Throne".to_string(),
                path: database.display().to_string(),
                profiles: loaded.profiles.into_iter().map(|entry| entry.view).collect(),
                delete_source_supported: false,
                delete_source_note: Some(
                    "Throne keeps profiles inside its shared throne.db database, so its data file is kept after import. Imported profiles are copied into ordonnanz and stay in Throne unless you remove them there."
                        .to_string(),
                ),
            }),
            Err(error) => response.notes.push(format!(
                "Throne data at {} could not be read: {}",
                database.display(),
                ordonnanz_observe::redaction::redact(&error)
            )),
        }
        break;
    }
    for directory in &roots.nekoray_profile_dirs {
        if !directory.is_dir() {
            continue;
        }
        match load_nekoray(directory) {
            Ok(loaded) => response.sources.push(ImportSourceView {
                id: "nekoray".to_string(),
                name: "NekoRay / NekoBox".to_string(),
                path: directory.display().to_string(),
                profiles: loaded.profiles.into_iter().map(|entry| entry.view).collect(),
                delete_source_supported: true,
                delete_source_note: Some(
                    "Each NekoRay profile is one JSON file. You can choose to delete the imported profile files after a successful import."
                        .to_string(),
                ),
            }),
            Err(error) => response.notes.push(format!(
                "NekoRay profiles at {} could not be read: {}",
                directory.display(),
                ordonnanz_observe::redaction::redact(&error)
            )),
        }
        break;
    }
    response
}

/// Import profiles from one detected client source into `profiles_dir`.
pub(crate) fn import_from_source_in(
    roots: &ImportRoots,
    request: &ImportFromClientRequest,
    profiles_dir: &Path,
) -> Result<ImportFromClientResponse, String> {
    let source_id = request.source_id.trim();
    let (loaded, delete_note) = match source_id {
        "throne" => {
            let Some(database) = roots.throne_databases.iter().find(|path| path.is_file()) else {
                return Err("no Throne data folder with throne.db was found".to_string());
            };
            let loaded = load_throne(database)?;
            let note = "Throne keeps profiles inside one shared database file, so no source file was deleted; remove the profiles in Throne if you no longer need them.";
            (loaded, Some(note))
        }
        "nekoray" => {
            let Some(directory) = roots.nekoray_profile_dirs.iter().find(|path| path.is_dir())
            else {
                return Err("no NekoRay profiles folder was found".to_string());
            };
            (load_nekoray(directory)?, None)
        }
        other => return Err(format!("unknown import source `{other}`")),
    };

    let mut response = ImportFromClientResponse {
        source_id: source_id.to_string(),
        ..ImportFromClientResponse::default()
    };
    if request.delete_source && delete_note.is_some() {
        response
            .notes
            .push(delete_note.unwrap_or_default().to_string());
    }

    let mut missing: Vec<String> = Vec::new();
    for wanted in &request.profile_ids {
        if !loaded
            .profiles
            .iter()
            .any(|profile| &profile.view.id == wanted)
        {
            missing.push(wanted.clone());
        }
    }
    if !missing.is_empty() {
        response.notes.push(format!(
            "{} requested profile id(s) were not found in the source.",
            missing.len()
        ));
    }

    for profile in &loaded.profiles {
        if !request.profile_ids.is_empty() && !request.profile_ids.contains(&profile.view.id) {
            continue;
        }
        if !profile.view.importable {
            response.profiles.push(ImportedClientProfileView {
                source_profile_id: profile.view.id.clone(),
                source_name: profile.view.name.clone(),
                status: "skipped".to_string(),
                profile_name: None,
                detail: profile.view.detail.clone(),
            });
            continue;
        }
        let Some(link) = profile.link.as_deref() else {
            response.profiles.push(ImportedClientProfileView {
                source_profile_id: profile.view.id.clone(),
                source_name: profile.view.name.clone(),
                status: "skipped".to_string(),
                profile_name: None,
                detail: "profile could not be converted".to_string(),
            });
            continue;
        };
        let outcome = match import_share_link(link) {
            Ok(outcome) => outcome,
            Err(error) => {
                response.profiles.push(ImportedClientProfileView {
                    source_profile_id: profile.view.id.clone(),
                    source_name: profile.view.name.clone(),
                    status: "failed".to_string(),
                    profile_name: None,
                    detail: format!("not importable: {}", describe_import_error(&error)),
                });
                continue;
            }
        };
        match write_imported_profile(profiles_dir, &profile.view.name, &outcome.config) {
            Ok(profile_name) => {
                let detail = if outcome.losses.is_empty() {
                    "imported".to_string()
                } else {
                    format!(
                        "imported with {} loss note(s): {}",
                        outcome.losses.len(),
                        outcome
                            .losses
                            .iter()
                            .take(3)
                            .map(|loss| loss.reason.clone())
                            .collect::<Vec<_>>()
                            .join("; ")
                    )
                };
                if request.delete_source {
                    if let (Some(file), Some(directory)) =
                        (&profile.source_file, &loaded.source_directory)
                    {
                        if file.parent() == Some(directory.as_path()) {
                            match fs::remove_file(file) {
                                Ok(()) => {
                                    response.deleted_files.push(file.display().to_string());
                                }
                                Err(error) => response.notes.push(format!(
                                    "could not delete source file {}: {error}",
                                    file.display()
                                )),
                            }
                        }
                    }
                }
                response.profiles.push(ImportedClientProfileView {
                    source_profile_id: profile.view.id.clone(),
                    source_name: profile.view.name.clone(),
                    status: "imported".to_string(),
                    profile_name: Some(profile_name),
                    detail,
                });
            }
            Err(error) => response.profiles.push(ImportedClientProfileView {
                source_profile_id: profile.view.id.clone(),
                source_name: profile.view.name.clone(),
                status: "failed".to_string(),
                profile_name: None,
                detail: ordonnanz_observe::redaction::redact(&error),
            }),
        }
    }
    Ok(response)
}

fn write_imported_profile(
    profiles_dir: &Path,
    name_hint: &str,
    config: &RootConfig,
) -> Result<String, String> {
    fs::create_dir_all(profiles_dir)
        .map_err(|error| format!("cannot create profiles directory: {error}"))?;
    let base = crate::control::sanitize_profile_name(name_hint);
    let mut rendered = serde_json::to_string_pretty(config)
        .map_err(|error| format!("cannot encode imported profile: {error}"))?;
    rendered.push('\n');
    for attempt in 1..=99_u8 {
        let candidate = if attempt == 1 {
            base.clone()
        } else {
            format!("{base}-{attempt}")
        };
        let path = profiles_dir.join(format!("{candidate}.ordn"));
        match crate::fs_secure::create_private_file(&path) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(rendered.as_bytes()) {
                    let _ = fs::remove_file(&path);
                    return Err(format!("cannot write imported profile: {error}"));
                }
                return Ok(candidate);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("cannot create imported profile file: {error}")),
        }
    }
    Err("too many imported profiles share the same name".to_string())
}

fn load_throne(database: &Path) -> Result<LoadedSource, String> {
    let connection = rusqlite::Connection::open_with_flags(
        database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| format!("cannot open database: {error}"))?;
    let _ = connection.busy_timeout(std::time::Duration::from_millis(250));
    let mut statement = connection
        .prepare("SELECT id, type, name, outbound_json FROM profiles ORDER BY id")
        .map_err(|error| format!("cannot read profiles table: {error}"))?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|error| format!("cannot query profiles: {error}"))?;
    let mut profiles = Vec::new();
    for row in rows {
        let (id, kind, name, outbound_json) =
            row.map_err(|error| format!("profile row could not be read: {error}"))?;
        let kind = kind.trim().to_ascii_lowercase();
        let display_name = name
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| format!("{kind}-{id}"));
        let (link, detail) = match throne_link(&kind, &display_name, &outbound_json) {
            Ok(link) => validate_link(link),
            Err(error) => (None, error),
        };
        profiles.push(SourceProfile {
            view: ImportSourceProfileView {
                id: id.to_string(),
                name: display_name,
                kind,
                importable: link.is_some(),
                detail,
            },
            link,
            source_file: None,
        });
    }
    Ok(LoadedSource {
        profiles,
        source_directory: None,
    })
}

fn load_nekoray(directory: &Path) -> Result<LoadedSource, String> {
    let entries =
        fs::read_dir(directory).map_err(|error| format!("cannot read profiles folder: {error}"))?;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let Some(stem) = file_name.strip_suffix(".json") else {
            continue;
        };
        if stem.is_empty()
            || !stem.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
        {
            continue;
        }
        files.push((stem.to_string(), path));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));

    let mut profiles = Vec::new();
    for (id, path) in files {
        let metadata = fs::metadata(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        if metadata.len() > MAX_PROFILE_FILE_BYTES {
            profiles.push(SourceProfile {
                view: ImportSourceProfileView {
                    id,
                    name: "profile".to_string(),
                    kind: "unknown".to_string(),
                    importable: false,
                    detail: "profile file is larger than the import limit".to_string(),
                },
                link: None,
                source_file: Some(path),
            });
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                profiles.push(SourceProfile {
                    view: ImportSourceProfileView {
                        id,
                        name: "profile".to_string(),
                        kind: "unknown".to_string(),
                        importable: false,
                        detail: format!("profile file could not be read: {error}"),
                    },
                    link: None,
                    source_file: Some(path),
                });
                continue;
            }
        };
        let document: Value = match serde_json::from_slice(&bytes) {
            Ok(document) => document,
            Err(_) => {
                profiles.push(SourceProfile {
                    view: ImportSourceProfileView {
                        id,
                        name: "profile".to_string(),
                        kind: "unknown".to_string(),
                        importable: false,
                        detail: "profile file is not valid JSON".to_string(),
                    },
                    link: None,
                    source_file: Some(path),
                });
                continue;
            }
        };
        let kind = field_str(&document, &["type"])
            .unwrap_or("unknown")
            .to_ascii_lowercase();
        let bean = object_field(&document, "bean").unwrap_or(&document);
        let display_name = field_str(bean, &["name"])
            .or_else(|| field_str(&document, &["name"]))
            .unwrap_or(&id)
            .to_string();
        let (link, detail) = match nekoray_link(&kind, bean, &display_name) {
            Ok(link) => validate_link(link),
            Err(error) => (None, error),
        };
        profiles.push(SourceProfile {
            view: ImportSourceProfileView {
                id,
                name: display_name,
                kind,
                importable: link.is_some(),
                detail,
            },
            link,
            source_file: Some(path),
        });
    }
    Ok(LoadedSource {
        profiles,
        source_directory: Some(directory.to_path_buf()),
    })
}

fn validate_link(link: String) -> (Option<String>, String) {
    match import_share_link(&link) {
        Ok(outcome) => {
            let detail = if outcome.losses.is_empty() {
                "maps to an ordonnanz profile".to_string()
            } else {
                format!(
                    "maps to an ordonnanz profile with {} loss note(s)",
                    outcome.losses.len()
                )
            };
            (Some(link), detail)
        }
        Err(error) => (
            None,
            format!("not importable: {}", describe_import_error(&error)),
        ),
    }
}

/// Describe an import failure without echoing credential values.
fn describe_import_error(error: &ImportError) -> String {
    match error {
        ImportError::UnsupportedScheme(_) => "unsupported link scheme".to_string(),
        ImportError::Malformed(detail) => format!("malformed profile: {detail}"),
        ImportError::InvalidBase64 => "invalid base64 payload".to_string(),
        ImportError::InvalidEncoding => "invalid percent encoding".to_string(),
        ImportError::InvalidUuid(_) => "invalid UUID".to_string(),
        ImportError::InvalidPort(_) => "invalid server port".to_string(),
        ImportError::UnsupportedTransport(value) => format!("unsupported transport `{value}`"),
        ImportError::UnsupportedSecurity(value) => format!("unsupported security `{value}`"),
        ImportError::UnsupportedFlow(_) => "unsupported flow".to_string(),
        ImportError::UnsupportedEncryption => error.to_string(),
        ImportError::MissingParameter(name) => format!("missing required parameter `{name}`"),
        ImportError::ConflictingParameter(_) => "conflicting duplicate parameter".to_string(),
        ImportError::InvalidExtra(_) => "invalid extra parameter".to_string(),
        ImportError::Unrecognised => "unrecognised profile field".to_string(),
        _ => "profile could not be converted into an ordonnanz profile".to_string(),
    }
}

fn encode_component(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn link_host(server: &str) -> String {
    if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]")
    } else {
        server.to_string()
    }
}

fn query_string(params: &[(String, String)]) -> String {
    params
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| format!("{key}={}", encode_component(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn field_str<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| {
        value
            .get(*key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
    })
}

fn field_u16(value: &Value, keys: &[&str]) -> Option<u16> {
    keys.iter()
        .find_map(|key| match value.get(*key)? {
            Value::Number(number) => number
                .as_u64()
                .and_then(|number| u16::try_from(number).ok()),
            Value::String(text) => text.trim().parse::<u16>().ok(),
            _ => None,
        })
        .filter(|port| *port != 0)
}

fn field_bool(value: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|key| match value.get(*key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::String(text)) => matches!(
            text.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        ),
        Some(Value::Number(number)) => number.as_u64() == Some(1),
        _ => false,
    })
}

fn object_field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get(key).filter(|field| field.is_object())
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(first >> 2)]));
        output.push(char::from(
            ALPHABET[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                ALPHABET[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(ALPHABET[usize::from(third & 0x3f)]));
        }
    }
    output
}

struct LinkTransport {
    link_type: String,
    path: Option<String>,
    host: Option<String>,
    service_name: Option<String>,
}

fn header_host(headers: &Value) -> Option<&str> {
    headers.as_object().and_then(|object| {
        object.iter().find_map(|(key, value)| {
            if !key.eq_ignore_ascii_case("host") {
                return None;
            }
            value
                .as_str()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .or_else(|| {
                    value
                        .as_array()
                        .and_then(|items| items.iter().find_map(Value::as_str))
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                })
        })
    })
}

fn normalize_link_network(raw: &str) -> Result<Option<String>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" | "none" | "0" => Ok(None),
        "ws" | "websocket" => Ok(Some("ws".to_string())),
        "grpc" | "gun" => Ok(Some("grpc".to_string())),
        "http" | "h2" => Ok(Some("h2".to_string())),
        "httpupgrade" => Ok(Some("httpupgrade".to_string())),
        "quic" => Ok(Some("quic".to_string())),
        "xhttp" | "splithttp" => Ok(Some("xhttp".to_string())),
        other => Err(format!("unsupported transport `{other}`")),
    }
}

fn push_transport_query(transport: Option<&LinkTransport>, params: &mut Vec<(String, String)>) {
    let Some(transport) = transport else {
        return;
    };
    params.push(("type".to_string(), transport.link_type.clone()));
    if transport.link_type == "grpc" {
        if let Some(service) = transport
            .service_name
            .clone()
            .or_else(|| transport.path.clone())
        {
            params.push(("serviceName".to_string(), service));
        }
    } else if let Some(path) = &transport.path {
        params.push(("path".to_string(), path.clone()));
    }
    if let Some(host) = &transport.host {
        params.push(("host".to_string(), host.clone()));
    }
}

fn push_tls_params(tls: &Value, params: &mut Vec<(String, String)>, insecure: bool) -> String {
    let reality = object_field(tls, "reality");
    let reality_enabled = reality.is_some_and(|object| {
        object
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    });
    let security = if reality_enabled { "reality" } else { "tls" };
    if let Some(sni) = field_str(tls, &["server_name", "sni"]) {
        params.push(("sni".to_string(), sni.to_string()));
    }
    let fingerprint = object_field(tls, "utls")
        .and_then(|utls| {
            if utls.get("enabled").and_then(Value::as_bool) == Some(false) {
                None
            } else {
                field_str(utls, &["fingerprint"])
            }
        })
        .or_else(|| field_str(tls, &["fingerprint", "fp"]));
    if let Some(fingerprint) = fingerprint {
        params.push(("fp".to_string(), fingerprint.to_string()));
    }
    if !insecure && field_bool(tls, &["insecure", "allowInsecure"]) {
        params.push(("allowInsecure".to_string(), "1".to_string()));
    }
    if reality_enabled {
        if let Some(reality) = reality {
            if let Some(public_key) = field_str(reality, &["public_key", "password", "pbk"]) {
                params.push(("pbk".to_string(), public_key.to_string()));
            }
            if let Some(short_id) = field_str(reality, &["short_id", "sid"]) {
                params.push(("sid".to_string(), short_id.to_string()));
            }
            if let Some(spider_x) = field_str(reality, &["spider_x", "spx"]) {
                params.push(("spx".to_string(), spider_x.to_string()));
            }
        }
    }
    security.to_string()
}

fn throne_transport(outbound: &Value) -> Result<Option<LinkTransport>, String> {
    let Some(transport) = object_field(outbound, "transport") else {
        return Ok(None);
    };
    let raw_type = field_str(transport, &["type"]).unwrap_or("tcp");
    let Some(link_type) = normalize_link_network(raw_type)? else {
        return Ok(None);
    };
    let path = field_str(transport, &["path"]).map(str::to_string);
    let host = field_str(transport, &["host"])
        .or_else(|| object_field(transport, "headers").and_then(header_host))
        .map(str::to_string);
    let service_name = field_str(transport, &["service_name"]).map(str::to_string);
    Ok(Some(LinkTransport {
        link_type,
        path,
        host,
        service_name,
    }))
}

fn nested_vless_link(outbound: &Value, name: &str) -> Result<String, String> {
    let settings = object_field(outbound, "settings").ok_or("missing outbound settings")?;
    let server = field_str(settings, &["address"]).ok_or("missing server address")?;
    let port = field_u16(settings, &["port"]).ok_or("missing server port")?;
    let id = field_str(settings, &["id"]).ok_or("missing uuid")?;
    let stream = &outbound["streamSettings"];
    let security = field_str(stream, &["security"]).unwrap_or("none");
    let mut params = vec![
        (
            "encryption".into(),
            field_str(settings, &["encryption"])
                .unwrap_or("none")
                .into(),
        ),
        ("security".into(), security.into()),
    ];
    if let Some(flow) = field_str(settings, &["flow"]) {
        params.push(("flow".into(), flow.into()));
    }
    let security_settings = match security {
        "tls" => &stream["tlsSettings"],
        "reality" => &stream["realitySettings"],
        _ => &Value::Null,
    };
    for (param, keys) in [
        ("sni", &["serverName"][..]),
        ("fp", &["fingerprint"]),
        ("pbk", &["password", "publicKey"]),
        ("sid", &["shortId"]),
        ("spx", &["spiderX"]),
        ("pqv", &["mldsa65Verify"]),
    ] {
        if let Some(value) = field_str(security_settings, keys) {
            params.push((param.into(), value.into()));
        }
    }
    if security == "tls" && field_bool(security_settings, &["allowInsecure"]) {
        params.push(("allowInsecure".into(), "1".into()));
    }
    if let Some(network) = normalize_link_network(field_str(stream, &["network"]).unwrap_or("tcp"))?
    {
        let options = match network.as_str() {
            "xhttp" => stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings")),
            "ws" => stream.get("wsSettings"),
            "httpupgrade" => stream.get("httpupgradeSettings"),
            "grpc" => stream.get("grpcSettings"),
            "h2" => stream.get("httpSettings"),
            _ => None,
        }
        .unwrap_or(&Value::Null);
        let host = field_str(options, &["host"])
            .or_else(|| object_field(options, "headers").and_then(header_host));
        if let Some(host) = host {
            params.push(("host".into(), host.into()));
        }
        for (param, key) in [
            ("path", "path"),
            ("mode", "mode"),
            ("serviceName", "serviceName"),
        ] {
            if let Some(value) = field_str(options, &[key]) {
                params.push((param.into(), value.into()));
            }
        }
        if let Some(extra) = object_field(options, "extra") {
            params.push(("extra".into(), extra.to_string()));
        }
        params.push(("type".into(), network));
    }
    Ok(format!(
        "vless://{}@{}:{}?{}#{}",
        encode_component(id),
        link_host(server),
        port,
        query_string(&params),
        encode_component(name)
    ))
}

fn throne_link(kind: &str, name: &str, outbound_json: &str) -> Result<String, String> {
    let outbound: Value = serde_json::from_str(outbound_json)
        .map_err(|_| "stored outbound JSON cannot be parsed".to_string())?;
    if kind == "xrayvless" {
        return nested_vless_link(&outbound, name);
    }
    let server =
        field_str(&outbound, &["server"]).ok_or_else(|| "missing server address".to_string())?;
    let port = field_u16(&outbound, &["server_port", "port"])
        .ok_or_else(|| "missing server port".to_string())?;
    match kind {
        "vless" => {
            let uuid = field_str(&outbound, &["uuid"]).ok_or_else(|| "missing uuid".to_string())?;
            let mut params: Vec<(String, String)> =
                vec![("encryption".to_string(), "none".to_string())];
            let security = match object_field(&outbound, "tls") {
                Some(tls) => push_tls_params(tls, &mut params, false),
                None => "none".to_string(),
            };
            params.push(("security".to_string(), security));
            if let Some(flow) = field_str(&outbound, &["flow"]) {
                params.push(("flow".to_string(), flow.to_string()));
            }
            let packet_encoding = match field_str(&outbound, &["network"]) {
                Some("tcp") => "disabled",
                Some("udp") => return Err("UDP-only VLESS profiles are not supported".into()),
                _ => match outbound.get("packet_encoding") {
                    None | Some(Value::Null) => "xudp",
                    Some(Value::String(value)) => value,
                    Some(_) => return Err("invalid VLESS packet encoding".into()),
                },
            };
            params.push(("packetEncoding".into(), packet_encoding.into()));
            let transport = throne_transport(&outbound)?;
            push_transport_query(transport.as_ref(), &mut params);
            Ok(format!(
                "vless://{}@{}:{}?{}#{}",
                encode_component(uuid),
                link_host(server),
                port,
                query_string(&params),
                encode_component(name)
            ))
        }
        "trojan" => {
            let password = field_str(&outbound, &["password"])
                .ok_or_else(|| "missing password".to_string())?;
            let mut params: Vec<(String, String)> = Vec::new();
            let security = match object_field(&outbound, "tls") {
                Some(tls) => push_tls_params(tls, &mut params, false),
                None => "none".to_string(),
            };
            params.push(("security".to_string(), security));
            let transport = throne_transport(&outbound)?;
            push_transport_query(transport.as_ref(), &mut params);
            Ok(format!(
                "trojan://{}@{}:{}?{}#{}",
                encode_component(password),
                link_host(server),
                port,
                query_string(&params),
                encode_component(name)
            ))
        }
        "shadowsocks" => {
            let method =
                field_str(&outbound, &["method"]).ok_or_else(|| "missing method".to_string())?;
            let password = field_str(&outbound, &["password"])
                .ok_or_else(|| "missing password".to_string())?;
            let mut params: Vec<(String, String)> = Vec::new();
            if let Some(plugin) = field_str(&outbound, &["plugin"]) {
                params.push(("plugin".to_string(), plugin.to_string()));
            }
            let query = query_string(&params);
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            Ok(format!(
                "ss://{}:{}@{}:{}{}#{}",
                encode_component(method),
                encode_component(password),
                link_host(server),
                port,
                suffix,
                encode_component(name)
            ))
        }
        "vmess" => {
            let uuid = field_str(&outbound, &["uuid"]).ok_or_else(|| "missing uuid".to_string())?;
            let transport = throne_transport(&outbound)?;
            let tls = object_field(&outbound, "tls");
            let tls_enabled = tls.is_some_and(|value| {
                field_bool(value, &["enabled"])
                    || value.get("enabled").and_then(Value::as_bool) == Some(true)
            });
            let sni = tls
                .and_then(|value| field_str(value, &["server_name", "sni"]))
                .unwrap_or("");
            let fingerprint = tls
                .and_then(|value| {
                    object_field(value, "utls").and_then(|utls| field_str(utls, &["fingerprint"]))
                })
                .unwrap_or("");
            let net = transport
                .as_ref()
                .map_or_else(|| "tcp".to_string(), |value| value.link_type.clone());
            let path = transport
                .as_ref()
                .and_then(|value| value.service_name.clone().or_else(|| value.path.clone()))
                .unwrap_or_default();
            let host = transport
                .as_ref()
                .and_then(|value| value.host.clone())
                .unwrap_or_default();
            let payload = json!({
                "v": "2",
                "ps": name,
                "add": server,
                "port": port.to_string(),
                "id": uuid,
                "aid": "0",
                "scy": field_str(&outbound, &["security"]).unwrap_or("auto"),
                "net": net,
                "type": "none",
                "host": host,
                "path": path,
                "tls": if tls_enabled { "tls" } else { "" },
                "sni": sni,
                "fp": fingerprint,
            });
            let encoded = serde_json::to_string(&payload)
                .map_err(|_| "cannot encode vmess profile".to_string())?;
            Ok(format!("vmess://{}", base64_encode(encoded.as_bytes())))
        }
        other => Err(format!(
            "profile type `{other}` is not mapped to an importable format"
        )),
    }
}

fn nekoray_link(kind: &str, bean: &Value, name: &str) -> Result<String, String> {
    let server = field_str(bean, &["addr", "serverAddress", "server"])
        .ok_or_else(|| "missing server address".to_string())?;
    let port = field_u16(bean, &["port", "serverPort"])
        .ok_or_else(|| "missing server port".to_string())?;
    let stream = object_field(bean, "stream");
    let network_raw = stream
        .and_then(|value| field_str(value, &["net", "network"]))
        .unwrap_or("tcp");
    let network = normalize_link_network(network_raw)?;
    let stream_security = stream
        .and_then(|value| field_str(value, &["sec", "security"]))
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    let sni = stream.and_then(|value| field_str(value, &["sni", "serverName"]));
    let alpn = stream.and_then(|value| field_str(value, &["alpn"]));
    let insecure = stream.is_some_and(|value| field_bool(value, &["insecure", "allowInsecure"]));
    let fingerprint =
        stream.and_then(|value| field_str(value, &["utls", "fingerprint", "utlsFingerprint"]));
    let public_key = stream.and_then(|value| field_str(value, &["pbk", "publicKey"]));
    let short_id = stream.and_then(|value| field_str(value, &["sid", "shortId"]));
    let spider_x = stream.and_then(|value| field_str(value, &["spx", "spiderX"]));
    let path = stream.and_then(|value| field_str(value, &["path"]));
    let host = stream.and_then(|value| field_str(value, &["host"]));

    match kind {
        "vless" => {
            let uuid = field_str(bean, &["pass", "uuid", "id"])
                .ok_or_else(|| "missing uuid".to_string())?;
            let security = if stream_security == "reality"
                || (stream_security == "tls"
                    && public_key.is_some_and(|value| !value.trim().is_empty()))
            {
                "reality"
            } else if stream_security == "tls" {
                "tls"
            } else if matches!(stream_security.as_str(), "" | "none" | "0" | "false") {
                "none"
            } else {
                return Err(format!("unsupported security `{stream_security}`"));
            };
            let mut params: Vec<(String, String)> =
                vec![("encryption".to_string(), "none".to_string())];
            params.push(("security".to_string(), security.to_string()));
            if let Some(flow) = field_str(bean, &["flow"]) {
                params.push(("flow".to_string(), flow.to_string()));
            }
            if let Some(network) = network {
                params.push(("type".to_string(), network.clone()));
                if network == "grpc" {
                    if let Some(path) = path {
                        params.push(("serviceName".to_string(), path.to_string()));
                    }
                } else if let Some(path) = path {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = host {
                    params.push(("host".to_string(), host.to_string()));
                }
            }
            if let Some(sni) = sni {
                params.push(("sni".to_string(), sni.to_string()));
            }
            if let Some(alpn) = alpn {
                params.push(("alpn".to_string(), alpn.to_string()));
            }
            if insecure {
                params.push(("allowInsecure".to_string(), "1".to_string()));
            }
            if let Some(fingerprint) = fingerprint {
                params.push(("fp".to_string(), fingerprint.to_string()));
            }
            if security == "reality" {
                if let Some(public_key) = public_key {
                    params.push(("pbk".to_string(), public_key.to_string()));
                }
                if let Some(short_id) = short_id {
                    params.push(("sid".to_string(), short_id.to_string()));
                }
                if let Some(spider_x) = spider_x {
                    params.push(("spx".to_string(), spider_x.to_string()));
                }
            }
            Ok(format!(
                "vless://{}@{}:{}?{}#{}",
                encode_component(uuid),
                link_host(server),
                port,
                query_string(&params),
                encode_component(name)
            ))
        }
        "trojan" => {
            let password = field_str(bean, &["pass", "password"])
                .ok_or_else(|| "missing password".to_string())?;
            let security = if stream_security == "reality"
                || (stream_security == "tls"
                    && public_key.is_some_and(|value| !value.trim().is_empty()))
            {
                "reality"
            } else if stream_security == "tls" || stream_security.is_empty() {
                "tls"
            } else if matches!(stream_security.as_str(), "none" | "0" | "false") {
                "none"
            } else {
                return Err(format!("unsupported security `{stream_security}`"));
            };
            let mut params: Vec<(String, String)> =
                vec![("security".to_string(), security.to_string())];
            if let Some(network) = network {
                params.push(("type".to_string(), network.clone()));
                if network == "grpc" {
                    if let Some(path) = path {
                        params.push(("serviceName".to_string(), path.to_string()));
                    }
                } else if let Some(path) = path {
                    params.push(("path".to_string(), path.to_string()));
                }
                if let Some(host) = host {
                    params.push(("host".to_string(), host.to_string()));
                }
            }
            if let Some(sni) = sni {
                params.push(("sni".to_string(), sni.to_string()));
            }
            if let Some(alpn) = alpn {
                params.push(("alpn".to_string(), alpn.to_string()));
            }
            if insecure {
                params.push(("allowInsecure".to_string(), "1".to_string()));
            }
            if let Some(fingerprint) = fingerprint {
                params.push(("fp".to_string(), fingerprint.to_string()));
            }
            if security == "reality" {
                if let Some(public_key) = public_key {
                    params.push(("pbk".to_string(), public_key.to_string()));
                }
                if let Some(short_id) = short_id {
                    params.push(("sid".to_string(), short_id.to_string()));
                }
                if let Some(spider_x) = spider_x {
                    params.push(("spx".to_string(), spider_x.to_string()));
                }
            }
            Ok(format!(
                "trojan://{}@{}:{}?{}#{}",
                encode_component(password),
                link_host(server),
                port,
                query_string(&params),
                encode_component(name)
            ))
        }
        "shadowsocks" => {
            let method =
                field_str(bean, &["method"]).ok_or_else(|| "missing method".to_string())?;
            let password = field_str(bean, &["pass", "password"])
                .ok_or_else(|| "missing password".to_string())?;
            let mut params: Vec<(String, String)> = Vec::new();
            if let Some(plugin) = field_str(bean, &["plugin"]) {
                params.push(("plugin".to_string(), plugin.to_string()));
            }
            let query = query_string(&params);
            let suffix = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            Ok(format!(
                "ss://{}:{}@{}:{}{}#{}",
                encode_component(method),
                encode_component(password),
                link_host(server),
                port,
                suffix,
                encode_component(name)
            ))
        }
        "vmess" => {
            let uuid =
                field_str(bean, &["id", "uuid"]).ok_or_else(|| "missing uuid".to_string())?;
            let tls_enabled = stream_security == "tls" || stream_security == "reality";
            let net = network.clone().unwrap_or_else(|| "tcp".to_string());
            let mut payload = json!({
                "v": "2",
                "ps": name,
                "add": server,
                "port": port.to_string(),
                "id": uuid,
                "aid": bean.get("aid").map_or_else(|| "0".to_string(), Value::to_string),
                "scy": field_str(bean, &["sec", "security"]).unwrap_or("auto"),
                "net": net,
                "type": "none",
                "host": host.unwrap_or_default(),
                "path": path.unwrap_or_default(),
                "tls": if tls_enabled { "tls" } else { "" },
                "sni": sni.unwrap_or_default(),
                "fp": fingerprint.unwrap_or_default(),
            });
            if insecure {
                payload["insecure"] = json!("1");
            }
            let encoded = serde_json::to_string(&payload)
                .map_err(|_| "cannot encode vmess profile".to_string())?;
            Ok(format!("vmess://{}", base64_encode(encoded.as_bytes())))
        }
        other => Err(format!(
            "NekoRay profile type `{other}` is not mapped to an importable format"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "ordonnanz-client-import-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).expect("temp dir");
        base
    }

    fn write_throne_db(path: &Path, rows: &[(i64, &str, &str, &str)]) {
        let connection = rusqlite::Connection::open(path).expect("open db");
        connection
            .execute_batch(
                "CREATE TABLE profiles (id INTEGER PRIMARY KEY, type TEXT NOT NULL, name TEXT, outbound_json TEXT NOT NULL);",
            )
            .expect("schema");
        for (id, kind, name, outbound) in rows {
            connection
                .execute(
                    "INSERT INTO profiles (id, type, name, outbound_json) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![id, kind, name, outbound],
                )
                .expect("insert");
        }
    }

    #[test]
    fn converts_throne_singbox_shaped_outbounds_into_importable_links() {
        let vless = r#"{"type":"vless","server":"example.com","server_port":443,"uuid":"b7c5eccb-9239-4b03-b0e0-9a2026087ab6","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"example.com","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"public-key-value","short_id":"0123"}},"transport":{"type":"tcp"}}"#;
        let link = throne_link("vless", "My VLESS", vless).expect("vless link");
        assert!(link.starts_with("vless://b7c5eccb-9239-4b03-b0e0-9a2026087ab6@example.com:443?"));
        assert!(link.contains("security=reality"));
        assert!(link.contains("pbk=public-key-value"));
        assert!(link.contains("sid=0123"));
        assert!(link.contains("fp=chrome"));
        assert_eq!(
            import_share_link(&link)
                .expect("import VLESS")
                .config
                .outbounds[0]
                .packet_encoding,
            Some(ordonnanz_config::VlessPacketEncoding::Xudp)
        );
        let tcp_only = vless.replace(r#""flow":"xtls-rprx-vision""#, r#""network":"tcp""#);
        let link = throne_link("vless", "TCP only", &tcp_only).expect("make TCP-only link");
        assert_eq!(
            import_share_link(&link)
                .expect("import VLESS")
                .config
                .outbounds[0]
                .packet_encoding,
            Some(ordonnanz_config::VlessPacketEncoding::Disabled)
        );

        let trojan = r#"{"type":"trojan","server":"example.com","server_port":443,"password":"secret","tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com"}}}"#;
        let link = throne_link("trojan", "My Trojan", trojan).expect("trojan link");
        assert!(link.starts_with("trojan://secret@example.com:443?"));
        assert!(link.contains("type=ws"));
        assert!(link.contains("path=%2Fws"));
        assert!(link.contains("host=cdn.example.com"));
        assert!(import_share_link(&link).is_ok());

        let ss = r#"{"type":"shadowsocks","server":"example.com","server_port":8388,"method":"aes-128-gcm","password":"pass","plugin":"obfs-local"}"#;
        let link = throne_link("shadowsocks", "My SS", ss).expect("ss link");
        assert!(link.starts_with("ss://aes-128-gcm:pass@example.com:8388?plugin=obfs-local#"));
        assert!(import_share_link(&link).is_ok());

        let vmess = r#"{"type":"vmess","server":"example.com","server_port":443,"uuid":"b7c5eccb-9239-4b03-b0e0-9a2026087ab6","security":"auto","tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"ws","path":"/vm"}}"#;
        let link = throne_link("vmess", "My VMess", vmess).expect("vmess link");
        assert!(link.starts_with("vmess://"));
        assert!(import_share_link(&link).is_ok());

        let unsupported = r#"{"type":"xrayVless","server":"example.com","server_port":443}"#;
        assert!(throne_link("xrayvless", "X", unsupported).is_err());
    }

    #[test]
    fn lists_and_imports_throne_rows_from_sqlite_fixture() {
        let dir = temp_dir("throne");
        let database = dir.join("throne.db");
        write_throne_db(
            &database,
            &[
                (
                    1,
                    "xrayvless",
                    "Work",
                    r#"{"protocol":"vless","settings":{"address":"example.invalid","port":443,"id":"00112233-4455-6677-8899-aabbccddeeff","encryption":"none"},"streamSettings":{"network":"xhttp","security":"tls","tlsSettings":{"serverName":"example.invalid"},"xhttpSettings":{"path":"/example","mode":"auto"}}}"#,
                ),
                (
                    2,
                    "wireguard",
                    "WG",
                    r#"{"type":"wireguard","server":"example.com","server_port":51820}"#,
                ),
            ],
        );
        let roots = ImportRoots {
            throne_databases: vec![database.clone()],
            nekoray_profile_dirs: Vec::new(),
        };
        let sources = list_sources_in(&roots);
        assert_eq!(sources.sources.len(), 1);
        let source = &sources.sources[0];
        assert_eq!(source.id, "throne");
        assert!(!source.delete_source_supported);
        assert_eq!(source.profiles.len(), 2);
        assert!(source.profiles[0].importable, "{:?}", source.profiles[0]);
        assert!(!source.profiles[1].importable, "{:?}", source.profiles[1]);

        let profiles_dir = dir.join("ordn");
        let request = ImportFromClientRequest {
            source_id: "throne".to_string(),
            profile_ids: Vec::new(),
            delete_source: true,
        };
        let imported =
            import_from_source_in(&roots, &request, &profiles_dir).expect("import throne");
        assert_eq!(imported.profiles.len(), 2);
        assert_eq!(imported.profiles[0].status, "imported");
        assert_eq!(imported.profiles[1].status, "skipped");
        assert!(database.is_file(), "Throne database must never be deleted");
        assert!(
            imported
                .notes
                .iter()
                .any(|note| note.contains("no source file was deleted"))
        );
        let created = profiles_dir.join(format!(
            "{}.ordn",
            imported.profiles[0]
                .profile_name
                .as_deref()
                .unwrap_or("missing")
        ));
        let content = fs::read_to_string(&created).expect("imported profile readable");
        let checked = ordonnanz_config::check_str(&content);
        assert!(!checked.has_errors(), "{:?}", checked.diagnostics);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn converts_nekoray_entity_json_and_honours_delete_source() {
        let dir = temp_dir("nekoray");
        let profiles = dir.join("profiles");
        fs::create_dir_all(&profiles).expect("profiles dir");
        let vless = r#"{"id":1,"type":"vless","bean":{"_v":2,"name":"Persian Node","addr":"example.com","port":443,"pass":"b7c5eccb-9239-4b03-b0e0-9a2026087ab6","flow":"xtls-rprx-vision","stream":{"net":"tcp","sec":"reality","sni":"example.com","utls":"chrome","pbk":"public-key-value","sid":"0123","spx":"/","insecure":false}}}"#;
        let chain = r#"{"id":2,"type":"chain","bean":{"name":"Chain"}}"#;
        fs::write(profiles.join("1.json"), vless).expect("write vless");
        fs::write(profiles.join("2.json"), chain).expect("write chain");

        let roots = ImportRoots {
            throne_databases: Vec::new(),
            nekoray_profile_dirs: vec![profiles.clone()],
        };
        let listed = list_sources_in(&roots);
        let source = &listed.sources[0];
        assert_eq!(source.id, "nekoray");
        assert!(source.delete_source_supported);
        assert_eq!(source.profiles.len(), 2);
        assert!(source.profiles[0].importable);
        assert_eq!(source.profiles[0].name, "Persian Node");
        assert!(!source.profiles[1].importable);

        let out_dir = dir.join("ordn");
        let request = ImportFromClientRequest {
            source_id: "nekoray".to_string(),
            profile_ids: vec!["1".to_string()],
            delete_source: false,
        };
        let imported = import_from_source_in(&roots, &request, &out_dir).expect("import nekoray");
        assert_eq!(imported.profiles.len(), 1);
        assert_eq!(imported.profiles[0].status, "imported");
        assert!(profiles.join("1.json").is_file());
        assert!(imported.deleted_files.is_empty());

        let request = ImportFromClientRequest {
            source_id: "nekoray".to_string(),
            profile_ids: vec!["1".to_string()],
            delete_source: true,
        };
        let imported =
            import_from_source_in(&roots, &request, &out_dir).expect("import nekoray delete");
        assert_eq!(imported.profiles[0].status, "imported");
        assert_eq!(
            imported.profiles[0].profile_name.as_deref(),
            Some("Persian_Node-2")
        );
        assert!(!profiles.join("1.json").exists());
        assert_eq!(imported.deleted_files.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_descriptions_do_not_echo_credentials() {
        let error = ImportError::InvalidUuid("super-secret-uuid-value".to_string());
        let described = describe_import_error(&error);
        assert!(!described.contains("super-secret"));
    }
}
