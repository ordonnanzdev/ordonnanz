//! Bypass profile download, rule-set expansion and conversion.
//!
//! Accepts encoded route links, remote-route links, raw rule arrays, profile JSON objects
//! and HTTP(S) URLs. Rule-set names (`geosite-*`, `geoip-*`) are resolved through a remote
//! `srslist.h` mirror map with built-in fallbacks, downloaded as `.srs` (or source JSON),
//! and flattened into native route rules that the daemon router can compile without a
//! runtime catalog.

use crate::http_security::FetchPolicy;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Duration, Instant};

use ordonnanz_config::{DIRECT_OUTBOUND, Network, REJECT_OUTBOUND, RouteRule};
use ordonnanz_route::RuleSetCatalog;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use ordonnanz_control::daemon::{BypassCatalogResponse, BypassPresetView, BypassRuleSetView};

use crate::subscription_feed::decode_base64;

const SRSLIST_URL: &str =
    "https://raw.githubusercontent.com/throneproj/routeprofiles/rule-set/srslist.h";
const MAX_FETCH_BYTES: usize = 16 * 1024 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(20);

const PRESETS: &[(&str, &str, &str, &str)] = &[
    (
        "bypass-iran",
        "Bypass Iran",
        "Proxy all traffic except local networks and Iranian domains/IPs.",
        "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Bypass_Iran",
    ),
    (
        "bypass-china",
        "Bypass China",
        "Proxy all traffic except local networks and Chinese domains/IPs.",
        "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Bypass_China",
    ),
    (
        "bypass-russia",
        "Bypass Russia",
        "Proxy all traffic except local networks and Russian domains/IPs.",
        "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Bypass_Russia",
    ),
];

const BUILTIN_RULE_SETS: &[(&str, &str)] = &[
    (
        "geosite-ir",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
    ),
    (
        "geoip-ir",
        "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
    ),
    (
        "geosite-category-ads-all",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/category-ads-all.srs",
    ),
    (
        "geosite-cn",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.srs",
    ),
    (
        "geoip-cn",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs",
    ),
    (
        "geosite-ru",
        "https://raw.githubusercontent.com/hiddify/hiddify-geo/rule-set/country/geosite-ru.srs",
    ),
    (
        "geoip-ru",
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/ru.srs",
    ),
];

/// Built-in bypass preset catalog shown in Routing Core.
pub(crate) fn preset_catalog() -> BypassCatalogResponse {
    BypassCatalogResponse {
        presets: PRESETS
            .iter()
            .map(|(id, name, description, source_url)| BypassPresetView {
                id: (*id).to_string(),
                name: (*name).to_string(),
                description: (*description).to_string(),
                source_url: (*source_url).to_string(),
            })
            .collect(),
        formats: vec![
            "Encoded route link".to_string(),
            "Encoded remote-route link".to_string(),
            "Profile JSON object or rule array".to_string(),
            "HTTP(S) URL to a profile or rule array".to_string(),
        ],
    }
}

/// Progress event emitted while downloading and expanding a bypass profile.
pub(crate) struct BypassProgress {
    /// Machine-readable stage.
    pub stage: &'static str,
    /// Human-readable status message.
    pub message: String,
    /// Overall completion percentage (0..=100).
    pub progress: u8,
    /// Completed rule-set file downloads.
    pub downloaded_files: usize,
    /// Total bytes received from remote sources.
    pub downloaded_bytes: u64,
}

/// Raw downloaded rule-set file kept for the daemon's rule-set cache.
pub(crate) struct RuleSetPayload {
    /// Tag referenced by converted route rules.
    pub tag: String,
    /// Original downloaded bytes (.srs or source JSON).
    pub bytes: Vec<u8>,
}

/// Converted bypass profile ready to merge into a route configuration.
pub(crate) struct ResolvedBypass {
    /// Display name.
    pub name: String,
    /// Redacted source label.
    pub source_label: String,
    /// Converted native route rules.
    pub rules: Vec<RouteRule>,
    /// Final outbound (`proxy`, `direct` or `reject`).
    pub final_outbound: String,
    /// Expanded rule-set summaries.
    pub rule_sets: Vec<BypassRuleSetView>,
    /// Downloaded rule-set payloads to cache for runtime compilation.
    pub rule_set_payloads: Vec<RuleSetPayload>,
    /// Rules skipped because they only hijack or sniff DNS.
    pub skipped_rules: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct RuleSetIndex {
    entries: Vec<RuleSetIndexEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RuleSetIndexEntry {
    tag: String,
    binary: bool,
}

/// Read only selected service entries. Broken optional hints must not disable unrelated services.
pub(crate) fn optimizer_sets(directory: &Path, include: impl Fn(&str) -> bool) -> RuleSetCatalog {
    let mut catalog = RuleSetCatalog::new();
    let Ok(bytes) = std::fs::read(directory.join("index.json")) else {
        return catalog;
    };
    let Ok(index) = serde_json::from_slice::<RuleSetIndex>(&bytes) else {
        return catalog;
    };
    for entry in index.entries {
        if !include(&entry.tag) {
            continue;
        }
        let path = directory.join(cache_file_name(&entry.tag, entry.binary));
        if !path.metadata().is_ok_and(|m| m.len() <= 2 * 1024 * 1024) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(path) {
            let _ = parse_rule_set(&mut catalog, &entry.tag, &bytes, "service cache");
        }
    }
    catalog
}

fn cache_file_name(tag: &str, binary: bool) -> String {
    let mut name = String::with_capacity(tag.len() * 2 + 4);
    for byte in tag.as_bytes() {
        name.push_str(&format!("{byte:02x}"));
    }
    name.push_str(if binary { ".srs" } else { ".json" });
    name
}

/// Persist downloaded rule-set files and an index so profiles can resolve
/// `geosite`/`geoip` tags after daemon restarts.
///
/// # Errors
///
/// Returns a redacted message when the cache directory or files cannot be written.
pub(crate) fn store_rule_sets(directory: &Path, payloads: &[RuleSetPayload]) -> Result<(), String> {
    std::fs::create_dir_all(directory).map_err(|error| {
        format!(
            "cannot create rule-set cache {}: {error}",
            directory.display()
        )
    })?;
    let index_path = directory.join("index.json");
    let mut entries = if index_path.exists() {
        let existing = std::fs::read_to_string(&index_path)
            .map_err(|error| format!("cannot read rule-set cache index: {error}"))?;
        serde_json::from_str::<RuleSetIndex>(&existing)
            .map_err(|error| format!("rule-set cache index is invalid: {error}"))?
            .entries
    } else {
        Vec::new()
    };
    for payload in payloads {
        let binary = payload.bytes.starts_with(b"SRS");
        let file = directory.join(cache_file_name(&payload.tag, binary));
        let temporary = file.with_extension("tmp");
        std::fs::write(&temporary, &payload.bytes).map_err(|error| {
            format!(
                "cannot write rule-set cache {}: {error}",
                temporary.display()
            )
        })?;
        std::fs::rename(&temporary, &file).map_err(|error| {
            format!("cannot replace rule-set cache {}: {error}", file.display())
        })?;
        if let Some(entry) = entries
            .iter_mut()
            .find(|entry| entry.tag.eq_ignore_ascii_case(&payload.tag))
        {
            entry.tag = payload.tag.clone();
            entry.binary = binary;
        } else {
            entries.push(RuleSetIndexEntry {
                tag: payload.tag.clone(),
                binary,
            });
        }
    }
    let index = serde_json::to_string_pretty(&RuleSetIndex { entries })
        .map_err(|error| format!("cannot encode rule-set cache index: {error}"))?;
    let temporary = directory.join("index.json.tmp");
    std::fs::write(&temporary, index)
        .map_err(|error| format!("cannot write rule-set cache index: {error}"))?;
    std::fs::rename(&temporary, &index_path)
        .map_err(|error| format!("cannot replace rule-set cache index: {error}"))?;
    Ok(())
}

/// Load the cached rule-sets, returning an empty catalog when no cache exists yet.
///
/// # Errors
///
/// Returns a redacted message when the cache index or a cached file is unreadable or malformed.
pub(crate) fn load_rule_sets(directory: &Path) -> Result<RuleSetCatalog, String> {
    let index_path = directory.join("index.json");
    if !index_path.exists() {
        return Ok(RuleSetCatalog::new());
    }
    let index_text = std::fs::read_to_string(&index_path)
        .map_err(|error| format!("cannot read rule-set cache index: {error}"))?;
    let index: RuleSetIndex = serde_json::from_str(&index_text)
        .map_err(|error| format!("rule-set cache index is invalid: {error}"))?;
    let mut catalog = RuleSetCatalog::new();
    for entry in index.entries {
        let path = directory.join(cache_file_name(&entry.tag, entry.binary));
        let bytes = std::fs::read(&path)
            .map_err(|error| format!("cannot read rule-set cache {}: {error}", path.display()))?;
        if entry.binary || bytes.starts_with(b"SRS") {
            catalog
                .insert_srs(&entry.tag, &bytes)
                .map_err(|error| error.to_string())?;
        } else {
            parse_rule_set(
                &mut catalog,
                &entry.tag,
                &bytes,
                &path.display().to_string(),
            )?;
        }
    }
    Ok(catalog)
}

/// Download and cache any referenced standard `geosite-*` or `geoip-*` rule-sets that
/// are missing from the daemon's rule-set catalog.
///
/// # Errors
///
/// Returns a redacted message when a standard name has no mirror URL, a download fails,
/// or the fetched rule-set cannot be parsed or written to the cache.
pub(crate) fn ensure_standard_rule_sets(
    directory: &Path,
    tags: &[String],
    require_hybrid: bool,
) -> Result<Vec<String>, String> {
    let policy = FetchPolicy {
        allow_private: false,
        require_hybrid,
    };
    let wanted: BTreeSet<String> = tags
        .iter()
        .map(|tag| tag.trim().to_ascii_lowercase())
        .filter(|tag| tag.starts_with("geosite-") || tag.starts_with("geoip-"))
        .collect();
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let mut catalog = load_rule_sets(directory)?;
    let missing: Vec<String> = wanted
        .into_iter()
        .filter(|tag| {
            catalog.get(tag).is_none()
                && !is_private_set(tag)
                && !tag.starts_with(IRAN_HOSTED_PREFIX)
        })
        .collect();
    if missing.is_empty() {
        return Ok(Vec::new());
    }
    let mut srslist = None;
    let mut payloads = Vec::with_capacity(missing.len());
    for tag in &missing {
        let url = rule_set_url(tag, policy, &mut srslist)
            .map_err(|error| format!("cannot load rule-set `{tag}`: {error}"))?;
        let bytes = fetch_bytes(&url, policy)
            .map_err(|error| format!("cannot load rule-set `{tag}`: {error}"))?;
        parse_rule_set(&mut catalog, tag, &bytes, &url)
            .map_err(|error| format!("cannot load rule-set `{tag}`: {error}"))?;
        payloads.push(RuleSetPayload {
            tag: tag.clone(),
            bytes,
        });
    }
    store_rule_sets(directory, &payloads)?;
    Ok(payloads.into_iter().map(|payload| payload.tag).collect())
}

struct BypassProfile {
    name: Option<String>,
    default_outbound: Option<String>,
    rules: Vec<Value>,
}

/// Resolve one preset or custom source while reporting download and expansion progress.
///
/// # Errors
///
/// Returns a redacted message for unreachable sources, malformed links/JSON, unsupported
/// rule conditions or malformed rule-set data.
pub(crate) fn resolve_source_with_progress(
    preset: Option<&str>,
    source: Option<&str>,
    policy: FetchPolicy,
    progress: &mut dyn FnMut(BypassProgress),
) -> Result<ResolvedBypass, String> {
    progress(BypassProgress {
        stage: "fetching-profile",
        message: "Downloading bypass profile…".to_string(),
        progress: 4,
        downloaded_files: 0,
        downloaded_bytes: 0,
    });
    let (profile, preset_name, source_label) = load_profile_source(preset, source, policy)?;
    let mut tokens: Vec<String> = Vec::new();
    for rule in &profile.rules {
        let Some(object) = rule.as_object() else {
            continue;
        };
        for token in string_list(object.get("rule_set"), "rule_set")? {
            if !tokens.contains(&token) {
                tokens.push(token);
            }
        }
    }
    let total_files = tokens.len();
    progress(BypassProgress {
        stage: "resolving-rule-sets",
        message: if total_files == 0 {
            "Profile downloaded; no rule-sets to fetch.".to_string()
        } else {
            format!("Profile downloaded; downloading {total_files} rule-set file(s)…")
        },
        progress: 18,
        downloaded_files: 0,
        downloaded_bytes: 0,
    });
    let mut catalog = RuleSetCatalog::new();
    let mut token_to_tag = BTreeMap::new();
    let mut rule_sets = Vec::new();
    let mut used_tags = BTreeSet::new();
    let mut srslist: Option<BTreeMap<String, String>> = None;
    let mut dynamic_index = 0_usize;
    let mut downloaded_bytes = 0_u64;
    let mut downloaded_files = 0_usize;
    let mut rule_set_payloads = Vec::new();

    for token in tokens {
        if token_to_tag.contains_key(&token) {
            continue;
        }
        let slot_start = 20.0_f64;
        let slot_span = 55.0_f64 / total_files.max(1) as f64;
        let file_index = downloaded_files;
        let base_bytes = downloaded_bytes;
        progress(BypassProgress {
            stage: "resolving-rule-sets",
            message: format!(
                "Downloading rule-set {token} ({}/{total_files})…",
                file_index + 1
            ),
            progress: (slot_start + slot_span * file_index as f64).round() as u8,
            downloaded_files,
            downloaded_bytes,
        });
        let mut on_chunk = |loaded: u64, total: Option<u64>| {
            let fraction = total
                .filter(|total| *total > 0)
                .map(|total| (loaded as f64 / total as f64).clamp(0.0, 1.0))
                .unwrap_or(0.5);
            let overall = slot_start + slot_span * (file_index as f64 + fraction);
            let size_hint = match total {
                Some(total) => format!("{} / {}", human_bytes(loaded), human_bytes(total)),
                None => human_bytes(loaded),
            };
            progress(BypassProgress {
                stage: "resolving-rule-sets",
                message: format!(
                    "Downloading rule-set {token} ({}/{total_files}) — {size_hint}",
                    file_index + 1
                ),
                progress: overall.clamp(0.0, 75.0).round() as u8,
                downloaded_files: file_index,
                downloaded_bytes: base_bytes + loaded,
            });
        };
        let (tag, source_url, bytes) = load_rule_set(
            &token,
            policy,
            &mut srslist,
            &mut dynamic_index,
            &mut on_chunk,
        )?;
        downloaded_bytes = base_bytes + bytes.len() as u64;
        downloaded_files += 1;
        let tag = unique_tag(&tag, &mut used_tags);
        parse_rule_set(&mut catalog, &tag, &bytes, &source_url)?;
        rule_set_payloads.push(RuleSetPayload {
            tag: tag.clone(),
            bytes,
        });
        let counts = catalog.get(&tag).map_or((0, 0, 0, 0), |set| {
            (
                set.domains.len(),
                set.suffixes.len(),
                set.keywords.len(),
                set.cidrs.len(),
            )
        });
        progress(BypassProgress {
            stage: "resolving-rule-sets",
            message: format!(
                "Downloaded rule-set {token} ({downloaded_files}/{total_files}): {} domains, {} CIDRs",
                counts.0 + counts.1 + counts.2,
                counts.3
            ),
            progress: (slot_start + slot_span * downloaded_files as f64)
                .clamp(0.0, 75.0)
                .round() as u8,
            downloaded_files,
            downloaded_bytes,
        });
        rule_sets.push(BypassRuleSetView {
            tag: tag.clone(),
            source: display_url(&source_url),
            domains: counts.0,
            suffixes: counts.1,
            keywords: counts.2,
            cidrs: counts.3,
        });
        token_to_tag.insert(token, tag);
    }

    let default_outbound = profile.default_outbound.as_deref().unwrap_or("proxy");
    let (rules, skipped_rules) =
        convert_rules(&profile.rules, &catalog, &token_to_tag, default_outbound)?;
    let final_outbound = map_outbound(profile.default_outbound.as_deref().unwrap_or("proxy"))?;
    let name = profile
        .name
        .filter(|name| !name.trim().is_empty())
        .or(preset_name)
        .unwrap_or_else(|| "Custom bypass profile".to_string());
    Ok(ResolvedBypass {
        name,
        source_label,
        rules,
        final_outbound,
        rule_sets,
        rule_set_payloads,
        skipped_rules,
    })
}

fn unique_tag(candidate: &str, used: &mut BTreeSet<String>) -> String {
    let mut tag = candidate.to_ascii_lowercase();
    if tag.is_empty() {
        tag = "rule-set".to_string();
    }
    if !used.contains(&tag) {
        used.insert(tag.clone());
        return tag;
    }
    let mut suffix = 2_usize;
    loop {
        let candidate = format!("{tag}-{suffix}");
        if !used.contains(&candidate) {
            used.insert(candidate.clone());
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

fn load_profile_source(
    preset: Option<&str>,
    source: Option<&str>,
    policy: FetchPolicy,
) -> Result<(BypassProfile, Option<String>, String), String> {
    if let Some(id) = preset {
        let (preset_id, name, _description, url) = PRESETS
            .iter()
            .find(|(preset_id, ..)| *preset_id == id)
            .ok_or_else(|| format!("unknown bypass preset `{id}`"))?;
        let text = fetch_text(url, policy)?;
        let profile = parse_source_text(&text, policy, 0)?;
        return Ok((
            profile,
            Some((*name).to_string()),
            format!("preset {preset_id}"),
        ));
    }
    let Some(raw) = source.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return Err("provide exactly one of preset or source".to_string());
    };
    let label = source_label_for(raw);
    let profile = parse_source_text(raw, policy, 0)?;
    Ok((profile, None, label))
}

fn source_label_for(raw: &str) -> String {
    if raw.starts_with("throne://route/") {
        "route link".to_string()
    } else if raw.starts_with("throne://remoteroute/") {
        "remote route link".to_string()
    } else if raw.starts_with("http://") || raw.starts_with("https://") {
        display_url(raw)
    } else if raw.starts_with('{') || raw.starts_with('[') {
        "inline profile JSON".to_string()
    } else {
        "encoded profile source".to_string()
    }
}

fn display_url(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|mut parsed| {
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        })
        .unwrap_or_else(|_| "custom source".to_string())
}

fn parse_source_text(
    text: &str,
    policy: FetchPolicy,
    depth: usize,
) -> Result<BypassProfile, String> {
    if depth > 3 {
        return Err("route link redirects are nested too deeply".to_string());
    }
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if let Some(payload) = trimmed.strip_prefix("throne://route/") {
        let decoded = decode_base64(payload.trim())
            .ok_or_else(|| "route link has invalid base64".to_string())?;
        let decoded =
            String::from_utf8(decoded).map_err(|_| "route link is not UTF-8 JSON".to_string())?;
        return parse_profile_json(&decoded);
    }
    if let Some(payload) = trimmed.strip_prefix("throne://remoteroute/") {
        let decoded = decode_base64(payload.trim())
            .ok_or_else(|| "remote route link has invalid base64".to_string())?;
        let url =
            String::from_utf8(decoded).map_err(|_| "remote route URL is not UTF-8".to_string())?;
        let body = fetch_text(url.trim(), policy)?;
        return parse_source_text(&body, policy, depth + 1);
    }
    if trimmed.starts_with("throne://") {
        return Err(
            "unsupported route link scheme; expected an encoded route or remote-route link"
                .to_string(),
        );
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_profile_json(trimmed);
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let body = fetch_text(trimmed, policy)?;
        return parse_source_text(&body, policy, depth + 1);
    }
    if let Some(bytes) = decode_base64(trimmed) {
        if let Ok(decoded) = String::from_utf8(bytes) {
            let candidate = decoded.trim();
            if candidate.starts_with("throne://")
                || candidate.starts_with("http://")
                || candidate.starts_with("https://")
                || candidate.starts_with('{')
                || candidate.starts_with('[')
            {
                return parse_source_text(candidate, policy, depth + 1);
            }
        }
    }
    Err("bypass source is not an encoded route link, profile JSON or HTTP(S) URL".to_string())
}

fn parse_profile_json(text: &str) -> Result<BypassProfile, String> {
    let value: Value = serde_json::from_str(text)
        .map_err(|error| format!("bypass profile JSON is invalid: {error}"))?;
    match value {
        Value::Array(rules) => Ok(BypassProfile {
            name: None,
            default_outbound: None,
            rules,
        }),
        Value::Object(object) => {
            let rules = object
                .get("rules")
                .and_then(Value::as_array)
                .or_else(|| {
                    object
                        .get("route")
                        .and_then(Value::as_object)
                        .and_then(|route| route.get("rules"))
                        .and_then(Value::as_array)
                })
                .ok_or_else(|| "bypass profile JSON needs a rules array".to_string())?
                .clone();
            Ok(BypassProfile {
                name: object
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                default_outbound: object
                    .get("default_outbound")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                rules,
            })
        }
        _ => Err("bypass profile JSON must be an object or rule array".to_string()),
    }
}

fn human_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn load_rule_set(
    token: &str,
    policy: FetchPolicy,
    srslist: &mut Option<BTreeMap<String, String>>,
    dynamic_index: &mut usize,
    on_chunk: &mut dyn FnMut(u64, Option<u64>),
) -> Result<(String, String, Vec<u8>), String> {
    let (tag, url) = if token.starts_with("http://") || token.starts_with("https://") {
        let parsed =
            reqwest::Url::parse(token).map_err(|_| "rule-set URL is invalid".to_string())?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("rule-set URL must not embed credentials".to_string());
        }
        let file_stem = parsed
            .path_segments()
            .and_then(|mut segments| segments.next_back())
            .unwrap_or_default()
            .rsplit_once('.')
            .map_or_else(
                || {
                    parsed
                        .path_segments()
                        .and_then(|mut segments| segments.next_back())
                        .unwrap_or_default()
                },
                |(stem, _)| stem,
            );
        *dynamic_index += 1;
        let tag = if file_stem.is_empty() {
            format!("custom-rule-set-{dynamic_index}")
        } else {
            file_stem.to_string()
        };
        (tag, token.to_string())
    } else {
        let url = rule_set_url(token, policy, srslist)?;
        (token.to_ascii_lowercase(), url)
    };
    let bytes = fetch_bytes_with_progress(&url, policy, on_chunk)?;
    Ok((tag, url, bytes))
}

fn rule_set_url(
    tag: &str,
    policy: FetchPolicy,
    srslist: &mut Option<BTreeMap<String, String>>,
) -> Result<String, String> {
    let key = tag.trim().to_ascii_lowercase();
    if srslist.is_none() {
        let mut map = BTreeMap::new();
        if let Ok(text) = fetch_text(SRSLIST_URL, policy) {
            map = parse_srslist(&text);
        }
        for (builtin_tag, builtin_url) in BUILTIN_RULE_SETS {
            map.entry((*builtin_tag).to_string())
                .or_insert_with(|| (*builtin_url).to_string());
        }
        *srslist = Some(map);
    }
    srslist
        .as_ref()
        .and_then(|map| map.get(&key))
        .cloned()
        .or_else(|| {
            BUILTIN_RULE_SETS
                .iter()
                .find(|(builtin_tag, _)| *builtin_tag == key)
                .map(|(_, url)| (*url).to_string())
        })
        .ok_or_else(|| format!("rule-set `{tag}` has no mirror URL"))
}

fn parse_srslist(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let mut quoted = Vec::new();
        let mut index = 0;
        while let Some(start) = line[index..].find('"') {
            let start = index + start + 1;
            let Some(end_rel) = line[start..].find('"') else {
                break;
            };
            let end = start + end_rel;
            quoted.push(&line[start..end]);
            index = end + 1;
            if quoted.len() >= 2 {
                break;
            }
        }
        if quoted.len() == 2 && quoted[1].starts_with("http") {
            map.insert(quoted[0].to_ascii_lowercase(), quoted[1].to_string());
        }
    }
    map
}

fn parse_rule_set(
    catalog: &mut RuleSetCatalog,
    tag: &str,
    bytes: &[u8],
    origin: &str,
) -> Result<(), String> {
    if bytes.starts_with(b"SRS") {
        return catalog
            .insert_srs(tag, bytes)
            .map_err(|error| error.to_string());
    }
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| format!("rule-set `{tag}` is not UTF-8 source JSON"))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| format!("rule-set `{tag}` JSON is invalid: {error}"))?;
    let rules = value
        .get("rules")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .ok_or_else(|| format!("rule-set `{tag}` JSON needs a rules array"))?;
    let mut domains = String::new();
    let mut cidrs = String::new();
    let mut patterns = Vec::new();
    for (index, rule) in rules.iter().enumerate() {
        let Some(object) = rule.as_object() else {
            return Err(format!(
                "rule-set `{tag}` rule {} is not an object",
                index + 1
            ));
        };
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "domain"
                    | "domain_suffix"
                    | "domain_keyword"
                    | "domain_regex"
                    | "ip_cidr"
                    | "invert"
                    | "type"
            ) {
                return Err(format!(
                    "rule-set `{tag}` rule {} uses unsupported condition `{key}`",
                    index + 1
                ));
            }
        }
        if let Some(kind) = object.get("type") {
            if kind.as_str() != Some("default") {
                return Err(format!(
                    "rule-set `{tag}` rule {} type is not supported",
                    index + 1
                ));
            }
        }
        match object.get("invert") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                return Err(format!(
                    "rule-set `{tag}` rule {} uses invert, which is not supported",
                    index + 1
                ));
            }
            Some(_) => {
                return Err(format!(
                    "rule-set `{tag}` rule {} invert must be a boolean",
                    index + 1
                ));
            }
        }
        let mut has_domains = false;
        for key in ["domain", "domain_suffix", "domain_keyword"] {
            let kind = match key {
                "domain" => "full",
                "domain_suffix" => "domain",
                _ => "keyword",
            };
            for value in string_list(object.get(key), key)? {
                has_domains = true;
                domains.push_str(kind);
                domains.push(':');
                domains.push_str(&value);
                domains.push('\n');
            }
        }
        for pattern in string_list(object.get("domain_regex"), "domain_regex")? {
            has_domains = true;
            patterns.push(pattern);
        }
        let rule_cidrs = string_list(object.get("ip_cidr"), "ip_cidr")?;
        if has_domains && !rule_cidrs.is_empty() {
            return Err(format!(
                "rule-set `{tag}` rule {} combines domain and IP conditions, which the catalog cannot express",
                index + 1
            ));
        }
        for cidr in rule_cidrs {
            cidrs.push_str(&cidr);
            cidrs.push('\n');
        }
    }
    if !domains.is_empty() {
        catalog
            .insert_domain_list(tag, &domains, origin)
            .map_err(|error| error.to_string())?;
    }
    if !patterns.is_empty() {
        catalog
            .insert_domain_patterns(tag, &patterns, origin)
            .map_err(|error| error.to_string())?;
    }
    if !cidrs.is_empty() {
        catalog
            .insert_cidr_list(tag, &cidrs, origin)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn convert_rules(
    rules: &[Value],
    catalog: &RuleSetCatalog,
    token_to_tag: &BTreeMap<String, String>,
    default_outbound: &str,
) -> Result<(Vec<RouteRule>, usize), String> {
    const ALLOWED_KEYS: &[&str] = &[
        "action",
        "outbound",
        "type",
        "name",
        "rule_set",
        "ip_is_private",
        "domain",
        "domain_suffix",
        "domain_keyword",
        "domain_regex",
        "ip_cidr",
        "network",
        "protocol",
        "process_name",
    ];
    let mut converted = Vec::new();
    let mut skipped = 0_usize;
    for (index, rule) in rules.iter().enumerate() {
        let Some(object) = rule.as_object() else {
            return Err(format!("bypass rule {} is not an object", index + 1));
        };
        let action = object
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("route");
        if matches!(action, "hijack-dns" | "sniff") {
            skipped += 1;
            continue;
        }
        if !matches!(action, "route" | "reject") {
            return Err(format!(
                "bypass rule {} action `{action}` is not supported",
                index + 1
            ));
        }
        for key in object.keys() {
            if !ALLOWED_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "bypass rule {} uses unsupported condition `{key}`",
                    index + 1
                ));
            }
        }
        let protocols = string_list(object.get("protocol"), "protocol")?;
        if protocols
            .iter()
            .any(|protocol| protocol.eq_ignore_ascii_case("dns"))
        {
            skipped += 1;
            continue;
        }
        let mut route_rule = RouteRule::default();
        if action == "reject" {
            route_rule.outbound = Some(REJECT_OUTBOUND.to_string());
        } else {
            let outbound = object
                .get("outbound")
                .and_then(Value::as_str)
                .unwrap_or(default_outbound);
            route_rule.outbound = Some(map_outbound(outbound)?);
        }
        match object.get("ip_is_private") {
            None => {}
            Some(Value::Bool(true)) => route_rule.ip_cidr.extend(private_cidrs()),
            Some(Value::Bool(false)) => {
                return Err(format!(
                    "bypass rule {} ip_is_private false is not supported",
                    index + 1
                ));
            }
            Some(_) => {
                return Err(format!(
                    "bypass rule {} ip_is_private must be a boolean",
                    index + 1
                ));
            }
        }
        for domain in string_list(object.get("domain"), "domain")? {
            if !route_rule.domain.contains(&domain) {
                route_rule.domain.push(domain);
            }
        }
        for suffix in string_list(object.get("domain_suffix"), "domain_suffix")? {
            if !route_rule.domain_suffix.contains(&suffix) {
                route_rule.domain_suffix.push(suffix);
            }
        }
        for keyword in string_list(object.get("domain_keyword"), "domain_keyword")? {
            if !route_rule.domain_keyword.contains(&keyword) {
                route_rule.domain_keyword.push(keyword);
            }
        }
        for expression in string_list(object.get("domain_regex"), "domain_regex")? {
            if !route_rule.domain_regex.contains(&expression) {
                route_rule.domain_regex.push(expression);
            }
        }
        for cidr in string_list(object.get("ip_cidr"), "ip_cidr")? {
            if !route_rule.ip_cidr.contains(&cidr) {
                route_rule.ip_cidr.push(cidr);
            }
        }
        for token in string_list(object.get("rule_set"), "rule_set")? {
            let tag = token_to_tag
                .get(&token)
                .ok_or_else(|| format!("rule-set `{token}` was not resolved"))?;
            let set = catalog
                .get(tag)
                .ok_or_else(|| format!("rule-set `{token}` has no parsed entries"))?;
            if set.has_domains() && !route_rule.geosite.contains(tag) {
                route_rule.geosite.push(tag.clone());
            }
            if !set.cidrs.is_empty() && !route_rule.geoip.contains(tag) {
                route_rule.geoip.push(tag.clone());
            }
        }
        if let Some(network) = object.get("network") {
            let values = string_list(Some(network), "network")?;
            if values.len() == 1 {
                route_rule.network = Some(match values[0].to_ascii_lowercase().as_str() {
                    "tcp" => Network::Tcp,
                    "udp" => Network::Udp,
                    other => {
                        return Err(format!(
                            "bypass rule {} network `{other}` is not supported",
                            index + 1
                        ));
                    }
                });
            } else if values.len() > 1 {
                for value in values {
                    if !matches!(value.to_ascii_lowercase().as_str(), "tcp" | "udp") {
                        return Err(format!(
                            "bypass rule {} network `{value}` is not supported",
                            index + 1
                        ));
                    }
                }
                route_rule.network = None;
            }
        }
        if protocols.len() == 1 {
            route_rule.protocol = Some(protocols[0].clone());
        } else if protocols.len() > 1 {
            return Err(format!(
                "bypass rule {} uses multiple protocols, which the route model cannot combine",
                index + 1
            ));
        }
        for process in string_list(object.get("process_name"), "process_name")? {
            if !route_rule.process_name.contains(&process) {
                route_rule.process_name.push(process);
            }
        }
        converted.push(route_rule);
    }
    ensure_iran_direct_suffix(&mut converted);
    Ok((converted, skipped))
}

/// Ensure direct rules that reference the built-in Iranian rule-sets also match the
/// national `.ir` suffix.
///
/// The downloaded `geosite-ir` list does not contain every `.ir` hostname, and in
/// system-proxy mode flows arrive as hostnames without a resolved address so `geoip-ir`
/// cannot answer them. Adding `.ir` to the direct rule keeps the Bypass Iran preset honest
/// for every national domain. Returns whether any rule changed.
pub(crate) fn ensure_iran_direct_suffix(rules: &mut [RouteRule]) -> bool {
    let mut changed = false;
    for rule in rules {
        if rule.outbound.as_deref() != Some(DIRECT_OUTBOUND) {
            continue;
        }
        let references_iran = rule.geosite.iter().chain(rule.geoip.iter()).any(|tag| {
            matches!(
                tag.to_ascii_lowercase().as_str(),
                "geosite-ir" | "geoip-ir" | "ir"
            )
        });
        if !references_iran {
            continue;
        }
        let has_ir_suffix = rule
            .domain_suffix
            .iter()
            .any(|suffix| suffix.trim_start_matches('.').eq_ignore_ascii_case("ir"));
        if !has_ir_suffix {
            rule.domain_suffix.push(".ir".to_string());
            changed = true;
        }
    }
    changed
}

fn map_outbound(outbound: &str) -> Result<String, String> {
    match outbound.trim().to_ascii_lowercase().as_str() {
        "" | "proxy" | "proxy-without-exit" => Ok("proxy".to_string()),
        "direct" => Ok(DIRECT_OUTBOUND.to_string()),
        "block" | "reject" => Ok(REJECT_OUTBOUND.to_string()),
        other => Err(format!("bypass outbound `{other}` is not supported")),
    }
}

fn string_list(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(text)) => Ok(vec![text.clone()]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("`{field}` entries must be strings"))
            })
            .collect(),
        Some(_) => Err(format!("`{field}` must be a string or string array")),
    }
}

const IRAN_RELEASE: &str =
    "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download";
const IRAN_ASSET: &str = "clash_rules_other.txt";
const IRAN_HOSTED_PREFIX: &str = "geosite-ir-hosted-";

/// Identify an applied direct Iran rule, including older preset configurations.
pub(crate) fn is_iran_bypass_rule(rule: &RouteRule) -> bool {
    rule.outbound.as_deref() == Some(DIRECT_OUTBOUND)
        && rule
            .geosite
            .iter()
            .any(|tag| tag == "geosite-ir" || tag.starts_with(IRAN_HOSTED_PREFIX))
}

/// Country selected by a direct routing preset, using the order of its rules.
pub(crate) fn bypass_country(rules: &[RouteRule]) -> Option<&'static str> {
    rules
        .iter()
        .filter(|rule| rule.outbound.as_deref() == Some(DIRECT_OUTBOUND))
        .find_map(|rule| {
            if is_iran_bypass_rule(rule) {
                return Some("IR");
            }
            rule.geosite
                .iter()
                .chain(&rule.geoip)
                .find_map(|tag| match tag.as_str() {
                    "geoip-ir" => Some("IR"),
                    "geosite-cn" | "geoip-cn" => Some("CN"),
                    "geosite-ru" | "geoip-ru" => Some("RU"),
                    _ => None,
                })
        })
}

/// Match the supplemental list or an older direct Iran rule in an applied bypass.
pub(crate) fn iran_bypass_rule(rules: &mut [RouteRule]) -> Option<&mut RouteRule> {
    rules.iter_mut().find(|rule| is_iran_bypass_rule(rule))
}

/// Check the latest published checksum and cache a validated list only when it changes.
pub(crate) fn iran_hosted_domains(
    directory: &Path,
    require_hybrid: bool,
) -> Result<BypassRuleSetView, String> {
    let policy = FetchPolicy {
        allow_private: false,
        require_hybrid,
    };
    let checksum = fetch_iran_asset(&format!("{IRAN_ASSET}.sha256"), policy)?;
    let checksum = std::str::from_utf8(&checksum)
        .ok()
        .and_then(|text| text.split_whitespace().next())
        .filter(|text| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or("invalid hosted-domain release checksum")?
        .to_ascii_lowercase();
    let tag = format!("{IRAN_HOSTED_PREFIX}{checksum}");
    let file = directory.join(cache_file_name(&tag, false));
    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let bytes = fetch_iran_asset(IRAN_ASSET, policy)?;
            let digest: String =
                ordonnanz_core::crypto::hash(ordonnanz_core::crypto::HashAlgorithm::Sha256, &bytes)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
            if digest != checksum {
                return Err("hosted-domain release checksum mismatch".into());
            }
            bytes
        }
        Err(_) => return Err("cannot read hosted-domain cache".into()),
    };
    let suffixes = hosted_domain_suffixes(&bytes)?;
    if !file.exists() {
        std::fs::create_dir_all(directory).map_err(|_| "cannot create rule-set cache")?;
        let temp = file.with_extension("hosted-tmp");
        std::fs::write(&temp, &bytes).map_err(|_| "cannot write hosted-domain cache")?;
        std::fs::rename(temp, file).map_err(|_| "cannot publish hosted-domain cache")?;
    }
    Ok(BypassRuleSetView {
        tag,
        source: format!("{IRAN_RELEASE}/{IRAN_ASSET}"),
        domains: 0,
        suffixes: suffixes.len(),
        keywords: 0,
        cidrs: 0,
    })
}

fn hosted_domain_suffixes(bytes: &[u8]) -> Result<Vec<&str>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid hosted-domain file encoding")?;
    let suffixes: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.strip_prefix("+.")
                .filter(|domain| {
                    domain.contains('.')
                        && domain.len() <= 253
                        && domain.split('.').all(|label| {
                            !label.is_empty()
                                && label.len() <= 63
                                && label.bytes().all(|byte| {
                                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                                })
                        })
                })
                .ok_or_else(|| "invalid hosted-domain entry".to_string())
        })
        .collect::<Result<_, _>>()?;
    if suffixes.is_empty() {
        return Err("empty hosted-domain release".into());
    }
    Ok(suffixes)
}

fn fetch_iran_asset(asset: &str, policy: FetchPolicy) -> Result<Vec<u8>, String> {
    let mut url = reqwest::Url::parse(&format!("{IRAN_RELEASE}/{asset}"))
        .map_err(|_| "invalid hosted-domain release URL")?;
    for _ in 0..4 {
        match fetch_reply(url.as_str(), policy, &mut |_, _| {})? {
            FetchReply::Body(bytes) => return Ok(bytes),
            FetchReply::Redirect(location) => {
                url = url
                    .join(&location)
                    .map_err(|_| "invalid hosted-domain redirect")?;
                if url.scheme() != "https"
                    || url.port_or_known_default() != Some(443)
                    || !matches!(
                        url.host_str(),
                        Some(
                            "github.com"
                                | "release-assets.githubusercontent.com"
                                | "objects.githubusercontent.com"
                        )
                    )
                {
                    return Err("unexpected hosted-domain redirect destination".into());
                }
            }
        }
    }
    Err("too many hosted-domain redirects".into())
}

/// Add a referenced hosted-domain version to the runtime catalog.
pub(crate) fn load_hosted_set(
    catalog: &mut RuleSetCatalog,
    directory: &Path,
    tag: &str,
) -> Result<(), String> {
    let Some(checksum) = tag.strip_prefix(IRAN_HOSTED_PREFIX) else {
        return Ok(());
    };
    if checksum.len() != 64 || !checksum.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid hosted-domain rule-set tag".into());
    }
    let bytes = std::fs::read(directory.join(cache_file_name(tag, false)))
        .map_err(|_| "hosted-domain cache is unavailable")?;
    let list: String = hosted_domain_suffixes(&bytes)?
        .iter()
        .map(|domain| format!("domain:{domain}\n"))
        .collect();
    catalog
        .insert_domain_list(tag, &list, "hosted-domain cache")
        .map_err(|error| error.to_string())
}

/// Replace the managed hosted-domain reference on a direct Iran rule.
pub(crate) fn set_iran_hosted_tag(rule: &mut RouteRule, tag: &str) -> bool {
    if rule.geosite.iter().any(|current| current == tag) {
        return false;
    }
    rule.geosite
        .retain(|current| !current.starts_with(IRAN_HOSTED_PREFIX));
    rule.geosite.push(tag.to_string());
    true
}

/// The cached geo rule names for private destinations are built into the daemon.
pub(crate) fn is_private_set(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "private" | "geoip-private" | "geosite-private"
    )
}

/// Private networks and local domain suffixes remain usable without a rule-set download.
pub(crate) fn add_private_sets(
    catalog: &mut RuleSetCatalog,
) -> Result<(), ordonnanz_route::RuleSetError> {
    let domains = "lan\nlocal\nlocaldomain\nlocalhost\nhome\nhome.arpa\ninternal\n";
    let cidrs = private_cidrs().join("\n");
    for tag in ["private", "geosite-private"] {
        catalog.insert_domain_list(tag, domains, "built-in private domains")?;
    }
    for tag in ["private", "geoip-private"] {
        catalog.insert_cidr_list(tag, &cidrs, "built-in private networks")?;
    }
    Ok(())
}

/// Apply the default policy above the profile's ordered routing rules.
pub(crate) fn apply_private_direct(
    route: &mut ordonnanz_config::RouteConfig,
    enabled: bool,
    overlay: bool,
) {
    if overlay {
        // Older presets materialized their automatic private-IP matcher as a CIDR rule.
        let legacy = RouteRule {
            outbound: Some(DIRECT_OUTBOUND.to_string()),
            ip_cidr: private_cidrs(),
            ..RouteRule::default()
        };
        route.rules.retain(|rule| *rule != legacy);
    }
    if enabled {
        route.rules.insert(
            0,
            RouteRule {
                outbound: Some(DIRECT_OUTBOUND.to_string()),
                geosite: vec!["private".to_string()],
                geoip: vec!["private".to_string()],
                ..RouteRule::default()
            },
        );
    }
}

fn private_cidrs() -> Vec<String> {
    ordonnanz_platform::PRIVATE_NETWORK_CIDRS
        .iter()
        .map(|cidr| (*cidr).to_string())
        .collect()
}

fn fetch_text(url: &str, policy: FetchPolicy) -> Result<String, String> {
    let bytes = fetch_bytes(url, policy)?;
    String::from_utf8(bytes).map_err(|_| "remote bypass content is not UTF-8".to_string())
}

fn fetch_bytes(url: &str, policy: FetchPolicy) -> Result<Vec<u8>, String> {
    fetch_bytes_with_progress(url, policy, &mut |_, _| {})
}

fn fetch_bytes_with_progress(
    url: &str,
    policy: FetchPolicy,
    on_chunk: &mut dyn FnMut(u64, Option<u64>),
) -> Result<Vec<u8>, String> {
    match fetch_reply(url, policy, on_chunk)? {
        FetchReply::Body(bytes) => Ok(bytes),
        FetchReply::Redirect(_) => Err("unexpected bypass source redirect".into()),
    }
}

enum FetchReply {
    Body(Vec<u8>),
    Redirect(String),
}

fn fetch_reply(
    url: &str,
    policy: FetchPolicy,
    on_chunk: &mut dyn FnMut(u64, Option<u64>),
) -> Result<FetchReply, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| "invalid source URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("bypass source URL scheme must be http or https".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("bypass source URL must not embed credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "bypass source URL has no host".to_string())?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "bypass source URL has no port".to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "cannot start HTTP runtime".to_string())?;
    runtime.block_on(async move {
        let mut addresses = Vec::new();
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            addresses.push(std::net::SocketAddr::new(ip, port));
        } else {
            let resolved = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| "cannot resolve bypass source host".to_string())?;
            addresses.extend(resolved);
        }
        if addresses.is_empty() {
            return Err("bypass source host has no addresses".to_string());
        }
        if !policy.allow_private
            && addresses
                .iter()
                .any(|address| !crate::control::is_public_ip(address.ip()))
        {
            return Err(
                "bypass source resolves to a private or local address; set allow_private for local mirrors"
                    .to_string(),
            );
        }
        let mut builder = reqwest::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("ordonnanz-bypass/0.1");
        if host.parse::<std::net::IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&host, &addresses);
        }
        let is_https = parsed.scheme() == "https";
        let (builder, tls) = crate::http_security::configure_fetch_client(
            builder, policy.require_hybrid && is_https,
        ).await?;
        let client = builder
            .build()
            .map_err(|_| "cannot create bypass HTTP client".to_string())?;
        let mut response = client
            .get(parsed)
            .header("Accept", "text/plain, application/json, application/octet-stream, */*")
            .send()
            .await
            .map_err(|error| {
                let detail = error.without_url();
                if policy.require_hybrid && is_https {
                    format!("bypass source request failed with hybrid key exchange required: {detail}")
                } else {
                    format!("bypass source request failed: {detail}")
                }
            })?;
        if is_https {
            tls.report("bypass source");
        }
        if response.status().is_redirection() {
            return response.headers().get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(|location| FetchReply::Redirect(location.to_string()))
                .ok_or_else(|| "bypass source redirect has no destination".into());
        }
        if !response.status().is_success() {
            return Err(format!(
                "bypass source answered HTTP {}",
                response.status().as_u16()
            ));
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_FETCH_BYTES as u64)
        {
            return Err("bypass source is too large".to_string());
        }
        let total_length = response.content_length();
        on_chunk(0, total_length);
        let deadline = Instant::now() + FETCH_TIMEOUT;
        let mut bytes = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("bypass source timed out".to_string());
            }
            let chunk = tokio::time::timeout(remaining, response.chunk())
                .await
                .map_err(|_| "bypass source timed out".to_string())?
                .map_err(|error| {
                    format!(
                        "bypass source body failed: {}",
                        error.without_url()
                    )
                })?;
            match chunk {
                Some(chunk) => {
                    if bytes.len() + chunk.len() > MAX_FETCH_BYTES {
                        return Err("bypass source is too large".to_string());
                    }
                    bytes.extend_from_slice(&chunk);
                    on_chunk(bytes.len() as u64, total_length);
                }
                None => break,
            }
        }
        Ok(FetchReply::Body(bytes))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hosted_domains_match_suffixes_without_matching_lookalikes() {
        let directory = tempfile::tempdir().expect("temporary cache");
        let tag = format!("{IRAN_HOSTED_PREFIX}{}", "a".repeat(64));
        std::fs::write(
            directory.path().join(cache_file_name(&tag, false)),
            b"# Release fixture\n+.hosted.example\n",
        )
        .expect("cached asset");
        let mut catalog = RuleSetCatalog::new();
        load_hosted_set(&mut catalog, directory.path(), &tag).expect("loads supplemental list");
        let router = ordonnanz_route::Router::compile_with_catalog(
            &[ordonnanz_route::Rule {
                geosites: vec![tag],
                ..ordonnanz_route::Rule::new("direct")
            }],
            "proxy",
            &catalog,
        )
        .expect("compiles supplemental rule");
        for (domain, expected) in [
            ("hosted.example", "direct"),
            ("cdn.hosted.example", "direct"),
            ("fakehosted.example", "proxy"),
            ("hosted.example.other", "proxy"),
        ] {
            let query = ordonnanz_route::Query::domain(domain, 443, ordonnanz_route::Network::Tcp);
            assert_eq!(router.decide(&query).outbound, expected);
        }
        assert!(hosted_domain_suffixes(b"+.*.example\n").is_err());
    }

    #[test]
    fn catalog_copy_stays_neutral() {
        let catalog = preset_catalog();
        assert!(!catalog.presets.is_empty());
        for preset in &catalog.presets {
            let copy = format!("{} {} {}", preset.name, preset.description, preset.id)
                .to_ascii_lowercase();
            assert!(!copy.contains("throne"), "{preset:?}");
            assert!(!copy.contains("compatible"), "{preset:?}");
        }
        assert!(!catalog.formats.is_empty());
        for format in &catalog.formats {
            let copy = format.to_ascii_lowercase();
            assert!(!copy.contains("throne"), "{format}");
            assert!(!copy.contains("compatible"), "{format}");
        }
    }

    fn encode_link(value: &Value) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = serde_json::to_vec(value).expect("json bytes");
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let a = chunk[0];
            let b = *chunk.get(1).unwrap_or(&0);
            let c = *chunk.get(2).unwrap_or(&0);
            out.push(ALPHABET[usize::from(a >> 2)] as char);
            out.push(ALPHABET[usize::from(((a & 0x03) << 4) | (b >> 4))] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[usize::from(((b & 0x0f) << 2) | (c >> 6))] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[usize::from(c & 0x3f)] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn parses_route_link_and_raw_rule_array() {
        let route = json!({
            "default_outbound": "proxy",
            "kind": "route-profile",
            "name": "Bypass Iran",
            "rules": [
                { "action": "hijack-dns", "name": "dns", "protocol": "dns", "type": "custom" },
                { "action": "route", "ip_is_private": true, "name": "private", "outbound": "direct", "type": "custom" },
                { "action": "route", "name": "ir", "outbound": "direct", "rule_set": ["geoip-ir", "geosite-ir"], "type": "custom" }
            ],
            "v": 1
        });
        let link = format!("throne://route/{}", encode_link(&route));
        let profile = parse_source_text(&link, FetchPolicy::default(), 0).expect("parses link");
        assert_eq!(profile.name.as_deref(), Some("Bypass Iran"));
        assert_eq!(profile.default_outbound.as_deref(), Some("proxy"));
        assert_eq!(profile.rules.len(), 3);
        let array = parse_profile_json(
            r#"[{"action":"route","ip_is_private":true,"outbound":"direct"},{"action":"route","outbound":"direct","domain_suffix":["ir"]}]"#,
        )
        .expect("parses array");
        assert_eq!(array.rules.len(), 2);
        let remote_payload = encode_link(&json!("http://127.0.0.1/profile"));
        let remote = format!("throne://remoteroute/{}", remote_payload);
        assert!(remote.starts_with("throne://remoteroute/"));
    }

    #[test]
    fn parses_srslist_entries_and_displays_redacted_urls() {
        let text = r#"
{"geosite-ir", "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs"},
{"geoip-ir", "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs"},
"#;
        let map = parse_srslist(text);
        assert!(
            map.get("geosite-ir")
                .is_some_and(|url| url.ends_with("geosite-ir.srs"))
        );
        assert!(map.contains_key("geoip-ir"));
        assert_eq!(
            display_url("https://example.com/profile?token=secret#frag"),
            "https://example.com/profile"
        );
    }

    #[test]
    fn caches_rule_set_payloads_for_runtime_reload() {
        let directory =
            std::env::temp_dir().join(format!("ordonnanz-bypass-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let payloads = vec![
            RuleSetPayload {
                tag: "geosite-ir".to_string(),
                bytes: br#"{"rules":[{"domain_suffix":["example.ir"]}]}"#.to_vec(),
            },
            RuleSetPayload {
                tag: "geoip-ir".to_string(),
                bytes: br#"{"rules":[{"ip_cidr":["5.22.0.0/16"]}]}"#.to_vec(),
            },
        ];
        store_rule_sets(&directory, &payloads).expect("stores cache");
        let catalog = load_rule_sets(&directory).expect("loads cache");
        assert!(
            catalog
                .get("geosite-ir")
                .is_some_and(|set| { set.suffixes.iter().any(|suffix| suffix == "example.ir") })
        );
        assert!(catalog.get("geoip-ir").is_some_and(|set| {
            set.cidrs
                .iter()
                .any(|cidr| cidr.to_string() == "5.22.0.0/16")
        }));
        let missing = std::env::temp_dir().join(format!(
            "ordonnanz-bypass-cache-missing-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing);
        assert!(
            load_rule_sets(&missing)
                .expect("missing cache")
                .get("ir")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn caches_accumulate_and_ensure_skips_standard_sets_already_loaded() {
        let directory =
            std::env::temp_dir().join(format!("ordonnanz-ruleset-catalog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        store_rule_sets(
            &directory,
            &[RuleSetPayload {
                tag: "geosite-ir".to_string(),
                bytes: br#"{"rules":[{"domain_suffix":["example.ir"]}]}"#.to_vec(),
            }],
        )
        .expect("stores first set");
        store_rule_sets(
            &directory,
            &[RuleSetPayload {
                tag: "geosite-microsoft".to_string(),
                bytes: br#"{"rules":[{"domain_suffix":["microsoft.com"]}]}"#.to_vec(),
            }],
        )
        .expect("stores second set");
        let catalog = load_rule_sets(&directory).expect("loads accumulated cache");
        assert!(catalog.get("geosite-ir").is_some());
        assert!(catalog.get("geosite-microsoft").is_some());
        assert!(
            ensure_standard_rule_sets(
                &directory,
                &[
                    "geosite-microsoft".to_string(),
                    "geosite-ir".to_string(),
                    "category-ads-all".to_string(),
                ],
                false,
            )
            .expect("cached standard tags need no download")
            .is_empty()
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn converts_profile_rules_with_catalog_sets_private_cidrs_and_skips_dns() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list(
                "geosite-ir",
                "domain:example.ir\nfull:exact.ir\nkeyword:shop\n",
                "test",
            )
            .expect("domain set");
        catalog
            .insert_cidr_list("geoip-ir", "5.22.0.0/16\n", "test")
            .expect("cidr set");
        let rules = vec![
            json!({"action":"hijack-dns","protocol":"dns"}),
            json!({"action":"route","ip_is_private":true,"outbound":"direct"}),
            json!({"action":"route","outbound":"direct","rule_set":["geosite-ir","geoip-ir"]}),
            json!({"action":"route","outbound":"block","domain_suffix":["ads.example"]}),
        ];
        let mut token_to_tag = BTreeMap::new();
        token_to_tag.insert("geosite-ir".to_string(), "geosite-ir".to_string());
        token_to_tag.insert("geoip-ir".to_string(), "geoip-ir".to_string());
        let (converted, skipped) =
            convert_rules(&rules, &catalog, &token_to_tag, "proxy").expect("converts");
        assert_eq!(skipped, 1);
        assert_eq!(converted.len(), 3);
        assert_eq!(converted[0].outbound.as_deref(), Some("direct"));
        assert!(converted[0].ip_cidr.iter().any(|cidr| cidr == "10.0.0.0/8"));
        assert!(converted[1].geosite.contains(&"geosite-ir".to_string()));
        assert!(converted[1].geoip.contains(&"geoip-ir".to_string()));
        assert_eq!(converted[1].domain_suffix, vec![".ir".to_string()]);
        assert_eq!(converted[2].outbound.as_deref(), Some("reject"));
        assert_eq!(converted[2].domain_suffix, vec!["ads.example".to_string()]);
        let route_rule = ordonnanz_route::Rule {
            outbound: "direct".to_string(),
            domain_suffixes: converted[1].domain_suffix.clone(),
            geosites: converted[1].geosite.clone(),
            geoips: converted[1].geoip.clone(),
            ..Default::default()
        };
        let router =
            ordonnanz_route::Router::compile_with_catalog(&[route_rule], "proxy", &catalog)
                .expect("compiles converted rule");
        let decision = router.decide(&ordonnanz_route::Query::domain(
            "my.medu.ir",
            443,
            ordonnanz_route::Network::Tcp,
        ));
        assert_eq!(decision.outbound, "direct");
        let error = convert_rules(
            &[json!({"action":"route","outbound":"direct","port":443})],
            &catalog,
            &token_to_tag,
            "proxy",
        )
        .expect_err("unsupported condition refused");
        assert!(error.contains("unsupported condition `port`"), "{error}");
        assert_eq!(map_outbound("proxy").as_deref(), Ok("proxy"));
        assert_eq!(map_outbound("block").as_deref(), Ok("reject"));
    }

    #[test]
    fn converts_domain_regex_conditions_and_routes_single_label_hosts() {
        let catalog = RuleSetCatalog::new();
        let token_to_tag = BTreeMap::new();
        let rules = vec![json!({
            "action": "route",
            "domain_regex": ["^[a-z][a-z0-9_-]*$"],
            "domain_suffix": ["lan", "local", "localdomain", "localhost", "home.arpa"],
            "ip_is_private": true,
            "name": "Local network",
            "outbound": "direct",
            "type": "custom"
        })];
        let (converted, skipped) =
            convert_rules(&rules, &catalog, &token_to_tag, "proxy").expect("converts");
        assert_eq!(skipped, 0);
        assert_eq!(converted[0].domain_regex, vec!["^[a-z][a-z0-9_-]*$"]);
        let route_rule = ordonnanz_route::Rule {
            outbound: "direct".to_string(),
            domain_regexes: converted[0].domain_regex.clone(),
            domain_suffixes: converted[0].domain_suffix.clone(),
            cidrs: converted[0].ip_cidr.clone(),
            ..Default::default()
        };
        let router = ordonnanz_route::Router::compile(&[route_rule], "proxy")
            .expect("compiles converted rule");
        let decision = router.decide(&ordonnanz_route::Query::domain(
            "router",
            443,
            ordonnanz_route::Network::Tcp,
        ));
        assert_eq!(decision.outbound, "direct");
        let decision = router.decide(&ordonnanz_route::Query::domain(
            "example.com",
            443,
            ordonnanz_route::Network::Tcp,
        ));
        assert_eq!(decision.outbound, "proxy");
    }

    #[test]
    fn bypass_conversion_matrix_supports_every_model_condition_and_fails_closed() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list(
                "geosite-ir",
                "domain:example.ir\nfull:exact.ir\nkeyword:shop\n",
                "test",
            )
            .unwrap();
        catalog
            .insert_domain_patterns("geosite-regex", &["^[a-z][a-z0-9_-]*$".to_string()], "test")
            .unwrap();
        catalog
            .insert_cidr_list("geoip-ir", "5.22.0.0/16\n2001:db8::/32\n", "test")
            .unwrap();
        let mut token_to_tag = BTreeMap::new();
        token_to_tag.insert("geosite-ir".into(), "geosite-ir".into());
        token_to_tag.insert("geosite-regex".into(), "geosite-regex".into());
        token_to_tag.insert("geoip-ir".into(), "geoip-ir".into());
        let rules = vec![
            json!({
                "action": "route", "outbound": "direct",
                "domain": ["exact.example"],
                "domain_suffix": ["suffix.example"],
                "domain_keyword": ["keyword"],
                "domain_regex": ["^regex-[0-9]+\\.example$"],
                "network": "tcp", "protocol": ["tls"], "process_name": ["chrome"]
            }),
            json!({
                "action": "route", "outbound": "direct",
                "ip_cidr": ["203.0.113.0/24"], "network": "udp"
            }),
            json!({
                "action": "route", "outbound": "direct",
                "rule_set": ["geosite-ir", "geosite-regex", "geoip-ir"]
            }),
            json!({"action": "route", "outbound": "direct", "ip_is_private": true}),
            json!({"action": "reject", "domain_suffix": ["ads.example"]}),
            json!({"action": "route", "outbound": "direct", "protocol": "dns"}),
        ];
        let (converted, skipped) =
            convert_rules(&rules, &catalog, &token_to_tag, "proxy").expect("matrix converts");
        assert_eq!(skipped, 1, "DNS protocol rules are skipped");
        assert_eq!(converted.len(), 5);
        assert_eq!(converted[0].domain, ["exact.example"]);
        assert_eq!(converted[0].domain_suffix, ["suffix.example"]);
        assert_eq!(converted[0].domain_keyword, ["keyword"]);
        assert_eq!(converted[0].domain_regex, ["^regex-[0-9]+\\.example$"]);
        assert_eq!(converted[0].network, Some(Network::Tcp));
        assert_eq!(converted[0].protocol.as_deref(), Some("tls"));
        assert_eq!(converted[0].process_name, ["chrome"]);
        assert_eq!(converted[1].network, Some(Network::Udp));
        assert_eq!(converted[2].geosite, ["geosite-ir", "geosite-regex"]);
        assert_eq!(converted[2].geoip, ["geoip-ir"]);
        assert_eq!(converted[4].outbound.as_deref(), Some("reject"));
        let route_rules: Vec<ordonnanz_route::Rule> = converted
            .iter()
            .map(|rule| ordonnanz_route::Rule {
                outbound: rule.outbound.clone().unwrap_or_default(),
                domains: rule.domain.clone(),
                domain_suffixes: rule.domain_suffix.clone(),
                domain_keywords: rule.domain_keyword.clone(),
                domain_regexes: rule.domain_regex.clone(),
                cidrs: rule.ip_cidr.clone(),
                geosites: rule.geosite.clone(),
                geoips: rule.geoip.clone(),
                network: rule.network.map(|network| match network {
                    Network::Tcp => ordonnanz_route::Network::Tcp,
                    Network::Udp => ordonnanz_route::Network::Udp,
                }),
                processes: rule.process_name.clone(),
                protocols: rule.protocol.clone().into_iter().collect(),
            })
            .collect();
        let router = ordonnanz_route::Router::compile_with_catalog(&route_rules, "proxy", &catalog)
            .expect("matrix compiles");
        let decision = |domain: &str,
                        network: ordonnanz_route::Network,
                        protocol: Option<&str>,
                        process: Option<&str>| {
            let mut query = ordonnanz_route::Query::domain(domain, 443, network);
            query.protocol = protocol;
            query.process = process;
            router.decide(&query).outbound
        };
        for domain in [
            "exact.example",
            "suffix.example",
            "mykeyword.example",
            "regex-42.example",
        ] {
            assert_eq!(
                decision(
                    domain,
                    ordonnanz_route::Network::Tcp,
                    Some("tls"),
                    Some("chrome")
                ),
                "direct",
                "{domain}"
            );
        }
        assert_eq!(
            decision(
                "exact.example",
                ordonnanz_route::Network::Tcp,
                Some("http"),
                Some("chrome")
            ),
            "proxy",
            "protocol gate applies"
        );
        assert_eq!(
            decision(
                "exact.example",
                ordonnanz_route::Network::Udp,
                Some("tls"),
                Some("chrome")
            ),
            "proxy",
            "network gate applies"
        );
        assert_eq!(
            decision(
                "exact.example",
                ordonnanz_route::Network::Tcp,
                Some("tls"),
                Some("firefox")
            ),
            "proxy",
            "process gate applies"
        );
        assert_eq!(
            decision("ads.example", ordonnanz_route::Network::Tcp, None, None),
            "reject"
        );
        assert_eq!(
            decision("cdn.example.ir", ordonnanz_route::Network::Tcp, None, None),
            "direct"
        );
        assert_eq!(
            decision("router", ordonnanz_route::Network::Tcp, None, None),
            "direct",
            "geosite regex set matches"
        );
        for ip in ["5.22.1.1", "2001:db8::1", "10.5.6.7"] {
            assert_eq!(
                router
                    .decide(&ordonnanz_route::Query::ip(
                        ip.parse().unwrap(),
                        443,
                        ordonnanz_route::Network::Tcp
                    ))
                    .outbound,
                "direct",
                "{ip}"
            );
        }
        assert_eq!(
            router
                .decide(&ordonnanz_route::Query::ip(
                    "203.0.113.5".parse().unwrap(),
                    443,
                    ordonnanz_route::Network::Tcp
                ))
                .outbound,
            "proxy",
            "UDP rule does not match TCP"
        );
        for bad in [
            json!({"action":"route","outbound":"direct","port":443}),
            json!({"action":"route","outbound":"direct","source_ip_cidr":["10.0.0.0/8"]}),
            json!({"action":"route","outbound":"direct","invert":true}),
            json!({"action":"route","outbound":"direct","ip_is_private":false}),
            json!({"action":"route","outbound":"direct","ip_is_private":"yes"}),
            json!({"action":"route","outbound":"direct","protocol":["tls","http"]}),
            json!({"action":"route","outbound":"direct","network":"icmp"}),
            json!({"action":"route-options","outbound":"direct","domain":["example"]}),
        ] {
            let error = convert_rules(&[bad], &catalog, &token_to_tag, "proxy")
                .expect_err("unsupported condition fails closed");
            assert!(!error.is_empty(), "error is named");
        }
    }

    #[test]
    fn source_rule_set_json_supports_regex_and_rejects_unsupported_conditions() {
        let bytes = serde_json::to_vec(&json!({
            "rules": [
                {"domain": ["exact.example"], "domain_suffix": ["suffix.example"]},
                {"domain_keyword": ["keyword"], "domain_regex": ["^regex-[0-9]+\\.example$"]},
                {"ip_cidr": ["203.0.113.0/24"]}
            ]
        }))
        .unwrap();
        let mut catalog = RuleSetCatalog::new();
        parse_rule_set(&mut catalog, "matrix", &bytes, "test").expect("source JSON imports");
        let set = catalog.get("matrix").unwrap();
        assert_eq!(set.domains, ["exact.example"]);
        assert_eq!(set.suffixes, ["suffix.example"]);
        assert_eq!(set.keywords, ["keyword"]);
        assert!(set.patterns.is_some());
        assert_eq!(set.cidrs.len(), 1);
        let router = ordonnanz_route::Router::compile_with_catalog(
            &[ordonnanz_route::Rule::new("direct").with_geosites(&["matrix"])],
            "proxy",
            &catalog,
        )
        .unwrap();
        for domain in [
            "exact.example",
            "sub.suffix.example",
            "mykeyword",
            "regex-7.example",
        ] {
            assert_eq!(
                router
                    .decide(&ordonnanz_route::Query::domain(
                        domain,
                        443,
                        ordonnanz_route::Network::Tcp
                    ))
                    .outbound,
                "direct",
                "{domain}"
            );
        }
        for bad in [
            json!({"rules":[{"domain":["example"],"ip_cidr":["10.0.0.0/8"]}]}),
            json!({"rules":[{"domain":["example"],"port":443}]}),
            json!({"rules":[{"domain":["example"],"invert":true}]}),
            json!({"rules":[{"type":"logical","domain":["example"]}]}),
        ] {
            let mut rejected = RuleSetCatalog::new();
            let bytes = serde_json::to_vec(&bad).unwrap();
            let error = parse_rule_set(&mut rejected, "bad", &bytes, "test")
                .expect_err("unsupported rule set fails closed");
            assert!(error.contains("rule-set `bad`"), "{error}");
        }
    }

    #[test]
    fn iran_direct_suffix_migration_is_idempotent_and_leaves_other_outbounds_alone() {
        let mut rules = vec![
            RouteRule {
                outbound: Some(DIRECT_OUTBOUND.to_string()),
                geosite: vec!["geosite-ir".to_string()],
                ..RouteRule::default()
            },
            RouteRule {
                outbound: Some(REJECT_OUTBOUND.to_string()),
                geoip: vec!["geoip-ir".to_string()],
                ..RouteRule::default()
            },
        ];
        assert!(ensure_iran_direct_suffix(&mut rules));
        assert_eq!(rules[0].domain_suffix, vec![".ir".to_string()]);
        assert!(rules[1].domain_suffix.is_empty());
        assert!(!ensure_iran_direct_suffix(&mut rules));
        assert_eq!(rules[0].domain_suffix, vec![".ir".to_string()]);
    }
}
