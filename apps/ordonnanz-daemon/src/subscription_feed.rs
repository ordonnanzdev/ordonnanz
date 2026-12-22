//! Decode subscription provider bodies into profiles and materialize runnable configs.
//!
//! Accepted bodies are the JSON `{ "profiles": [...] }` document, a JSON array of profile
//! objects or share links, and plain or base64-encoded newline-separated share links.
//! Share-link profiles keep their canonical imported config in outbound fields under an
//! internal key; the daemon writes that config under the state directory so the engine can
//! load it without ever modifying the user's profiles directory.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ordonnanz_client_core::subscriptions::SubscriptionError;
use ordonnanz_client_core::{ENGINE, Profile, ProfileOrigin, ProfileOutbound};
use ordonnanz_config::{Outbound, OutboundKind, import_share_link};
use ordonnanz_observe::redaction::redact;
use serde_json::{Value, json};

/// Hidden outbound field carrying the canonical imported config for a share-link profile.
pub(crate) const CONFIG_FIELD: &str = "_ordn_config";

const LINK_UPDATED_AT: &str = "1970-01-01T00:00:00Z";
const MATERIALIZED_DIR: &str = "subscription-profiles";

/// Normalize any supported subscription body into a JSON `{ "profiles": [...] }` document.
///
/// `reserved_ids` are profile identifiers owned by files or other subscriptions; generated
/// share-link identifiers avoid them so a provider fragment cannot shadow an existing profile.
///
/// # Errors
///
/// Returns [`SubscriptionError::Malformed`] for empty bodies, invalid JSON, undecodable text,
/// unsupported protocols, or malformed share links, and [`SubscriptionError::InvalidProfile`]
/// when an imported share link does not satisfy profile validation.
pub(crate) fn normalize_subscription_body(
    body: &str,
    reserved_ids: &BTreeSet<String>,
) -> Result<String, SubscriptionError> {
    let trimmed = body.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(SubscriptionError::Malformed("body is empty".to_string()));
    }
    let decoded = decode_body_text(trimmed);
    let text = decoded.trim();
    if !text.starts_with('{') && !text.starts_with('[') {
        return normalize_share_link_lines(text, reserved_ids);
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|error| SubscriptionError::Malformed(error.to_string()))?;
    if let Some(object) = value.as_object() {
        if object.contains_key("profiles") {
            return Ok(text.to_string());
        }
        return Err(SubscriptionError::Malformed(
            "body needs a `profiles` array".to_string(),
        ));
    }
    let items = value
        .as_array()
        .ok_or_else(|| SubscriptionError::Malformed("body needs a `profiles` array".to_string()))?;
    let mut profiles = Vec::with_capacity(items.len());
    let mut used = BTreeSet::new();
    for (index, item) in items.iter().enumerate() {
        match item {
            Value::String(link) => {
                let profile = parse_share_link_profile(link, reserved_ids, &mut used)
                    .map_err(|error| label_item(error, index))?;
                profiles.push(profile);
            }
            Value::Object(_) => {
                let profile: Profile = serde_json::from_value(item.clone())
                    .map_err(|error| SubscriptionError::Malformed(error.to_string()))?;
                profiles.push(profile);
            }
            _ => {
                return Err(SubscriptionError::Malformed(format!(
                    "profile array entry {} must be an object or share link",
                    index + 1
                )));
            }
        }
    }
    if profiles.is_empty() {
        return Err(SubscriptionError::Malformed(
            "body contains no profiles".to_string(),
        ));
    }
    serde_json::to_string(&json!({ "profiles": profiles }))
        .map_err(|error| SubscriptionError::Malformed(error.to_string()))
}

fn decode_body_text(raw: &str) -> String {
    if raw.contains("://") {
        return raw.to_string();
    }
    if let Some(bytes) = decode_base64(raw) {
        if let Ok(text) = String::from_utf8(bytes) {
            let trimmed = text.trim_start_matches('\u{feff}').trim();
            if trimmed.contains("://") || trimmed.starts_with('{') || trimmed.starts_with('[') {
                return trimmed.to_string();
            }
        }
    }
    raw.to_string()
}

fn normalize_share_link_lines(
    text: &str,
    reserved_ids: &BTreeSet<String>,
) -> Result<String, SubscriptionError> {
    let mut profiles = Vec::new();
    let mut used = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.contains("://") {
            return Err(SubscriptionError::Malformed(format!(
                "line {} is not a share link",
                index + 1
            )));
        }
        let profile = parse_share_link_profile(line, reserved_ids, &mut used)
            .map_err(|error| label_item(error, index))?;
        profiles.push(profile);
    }
    if profiles.is_empty() {
        return Err(SubscriptionError::Malformed(
            "body contains no share links".to_string(),
        ));
    }
    serde_json::to_string(&json!({ "profiles": profiles }))
        .map_err(|error| SubscriptionError::Malformed(error.to_string()))
}

fn label_item(error: SubscriptionError, index: usize) -> SubscriptionError {
    match error {
        SubscriptionError::Malformed(message) => {
            SubscriptionError::Malformed(format!("item {}: {message}", index + 1))
        }
        other => other,
    }
}

fn parse_share_link_profile(
    link: &str,
    reserved_ids: &BTreeSet<String>,
    used: &mut BTreeSet<String>,
) -> Result<Profile, SubscriptionError> {
    let outcome = import_share_link(link).map_err(|error| {
        SubscriptionError::Malformed(format!(
            "invalid share link: {}",
            redact(&error.to_string())
        ))
    })?;
    let outbound = outcome
        .config
        .outbounds
        .iter()
        .find(|outbound| outbound.tag == outcome.tag)
        .or_else(|| outcome.config.outbounds.first())
        .ok_or_else(|| SubscriptionError::Malformed("share link has no outbound".to_string()))?;
    let (kind, required) = protocol_fields(outbound)?;
    let mut fields = BTreeMap::new();
    for (name, value) in required {
        fields.insert(name.to_string(), Value::String(value));
    }
    fields.insert(
        "outbound_tag".to_string(),
        Value::String(outcome.tag.clone()),
    );
    fields.insert(
        CONFIG_FIELD.to_string(),
        Value::String(
            serde_json::to_string(&outcome.config)
                .map_err(|error| SubscriptionError::Malformed(error.to_string()))?,
        ),
    );
    let server = outbound
        .server
        .as_deref()
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .ok_or_else(|| SubscriptionError::Malformed("share link has no server".to_string()))?
        .to_string();
    let port = outbound
        .server_port
        .filter(|port| *port != 0)
        .ok_or_else(|| SubscriptionError::Malformed("share link has no port".to_string()))?;
    let id = profile_id_from_tag(&outcome.tag, link, reserved_ids, used);
    let profile = Profile {
        id,
        group: "subscription".to_string(),
        kind: kind.to_string(),
        engine: ENGINE.to_string(),
        outbound: ProfileOutbound {
            server,
            port,
            fields,
        },
        routing_profile: None,
        dns_profile: None,
        chain: Vec::new(),
        revision: 1,
        updated_at: LINK_UPDATED_AT.to_string(),
        origin: ProfileOrigin::Manual,
        pinned: false,
        last_test: None,
    };
    profile.validate()?;
    Ok(profile)
}

type ProfileFields = Vec<(&'static str, String)>;

fn protocol_fields(
    outbound: &Outbound,
) -> Result<(&'static str, ProfileFields), SubscriptionError> {
    let required = |value: &Option<String>,
                    name: &'static str|
     -> Result<String, SubscriptionError> {
        value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .ok_or_else(|| SubscriptionError::Malformed(format!("share link is missing `{name}`")))
    };
    match outbound.kind {
        OutboundKind::Vless => Ok(("vless", vec![("uuid", required(&outbound.uuid, "uuid")?)])),
        OutboundKind::Trojan => Ok((
            "trojan",
            vec![("password", required(&outbound.password, "password")?)],
        )),
        OutboundKind::Anytls => Ok((
            "anytls",
            vec![("password", required(&outbound.password, "password")?)],
        )),
        OutboundKind::Tuic => Ok((
            "tuic",
            vec![
                ("uuid", required(&outbound.uuid, "uuid")?),
                ("password", required(&outbound.password, "password")?),
            ],
        )),
        OutboundKind::Shadowsocks => Ok((
            "ss",
            vec![
                ("method", required(&outbound.method, "method")?),
                ("password", required(&outbound.password, "password")?),
            ],
        )),
        OutboundKind::Vmess => Ok(("vmess", vec![("uuid", required(&outbound.uuid, "uuid")?)])),
        OutboundKind::Hysteria2 => Ok((
            "hysteria2",
            vec![("password", required(&outbound.password, "password")?)],
        )),
        other => Err(SubscriptionError::Malformed(format!(
            "share link protocol `{}` is not a profile protocol",
            protocol_name(other)
        ))),
    }
}

fn protocol_name(kind: OutboundKind) -> &'static str {
    match kind {
        OutboundKind::Wireguard => "wireguard",
        OutboundKind::Vless => "vless",
        OutboundKind::Vmess => "vmess",
        OutboundKind::Trojan => "trojan",
        OutboundKind::Shadowsocks => "shadowsocks",
        OutboundKind::Hysteria2 => "hysteria2",
        OutboundKind::Tuic => "tuic",
        OutboundKind::Anytls => "anytls",
        OutboundKind::Socks => "socks",
        OutboundKind::Http => "http",
    }
}

fn profile_id_from_tag(
    tag: &str,
    link: &str,
    reserved_ids: &BTreeSet<String>,
    used: &mut BTreeSet<String>,
) -> String {
    let mut base = String::new();
    for character in tag.trim().chars().take(64) {
        if character.is_alphanumeric() || matches!(character, '-' | '_' | '.') {
            base.push(character);
        } else {
            base.push('_');
        }
    }
    let trimmed = base.trim_matches('_');
    let stem: String = if trimmed.is_empty() {
        "profile".to_string()
    } else {
        trimmed.chars().take(48).collect()
    };
    let mut candidate = stem.clone();
    if reserved_ids.contains(&candidate) || used.contains(&candidate) {
        candidate = format!("{stem}-{:08x}", fnv1a_64(link.as_bytes()) as u32);
    }
    let mut suffix = 2_u32;
    while reserved_ids.contains(&candidate) || used.contains(&candidate) {
        candidate = format!("{stem}-{suffix}");
        suffix = suffix.saturating_add(1);
    }
    used.insert(candidate.clone());
    candidate
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn sanitize_component(raw: &str) -> String {
    let mut safe = String::new();
    for character in raw.trim().chars().take(48) {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
            safe.push(character);
        } else {
            safe.push('_');
        }
    }
    let trimmed = safe.trim_matches('_');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Return the canonical imported config stored on a share-link profile, if any.
pub(crate) fn profile_config(profile: &Profile) -> Option<&str> {
    profile
        .outbound
        .fields
        .get(CONFIG_FIELD)
        .and_then(Value::as_str)
}

/// Directory holding materialized configs for one subscription.
pub(crate) fn subscription_config_dir(state_dir: &Path, subscription: &str) -> PathBuf {
    state_dir.join(MATERIALIZED_DIR).join(format!(
        "{}-{:016x}",
        sanitize_component(subscription),
        fnv1a_64(subscription.as_bytes())
    ))
}

/// Path of one materialized subscription profile config.
pub(crate) fn subscription_profile_path(
    state_dir: &Path,
    subscription: &str,
    profile_id: &str,
) -> PathBuf {
    subscription_config_dir(state_dir, subscription).join(format!(
        "{}-{:016x}.ordn",
        sanitize_component(profile_id),
        fnv1a_64(profile_id.as_bytes())
    ))
}

/// Write a profile's canonical config under the state directory when its bytes changed.
///
/// # Errors
///
/// Returns a message when the directory or file cannot be created or replaced.
pub(crate) fn materialize_profile_config(
    state_dir: &Path,
    subscription: &str,
    profile_id: &str,
    config: &str,
) -> Result<PathBuf, String> {
    use std::io::Write as _;

    let directory = subscription_config_dir(state_dir, subscription);
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("cannot create {}: {error}", directory.display()))?;
    crate::fs_secure::restrict_dir(&directory);
    let path = subscription_profile_path(state_dir, subscription, profile_id);
    let mut rendered = config.trim().to_string();
    rendered.push('\n');
    if std::fs::read_to_string(&path).ok().as_deref() == Some(rendered.as_str()) {
        return Ok(path);
    }
    let temporary = path.with_extension("ordn.tmp");
    let _ = std::fs::remove_file(&temporary);
    let mut file = crate::fs_secure::create_private_file(&temporary)
        .map_err(|error| format!("cannot create {}: {error}", temporary.display()))?;
    if let Err(error) = file.write_all(rendered.as_bytes()) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("cannot write {}: {error}", temporary.display()));
    }
    drop(file);
    if let Err(error) = std::fs::rename(&temporary, &path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("cannot replace {}: {error}", path.display()));
    }
    Ok(path)
}

/// Remove one materialized config; absence is not an error.
pub(crate) fn remove_profile_config(state_dir: &Path, subscription: &str, profile_id: &str) {
    let path = subscription_profile_path(state_dir, subscription, profile_id);
    let _ = std::fs::remove_file(path);
}

/// Remove all materialized configs for a deleted subscription.
pub(crate) fn remove_subscription_configs(state_dir: &Path, subscription: &str) {
    let directory = subscription_config_dir(state_dir, subscription);
    let _ = std::fs::remove_dir_all(directory);
}

pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let mut sextets = Vec::new();
    let mut padded = false;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            padded = true;
            continue;
        }
        if padded {
            return None;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        sextets.push(value);
    }
    if sextets.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(sextets.len() * 3 / 4);
    let mut index = 0;
    while index + 4 <= sextets.len() {
        let a = u32::from(sextets[index]);
        let b = u32::from(sextets[index + 1]);
        let c = u32::from(sextets[index + 2]);
        let d = u32::from(sextets[index + 3]);
        let value = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
        index += 4;
    }
    match sextets.len() - index {
        2 => {
            let a = u32::from(sextets[index]);
            let b = u32::from(sextets[index + 1]);
            out.push(((a << 2) | (b >> 4)) as u8);
        }
        3 => {
            let a = u32::from(sextets[index]);
            let b = u32::from(sextets[index + 1]);
            let c = u32::from(sextets[index + 2]);
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push(((b << 4) | (c >> 2)) as u8);
        }
        _ => {}
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_client_core::subscriptions::parse_feed;

    const LINK_FIXTURE: &str =
        include_str!("../../../tests/fixtures/share-links/vless-reality-xhttp.json");

    fn fixture_link() -> String {
        let value: Value = serde_json::from_str(LINK_FIXTURE).expect("fixture JSON");
        value["link"].as_str().expect("link").to_string()
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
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
    fn base64_share_link_feed_becomes_valid_profiles_with_configs() {
        let link = fixture_link();
        let encoded = base64_encode(format!("{link}\n{link}\n").as_bytes());
        let reserved = BTreeSet::new();
        let normalized = normalize_subscription_body(&encoded, &reserved).expect("normalizes");
        let profiles = parse_feed(&normalized).expect("parses normalized feed");
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].kind, "vless");
        assert_eq!(profiles[0].engine, ENGINE);
        assert_eq!(profiles[0].outbound.server, "example.net");
        assert_eq!(profiles[0].outbound.port, 443);
        assert_eq!(
            profiles[0].outbound.fields.get("uuid"),
            Some(&Value::String(
                "00112233-4455-6677-8899-aabbccddeeff".to_string()
            ))
        );
        assert_ne!(profiles[0].id, profiles[1].id);
        assert!(profile_config(&profiles[0]).is_some());
        assert!(
            profile_config(&profiles[0])
                .expect("config")
                .contains("dl.google.com")
        );
    }

    #[test]
    fn plain_text_links_and_json_arrays_normalize_and_reserve_ids() {
        let link = fixture_link();
        let plain = format!("{link}\n\n# comment\n{link}");
        let mut reserved = BTreeSet::new();
        reserved.insert("goal-profile".to_string());
        let normalized = normalize_subscription_body(&plain, &reserved).expect("plain feed");
        let profiles = parse_feed(&normalized).expect("parses");
        assert_eq!(profiles.len(), 2);
        assert!(profiles.iter().all(|profile| profile.id != "goal-profile"));
        assert!(profiles[0].id.starts_with("goal-profile-"));

        let json_body = format!("[\"{link}\"]");
        let array = normalize_subscription_body(&json_body, &reserved).expect("array feed");
        let parsed = parse_feed(&array).expect("parses array");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].outbound.server, "example.net");

        let fixture = include_str!("../../../tests/fixtures/subscriptions/provider.json");
        let passthrough = normalize_subscription_body(fixture, &reserved).expect("json feed");
        assert_eq!(passthrough, fixture.trim());
    }

    #[test]
    fn malformed_bodies_return_clear_errors() {
        let reserved = BTreeSet::new();
        assert!(matches!(
            normalize_subscription_body("   ", &reserved),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            normalize_subscription_body("{ not json", &reserved),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            normalize_subscription_body(r#"{"nothing": true}"#, &reserved),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            normalize_subscription_body("plain text without a link", &reserved),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            normalize_subscription_body("not-base64!!!", &reserved),
            Err(SubscriptionError::Malformed(_))
        ));
    }

    #[test]
    fn materialized_configs_round_trip_under_state_dir_and_clean_up() {
        let directory = std::env::temp_dir().join(format!(
            "ordonnanz-subscription-feed-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        let link = fixture_link();
        let reserved = BTreeSet::new();
        let normalized = normalize_subscription_body(&link, &reserved).expect("normalizes");
        let profiles = parse_feed(&normalized).expect("parses");
        let profile = &profiles[0];
        let config = profile_config(profile).expect("config");
        let path = materialize_profile_config(&directory, "wave", &profile.id, config)
            .expect("materializes");
        assert!(path.exists(), "{}", path.display());
        assert!(
            path.starts_with(subscription_config_dir(&directory, "wave")),
            "{}",
            path.display()
        );
        let loaded = ordonnanz_config::load_str(config).expect("valid imported config");
        assert_eq!(loaded.config().outbounds[0].tag, "goal-profile");
        remove_profile_config(&directory, "wave", &profile.id);
        assert!(!path.exists());
        remove_subscription_configs(&directory, "wave");
        assert!(!subscription_config_dir(&directory, "wave").exists());
    }
}
