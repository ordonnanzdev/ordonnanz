//! Selective and passphrase-encrypted settings backups.
//!
//! Format schema version 1 is a plain settings document with an optional list of included
//! sections. Schema version 2 wraps that plaintext in authenticated encryption
//! (`chacha20-poly1305`) using a key derived with PBKDF2-HMAC-SHA256 (`120000` iterations,
//! random 16-byte salt and 12-byte nonce). The passphrase is never stored, logged or included
//! in error messages; tampering or a wrong passphrase fails closed.

use hmac::{Hmac, KeyInit as _, Mac as _};
use ordonnanz_core::crypto::{Aead, AeadAlgorithm};
use sha2::Sha256;
use zeroize::Zeroize as _;

use crate::daemon::{
    AppearanceSettings, ConnectionSettings, DaemonError, EncryptedSettingsBackup,
    IntegrationsSettings, LocaleSettings, LoggingSettings, NativeSurfacesSettings, SettingsBackup,
    SettingsBackupDocument, SettingsDocument, ShortcutsSettings, SubscriptionSettings,
    TestingSettings, UpdatesSettings, WindowSettings,
};

type HmacSha256 = Hmac<Sha256>;

const FORMAT: &str = "ordonnanz-settings-backup";
const ALGORITHM: &str = "chacha20-poly1305";
const KDF: &str = "pbkdf2-hmac-sha256";
const KDF_ITERATIONS: u32 = 120_000;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const MIN_PASSPHRASE_CHARS: usize = 8;
const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Supported settings backup section keys in canonical order.
pub const SETTINGS_BACKUP_SECTIONS: &[&str] = &[
    "appearance",
    "locale",
    "window",
    "connection",
    "testing",
    "subscriptions",
    "logging",
    "integrations",
    "updates",
    "native_surfaces",
    "shortcuts",
    "security",
];

fn invalid(message: impl Into<String>) -> DaemonError {
    DaemonError::invalid(message)
}

fn crypto_error(message: &str) -> DaemonError {
    DaemonError::new("EIO", message, None, 1)
}

/// Validate and normalize requested backup sections in canonical order.
///
/// # Errors
///
/// Returns `EINVAL` for an unknown section key.
pub fn validate_sections(sections: &[String]) -> Result<Vec<String>, DaemonError> {
    let mut present = Vec::new();
    for section in sections {
        let key = section.trim().to_ascii_lowercase();
        if !SETTINGS_BACKUP_SECTIONS.contains(&key.as_str()) {
            return Err(invalid(format!(
                "unknown settings backup section `{section}`; expected one of: {}",
                SETTINGS_BACKUP_SECTIONS.join(", ")
            )));
        }
        if !present.contains(&key) {
            present.push(key);
        }
    }
    Ok(SETTINGS_BACKUP_SECTIONS
        .iter()
        .filter(|key| present.iter().any(|item| item == *key))
        .map(|key| (*key).to_string())
        .collect())
}

fn selected_sections(requested: &[String]) -> Result<Vec<String>, DaemonError> {
    let normalized = validate_sections(requested)?;
    if normalized.is_empty() {
        Ok(SETTINGS_BACKUP_SECTIONS
            .iter()
            .map(|key| (*key).to_string())
            .collect())
    } else {
        Ok(normalized)
    }
}

/// Filter a plain backup to the requested sections, replacing omitted sections with defaults
/// and recording the included section keys.
///
/// # Errors
///
/// Returns `EINVAL` for an unknown section key.
pub fn filter_backup(
    mut backup: SettingsBackup,
    requested: &[String],
) -> Result<SettingsBackup, DaemonError> {
    let selected = selected_sections(requested)?;
    if !selected.iter().any(|key| key == "appearance") {
        backup.settings.appearance = AppearanceSettings::default();
    }
    if !selected.iter().any(|key| key == "locale") {
        backup.settings.locale = LocaleSettings::default();
    }
    if !selected.iter().any(|key| key == "window") {
        backup.settings.window = WindowSettings::default();
    }
    if !selected.iter().any(|key| key == "connection") {
        backup.settings.connection = ConnectionSettings::default();
    }
    if !selected.iter().any(|key| key == "testing") {
        backup.settings.testing = TestingSettings::default();
    }
    if !selected.iter().any(|key| key == "subscriptions") {
        backup.settings.subscriptions = SubscriptionSettings::default();
    }
    if !selected.iter().any(|key| key == "logging") {
        backup.settings.logging = LoggingSettings::default();
    }
    if !selected.iter().any(|key| key == "integrations") {
        backup.settings.integrations = IntegrationsSettings::default();
    }
    if !selected.iter().any(|key| key == "updates") {
        backup.settings.updates = UpdatesSettings::default();
    }
    if !selected.iter().any(|key| key == "native_surfaces") {
        backup.settings.native_surfaces = NativeSurfacesSettings::default();
    }
    if !selected.iter().any(|key| key == "shortcuts") {
        backup.settings.shortcuts = ShortcutsSettings::default();
    }
    if !selected.iter().any(|key| key == "security") {
        backup.settings.security = None;
    }
    backup.sections = selected;
    Ok(backup)
}

/// Merge a plain backup onto current settings, applying only the recorded sections.
/// An empty section list preserves legacy behavior and applies every section.
///
/// # Errors
///
/// Returns `EINVAL` for an unsupported schema version or section key.
pub fn apply_backup_sections(
    current: &SettingsDocument,
    mut backup: SettingsBackup,
) -> Result<SettingsDocument, DaemonError> {
    if backup.schema_version != 1 {
        return Err(invalid(format!(
            "settings backup schema_version {} is not supported (expected 1)",
            backup.schema_version
        )));
    }
    if backup.settings.connection.private_direct.is_none() {
        backup.settings.connection.private_direct = current.connection.private_direct;
    }
    if backup.sections.is_empty() {
        let mut settings = backup.settings;
        if settings.security.is_none() {
            settings.security = current.security.clone();
        }
        return Ok(settings);
    }
    let selected = validate_sections(&backup.sections)?;
    let mut next = current.clone();
    if selected.iter().any(|key| key == "appearance") {
        next.appearance = backup.settings.appearance;
    }
    if selected.iter().any(|key| key == "locale") {
        next.locale = backup.settings.locale;
    }
    if selected.iter().any(|key| key == "window") {
        next.window = backup.settings.window;
    }
    if selected.iter().any(|key| key == "connection") {
        next.connection = backup.settings.connection;
    }
    if selected.iter().any(|key| key == "testing") {
        next.testing = backup.settings.testing;
    }
    if selected.iter().any(|key| key == "subscriptions") {
        next.subscriptions = backup.settings.subscriptions;
    }
    if selected.iter().any(|key| key == "logging") {
        next.logging = backup.settings.logging;
    }
    if selected.iter().any(|key| key == "integrations") {
        next.integrations = backup.settings.integrations;
    }
    if selected.iter().any(|key| key == "updates") {
        next.updates = backup.settings.updates;
    }
    if selected.iter().any(|key| key == "native_surfaces") {
        next.native_surfaces = backup.settings.native_surfaces;
    }
    if selected.iter().any(|key| key == "shortcuts") {
        next.shortcuts = backup.settings.shortcuts;
    }
    if selected.iter().any(|key| key == "security") && backup.settings.security.is_some() {
        next.security = backup.settings.security;
    }
    Ok(next)
}

/// Export a plain or encrypted backup with the requested sections.
///
/// # Errors
///
/// Returns `EINVAL` for unknown sections or weak passphrases, and `EIO` if randomness or
/// encryption fails.
pub fn export_backup(
    backup: SettingsBackup,
    sections: &[String],
    passphrase: Option<&str>,
) -> Result<SettingsBackupDocument, DaemonError> {
    let filtered = filter_backup(backup, sections)?;
    match passphrase {
        None => Ok(SettingsBackupDocument::Plain(Box::new(filtered))),
        Some("") => Err(invalid(
            "backup passphrase must not be empty when encryption is enabled",
        )),
        Some(password) => Ok(SettingsBackupDocument::Encrypted(encrypt_backup(
            &filtered, password,
        )?)),
    }
}

fn encrypt_backup(
    backup: &SettingsBackup,
    passphrase: &str,
) -> Result<EncryptedSettingsBackup, DaemonError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(invalid(format!(
            "backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(invalid("backup passphrase is too long"));
    }
    let mut salt = [0_u8; SALT_BYTES];
    getrandom::fill(&mut salt).map_err(|_| crypto_error("cannot generate backup salt"))?;
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| crypto_error("cannot generate backup nonce"))?;
    let salt_text = base64_encode(&salt);
    let nonce_text = base64_encode(&nonce);
    let aad = associated_data(&salt_text, &nonce_text);
    let plaintext = serde_json::to_vec(backup)
        .map_err(|error| invalid(format!("cannot encode settings backup: {error}")))?;
    let mut key = derive_key(passphrase.as_bytes(), &salt, KDF_ITERATIONS)?;
    let aead = Aead::new(AeadAlgorithm::ChaCha20Poly1305, &key)
        .map_err(|_| crypto_error("cannot initialize backup cipher"))?;
    key.zeroize();
    let ciphertext = aead
        .encrypt(&nonce, aad.as_bytes(), &plaintext)
        .map_err(|_| crypto_error("cannot encrypt settings backup"))?;
    Ok(EncryptedSettingsBackup {
        schema_version: 2,
        exported_at: backup.exported_at,
        format: FORMAT.to_string(),
        algorithm: ALGORITHM.to_string(),
        kdf: KDF.to_string(),
        kdf_iterations: KDF_ITERATIONS,
        salt: salt_text,
        nonce: nonce_text,
        ciphertext: base64_encode(&ciphertext),
    })
}

/// Resolve a plain or encrypted backup document into its plain schema-1 form.
///
/// # Errors
///
/// Returns `EINVAL` for unsupported envelope fields, a missing/weak passphrase field,
/// tampering or the wrong passphrase. Errors never echo the passphrase or plaintext.
pub fn resolve_backup_document(
    document: SettingsBackupDocument,
    passphrase: Option<&str>,
) -> Result<SettingsBackup, DaemonError> {
    match document {
        SettingsBackupDocument::Plain(backup) => Ok(*backup),
        SettingsBackupDocument::Encrypted(encrypted) => {
            let Some(passphrase) = passphrase.filter(|value| !value.is_empty()) else {
                return Err(invalid(
                    "encrypted settings backup requires a passphrase to restore",
                ));
            };
            decrypt_backup(&encrypted, passphrase)
        }
    }
}

fn decrypt_backup(
    encrypted: &EncryptedSettingsBackup,
    passphrase: &str,
) -> Result<SettingsBackup, DaemonError> {
    const FAILURE: &str = "cannot decrypt settings backup: invalid passphrase or corrupted backup";
    if encrypted.schema_version != 2 {
        return Err(invalid(format!(
            "encrypted backup schema_version {} is not supported (expected 2)",
            encrypted.schema_version
        )));
    }
    if encrypted.format != FORMAT || encrypted.algorithm != ALGORITHM || encrypted.kdf != KDF {
        return Err(invalid("unsupported encrypted settings backup format"));
    }
    if encrypted.kdf_iterations != KDF_ITERATIONS {
        return Err(invalid(
            "unsupported encrypted settings backup KDF parameters",
        ));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(invalid(FAILURE));
    }
    let salt = base64_decode(&encrypted.salt).ok_or_else(|| invalid(FAILURE))?;
    let nonce = base64_decode(&encrypted.nonce).ok_or_else(|| invalid(FAILURE))?;
    let ciphertext = base64_decode(&encrypted.ciphertext).ok_or_else(|| invalid(FAILURE))?;
    if salt.len() != SALT_BYTES || nonce.len() != NONCE_BYTES {
        return Err(invalid(FAILURE));
    }
    let aad = associated_data(&encrypted.salt, &encrypted.nonce);
    let mut key = derive_key(passphrase.as_bytes(), &salt, encrypted.kdf_iterations)?;
    let aead = Aead::new(AeadAlgorithm::ChaCha20Poly1305, &key)
        .map_err(|_| invalid("unsupported encrypted settings backup format"))?;
    key.zeroize();
    let plaintext = aead
        .decrypt(&nonce, aad.as_bytes(), &ciphertext)
        .map_err(|_| invalid(FAILURE))?;
    let backup: SettingsBackup = serde_json::from_slice(&plaintext)
        .map_err(|_| invalid("decrypted settings backup is malformed"))?;
    if backup.schema_version != 1 {
        return Err(invalid(
            "decrypted settings backup has an unsupported schema_version",
        ));
    }
    Ok(backup)
}

fn associated_data(salt: &str, nonce: &str) -> String {
    format!("{FORMAT}:v2:{ALGORITHM}:{KDF}:{KDF_ITERATIONS}:{salt}:{nonce}")
}

fn derive_key(passphrase: &[u8], salt: &[u8], iterations: u32) -> Result<[u8; 32], DaemonError> {
    if iterations == 0 {
        return Err(invalid("backup KDF iterations must be positive"));
    }
    let mut mac = HmacSha256::new_from_slice(passphrase)
        .map_err(|_| crypto_error("cannot initialize backup key derivation"))?;
    mac.update(salt);
    mac.update(&1_u32.to_be_bytes());
    let mut block: [u8; 32] = mac.finalize().into_bytes().into();
    let mut derived = block;
    for _ in 1..iterations {
        let mut mac = HmacSha256::new_from_slice(passphrase)
            .map_err(|_| crypto_error("cannot initialize backup key derivation"))?;
        mac.update(&block);
        block = mac.finalize().into_bytes().into();
        for (left, right) in derived.iter_mut().zip(block.iter()) {
            *left ^= *right;
        }
    }
    block.zeroize();
    Ok(derived)
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[usize::from(first >> 2)] as char);
        out.push(TABLE[usize::from(((first & 0x03) << 4) | (second >> 4))] as char);
        if chunk.len() > 1 {
            out.push(TABLE[usize::from(((second & 0x0f) << 2) | (third >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[usize::from(third & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let pad = if last {
            chunk.iter().filter(|byte| **byte == b'=').count()
        } else if chunk.contains(&b'=') {
            return None;
        } else {
            0
        };
        if pad > 2 {
            return None;
        }
        let a = value(chunk[0])?;
        let b = value(chunk[1])?;
        let c = if chunk[2] == b'=' {
            0
        } else {
            value(chunk[2])?
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            value(chunk[3])?
        };
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            out.push((b << 4) | (c >> 2));
        }
        if chunk[3] != b'=' {
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_backup() -> SettingsBackup {
        let mut settings = SettingsDocument::default();
        settings.appearance.theme_pack = "midnight".to_string();
        settings.logging.max_lines = 2500;
        settings.connection.proxy_port = 2091;
        settings.native_surfaces.target_profile = "work".to_string();
        settings.native_surfaces.refresh_minutes = 30;
        settings.shortcuts.enabled = false;
        settings.shortcuts.show_hints = false;
        settings.shortcuts.vim_keys = false;
        settings
            .shortcuts
            .bindings
            .insert("desktop.help".to_string(), "f3".to_string());
        SettingsBackup {
            schema_version: 1,
            exported_at: Some(1765800000),
            settings,
            sections: Vec::new(),
            include_secrets: false,
        }
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_rfc_vectors() {
        let one = derive_key(b"password", b"salt", 1).expect("derives");
        assert_eq!(
            hex(&one),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let two = derive_key(b"password", b"salt", 2).expect("derives");
        assert_eq!(
            hex(&two),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn base64_round_trips_and_rejects_tampering() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_decode("Zm9v").expect("decodes"), b"foo");
        assert!(base64_decode("Zm9v!").is_none());
        assert!(base64_decode("Zm9").is_none());
        assert!(base64_decode("Z===").is_none());
    }

    #[test]
    fn private_direct_opt_out_survives_legacy_and_current_backup_restore() {
        let mut current = SettingsDocument::default();
        assert!(current.connection.private_direct.unwrap_or(true));
        current.connection.private_direct = Some(false);
        for sections in [Vec::new(), vec!["connection".to_string()]] {
            let mut backup = sample_backup();
            backup.sections = sections;
            assert_eq!(
                apply_backup_sections(&current, backup.clone())
                    .expect("restore old backup")
                    .connection
                    .private_direct,
                Some(false),
            );
            backup.settings.connection.private_direct = Some(true);
            assert_eq!(
                apply_backup_sections(&current, backup)
                    .expect("restore explicit choice")
                    .connection
                    .private_direct,
                Some(true),
            );
        }
        let mut backup = sample_backup();
        backup.settings.connection.private_direct = Some(false);
        assert_eq!(
            apply_backup_sections(&SettingsDocument::default(), backup)
                .expect("restore opt-out")
                .connection
                .private_direct,
            Some(false),
        );
    }

    #[test]
    fn auto_recovery_round_trips_through_connection_section_backup() {
        let mut current = SettingsDocument::default();
        current.connection.auto_recovery = false;
        let mut backup = sample_backup();
        backup.settings.connection.auto_recovery = true;
        let mut sections = backup.sections.clone();
        sections.push("connection".to_string());
        backup.sections = sections;
        let restored = apply_backup_sections(&current, backup).expect("restore connection backup");
        assert!(restored.connection.auto_recovery);
    }

    #[test]
    fn selective_filter_keeps_only_requested_sections_and_restore_merges() {
        let backup = sample_backup();
        let sections = vec!["appearance".to_string(), "logging".to_string()];
        let filtered = filter_backup(backup.clone(), &sections).expect("filters");
        assert_eq!(filtered.sections, vec!["appearance", "logging"]);
        assert_eq!(filtered.settings.appearance.theme_pack, "midnight");
        assert_eq!(filtered.settings.logging.max_lines, 2500);
        assert_eq!(filtered.settings.connection.proxy_port, 2090);

        let mut current = SettingsDocument::default();
        current.connection.proxy_port = 2100;
        current.appearance.theme_pack = "daylight".to_string();
        let merged = apply_backup_sections(&current, filtered).expect("merges");
        assert_eq!(merged.appearance.theme_pack, "midnight");
        assert_eq!(merged.logging.max_lines, 2500);
        assert_eq!(
            merged.connection.proxy_port, 2100,
            "omitted section preserves current settings"
        );
        let error = filter_backup(backup, &["unknown".to_string()]).expect_err("unknown section");
        assert_eq!(error.code, "EINVAL");
    }

    #[test]
    fn native_surfaces_backup_section_is_selectable() {
        let backup = sample_backup();
        let sections = vec!["native_surfaces".to_string()];
        let filtered = filter_backup(backup.clone(), &sections).expect("filters");
        assert_eq!(filtered.sections, vec!["native_surfaces"]);
        assert_eq!(filtered.settings.native_surfaces.target_profile, "work");
        assert_eq!(filtered.settings.native_surfaces.refresh_minutes, 30);
        assert_eq!(filtered.settings.appearance.theme_pack, "daylight");

        let mut current = SettingsDocument::default();
        current.appearance.theme_pack = "midnight".to_string();
        let merged = apply_backup_sections(&current, filtered).expect("merges");
        assert_eq!(merged.native_surfaces.target_profile, "work");
        assert_eq!(merged.appearance.theme_pack, "midnight");
    }

    #[test]
    fn shortcuts_backup_section_is_selectable() {
        let backup = sample_backup();
        let sections = vec!["shortcuts".to_string()];
        let filtered = filter_backup(backup, &sections).expect("filters");
        assert_eq!(filtered.sections, vec!["shortcuts"]);
        assert!(!filtered.settings.shortcuts.enabled);
        assert!(!filtered.settings.shortcuts.show_hints);
        assert!(!filtered.settings.shortcuts.vim_keys);
        assert_eq!(
            filtered.settings.shortcuts.bindings.get("desktop.help"),
            Some(&"f3".to_string())
        );
        assert_eq!(filtered.settings.appearance.theme_pack, "daylight");

        let mut current = SettingsDocument::default();
        current.appearance.theme_pack = "midnight".to_string();
        let merged = apply_backup_sections(&current, filtered).expect("merges");
        assert!(!merged.shortcuts.enabled);
        assert!(!merged.shortcuts.vim_keys);
        assert_eq!(
            merged.shortcuts.bindings.get("desktop.help"),
            Some(&"f3".to_string())
        );
        assert_eq!(merged.appearance.theme_pack, "midnight");
    }

    #[test]
    fn settings_without_shortcuts_deserialize_with_empty_overrides() {
        let legacy: SettingsDocument = serde_json::from_str("{\"schema_version\":1}")
            .expect("legacy settings document parses");
        assert!(legacy.shortcuts.enabled);
        assert!(legacy.shortcuts.show_hints);
        assert!(legacy.shortcuts.vim_keys);
        assert!(legacy.shortcuts.bindings.is_empty());
        let partial: SettingsDocument =
            serde_json::from_str("{\"schema_version\":1,\"shortcuts\":{\"enabled\":false}}")
                .expect("partial shortcuts section parses");
        assert!(!partial.shortcuts.enabled);
        assert!(partial.shortcuts.vim_keys);
        assert!(partial.shortcuts.bindings.is_empty());
    }

    #[test]
    fn encrypted_backup_round_trips_and_fails_closed() {
        let backup = sample_backup();
        let document = export_backup(backup.clone(), &[], Some("correct horse battery staple"))
            .expect("encrypts");
        let SettingsBackupDocument::Encrypted(encrypted) = &document else {
            panic!("expected encrypted document");
        };
        assert_eq!(encrypted.schema_version, 2);
        assert!(!encrypted.ciphertext.contains("midnight"));
        let restored =
            resolve_backup_document(document.clone(), Some("correct horse battery staple"))
                .expect("decrypts");
        assert_eq!(restored.exported_at, backup.exported_at);
        assert_eq!(restored.settings, backup.settings);
        assert_eq!(
            resolve_backup_document(document.clone(), Some("wrong passphrase"))
                .expect_err("wrong passphrase")
                .code,
            "EINVAL"
        );
        assert!(
            resolve_backup_document(document.clone(), None)
                .expect_err("missing passphrase")
                .message
                .contains("requires a passphrase")
        );
        let mut tampered = encrypted.clone();
        let mut bytes = base64_decode(&tampered.ciphertext).expect("decodes");
        bytes[0] ^= 0xff;
        tampered.ciphertext = base64_encode(&bytes);
        let error = resolve_backup_document(
            SettingsBackupDocument::Encrypted(tampered),
            Some("correct horse battery staple"),
        )
        .expect_err("tamper fails");
        assert!(!error.message.contains("correct horse"));
        let weak = export_backup(sample_backup(), &[], Some("short")).expect_err("weak password");
        assert_eq!(weak.code, "EINVAL");
    }
}
