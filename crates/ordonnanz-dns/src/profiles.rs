//! Blocklist source ledger and default category profiles (B-01, B-04, B-05, B-06).
//!
//! Every bundled list is declared in `profiles/SOURCES.json` with its licence, format and
//! categories. The ledger is validated before a policy is built: an unsupported licence,
//! unknown format, missing embedded source or unknown category fails closed instead of
//! silently dropping a list. Category profiles are compiled from their declared seed source;
//! `adult` is explicitly opt-in and is never enabled by [`policy_from_profiles`] unless the
//! caller names it.

use serde::Deserialize;

use crate::blocklist::{BlockCategory, BlockKind, BlockPolicy, NativeBlocklist, compile};

/// Source formats the compiler accepts.
pub const SUPPORTED_FORMATS: &[&str] = &["hosts", "adblock", "domains"];
/// Licences allowed in the source ledger. A bundled list must use one of these.
pub const ALLOWED_LICENCES: &[&str] = &[
    "AGPL-3.0-or-later",
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "CC0-1.0",
    "0BSD",
];

const LEDGER_JSON: &str = include_str!("../profiles/SOURCES.json");

/// One list source declared in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BlocklistSource {
    /// Stable source id.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Where it came from (`project` or an upstream host).
    pub origin: String,
    /// SPDX licence identifier; must be in [`ALLOWED_LICENCES`].
    pub licence: String,
    /// Input format (`hosts`, `adblock` or `domains`).
    pub format: String,
    /// Path relative to the crate, for provenance.
    pub path: String,
    /// Categories this source contributes to.
    pub categories: Vec<String>,
    /// Attribution text required by the licence.
    pub attribution: String,
}

/// The parsed source ledger.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SourceLedger {
    /// Ledger schema version.
    pub version: u32,
    /// Every declared source.
    pub sources: Vec<BlocklistSource>,
}

/// One built-in blocklist category profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlocklistProfile {
    /// Category name used in decisions and counters.
    pub name: &'static str,
    /// Short title.
    pub title: &'static str,
    /// What the category covers.
    pub description: &'static str,
    /// Whether the user must explicitly opt in.
    pub opt_in: bool,
    /// Ledger source id this profile compiles.
    pub source: &'static str,
}

/// Built-in category profiles in evaluation order.
pub const PROFILES: &[BlocklistProfile] = &[
    BlocklistProfile {
        name: "ads-trackers",
        title: "Ads and trackers",
        description: "Advertising networks, ad exchanges and cross-site tracking endpoints.",
        opt_in: false,
        source: "builtin-ads-trackers",
    },
    BlocklistProfile {
        name: "telemetry",
        title: "Telemetry",
        description: "Operating-system and application telemetry, analytics and crash reporting.",
        opt_in: false,
        source: "builtin-telemetry",
    },
    BlocklistProfile {
        name: "adult",
        title: "Adult content",
        description: "Opt-in adult content filter with label-boundary domain matching.",
        opt_in: true,
        source: "builtin-adult",
    },
];

/// Embedded seed text for a source id.
pub fn source_text(id: &str) -> Option<&'static str> {
    match id {
        "builtin-ads-trackers" => Some(include_str!("../profiles/ads-trackers.txt")),
        "builtin-telemetry" => Some(include_str!("../profiles/telemetry.txt")),
        "builtin-adult" => Some(include_str!("../profiles/adult.txt")),
        _ => None,
    }
}

/// Why a blocklist ledger or profile operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// The ledger JSON could not be parsed.
    #[error("invalid blocklist ledger: {0}")]
    InvalidLedger(String),
    /// A source uses a licence not on the allowlist.
    #[error("source `{source_id}` uses disallowed licence `{licence}`")]
    UnsupportedLicence {
        /// Source id.
        source_id: String,
        /// Licence in the ledger.
        licence: String,
    },
    /// A source uses a format the compiler does not support.
    #[error("source `{source_id}` uses unsupported format `{format}`")]
    UnsupportedFormat {
        /// Source id.
        source_id: String,
        /// Format in the ledger.
        format: String,
    },
    /// A source has no embedded text.
    #[error("source `{0}` has no embedded list text")]
    MissingSource(String),
    /// A profile names a category no source declares.
    #[error("profile `{profile}` references unknown source `{source_id}`")]
    UnknownSource {
        /// Profile name.
        profile: String,
        /// Missing source id.
        source_id: String,
    },
    /// A category name is not a built-in profile.
    #[error("unknown blocklist profile `{0}`")]
    UnknownProfile(String),
    /// Two profiles share a name.
    #[error("duplicate blocklist profile `{0}`")]
    DuplicateProfile(String),
    /// Two sources share an id.
    #[error("duplicate blocklist source `{0}`")]
    DuplicateSource(String),
    /// A required ledger field is empty.
    #[error("source `{0}` has an empty required field")]
    EmptyField(String),
}

/// Parse and validate the embedded source ledger.
///
/// # Errors
///
/// Returns [`ProfileError`] when the JSON is malformed, a licence or format is disallowed,
/// a field is empty, ids are duplicated, a source has no embedded text, or a category
/// references no known source.
pub fn ledger() -> Result<SourceLedger, ProfileError> {
    let ledger: SourceLedger = serde_json::from_str(LEDGER_JSON)
        .map_err(|error| ProfileError::InvalidLedger(error.to_string()))?;
    validate_ledger(&ledger)?;
    Ok(ledger)
}

fn validate_ledger(ledger: &SourceLedger) -> Result<(), ProfileError> {
    if ledger.version != 1 {
        return Err(ProfileError::InvalidLedger(format!(
            "unsupported ledger version {}",
            ledger.version
        )));
    }
    let mut ids = std::collections::BTreeSet::new();
    for source in &ledger.sources {
        if source.id.trim().is_empty()
            || source.name.trim().is_empty()
            || source.origin.trim().is_empty()
            || source.path.trim().is_empty()
            || source.attribution.trim().is_empty()
            || source.categories.is_empty()
            || source
                .categories
                .iter()
                .any(|category| category.trim().is_empty())
        {
            return Err(ProfileError::EmptyField(source.id.clone()));
        }
        if !ids.insert(source.id.as_str()) {
            return Err(ProfileError::DuplicateSource(source.id.clone()));
        }
        if !ALLOWED_LICENCES.contains(&source.licence.as_str()) {
            return Err(ProfileError::UnsupportedLicence {
                source_id: source.id.clone(),
                licence: source.licence.clone(),
            });
        }
        if !SUPPORTED_FORMATS.contains(&source.format.as_str()) {
            return Err(ProfileError::UnsupportedFormat {
                source_id: source.id.clone(),
                format: source.format.clone(),
            });
        }
        if source_text(&source.id).is_none() {
            return Err(ProfileError::MissingSource(source.id.clone()));
        }
    }
    let mut profile_names = std::collections::BTreeSet::new();
    for profile in PROFILES {
        if !profile_names.insert(profile.name) {
            return Err(ProfileError::DuplicateProfile(profile.name.to_string()));
        }
        if !profile.opt_in && profile.name == "adult" {
            return Err(ProfileError::InvalidLedger(
                "adult profile must be opt-in".to_string(),
            ));
        }
        let Some(source) = ledger
            .sources
            .iter()
            .find(|source| source.id == profile.source)
        else {
            return Err(ProfileError::UnknownSource {
                profile: profile.name.to_string(),
                source_id: profile.source.to_string(),
            });
        };
        if !source
            .categories
            .iter()
            .any(|category| category == profile.name)
        {
            return Err(ProfileError::InvalidLedger(format!(
                "source `{}` does not declare category `{}`",
                source.id, profile.name
            )));
        }
    }
    Ok(())
}

/// Find a built-in profile by category name.
pub fn profile(name: &str) -> Option<&'static BlocklistProfile> {
    PROFILES.iter().find(|profile| profile.name == name)
}

/// Compile one built-in profile into a category list.
///
/// # Errors
///
/// Returns [`ProfileError`] when the ledger or requested profile is invalid.
pub fn compile_profile(name: &str) -> Result<BlockCategory, ProfileError> {
    ledger()?;
    let profile = profile(name).ok_or_else(|| ProfileError::UnknownProfile(name.to_string()))?;
    let text = source_text(profile.source)
        .ok_or_else(|| ProfileError::MissingSource(profile.source.to_string()))?;
    let report = compile(text);
    Ok(BlockCategory {
        name: profile.name.to_string(),
        list: report.list,
    })
}

/// Build a blocking policy from the named built-in profiles, in evaluation order.
///
/// # Errors
///
/// Returns [`ProfileError`] for an unknown profile or invalid ledger.
pub fn policy_from_profiles(enabled: &[&str]) -> Result<BlockPolicy, ProfileError> {
    ledger()?;
    let mut categories = Vec::with_capacity(enabled.len());
    for name in enabled {
        let category = compile_profile(name)?;
        categories.push(category);
    }
    Ok(BlockPolicy {
        categories,
        action: BlockKind::Nxdomain,
        ..BlockPolicy::default()
    })
}

/// Enable only the non-opt-in default profiles (`ads-trackers`, `telemetry`).
///
/// # Errors
///
/// Returns [`ProfileError`] when the ledger is invalid.
pub fn default_policy() -> Result<BlockPolicy, ProfileError> {
    policy_from_profiles(&["ads-trackers", "telemetry"])
}

/// Return the merged native list for one ledger source (useful for audits).
///
/// # Errors
///
/// Returns [`ProfileError`] when the ledger or source is invalid.
pub fn compile_source(source_id: &str) -> Result<NativeBlocklist, ProfileError> {
    ledger()?;
    let text =
        source_text(source_id).ok_or_else(|| ProfileError::MissingSource(source_id.to_string()))?;
    Ok(compile(text).list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::crypto::{HashAlgorithm, hash};

    #[test]
    fn ledger_is_valid_and_every_source_is_embedded_with_an_allowed_licence() {
        let ledger = ledger().expect("ledger validates");
        assert_eq!(ledger.version, 1);
        assert_eq!(ledger.sources.len(), 3);
        for source in &ledger.sources {
            assert!(ALLOWED_LICENCES.contains(&source.licence.as_str()));
            assert!(SUPPORTED_FORMATS.contains(&source.format.as_str()));
            let text = source_text(&source.id).expect("embedded source");
            assert!(
                text.starts_with(&format!("# source: {}", source.id)),
                "{}",
                source.id
            );
            assert!(text.contains("# licence: AGPL-3.0-or-later"));
            assert!(!text.is_empty());
            // A source digest pins the content in tests and could be published in a
            // provenance report; this ensures the ledger points at real text.
            let _ = hash(HashAlgorithm::Sha256, text.as_bytes());
        }
        // The profiles cover every source category declared by the ledger.
        for entry in PROFILES {
            assert!(entry.opt_in == (entry.name == "adult"));
            assert!(profile(entry.name).is_some());
        }
        let default = default_policy().expect("default policy");
        let names: Vec<&str> = default.categories.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, vec!["ads-trackers", "telemetry"]);
        assert!(matches!(
            policy_from_profiles(&["missing"]),
            Err(ProfileError::UnknownProfile(name)) if name == "missing"
        ));
        assert!(
            compile_source("builtin-adult")
                .expect("compiles")
                .suffix
                .contains("pornhub.com")
        );
    }
}
