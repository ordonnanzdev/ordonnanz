//! Rule-set catalogs: the text lists geosite and geoip tags resolve to.
//!
//! The catalog reads one file per tag from a directory:
//!
//! - `geosite.<tag>.txt` in domain-list format: `domain:` (suffix), `full:` (exact),
//!   `keyword:`, a bare name (suffix), `#` comments, optional `@attribute` suffixes;
//! - `geoip.<tag>.txt` in CIDR format, one prefix per line;
//! - `<tag>.txt` is treated as a domain list.
//!
//! Invariants: an entry the catalog cannot compile (`regexp:` text entries, `include:`) is an
//! error with the file and line, not a silently ignored line; a tag is matched case-insensitively.
//! Binary SRS, Xray geosite protobuf and source-JSON expression entries compile into
//! [`DomainPatterns`].

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use ipnet::IpNet;
use serde::Deserialize;

/// Bounded domain expressions compiled when the binary catalog entry loads.
#[derive(Debug, Clone)]
pub struct DomainPatterns(pub(crate) regex::RegexSet);

impl DomainPatterns {
    pub(crate) fn compile(patterns: Vec<String>) -> Result<Self, regex::Error> {
        regex::RegexSetBuilder::new(patterns)
            .size_limit(8 * 1024 * 1024)
            .build()
            .map(Self)
    }

    pub(crate) fn patterns(&self) -> &[String] {
        self.0.patterns()
    }
}

impl PartialEq for DomainPatterns {
    fn eq(&self, other: &Self) -> bool {
        self.0.patterns() == other.0.patterns()
    }
}

impl Eq for DomainPatterns {}

/// A compiled rule-set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSet {
    /// Exact domains.
    pub domains: Vec<String>,
    /// Suffixes, without a leading dot.
    pub suffixes: Vec<String>,
    /// Substrings.
    pub keywords: Vec<String>,
    /// Domain expressions from binary SRS, Xray geosite or source-JSON rules.
    pub patterns: Option<DomainPatterns>,
    /// CIDRs.
    pub cidrs: Vec<IpNet>,
}

impl RuleSet {
    /// Whether this set can match a hostname.
    pub fn has_domains(&self) -> bool {
        !self.domains.is_empty()
            || !self.suffixes.is_empty()
            || !self.keywords.is_empty()
            || self.patterns.is_some()
    }

    /// Whether the set carries no entries.
    pub fn is_empty(&self) -> bool {
        !self.has_domains() && self.cidrs.is_empty()
    }
}

/// Signatures verified by the catalog against independently supplied keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetVerification {
    /// An ORDR v1 Ed25519 signature was verified.
    LegacyEd25519,
    /// Both signatures in an ORDR v2 container were verified.
    HybridEd25519MlDsa65,
}

/// Freshness and provenance metadata for one rule-set sidecar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct RuleSetMetadata {
    /// Operator or upstream source URL.
    #[serde(default)]
    pub source_url: Option<String>,
    /// Published upstream version or commit.
    #[serde(default)]
    pub version: Option<String>,
    /// Generation date in `YYYY-MM-DD` form.
    #[serde(default)]
    pub generated_at: Option<String>,
    /// Signature marker from the source. Use `verification` for checks performed by this catalog.
    #[serde(default)]
    pub signature: Option<String>,
    /// Verified container signature status. Sidecars cannot set this field.
    #[serde(skip)]
    pub verification: Option<RuleSetVerification>,
}

/// Why a list could not be compiled.
#[derive(Debug, thiserror::Error)]
pub enum RuleSetError {
    /// A line uses a prefix this build does not compile yet.
    #[error("{origin}: `{entry}` uses `{kind}:`, which is not compiled yet")]
    UnsupportedEntry {
        /// File and line, or the tag for inline text.
        origin: String,
        /// The line as written.
        entry: String,
        /// The unsupported prefix.
        kind: String,
    },
    /// A CIDR did not parse.
    #[error("{origin}: `{entry}` is not a CIDR")]
    InvalidCidr {
        /// File and line.
        origin: String,
        /// The line as written.
        entry: String,
    },
    /// A domain expression could not compile.
    #[error("{origin}: invalid domain regular expression: {reason}")]
    InvalidPattern {
        /// File and line, or the tag.
        origin: String,
        /// Compiler message.
        reason: String,
    },
    /// A sidecar metadata file is malformed.
    #[error("{origin}: invalid rule-set metadata: {reason}")]
    InvalidMetadata {
        /// File path.
        origin: String,
        /// What is wrong.
        reason: String,
    },
    /// A file could not be read.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A binary rule-set container is malformed.
    #[error("{origin}: invalid binary rule-set: {reason}")]
    InvalidBinary {
        /// Container or tag name.
        origin: String,
        /// What is wrong.
        reason: String,
    },
    /// A binary rule-set uses a feature this importer cannot represent natively.
    #[error("{origin}: unsupported binary rule-set feature: {feature}")]
    UnsupportedFeature {
        /// Container or tag name.
        origin: String,
        /// Unsupported feature.
        feature: String,
    },
    /// A `.ordr` container failed digest or signature verification.
    #[error("{origin}: rule-set signature verification failed")]
    InvalidSignature {
        /// Container name.
        origin: String,
    },
}

/// The set of rule-sets a configuration may reference.
#[derive(Debug, Default)]
pub struct RuleSetCatalog {
    pub(crate) sets: HashMap<String, RuleSet>,
    pub(crate) metadata: HashMap<String, RuleSetMetadata>,
}

impl RuleSetCatalog {
    /// An empty catalog.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or replace a set parsed from domain-list text.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError`] for an entry this build cannot compile.
    pub fn insert_domain_list(
        &mut self,
        tag: &str,
        text: &str,
        origin: &str,
    ) -> Result<(), RuleSetError> {
        let tag = normalize(tag);
        self.clear_verified_metadata(&tag);
        let set = self.sets.entry(tag).or_default();
        parse_domain_list(set, text, origin)
    }

    /// Add or replace domain expressions under `tag`, merging existing expressions.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError::InvalidPattern`] when an expression is invalid or the
    /// compiled set exceeds the size limit.
    pub fn insert_domain_patterns(
        &mut self,
        tag: &str,
        patterns: &[String],
        origin: &str,
    ) -> Result<(), RuleSetError> {
        if patterns.is_empty() {
            return Ok(());
        }
        let tag = normalize(tag);
        let mut combined = self
            .sets
            .get(&tag)
            .and_then(|set| set.patterns.as_ref())
            .map(|set| set.patterns().to_vec())
            .unwrap_or_default();
        combined.extend(patterns.iter().cloned());
        let compiled =
            DomainPatterns::compile(combined).map_err(|error| RuleSetError::InvalidPattern {
                origin: origin.to_string(),
                reason: error.to_string(),
            })?;
        self.clear_verified_metadata(&tag);
        self.sets.entry(tag).or_default().patterns = Some(compiled);
        Ok(())
    }

    /// Add or replace a set parsed from CIDR text.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError`] for a line that is not a CIDR.
    pub fn insert_cidr_list(
        &mut self,
        tag: &str,
        text: &str,
        origin: &str,
    ) -> Result<(), RuleSetError> {
        let tag = normalize(tag);
        self.clear_verified_metadata(&tag);
        let set = self.sets.entry(tag).or_default();
        parse_cidr_list(set, text, origin)
    }

    /// Attach metadata parsed from a sidecar JSON document to `tag`.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError::InvalidMetadata`] when the JSON is malformed.
    pub fn insert_metadata(
        &mut self,
        tag: &str,
        json: &str,
        origin: &str,
    ) -> Result<(), RuleSetError> {
        let metadata: RuleSetMetadata =
            serde_json::from_str(json).map_err(|error| RuleSetError::InvalidMetadata {
                origin: origin.to_string(),
                reason: error.to_string(),
            })?;
        self.metadata.insert(normalize(tag), metadata);
        Ok(())
    }

    pub(crate) fn insert_unsigned_set(&mut self, tag: String, set: RuleSet) {
        self.clear_verified_metadata(&tag);
        self.sets.insert(tag, set);
    }

    fn clear_verified_metadata(&mut self, tag: &str) {
        if self
            .metadata
            .get(tag)
            .is_some_and(|metadata| metadata.verification.is_some())
        {
            self.metadata.remove(tag);
        }
    }

    /// Metadata installed for a tag, when a sidecar file was loaded.
    pub fn metadata(&self, tag: &str) -> Option<&RuleSetMetadata> {
        self.metadata.get(&normalize(tag))
    }

    /// Load every `*.txt` and `*.meta.json` in a directory, using the file name to type it.
    ///
    /// Sidecars are named `<tag>.meta.json` (for example `ir.meta.json`) and carry
    /// freshness/provenance fields for the set with the same tag.
    ///
    /// # Errors
    ///
    /// Returns [`RuleSetError`] when a file cannot be read or an entry cannot be compiled.
    pub fn load_dir(&mut self, directory: &Path) -> Result<usize, RuleSetError> {
        let entries = fs::read_dir(directory).map_err(|source| RuleSetError::Io {
            path: directory.display().to_string(),
            source,
        })?;

        let mut loaded = 0;
        for entry in entries {
            let entry = entry.map_err(|source| RuleSetError::Io {
                path: directory.display().to_string(),
                source,
            })?;
            let path = entry.path();
            let file_name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or_default()
                .to_string();
            if let Some(tag) = file_name.strip_suffix(".meta.json") {
                let text = fs::read_to_string(&path).map_err(|source| RuleSetError::Io {
                    path: path.display().to_string(),
                    source,
                })?;
                self.insert_metadata(tag, &text, &path.display().to_string())?;
                continue;
            }
            if path.extension().and_then(|value| value.to_str()) != Some("txt") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|value| value.to_str()) else {
                continue;
            };
            let text = fs::read_to_string(&path).map_err(|source| RuleSetError::Io {
                path: path.display().to_string(),
                source,
            })?;
            let origin = path.display().to_string();

            if let Some(tag) = stem.strip_prefix("geosite.") {
                self.insert_domain_list(tag, &text, &origin)?;
            } else if let Some(tag) = stem.strip_prefix("geoip.") {
                self.insert_cidr_list(tag, &text, &origin)?;
            } else {
                self.insert_domain_list(stem, &text, &origin)?;
            }
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Look a set up, case-insensitively.
    pub fn get(&self, tag: &str) -> Option<&RuleSet> {
        self.sets.get(&normalize(tag))
    }

    /// Whether a tag exists.
    pub fn contains(&self, tag: &str) -> bool {
        self.sets.contains_key(&normalize(tag))
    }

    /// Every tag in the catalog.
    pub fn tags(&self) -> Vec<&str> {
        let mut tags: Vec<&str> = self.sets.keys().map(String::as_str).collect();
        tags.sort_unstable();
        tags
    }

    /// Number of sets.
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    /// Whether the catalog is empty.
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}

fn normalize(tag: &str) -> String {
    tag.trim().to_ascii_lowercase()
}

fn parse_domain_list(set: &mut RuleSet, text: &str, origin: &str) -> Result<(), RuleSetError> {
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let origin = format!("{origin}:{}", index + 1);
        let (kind, value) = match line.split_once(':') {
            Some((kind, value)) => (kind, value),
            None => ("domain", line),
        };
        // `example.com@cn` carries an attribute this build ignores.
        let value = value.split('@').next().unwrap_or_default().trim();
        if value.is_empty() {
            continue;
        }

        match kind {
            "domain" => set.suffixes.push(value.to_ascii_lowercase()),
            "full" => set.domains.push(value.to_ascii_lowercase()),
            "keyword" => set.keywords.push(value.to_ascii_lowercase()),
            "regexp" | "include" => {
                return Err(RuleSetError::UnsupportedEntry {
                    origin,
                    entry: line.to_string(),
                    kind: kind.to_string(),
                });
            }
            _ => {
                return Err(RuleSetError::UnsupportedEntry {
                    origin,
                    entry: line.to_string(),
                    kind: kind.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn parse_cidr_list(set: &mut RuleSet, text: &str, origin: &str) -> Result<(), RuleSetError> {
    for (index, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let origin = format!("{origin}:{}", index + 1);
        let parsed = line
            .parse::<IpNet>()
            .map_err(|_| RuleSetError::InvalidCidr {
                origin,
                entry: line.to_string(),
            })?;
        set.cidrs.push(parsed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_domain_list_compiles_its_prefixes_comments_and_attributes() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_domain_list(
                "ir",
                "# Iranian destinations\n\
                 domain:example.ir\n\
                 full:only.example.ir\n\
                 keyword:telegram\n\
                 bare.example.ir\n\
                 attributed.example.ir@cn\n",
                "inline",
            )
            .expect("compiles");

        let set = catalog.get("IR").expect("tags are case-insensitive");
        assert_eq!(
            set.suffixes,
            vec!["example.ir", "bare.example.ir", "attributed.example.ir"]
        );
        assert_eq!(set.domains, vec!["only.example.ir"]);
        assert_eq!(set.keywords, vec!["telegram"]);
        assert!(set.cidrs.is_empty());
    }

    #[test]
    fn a_cidr_list_compiles() {
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_cidr_list(
                "ir",
                "5.22.0.0/16\n2a01:5ec0::/32 # an IPv6 block\n",
                "inline",
            )
            .expect("compiles");
        assert_eq!(catalog.get("ir").expect("exists").cidrs.len(), 2);
    }

    #[test]
    fn unsupported_entries_are_named_not_ignored() {
        for entry in ["regexp:^ads\\.", "include:other"] {
            let mut catalog = RuleSetCatalog::new();
            let error = catalog
                .insert_domain_list("x", entry, "inline")
                .expect_err("must refuse");
            assert!(matches!(error, RuleSetError::UnsupportedEntry { .. }));
        }
    }

    #[test]
    fn a_bad_cidr_names_the_line() {
        let mut catalog = RuleSetCatalog::new();
        let error = catalog
            .insert_cidr_list("x", "not-a-cidr\n", "f.txt")
            .expect_err("must refuse");
        assert!(matches!(error, RuleSetError::InvalidCidr { origin, .. } if origin == "f.txt:1"));
    }

    #[test]
    fn a_directory_loads_by_file_name() {
        let directory = std::env::temp_dir().join(format!("ordonnanz-sets-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("creates the directory");
        std::fs::write(directory.join("geosite.ir.txt"), "domain:example.ir\n")
            .expect("writes the domain list");
        std::fs::write(directory.join("geoip.ir.txt"), "5.22.0.0/16\n")
            .expect("writes the cidr list");

        let mut catalog = RuleSetCatalog::new();
        let loaded = catalog.load_dir(&directory).expect("loads");
        assert_eq!(loaded, 2);
        let set = catalog.get("ir").expect("exists");
        assert_eq!(set.suffixes, vec!["example.ir"]);
        assert_eq!(set.cidrs.len(), 1);

        let _ = std::fs::remove_dir_all(&directory);
    }
}
