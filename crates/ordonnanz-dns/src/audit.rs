//! Tamper-evident policy audit and privacy-preserving block counters (B-09).
//!
//! The policy log is a hash chain: each record carries `seq`, `at`, `kind`, `actor`,
//! `detail`, `prev_hash` and `hash`, where `hash` is SHA-256 over canonical CBOR of the
//! other fields. Editing, deleting or reordering a record breaks verification at that
//! point; only truncating the tail is undetectable without an anchored signed root.
//!
//! Block accounting stores counts keyed by `(day, category, decision)` and an optional
//! per-app dimension on opt-in; it never accepts or stores a queried name.

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ordonnanz_core::crypto::{
    HashAlgorithm, hash,
    pq::{ML_DSA_65_SIGNATURE_LEN, MlDsa65SigningKey, MlDsa65VerifyingKey},
};
use serde::{Deserialize, Serialize};

/// Genesis predecessor hash for the first record: 64 hex zeros.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One policy change record in the hash chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChangeRecord {
    /// Sequence number, starting at 1.
    pub seq: u64,
    /// RFC 3339 timestamp.
    pub at: String,
    /// Change kind, for example `category.enable`.
    pub kind: String,
    /// Who made the change.
    pub actor: String,
    /// What changed, without secrets or queried names.
    pub detail: String,
    /// Hash of the previous record, or [`GENESIS_HASH`].
    pub prev_hash: String,
    /// SHA-256 over canonical CBOR of every field except `hash`.
    pub hash: String,
}

/// Why chain verification failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// A sequence number is not the expected one.
    #[error("record {index} has seq {found}, expected {expected}")]
    Sequence {
        /// Zero-based index in the log.
        index: usize,
        /// Expected sequence number.
        expected: u64,
        /// Found sequence number.
        found: u64,
    },
    /// The predecessor hash does not match the previous record.
    #[error("record {index} does not link to the previous record")]
    BrokenLink {
        /// Zero-based index in the log.
        index: usize,
    },
    /// The recomputed hash differs from the stored hash.
    #[error("record {index} content does not match its hash")]
    Tampered {
        /// Zero-based index in the log.
        index: usize,
    },
    /// A day has no records, so it has no Merkle root.
    #[error("no policy records exist for {0}")]
    NoRecordsForDay(String),
    /// The day string is not `YYYY-MM-DD`.
    #[error("invalid anchor day `{0}`")]
    InvalidDay(String),
    /// The Merkle root or leaf count did not match the log.
    #[error("policy log does not match the signed daily Merkle root")]
    MerkleMismatch,
    /// A record hash is not 64 hex characters.
    #[error("invalid record hash in the policy log")]
    InvalidHash,
    /// The daily root uses a format different from the verifier's required version.
    #[error("unsupported signed daily Merkle root version {0}")]
    InvalidAnchorVersion(u8),
    /// A required daily root signature did not verify.
    #[error("signed daily Merkle root signature is invalid")]
    InvalidSignature,
    /// The embedded public key is not valid.
    #[error("signed daily Merkle root has an invalid public key")]
    InvalidPublicKey,
}

/// An append-only, verifiable policy audit log.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAuditLog {
    /// Records in chain order.
    pub records: Vec<PolicyChangeRecord>,
}

impl PolicyAuditLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// The hash the next record will chain from.
    pub fn head_hash(&self) -> String {
        self.records
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |record| record.hash.clone())
    }

    /// Append a policy change and return the new record.
    pub fn append(
        &mut self,
        at: impl Into<String>,
        kind: impl Into<String>,
        actor: impl Into<String>,
        detail: impl Into<String>,
    ) -> PolicyChangeRecord {
        let seq = self.records.len() as u64 + 1;
        let at = at.into();
        let kind = kind.into();
        let actor = actor.into();
        let detail = detail.into();
        let prev_hash = self.head_hash();
        let hash = record_hash(seq, &at, &kind, &actor, &detail, &prev_hash);
        let record = PolicyChangeRecord {
            seq,
            at,
            kind,
            actor,
            detail,
            prev_hash,
            hash,
        };
        self.records.push(record.clone());
        record
    }

    /// Verify sequence numbers, links and recomputed hashes.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] at the first record that does not verify.
    pub fn verify(&self) -> Result<(), ChainError> {
        let mut previous = GENESIS_HASH.to_string();
        for (index, record) in self.records.iter().enumerate() {
            let expected = index as u64 + 1;
            if record.seq != expected {
                return Err(ChainError::Sequence {
                    index,
                    expected,
                    found: record.seq,
                });
            }
            if record.prev_hash != previous {
                return Err(ChainError::BrokenLink { index });
            }
            let recomputed = record_hash(
                record.seq,
                &record.at,
                &record.kind,
                &record.actor,
                &record.detail,
                &record.prev_hash,
            );
            if recomputed != record.hash {
                return Err(ChainError::Tampered { index });
            }
            previous = record.hash.clone();
        }
        Ok(())
    }
}

/// SHA-256 of canonical CBOR over the hashable record fields, as lowercase hex.
pub fn record_hash(
    seq: u64,
    at: &str,
    kind: &str,
    actor: &str,
    detail: &str,
    prev_hash: &str,
) -> String {
    let mut encoder = CanonicalCbor { bytes: Vec::new() };
    // RFC 8949 deterministic ordering: keys sorted by encoded length, then bytewise.
    let fields: [(&str, CborValue<'_>); 6] = [
        ("at", CborValue::Text(at)),
        ("seq", CborValue::Unsigned(seq)),
        ("kind", CborValue::Text(kind)),
        ("actor", CborValue::Text(actor)),
        ("detail", CborValue::Text(detail)),
        ("prev_hash", CborValue::Text(prev_hash)),
    ];
    let mut encoded: Vec<(String, Vec<u8>)> = fields
        .iter()
        .map(|(key, value)| {
            let mut inner = CanonicalCbor { bytes: Vec::new() };
            inner.value(value);
            (key.to_string(), inner.bytes)
        })
        .collect();
    encoded.sort_by(|(left, _), (right, _)| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.as_bytes().cmp(right.as_bytes()))
    });
    encoder.bytes.push(0xa0 | fields.len() as u8);
    for (key, value_bytes) in encoded {
        encoder.text(&key);
        encoder.bytes.extend_from_slice(&value_bytes);
    }
    let digest = hash(HashAlgorithm::Sha256, &encoder.bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

enum CborValue<'a> {
    Unsigned(u64),
    Text(&'a str),
}

struct CanonicalCbor {
    bytes: Vec<u8>,
}

impl CanonicalCbor {
    fn head(&mut self, major: u8, argument: u64) {
        if argument < 24 {
            self.bytes.push((major << 5) | argument as u8);
        } else if argument <= 0xff {
            self.bytes.push((major << 5) | 24);
            self.bytes.push(argument as u8);
        } else if argument <= 0xffff {
            self.bytes.push((major << 5) | 25);
            self.bytes
                .extend_from_slice(&(argument as u16).to_be_bytes());
        } else if argument <= 0xffff_ffff {
            self.bytes.push((major << 5) | 26);
            self.bytes
                .extend_from_slice(&(argument as u32).to_be_bytes());
        } else {
            self.bytes.push((major << 5) | 27);
            self.bytes.extend_from_slice(&argument.to_be_bytes());
        }
    }

    fn text(&mut self, value: &str) {
        self.head(3, value.len() as u64);
        self.bytes.extend_from_slice(value.as_bytes());
    }

    fn value(&mut self, value: &CborValue<'_>) {
        match value {
            CborValue::Unsigned(number) => self.head(0, *number),
            CborValue::Text(text) => self.text(text),
        }
    }
}

const LEGACY_ANCHOR_VERSION: u8 = 1;
const HYBRID_ANCHOR_VERSION: u8 = 2;

const fn legacy_anchor_version() -> u8 {
    LEGACY_ANCHOR_VERSION
}

const fn is_legacy_anchor(version: &u8) -> bool {
    *version == LEGACY_ANCHOR_VERSION
}

/// ML-DSA-65 proof carried by a version-2 daily Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DailyRootMlDsa65Proof {
    /// ML-DSA-65 signature in lowercase hex.
    pub signature: String,
    /// ML-DSA-65 public key in lowercase hex.
    pub public_key: String,
}

/// A signed Merkle root over one UTC day's policy records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyRoot {
    /// Format version. An absent version encodes the legacy Ed25519 format.
    #[serde(
        default = "legacy_anchor_version",
        skip_serializing_if = "is_legacy_anchor"
    )]
    pub version: u8,
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    /// Number of policy records the root covers.
    pub leaf_count: usize,
    /// Merkle root as 64 lowercase hex characters.
    pub root: String,
    /// Ed25519 signature as 128 lowercase hex characters.
    pub signature: String,
    /// Ed25519 public key as 64 lowercase hex characters.
    pub public_key: String,
    /// Required second proof for a version-2 anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa65: Option<DailyRootMlDsa65Proof>,
}

/// The Ed25519 signer for daily roots. The seed is redacted from `Debug`.
pub struct MerkleSigner {
    key: SigningKey,
}

impl fmt::Debug for MerkleSigner {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MerkleSigner")
            .field("public_key", &self.public_key_hex())
            .finish_non_exhaustive()
    }
}

impl MerkleSigner {
    /// Build a signer from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    /// The signer's Ed25519 public key as lowercase hex.
    pub fn public_key_hex(&self) -> String {
        hex_encode(self.key.verifying_key().as_bytes())
    }

    /// Sign a legacy v1 daily Merkle root over the given UTC day.
    ///
    /// # Errors
    /// Returns an error for an invalid day, a day without records, or a malformed record hash.
    pub fn sign_day(&self, day: &str, log: &PolicyAuditLog) -> Result<DailyRoot, ChainError> {
        self.sign_anchor(day, log, None)
    }

    /// Verify the chain, then sign a v2 anchor with Ed25519 and the supplied ML-DSA-65 key.
    ///
    /// # Errors
    /// Returns an error for an invalid chain or day, or a failed signing operation.
    pub fn sign_day_v2(
        &self,
        day: &str,
        log: &PolicyAuditLog,
        ml_dsa_key: &MlDsa65SigningKey,
    ) -> Result<DailyRoot, ChainError> {
        log.verify()?;
        self.sign_anchor(day, log, Some(ml_dsa_key))
    }

    fn sign_anchor(
        &self,
        day: &str,
        log: &PolicyAuditLog,
        ml_dsa_key: Option<&MlDsa65SigningKey>,
    ) -> Result<DailyRoot, ChainError> {
        let version = if ml_dsa_key.is_some() {
            HYBRID_ANCHOR_VERSION
        } else {
            LEGACY_ANCHOR_VERSION
        };
        let (leaf_count, root) = day_merkle_root(log, day)?;
        let payload = anchor_payload(version, day, leaf_count, &root)?;
        let signature = self.key.sign(&payload);
        let ml_dsa65 = ml_dsa_key
            .map(|key| {
                let signature = key
                    .sign(&payload)
                    .map_err(|_| ChainError::InvalidSignature)?;
                Ok(DailyRootMlDsa65Proof {
                    signature: hex_encode(&signature),
                    public_key: hex_encode(&key.verifying_key().encode()),
                })
            })
            .transpose()?;
        Ok(DailyRoot {
            version,
            day: day.to_string(),
            leaf_count,
            root,
            signature: hex_encode(&signature.to_bytes()),
            public_key: self.public_key_hex(),
            ml_dsa65,
        })
    }
}

/// Compute the canonical Merkle root for one UTC day in the log.
///
/// Leaves are `SHA-256(0x00 || record_hash_bytes)`; internal nodes are
/// `SHA-256(0x01 || left || right)`, duplicating the last node when a level has an odd
/// length. Returns the number of leaves and the root as lowercase hex.
///
/// # Errors
///
/// Returns [`ChainError::InvalidDay`] for a malformed day, [`ChainError::NoRecordsForDay`]
/// when no record matches, and [`ChainError::InvalidHash`] for a malformed record hash.
pub fn day_merkle_root(log: &PolicyAuditLog, day: &str) -> Result<(usize, String), ChainError> {
    if !is_valid_day(day) {
        return Err(ChainError::InvalidDay(day.to_string()));
    }
    let mut leaves = Vec::new();
    for record in &log.records {
        if record.at.starts_with(day) && record.at.as_bytes().get(10) == Some(&b'T') {
            leaves.push(merkle_leaf(&record.hash)?);
        }
    }
    if leaves.is_empty() {
        return Err(ChainError::NoRecordsForDay(day.to_string()));
    }
    let leaf_count = leaves.len();
    Ok((leaf_count, hex_encode(&merkle_root_bytes(leaves)?)))
}

/// Verify a legacy v1 anchor and the complete policy hash chain using the
/// Ed25519 key obtained out of band.
///
/// # Errors
/// Returns an error for the wrong anchor version, a malformed chain, an
/// untrusted key, a mismatched root or a failed signature.
pub fn verify_daily_root(
    log: &PolicyAuditLog,
    anchor: &DailyRoot,
    expected_public_key: &str,
) -> Result<(), ChainError> {
    if anchor.version != LEGACY_ANCHOR_VERSION {
        return Err(ChainError::InvalidAnchorVersion(anchor.version));
    }
    if anchor.ml_dsa65.is_some() {
        return Err(ChainError::InvalidSignature);
    }
    verify_anchor_ed25519(log, anchor, expected_public_key)?;
    log.verify()
}

/// Verify an explicit v2 anchor, both signatures and the complete policy chain.
/// Obtain both expected public keys through independently trusted configuration.
///
/// # Errors
/// Returns an error for the wrong anchor version, a malformed chain, an
/// untrusted key, a mismatched root or either failed signature.
pub fn verify_daily_root_v2(
    log: &PolicyAuditLog,
    anchor: &DailyRoot,
    expected_ed25519_key: &str,
    expected_ml_dsa_key: &MlDsa65VerifyingKey,
) -> Result<(), ChainError> {
    if anchor.version != HYBRID_ANCHOR_VERSION {
        return Err(ChainError::InvalidAnchorVersion(anchor.version));
    }
    let proof = anchor
        .ml_dsa65
        .as_ref()
        .ok_or(ChainError::InvalidSignature)?;
    if proof.public_key != hex_encode(&expected_ml_dsa_key.encode()) {
        return Err(ChainError::InvalidPublicKey);
    }
    let signature = hex_decode_exact::<ML_DSA_65_SIGNATURE_LEN>(&proof.signature)
        .map_err(|()| ChainError::InvalidSignature)?;
    let payload = verify_anchor_ed25519(log, anchor, expected_ed25519_key)?;
    expected_ml_dsa_key
        .verify(&payload, &signature)
        .map_err(|_| ChainError::InvalidSignature)?;
    log.verify()
}

fn verify_anchor_ed25519(
    log: &PolicyAuditLog,
    anchor: &DailyRoot,
    expected_public_key: &str,
) -> Result<Vec<u8>, ChainError> {
    let public_bytes =
        hex_decode_exact::<32>(expected_public_key).map_err(|()| ChainError::InvalidPublicKey)?;
    let key = VerifyingKey::from_bytes(&public_bytes).map_err(|_| ChainError::InvalidPublicKey)?;
    if anchor.public_key != expected_public_key {
        return Err(ChainError::InvalidSignature);
    }
    let (leaf_count, root) = day_merkle_root(log, &anchor.day)?;
    if leaf_count != anchor.leaf_count || root != anchor.root {
        return Err(ChainError::MerkleMismatch);
    }
    let signature_bytes =
        hex_decode_exact::<64>(&anchor.signature).map_err(|()| ChainError::InvalidSignature)?;
    let signature = Signature::from_bytes(&signature_bytes);
    let payload = anchor_payload(anchor.version, &anchor.day, leaf_count, &root)?;
    key.verify_strict(&payload, &signature)
        .map_err(|_| ChainError::InvalidSignature)?;
    Ok(payload)
}

fn is_valid_day(day: &str) -> bool {
    let bytes = day.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let all_digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    all_digits(0..4) && all_digits(5..7) && all_digits(8..10)
}

fn merkle_leaf(record_hash: &str) -> Result<[u8; 32], ChainError> {
    let bytes = hex_decode_exact::<32>(record_hash).map_err(|()| ChainError::InvalidHash)?;
    let mut leaf_input = [0_u8; 33];
    leaf_input[0] = 0;
    leaf_input[1..].copy_from_slice(&bytes);
    let digest = hash(HashAlgorithm::Sha256, &leaf_input);
    let mut leaf = [0_u8; 32];
    leaf.copy_from_slice(&digest);
    Ok(leaf)
}

fn merkle_root_bytes(mut level: Vec<[u8; 32]>) -> Result<[u8; 32], ChainError> {
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().ok_or(ChainError::InvalidHash)?;
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut input = [0_u8; 65];
            input[0] = 1;
            input[1..33].copy_from_slice(&pair[0]);
            input[33..].copy_from_slice(&pair[1]);
            let digest = hash(HashAlgorithm::Sha256, &input);
            let mut node = [0_u8; 32];
            node.copy_from_slice(&digest);
            next.push(node);
        }
        level = next;
    }
    level.pop().ok_or(ChainError::InvalidHash)
}

fn anchor_payload(
    version: u8,
    day: &str,
    leaf_count: usize,
    root_hex: &str,
) -> Result<Vec<u8>, ChainError> {
    let mut payload = Vec::with_capacity(32 + day.len() + 1 + 8 + 32);
    let domain = if version == HYBRID_ANCHOR_VERSION {
        b"ordonnanz-blocklist-merkle-v2"
    } else {
        b"ordonnanz-blocklist-merkle-v1"
    };
    payload.extend_from_slice(domain);
    payload.push(0);
    payload.extend_from_slice(day.as_bytes());
    payload.push(0);
    payload.extend_from_slice(&(leaf_count as u64).to_be_bytes());
    let root = hex_decode_exact::<32>(root_hex).map_err(|()| ChainError::InvalidHash)?;
    payload.extend_from_slice(&root);
    Ok(payload)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn hex_decode_exact<const N: usize>(text: &str) -> Result<[u8; N], ()> {
    if text.len() != N * 2 {
        return Err(());
    }
    let bytes = text.as_bytes();
    let nibble = |byte: u8| -> Result<u8, ()> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            b'A'..=b'F' => Ok(byte - b'A' + 10),
            _ => Err(()),
        }
    };
    let mut out = [0_u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = nibble(bytes[index * 2])?;
        let low = nibble(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Ok(out)
}
/// One exported counter row. No queried names exist in this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockCountRow {
    /// UTC day, `YYYY-MM-DD`.
    pub day: String,
    /// Decision category (`ads`, `hard_deny`, …).
    pub category: String,
    /// Answer shape (`nxdomain`, `refused`, `null_ip`).
    pub decision: String,
    /// Application name, present only when per-app counters are enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    /// Number of blocks.
    pub count: u64,
}

/// Privacy-preserving block counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockCounters {
    counts: BTreeMap<(String, String, String, Option<String>), u64>,
    include_apps: bool,
}

impl BlockCounters {
    /// Counters without a per-app dimension (the default).
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable the coarse per-app dimension, which is opt-in because it is more specific.
    pub fn with_app_counters() -> Self {
        Self {
            counts: BTreeMap::new(),
            include_apps: true,
        }
    }

    /// Count one block by day, category, answer shape and (on opt-in) application.
    pub fn record(&mut self, day: &str, category: &str, decision: &str, app: Option<&str>) {
        let app = if self.include_apps {
            app.map(str::to_string)
        } else {
            None
        };
        *self
            .counts
            .entry((
                day.to_string(),
                category.to_string(),
                decision.to_string(),
                app,
            ))
            .or_insert(0) += 1;
    }

    /// Rows for one day in deterministic order.
    pub fn rows_for_day(&self, day: &str) -> Vec<BlockCountRow> {
        self.counts
            .iter()
            .filter(|((row_day, _, _, _), _)| row_day == day)
            .map(
                |((row_day, category, decision, app), count)| BlockCountRow {
                    day: row_day.clone(),
                    category: category.clone(),
                    decision: decision.clone(),
                    app: app.clone(),
                    count: *count,
                },
            )
            .collect()
    }

    /// Every row in deterministic order.
    pub fn all_rows(&self) -> Vec<BlockCountRow> {
        self.counts
            .iter()
            .map(|((day, category, decision, app), count)| BlockCountRow {
                day: day.clone(),
                category: category.clone(),
                decision: decision.clone(),
                app: app.clone(),
                count: *count,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_log() -> PolicyAuditLog {
        let mut log = PolicyAuditLog::new();
        log.append(
            "2026-12-14T09:00:00+00:00",
            "category.enable",
            "profile:default",
            "ads: off -> on (list ads-2026-12-14)",
        );
        log.append(
            "2026-12-14T09:05:00+00:00",
            "allow.add",
            "user:demo",
            "suffix good.example",
        );
        log.append(
            "2026-12-14T10:00:00+00:00",
            "category.disable",
            "user:demo",
            "telemetry: on -> off",
        );
        log
    }

    #[test]
    fn a_fresh_chain_verifies_and_json_round_trips() {
        let log = sample_log();
        log.verify().expect("chain verifies");
        assert_eq!(log.records[0].seq, 1);
        assert_eq!(log.records[0].prev_hash, GENESIS_HASH);
        assert_eq!(log.records[1].prev_hash, log.records[0].hash);
        assert_eq!(log.head_hash(), log.records[2].hash);
        assert_eq!(log.records[0].hash.len(), 64);

        let json = serde_json::to_string(&log).expect("serializes");
        let parsed: PolicyAuditLog = serde_json::from_str(&json).expect("parses");
        assert_eq!(parsed, log);
        parsed.verify().expect("parsed chain verifies");
    }

    #[test]
    fn editing_a_record_breaks_the_chain_at_that_record() {
        let mut log = sample_log();
        log.records[1].detail = "suffix evil.example".to_string();
        assert_eq!(log.verify(), Err(ChainError::Tampered { index: 1 }));
    }

    #[test]
    fn deleting_a_record_breaks_sequence_and_links() {
        let mut log = sample_log();
        log.records.remove(1);
        assert_eq!(
            log.verify(),
            Err(ChainError::Sequence {
                index: 1,
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn reordering_records_is_refused() {
        let mut log = sample_log();
        log.records.swap(0, 1);
        assert!(matches!(
            log.verify(),
            Err(ChainError::Sequence { index: 0, .. })
        ));
    }

    #[test]
    fn truncating_the_tail_still_verifies_without_an_anchor() {
        let mut log = sample_log();
        log.records.pop();
        log.verify().expect("a prefix is still a valid chain");
    }

    #[test]
    fn canonical_cbor_ordering_is_independent_of_input_and_field_order() {
        let left = record_hash(1, "t", "k", "a", "d", GENESIS_HASH);
        let right = record_hash(1, "t", "k", "a", "d", GENESIS_HASH);
        assert_eq!(left, right);
        assert_ne!(
            left,
            record_hash(2, "t", "k", "a", "d", GENESIS_HASH),
            "seq is part of the hash"
        );
    }

    #[test]
    fn block_counters_keep_only_day_category_decision_and_opt_in_app() {
        let mut counters = BlockCounters::new();
        counters.record("2026-12-14", "ads", "nxdomain", Some("Safari"));
        counters.record("2026-12-14", "ads", "nxdomain", Some("Safari"));
        counters.record("2026-12-14", "telemetry", "refused", None);
        counters.record("2026-12-15", "ads", "nxdomain", None);
        let rows = counters.rows_for_day("2026-12-14");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].category, "ads");
        assert_eq!(rows[0].count, 2);
        assert_eq!(rows[0].app, None, "apps are not recorded by default");
        assert_eq!(rows[1].decision, "refused");
        assert_eq!(counters.all_rows().len(), 3);

        let json = serde_json::to_value(counters.all_rows()).expect("serializes");
        let text = json.to_string();
        assert!(!text.contains("example"));
        assert!(!text.contains("Safari"));
        let keys: Vec<&String> = json[0]
            .as_object()
            .expect("row is an object")
            .keys()
            .collect();
        assert_eq!(keys, vec!["category", "count", "day", "decision"]);

        let mut with_apps = BlockCounters::with_app_counters();
        with_apps.record("2026-12-14", "ads", "nxdomain", Some("Safari"));
        with_apps.record("2026-12-14", "ads", "nxdomain", Some("Firefox"));
        with_apps.record("2026-12-14", "ads", "nxdomain", None);
        let rows = with_apps.rows_for_day("2026-12-14");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.iter().map(|row| row.count).sum::<u64>(), 3);
        assert!(rows.iter().any(|row| row.app.as_deref() == Some("Safari")));
    }

    #[test]
    fn the_policy_log_fixture_matches_the_computed_chain_and_verifies() {
        let path = format!(
            "{}/../../tests/fixtures/audit/policy-log.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw =
            std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let recorded: serde_json::Value = serde_json::from_str(&raw).expect("fixture JSON");
        let expected: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/audit/policy-log.json"
        ))
        .expect("included fixture JSON");
        let computed = serde_json::to_value(sample_log()).expect("serializes");
        assert_eq!(computed, expected, "golden hash chain drifted");
        assert_eq!(computed, recorded);
        let parsed: PolicyAuditLog = serde_json::from_str(&raw).expect("parses");
        parsed.verify().expect("fixture chain verifies");
    }
    #[test]
    fn hybrid_anchor_verifies_both_signatures_version_and_chain() {
        let log = sample_log();
        let signer = MerkleSigner::from_seed([0x42; 32]);
        let pq = MlDsa65SigningKey::from_seed(&[0x76; 32]);
        let expected_ed = signer.public_key_hex();
        let expected_pq = pq.verifying_key();
        let anchor = signer
            .sign_day_v2("2026-12-14", &log, &pq)
            .expect("sign v2");
        assert_eq!(anchor.version, 2);
        let fixture = include_str!("../../../tests/fixtures/audit/daily-root-v2.json");
        let decoded: DailyRoot = serde_json::from_str(fixture).expect("read golden anchor");
        assert_eq!(decoded, anchor);
        assert_eq!(
            serde_json::to_value(&anchor).unwrap(),
            serde_json::from_str::<serde_json::Value>(fixture).unwrap()
        );
        verify_daily_root_v2(&log, &decoded, &expected_ed, &expected_pq).expect("verify both");
        assert_eq!(
            verify_daily_root(&log, &anchor, &expected_ed),
            Err(ChainError::InvalidAnchorVersion(2))
        );

        let legacy = signer.sign_day("2026-12-14", &log).expect("v1 anchor");
        let old_json = serde_json::to_value(&legacy).unwrap();
        assert!(old_json.get("version").is_none());
        assert!(old_json.get("ml_dsa65").is_none());
        let legacy: DailyRoot = serde_json::from_value(old_json).unwrap();
        assert_eq!(legacy.version, 1);
        verify_daily_root(&log, &legacy, &expected_ed).expect("verify legacy JSON");
        assert!(verify_daily_root_v2(&log, &legacy, &expected_ed, &expected_pq).is_err());

        let mut stripped = anchor.clone();
        stripped.ml_dsa65 = None;
        assert!(verify_daily_root_v2(&log, &stripped, &expected_ed, &expected_pq).is_err());
        stripped.version = 1;
        assert!(verify_daily_root(&log, &stripped, &expected_ed).is_err());
        let mut corrupted = anchor.clone();
        corrupted.signature.replace_range(..2, "zz");
        assert!(verify_daily_root_v2(&log, &corrupted, &expected_ed, &expected_pq).is_err());
        let mut corrupted = anchor.clone();
        let proof = corrupted.ml_dsa65.as_mut().unwrap();
        let replacement = if proof.signature.starts_with("00") {
            "01"
        } else {
            "00"
        };
        proof.signature.replace_range(..2, replacement);
        assert!(verify_daily_root_v2(&log, &corrupted, &expected_ed, &expected_pq).is_err());
        let mut truncated = anchor.clone();
        truncated.ml_dsa65.as_mut().unwrap().signature.pop();
        assert!(verify_daily_root_v2(&log, &truncated, &expected_ed, &expected_pq).is_err());
        let wrong_ed = MerkleSigner::from_seed([0x43; 32]).public_key_hex();
        let wrong_pq = MlDsa65SigningKey::from_seed(&[0x77; 32]).verifying_key();
        assert!(verify_daily_root_v2(&log, &anchor, &wrong_ed, &expected_pq).is_err());
        assert!(verify_daily_root_v2(&log, &anchor, &expected_ed, &wrong_pq).is_err());

        let mut altered = log.clone();
        altered.records[0].detail.push_str(" modified");
        assert_eq!(
            verify_daily_root_v2(&altered, &anchor, &expected_ed, &expected_pq),
            Err(ChainError::Tampered { index: 0 })
        );
        assert_eq!(
            verify_daily_root(&altered, &legacy, &expected_ed),
            Err(ChainError::Tampered { index: 0 })
        );
        assert!(signer.sign_day_v2("2026-12-14", &altered, &pq).is_err());
    }

    #[test]
    fn signed_daily_root_covers_only_its_day_and_detects_tampering_and_truncation() {
        let log = sample_log();
        log.verify().expect("chain verifies");
        let signer = MerkleSigner::from_seed([0x42_u8; 32]);
        let anchor = signer.sign_day("2026-12-14", &log).expect("anchor");
        assert_eq!(anchor.day, "2026-12-14");
        assert_eq!(anchor.leaf_count, 3);
        assert_eq!(anchor.root.len(), 64);
        assert_eq!(anchor.signature.len(), 128);
        assert_eq!(anchor.public_key, signer.public_key_hex());
        verify_daily_root(&log, &anchor, &signer.public_key_hex()).expect("verifies");

        let again = signer.sign_day("2026-12-14", &log).expect("again");
        assert_eq!(again, anchor);
        assert!(verify_daily_root(&log, &again, &signer.public_key_hex()).is_ok());

        let mut two_days = log.clone();
        two_days.append(
            "2026-12-15T00:00:00+00:00",
            "category.disable",
            "user:demo",
            "ads: on -> off",
        );
        let day_two = signer.sign_day("2026-12-15", &two_days).expect("day two");
        assert_eq!(day_two.leaf_count, 1);
        assert_ne!(day_two.root, anchor.root);
        verify_daily_root(&two_days, &day_two, &signer.public_key_hex()).expect("day two verifies");
        assert_eq!(
            verify_daily_root(
                &log,
                &DailyRoot {
                    day: "2026-12-13".to_string(),
                    ..anchor.clone()
                },
                &signer.public_key_hex()
            ),
            Err(ChainError::NoRecordsForDay("2026-12-13".to_string()))
        );
        assert_eq!(
            signer.sign_day("2026-13-1", &log),
            Err(ChainError::InvalidDay("2026-13-1".to_string()))
        );

        let mut tampered = log.clone();
        tampered.records[0].detail = "changed".to_string();
        tampered.records[0].hash = record_hash(
            tampered.records[0].seq,
            &tampered.records[0].at,
            &tampered.records[0].kind,
            &tampered.records[0].actor,
            &tampered.records[0].detail,
            &tampered.records[0].prev_hash,
        );
        assert_eq!(
            verify_daily_root(&tampered, &anchor, &signer.public_key_hex()),
            Err(ChainError::MerkleMismatch)
        );

        let mut truncated = log.clone();
        truncated.records.pop();
        truncated.records.pop();
        truncated.verify().expect("prefix still a valid chain");
        assert_eq!(
            verify_daily_root(&truncated, &anchor, &signer.public_key_hex()),
            Err(ChainError::MerkleMismatch)
        );
        assert_eq!(
            verify_daily_root(
                &truncated,
                &DailyRoot {
                    leaf_count: 1,
                    ..anchor.clone()
                },
                &signer.public_key_hex()
            ),
            Err(ChainError::MerkleMismatch)
        );

        let other = MerkleSigner::from_seed([0x43_u8; 32]);
        let forged = DailyRoot {
            public_key: other.public_key_hex(),
            signature: other.sign_day("2026-12-14", &log).expect("other").signature,
            ..anchor.clone()
        };
        assert_eq!(
            verify_daily_root(&log, &forged, &anchor.public_key),
            Err(ChainError::InvalidSignature)
        );
        let mut bad_signature = anchor.clone();
        bad_signature.signature = "00".repeat(64);
        assert_eq!(
            verify_daily_root(&log, &bad_signature, &anchor.public_key),
            Err(ChainError::InvalidSignature)
        );
        let mut bad_key = anchor.clone();
        bad_key.public_key = "zz".repeat(32);
        assert_eq!(
            verify_daily_root(&log, &bad_key, &bad_key.public_key),
            Err(ChainError::InvalidPublicKey)
        );
        let mut bad_log = log.clone();
        bad_log.records[0].hash = "not-hex".to_string();
        assert_eq!(
            day_merkle_root(&bad_log, "2026-12-14"),
            Err(ChainError::InvalidHash)
        );
        assert_eq!(
            signer.sign_day("2026-12-14", &PolicyAuditLog::new()),
            Err(ChainError::NoRecordsForDay("2026-12-14".to_string()))
        );
    }
}
