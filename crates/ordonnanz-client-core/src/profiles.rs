//! Client profiles: what a connection is, which one is active, and rollback.
//!
//! Invariants: a profile that fails validation never becomes current, and the previously
//! active pointer keeps running; switching validates the whole detour chain (members exist,
//! no cycle, bounded depth) before writing a new revision; credentials are part of the
//! profile and are redacted from `Debug`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The only engine this build runs profiles on.
pub const ENGINE: &str = "ordonnanz";
/// Maximum chain hops accepted for one profile.
pub const MAX_CHAIN_DEPTH: usize = 16;

/// Where a profile came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProfileOrigin {
    /// Added by hand.
    Manual,
    /// Downloaded from a subscription provider.
    Subscription {
        /// Hash of the provider URL (never the URL itself, which may carry a token).
        url_hash: String,
        /// Provider ETag for conditional requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        etag: Option<String>,
    },
}

/// How to reach the profile's server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileOutbound {
    /// Server hostname or address.
    pub server: String,
    /// Server port; `0` is refused.
    pub port: u16,
    /// Protocol credentials and options (`password`, `method`, keys, TLS settings).
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}

impl fmt::Debug for ProfileOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileOutbound")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// Result of the last connection test for a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileTest {
    /// Whether the test succeeded.
    pub ok: bool,
    /// Measured latency in milliseconds.
    pub latency_ms: u32,
    /// RFC 3339 timestamp of the test.
    pub at: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// One connection profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Stable identifier.
    pub id: String,
    /// Group the profile belongs to.
    pub group: String,
    /// Protocol type, for example `trojan`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Engine that runs the profile; this build accepts [`ENGINE`].
    pub engine: String,
    /// Server and credentials.
    pub outbound: ProfileOutbound,
    /// Routing profile name, when overridden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_profile: Option<String>,
    /// DNS profile name, when overridden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_profile: Option<String>,
    /// Profiles this one detours through, in order.
    #[serde(default)]
    pub chain: Vec<String>,
    /// Monotonic revision; switching writes a new one.
    pub revision: u64,
    /// RFC 3339 last-updated timestamp.
    pub updated_at: String,
    /// Provenance.
    pub origin: ProfileOrigin,
    /// Pinned by the user; survives subscription updates.
    #[serde(default, skip_serializing_if = "is_false")]
    pub pinned: bool,
    /// Last connection test; kept while the provider content is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_test: Option<ProfileTest>,
}

/// Why a profile or a profile operation was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// The identifier is empty or contains whitespace.
    #[error("profile id `{0}` is not valid")]
    InvalidId(String),
    /// The engine is not this build.
    #[error("profile `{id}` uses engine `{engine}`, which this build cannot run")]
    UnsupportedEngine {
        /// Profile id.
        id: String,
        /// Engine as written.
        engine: String,
    },
    /// The protocol is not implemented by this build.
    #[error("profile `{id}` uses unsupported protocol `{kind}`")]
    UnsupportedProtocol {
        /// Profile id.
        id: String,
        /// Protocol as written.
        kind: String,
    },
    /// A required field is empty, missing or malformed.
    #[error("profile `{id}` is invalid: {reason}")]
    InvalidField {
        /// Profile id.
        id: String,
        /// What is wrong.
        reason: String,
    },
    /// A profile with this id already exists.
    #[error("profile `{0}` already exists")]
    Duplicate(String),
    /// No profile has this id.
    #[error("profile `{0}` does not exist")]
    Unknown(String),
    /// A chain entry names a profile that does not exist.
    #[error("profile `{profile}` chains to `{missing}`, which does not exist")]
    MissingChain {
        /// Profile being validated.
        profile: String,
        /// Missing chain member.
        missing: String,
    },
    /// The detour chain loops.
    #[error("profile `{profile}` has a detour cycle through `{member}`")]
    ChainCycle {
        /// Profile being validated.
        profile: String,
        /// Member that closes the cycle.
        member: String,
    },
    /// The detour chain is deeper than [`MAX_CHAIN_DEPTH`].
    #[error("profile `{profile}` has a detour chain deeper than {MAX_CHAIN_DEPTH}")]
    ChainTooDeep {
        /// Profile being validated.
        profile: String,
    },
    /// The active profile cannot be removed.
    #[error("profile `{0}` is active and cannot be removed")]
    ActiveProfile(String),
    /// Another profile chains through this one.
    #[error("profile `{id}` is referenced by `{referrer}`")]
    Referenced {
        /// Profile to remove.
        id: String,
        /// Profile whose chain contains it.
        referrer: String,
    },
    /// Rollback has no previous pointer.
    #[error("there is no previous profile to roll back to")]
    NothingToRollback,
    /// The revision counter would overflow.
    #[error("profile `{0}` revision overflowed")]
    RevisionOverflow(String),
}

impl Profile {
    /// Validate the profile's own fields, without looking at the store.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] naming the first invalid field or unsupported value.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.id.is_empty() || self.id.chars().any(char::is_whitespace) {
            return Err(ProfileError::InvalidId(self.id.clone()));
        }
        if self.group.trim().is_empty() {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "group must not be empty".to_string(),
            });
        }
        if self.engine != ENGINE {
            return Err(ProfileError::UnsupportedEngine {
                id: self.id.clone(),
                engine: self.engine.clone(),
            });
        }
        if !matches!(
            self.kind.as_str(),
            "trojan"
                | "ss"
                | "wireguard"
                | "vless"
                | "vmess"
                | "hysteria2"
                | "socks"
                | "http"
                | "anytls"
                | "tuic"
        ) {
            return Err(ProfileError::UnsupportedProtocol {
                id: self.id.clone(),
                kind: self.kind.clone(),
            });
        }
        if self.outbound.server.trim().is_empty()
            || self.outbound.server.chars().any(char::is_whitespace)
        {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "outbound server must be a hostname or address".to_string(),
            });
        }
        if self.outbound.port == 0 {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "outbound port must not be zero".to_string(),
            });
        }
        let require = |field: &str| -> Result<(), ProfileError> {
            let present = self
                .outbound
                .fields
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.trim().is_empty());
            if present {
                Ok(())
            } else {
                Err(ProfileError::InvalidField {
                    id: self.id.clone(),
                    reason: format!("`{field}` is required for {}", self.kind),
                })
            }
        };
        match self.kind.as_str() {
            "trojan" | "anytls" => require("password")?,
            "ss" => {
                let method = self
                    .outbound
                    .fields
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !matches!(
                    method,
                    "2022-blake3-aes-128-gcm"
                        | "2022-blake3-aes-256-gcm"
                        | "2022-blake3-chacha20-poly1305"
                ) {
                    return Err(ProfileError::InvalidField {
                        id: self.id.clone(),
                        reason: "`method` must be a supported Shadowsocks 2022 name".to_string(),
                    });
                }
                require("password")?;
            }
            "wireguard" => {
                require("private_key")?;
                require("peer_public_key")?;
            }
            "vless" | "vmess" => require("uuid")?,
            "hysteria2" => require("password")?,
            "tuic" => {
                require("uuid")?;
                require("password")?;
            }
            _ => {}
        }
        if self
            .routing_profile
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "routing_profile must not be empty when set".to_string(),
            });
        }
        if self
            .dns_profile
            .as_deref()
            .is_some_and(|name| name.trim().is_empty())
        {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "dns_profile must not be empty when set".to_string(),
            });
        }
        if self.chain.iter().any(|member| member.trim().is_empty()) {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "chain entries must not be empty".to_string(),
            });
        }
        if self.chain.contains(&self.id) {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "a profile cannot chain to itself".to_string(),
            });
        }
        if self.revision == 0 {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "revision must be at least 1".to_string(),
            });
        }
        if self.updated_at.trim().is_empty() {
            return Err(ProfileError::InvalidField {
                id: self.id.clone(),
                reason: "updated_at must not be empty".to_string(),
            });
        }
        if let ProfileOrigin::Subscription { url_hash, .. } = &self.origin {
            if url_hash.trim().is_empty() {
                return Err(ProfileError::InvalidField {
                    id: self.id.clone(),
                    reason: "subscription origin needs a url_hash".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// The active profile pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveProfile {
    /// Profile id.
    pub id: String,
    /// Revision active at this pointer.
    pub revision: u64,
}

/// Profiles with one active pointer, a rollback history and chain validation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    profiles: BTreeMap<String, Profile>,
    current: Option<ActiveProfile>,
    history: Vec<ActiveProfile>,
}

impl ProfileStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a new profile after validating its own fields.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] for an invalid profile or a duplicate id.
    pub fn insert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.validate()?;
        if self.profiles.contains_key(&profile.id) {
            return Err(ProfileError::Duplicate(profile.id));
        }
        self.profiles.insert(profile.id.clone(), profile);
        Ok(())
    }

    /// Look a profile up by id.
    pub fn get(&self, id: &str) -> Option<&Profile> {
        self.profiles.get(id)
    }

    /// Every stored profile, ordered by id.
    pub fn profiles(&self) -> impl Iterator<Item = &Profile> {
        self.profiles.values()
    }

    /// Insert or replace a profile after validating it and its chain, keeping the active
    /// pointer and rollback history intact.
    ///
    /// # Errors
    ///
    /// Returns [ProfileError] when the profile or its chain is invalid.
    pub fn upsert(&mut self, profile: Profile) -> Result<(), ProfileError> {
        profile.validate()?;
        let id = profile.id.clone();
        let previous = self.profiles.insert(id.clone(), profile);
        let chain_error = match self.profiles.get(&id) {
            Some(stored) => self.validate_chain(stored).err(),
            None => None,
        };
        if let Some(error) = chain_error {
            match previous {
                Some(previous) => {
                    self.profiles.insert(previous.id.clone(), previous);
                }
                None => {
                    self.profiles.remove(&id);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    /// Clear the active pointer without touching profiles or history (daemon down).
    pub fn deactivate(&mut self) -> Option<ActiveProfile> {
        self.current.take()
    }

    /// Rollback history, oldest first.
    pub fn history(&self) -> &[ActiveProfile] {
        &self.history
    }

    /// Remove a profile that is neither active nor referenced by any chain.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::ActiveProfile`], [`ProfileError::Referenced`] or
    /// [`ProfileError::Unknown`].
    pub fn remove(&mut self, id: &str) -> Result<(), ProfileError> {
        if self.current.as_ref().is_some_and(|active| active.id == id) {
            return Err(ProfileError::ActiveProfile(id.to_string()));
        }
        if !self.profiles.contains_key(id) {
            return Err(ProfileError::Unknown(id.to_string()));
        }
        if let Some(referrer) = self
            .profiles
            .values()
            .find(|profile| profile.chain.iter().any(|member| member == id))
        {
            return Err(ProfileError::Referenced {
                id: id.to_string(),
                referrer: referrer.id.clone(),
            });
        }
        self.profiles.remove(id);
        Ok(())
    }

    /// The active profile.
    pub fn current(&self) -> Option<&Profile> {
        self.current
            .as_ref()
            .and_then(|active| self.profiles.get(&active.id))
    }

    /// The active pointer (id and revision).
    pub fn current_pointer(&self) -> Option<&ActiveProfile> {
        self.current.as_ref()
    }

    /// Validate a profile's detour chain against the store.
    fn validate_chain(&self, profile: &Profile) -> Result<(), ProfileError> {
        for member in &profile.chain {
            if !self.profiles.contains_key(member) {
                return Err(ProfileError::MissingChain {
                    profile: profile.id.clone(),
                    missing: member.clone(),
                });
            }
        }
        let mut visited = vec![profile.id.as_str()];
        let mut frontier: Vec<(&str, usize)> = profile
            .chain
            .iter()
            .map(|member| (member.as_str(), 1_usize))
            .collect();
        while let Some((member, depth)) = frontier.pop() {
            if depth > MAX_CHAIN_DEPTH {
                return Err(ProfileError::ChainTooDeep {
                    profile: profile.id.clone(),
                });
            }
            if visited.contains(&member) {
                return Err(ProfileError::ChainCycle {
                    profile: profile.id.clone(),
                    member: member.to_string(),
                });
            }
            visited.push(member);
            if let Some(target) = self.profiles.get(member) {
                if target.kind != profile.kind {
                    // Different protocols cannot detour through each other in one chain.
                    return Err(ProfileError::InvalidField {
                        id: profile.id.clone(),
                        reason: format!("chain member `{member}` uses another protocol"),
                    });
                }
                for next in &target.chain {
                    frontier.push((next.as_str(), depth + 1));
                }
            }
        }
        Ok(())
    }

    /// Validate the profile and its chain, then make it active.
    ///
    /// Success writes a new revision to the profile, pushes the previous pointer onto the
    /// rollback history and swaps the pointer. Any error leaves the store untouched.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] for an unknown profile, an invalid field, or a broken chain.
    pub fn switch(&mut self, id: &str) -> Result<ActiveProfile, ProfileError> {
        let profile = self
            .profiles
            .get(id)
            .cloned()
            .ok_or_else(|| ProfileError::Unknown(id.to_string()))?;
        profile.validate()?;
        self.validate_chain(&profile)?;
        let next_revision = profile
            .revision
            .checked_add(1)
            .ok_or_else(|| ProfileError::RevisionOverflow(id.to_string()))?;

        if let Some(active) = &self.current {
            if active.id != id {
                self.history.push(active.clone());
            }
        }
        if let Some(stored) = self.profiles.get_mut(id) {
            stored.revision = next_revision;
        }
        let pointer = ActiveProfile {
            id: id.to_string(),
            revision: next_revision,
        };
        self.current = Some(pointer.clone());
        Ok(pointer)
    }

    /// Return to the profile that was active before the last switch.
    ///
    /// The previous profile is validated again; if it no longer resolves, the error is
    /// returned and the current pointer stays active.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::NothingToRollback`] or the validation error.
    pub fn rollback(&mut self) -> Result<ActiveProfile, ProfileError> {
        let Some(previous) = self.history.pop() else {
            return Err(ProfileError::NothingToRollback);
        };
        let profile = self
            .profiles
            .get(&previous.id)
            .cloned()
            .ok_or_else(|| ProfileError::Unknown(previous.id.clone()))?;
        if let Err(error) = profile
            .validate()
            .and_then(|()| self.validate_chain(&profile))
        {
            self.history.push(previous);
            return Err(error);
        }
        let pointer = ActiveProfile {
            id: profile.id.clone(),
            revision: profile.revision,
        };
        self.current = Some(pointer.clone());
        Ok(pointer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Profile {
        let path = format!(
            "{}/../../tests/fixtures/profiles/trojan.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw =
            std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let value: Value = serde_json::from_str(&raw).expect("fixture JSON");
        let profile: Profile = serde_json::from_value(value.clone()).expect("profile parses");
        let reserialized = serde_json::to_value(&profile).expect("serializes");
        assert_eq!(reserialized, value, "profile fixture round-trips");
        profile
    }

    fn trojan(id: &str, revision: u64) -> Profile {
        let mut profile = fixture();
        profile.id = id.to_string();
        profile.revision = revision;
        profile
    }

    fn with_chain(mut profile: Profile, chain: &[&str]) -> Profile {
        profile.chain = chain.iter().map(|member| member.to_string()).collect();
        profile
    }

    #[test]
    fn the_profile_fixture_round_trips_and_redacts_credentials() {
        let profile = fixture();
        profile.validate().expect("valid");
        assert_eq!(profile.id, "p-01J8");
        assert_eq!(profile.outbound.port, 443);
        match &profile.origin {
            ProfileOrigin::Subscription { url_hash, etag } => {
                assert_eq!(url_hash, "sha256:abc");
                assert_eq!(etag.as_deref(), Some("\"7f3\""));
            }
            ProfileOrigin::Manual => panic!("fixture is a subscription profile"),
        }
        let debug = format!("{profile:?}");
        assert!(
            !debug.contains("secret"),
            "Debug redacts credentials: {debug}"
        );
        assert!(debug.contains("password"), "field names stay visible");
    }

    #[test]
    fn invalid_profiles_are_refused_with_a_reason() {
        let mut profile = trojan("p", 1);
        profile.kind = "unsupported".to_string();
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::UnsupportedProtocol { kind, .. }) if kind == "unsupported"
        ));

        let mut profile = trojan("p", 1);
        profile.engine = "sing-box".to_string();
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::UnsupportedEngine { engine, .. }) if engine == "sing-box"
        ));

        let mut profile = trojan("p", 1);
        profile.outbound.port = 0;
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { .. })
        ));

        let mut profile = trojan("p", 1);
        profile.outbound.fields.remove("password");
        let error = profile.validate().expect_err("password is required");
        assert!(error.to_string().contains("password"), "{error}");

        let mut profile = trojan("p", 1);
        profile.kind = "ss".to_string();
        profile.outbound.fields.insert(
            "method".to_string(),
            Value::String("aes-256-gcm".to_string()),
        );
        profile
            .outbound
            .fields
            .insert("password".to_string(), Value::String("k".to_string()));
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { reason, .. }) if reason.contains("method")
        ));
        profile.outbound.fields.insert(
            "method".to_string(),
            Value::String("2022-blake3-aes-128-gcm".to_string()),
        );
        profile.validate().expect("valid ss profile");

        let mut profile = trojan("p", 1);
        profile.kind = "wireguard".to_string();
        profile.outbound.fields.clear();
        assert!(profile.validate().is_err());
        profile
            .outbound
            .fields
            .insert("private_key".to_string(), Value::String("priv".to_string()));
        profile.outbound.fields.insert(
            "peer_public_key".to_string(),
            Value::String("pub".to_string()),
        );
        profile.validate().expect("valid wireguard profile");

        let mut profile = trojan("p", 1);
        profile.group = "  ".to_string();
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { .. })
        ));

        let profile = trojan("bad id", 1);
        assert_eq!(
            profile.validate().expect_err("bad id"),
            ProfileError::InvalidId("bad id".to_string())
        );

        let profile = trojan("p", 0);
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { .. })
        ));

        let mut profile = trojan("p", 1);
        profile.origin = ProfileOrigin::Subscription {
            url_hash: " ".to_string(),
            etag: None,
        };
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { .. })
        ));

        let profile = with_chain(trojan("p", 1), &["p"]);
        assert!(matches!(
            profile.validate(),
            Err(ProfileError::InvalidField { .. })
        ));
    }

    #[test]
    fn switching_writes_a_revision_and_rollback_restores_the_previous_pointer() {
        let mut store = ProfileStore::new();
        store.insert(trojan("p1", 12)).expect("insert p1");
        store.insert(trojan("p2", 3)).expect("insert p2");
        assert_eq!(
            store.insert(trojan("p1", 1)),
            Err(ProfileError::Duplicate("p1".to_string()))
        );
        assert!(store.current().is_none());
        assert_eq!(store.rollback(), Err(ProfileError::NothingToRollback));

        let first = store.switch("p1").expect("switch p1");
        assert_eq!(
            first,
            ActiveProfile {
                id: "p1".to_string(),
                revision: 13
            }
        );
        assert_eq!(store.current().expect("active").revision, 13);

        let second = store.switch("p2").expect("switch p2");
        assert_eq!(second.revision, 4);
        assert_eq!(store.current().expect("active").id, "p2");

        let back = store.rollback().expect("rollback");
        assert_eq!(
            back,
            ActiveProfile {
                id: "p1".to_string(),
                revision: 13
            }
        );
        assert_eq!(store.current().expect("active").id, "p1");
        assert_eq!(store.rollback(), Err(ProfileError::NothingToRollback));
        assert_eq!(store.current().expect("active").id, "p1");
    }

    #[test]
    fn an_invalid_switch_is_refused_and_the_previous_profile_keeps_running() {
        let mut store = ProfileStore::new();
        store.insert(trojan("good", 1)).expect("insert");
        store
            .insert(with_chain(trojan("broken", 1), &["ghost"]))
            .expect("schema is valid at insert");
        store
            .insert(with_chain(trojan("cycle-a", 1), &["cycle-b"]))
            .expect("insert");
        store
            .insert(with_chain(trojan("cycle-b", 1), &["cycle-a"]))
            .expect("insert");
        let mut other_kind = trojan("ss-peer", 1);
        other_kind.kind = "ss".to_string();
        other_kind.outbound.fields.insert(
            "method".to_string(),
            Value::String("2022-blake3-aes-128-gcm".to_string()),
        );
        store.insert(other_kind).expect("insert ss");
        store
            .insert(with_chain(trojan("mixed", 1), &["ss-peer"]))
            .expect("insert");

        let active = store.switch("good").expect("switch good");
        assert_eq!(active.revision, 2);

        assert_eq!(
            store.switch("broken"),
            Err(ProfileError::MissingChain {
                profile: "broken".to_string(),
                missing: "ghost".to_string(),
            })
        );
        assert!(matches!(
            store.switch("cycle-a"),
            Err(ProfileError::ChainCycle { profile, .. }) if profile == "cycle-a"
        ));
        assert!(matches!(
            store.switch("mixed"),
            Err(ProfileError::InvalidField { reason, .. }) if reason.contains("another protocol")
        ));
        assert_eq!(
            store.switch("missing"),
            Err(ProfileError::Unknown("missing".to_string()))
        );

        // None of the refused switches moved the pointer or touched the active revision.
        assert_eq!(
            store.current_pointer(),
            Some(&ActiveProfile {
                id: "good".to_string(),
                revision: 2
            })
        );
        assert_eq!(store.get("broken").expect("stored").revision, 1);
    }

    #[test]
    fn removal_respects_the_active_pointer_and_chain_references() {
        let mut store = ProfileStore::new();
        store.insert(trojan("base", 1)).expect("insert");
        store
            .insert(with_chain(trojan("child", 1), &["base"]))
            .expect("insert");
        store.insert(trojan("unused", 1)).expect("insert");
        store.switch("base").expect("switch");

        assert_eq!(
            store.remove("base"),
            Err(ProfileError::ActiveProfile("base".to_string()))
        );
        store.switch("child").expect("switch child");
        assert_eq!(
            store.remove("base"),
            Err(ProfileError::Referenced {
                id: "base".to_string(),
                referrer: "child".to_string()
            })
        );
        assert_eq!(
            store.remove("child"),
            Err(ProfileError::ActiveProfile("child".to_string()))
        );
        store.remove("unused").expect("unused can go");
        assert_eq!(
            store.remove("unused"),
            Err(ProfileError::Unknown("unused".to_string()))
        );
        assert_eq!(store.profiles().count(), 2);
    }
}
