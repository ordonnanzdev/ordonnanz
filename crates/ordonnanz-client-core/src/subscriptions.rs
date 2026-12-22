//! Subscription groups: conditional fetch and declarative reconciliation.
//!
//! Invariants: a provider response with no usable profiles leaves the group untouched; a
//! malformed response fails before any profile is changed; removed profiles disappear,
//! local edits are overwritten by provider content, pins survive every update and test
//! results survive only while the provider content is unchanged; provider order wins.

use serde::{Deserialize, Serialize};

use crate::profiles::{Profile, ProfileError, ProfileOrigin};

/// What a provider seam returns for a conditional fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderReply {
    /// The provider answered `304`: nothing changed.
    NotModified,
    /// The provider sent a fresh body and its optional ETag.
    Updated {
        /// New ETag, when the provider sent one.
        etag: Option<String>,
        /// Response body containing a JSON object with a `profiles` array.
        body: String,
    },
}

/// Transport seam for subscription providers.
pub trait Provider {
    /// Fetch a provider, sending `etag` when one is known.
    ///
    /// # Errors
    ///
    /// Returns [`SubscriptionError::Provider`] when the fetch failed.
    fn fetch(&self, url_hash: &str, etag: Option<&str>)
    -> Result<ProviderReply, SubscriptionError>;
}

/// Why a subscription update failed; the group is unchanged on every error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubscriptionError {
    /// The provider transport failed.
    #[error("subscription provider failed: {0}")]
    Provider(String),
    /// The body is not the expected JSON document.
    #[error("subscription body is malformed: {0}")]
    Malformed(String),
    /// One of the provider's profiles is invalid.
    #[error("subscription profile is invalid: {0}")]
    InvalidProfile(#[from] ProfileError),
}

/// What one update changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Whether the group was modified at all.
    pub changed: bool,
    /// Profiles added by the provider, in provider order.
    pub added: Vec<String>,
    /// Profiles whose provider content changed.
    pub updated: Vec<String>,
    /// Profiles the provider no longer lists.
    pub removed: Vec<String>,
    /// Profiles with unchanged provider content.
    pub unchanged: Vec<String>,
    /// Profile order after the update.
    pub order: Vec<String>,
}

/// One provider-backed group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionGroup {
    /// Group name stamped on member profiles.
    pub name: String,
    /// Hash of the provider URL.
    pub url_hash: String,
    /// Last accepted provider ETag.
    pub etag: Option<String>,
    /// Current profiles in provider order.
    pub profiles: Vec<Profile>,
}

/// Parse a provider body into profiles. Only the `profiles` array is consumed.
///
/// # Errors
///
/// Returns [`SubscriptionError::Malformed`] for invalid JSON or a missing array, and
/// [`SubscriptionError::InvalidProfile`] when one profile fails validation.
pub fn parse_feed(body: &str) -> Result<Vec<Profile>, SubscriptionError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| SubscriptionError::Malformed(error.to_string()))?;
    let profiles = value
        .get("profiles")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| SubscriptionError::Malformed("body needs a `profiles` array".to_string()))?;
    let mut parsed = Vec::with_capacity(profiles.len());
    for entry in profiles {
        let profile: Profile = serde_json::from_value(entry.clone())
            .map_err(|error| SubscriptionError::Malformed(error.to_string()))?;
        profile.validate()?;
        parsed.push(profile);
    }
    Ok(parsed)
}

fn provider_content_matches(left: &Profile, right: &Profile) -> bool {
    left.id == right.id
        && left.group == right.group
        && left.kind == right.kind
        && left.engine == right.engine
        && left.outbound == right.outbound
        && left.routing_profile == right.routing_profile
        && left.dns_profile == right.dns_profile
        && left.chain == right.chain
        && left.updated_at == right.updated_at
}

impl SubscriptionGroup {
    /// Create an empty group for a provider.
    pub fn new(name: impl Into<String>, url_hash: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url_hash: url_hash.into(),
            etag: None,
            profiles: Vec::new(),
        }
    }

    /// Fetch with the stored ETag and reconcile the profiles.
    ///
    /// # Errors
    ///
    /// Returns [`SubscriptionError`] and leaves the group untouched when the provider
    /// fails, the body is malformed, or any profile is invalid.
    pub fn update(
        &mut self,
        provider: &dyn Provider,
    ) -> Result<ReconcileReport, SubscriptionError> {
        let reply = provider.fetch(&self.url_hash, self.etag.as_deref())?;
        let (etag, body) = match reply {
            ProviderReply::NotModified => {
                return Ok(self.report(false, Vec::new(), Vec::new(), Vec::new(), self.ids()));
            }
            ProviderReply::Updated { etag, body } => (etag, body),
        };

        let mut incoming = parse_feed(&body)?;
        // An answer carrying no profiles never wipes the group.
        if incoming.is_empty() {
            return Ok(self.report(false, Vec::new(), Vec::new(), Vec::new(), self.ids()));
        }

        for profile in &mut incoming {
            profile.group = self.name.clone();
            profile.origin = ProfileOrigin::Subscription {
                url_hash: self.url_hash.clone(),
                etag: etag.clone(),
            };
        }

        let mut next = Vec::with_capacity(incoming.len());
        let mut added = Vec::new();
        let mut updated = Vec::new();
        let mut unchanged = Vec::new();
        let mut seen = Vec::with_capacity(incoming.len());

        for provider_profile in incoming {
            seen.push(provider_profile.id.clone());
            match self
                .profiles
                .iter()
                .find(|existing| existing.id == provider_profile.id)
            {
                Some(existing) => {
                    let mut replacement = provider_profile;
                    replacement.pinned = existing.pinned;
                    if provider_content_matches(existing, &replacement) {
                        replacement.last_test = existing.last_test.clone();
                        replacement.revision = existing.revision;
                        unchanged.push(replacement.id.clone());
                    } else {
                        // Local edits are undone; a stale test result does not carry over.
                        replacement.last_test = None;
                        updated.push(replacement.id.clone());
                    }
                    next.push(replacement);
                }
                None => {
                    added.push(provider_profile.id.clone());
                    next.push(provider_profile);
                }
            }
        }

        let removed: Vec<String> = self
            .profiles
            .iter()
            .filter(|existing| !seen.contains(&existing.id))
            .map(|profile| profile.id.clone())
            .collect();

        let changed = !added.is_empty() || !updated.is_empty() || !removed.is_empty();
        let order: Vec<String> = next.iter().map(|profile| profile.id.clone()).collect();
        self.profiles = next;
        self.etag = etag;
        Ok(self.report(changed, added, updated, removed, order))
    }

    fn ids(&self) -> Vec<String> {
        self.profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect()
    }

    fn report(
        &self,
        changed: bool,
        added: Vec<String>,
        updated: Vec<String>,
        removed: Vec<String>,
        order: Vec<String>,
    ) -> ReconcileReport {
        let unchanged = if changed {
            order
                .iter()
                .filter(|id| !added.contains(id) && !updated.contains(id) && !removed.contains(id))
                .cloned()
                .collect()
        } else {
            order.clone()
        };
        ReconcileReport {
            changed,
            added,
            updated,
            removed,
            unchanged,
            order,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::ProfileTest;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    fn fixture_body() -> String {
        let path = format!(
            "{}/../../tests/fixtures/subscriptions/provider.json",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"))
    }

    fn body_with(ids_and_servers: &[(&str, &str)]) -> String {
        let mut profiles = Vec::new();
        for (id, server) in ids_and_servers {
            let mut profile: Profile = serde_json::from_str(
                r#"{
                    "id": "placeholder",
                    "group": "provider-a",
                    "type": "trojan",
                    "engine": "ordonnanz",
                    "outbound": { "server": "a.example.net", "port": 443, "password": "secret" },
                    "chain": [],
                    "revision": 1,
                    "updated_at": "2026-12-14T09:12:00+03:30",
                    "origin": { "kind": "manual" }
                }"#,
            )
            .expect("template profile");
            profile.id = (*id).to_string();
            profile.outbound.server = (*server).to_string();
            let password = match *id {
                "p-01J8" => "a-secret",
                "p-02" => "b-secret",
                _ => "secret",
            };
            profile.outbound.fields.insert(
                "password".to_string(),
                serde_json::Value::String(password.to_string()),
            );
            profiles.push(profile);
        }
        serde_json::json!({ "profiles": profiles }).to_string()
    }

    struct ScriptedProvider {
        replies: Mutex<VecDeque<Result<ProviderReply, SubscriptionError>>>,
        calls: Mutex<Vec<(String, Option<String>)>>,
    }

    impl ScriptedProvider {
        fn new(replies: Vec<Result<ProviderReply, SubscriptionError>>) -> Self {
            Self {
                replies: Mutex::new(replies.into()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn calls(&self) -> Vec<(String, Option<String>)> {
            self.calls.lock().expect("lock").clone()
        }
    }

    impl Provider for ScriptedProvider {
        fn fetch(
            &self,
            url_hash: &str,
            etag: Option<&str>,
        ) -> Result<ProviderReply, SubscriptionError> {
            self.calls
                .lock()
                .expect("lock")
                .push((url_hash.to_string(), etag.map(str::to_string)));
            self.replies
                .lock()
                .expect("lock")
                .pop_front()
                .unwrap_or_else(|| {
                    Err(SubscriptionError::Provider("no scripted reply".to_string()))
                })
        }
    }

    fn updated(etag: &str, body: String) -> Result<ProviderReply, SubscriptionError> {
        Ok(ProviderReply::Updated {
            etag: Some(etag.to_string()),
            body,
        })
    }

    #[test]
    fn the_first_fetch_adds_profiles_in_provider_order_and_stamps_origin() {
        let mut group = SubscriptionGroup::new("provider-a", "sha256:provider");
        let provider = ScriptedProvider::new(vec![updated("\"v1\"", fixture_body())]);

        let report = group.update(&provider).expect("first update");
        assert!(report.changed);
        assert_eq!(report.added, vec!["p-01J8", "p-02"]);
        assert!(report.updated.is_empty());
        assert!(report.removed.is_empty());
        assert_eq!(report.order, vec!["p-01J8", "p-02"]);
        assert_eq!(group.etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            provider.calls(),
            vec![("sha256:provider".to_string(), None)]
        );

        let first = &group.profiles[0];
        assert_eq!(first.group, "provider-a");
        assert_eq!(
            first.origin,
            ProfileOrigin::Subscription {
                url_hash: "sha256:provider".to_string(),
                etag: Some("\"v1\"".to_string()),
            }
        );
        assert!(!first.pinned);
        assert!(first.last_test.is_none());
    }

    #[test]
    fn a_not_modified_or_empty_answer_leaves_the_group_untouched() {
        let mut group = SubscriptionGroup::new("provider-a", "sha256:provider");
        let provider = ScriptedProvider::new(vec![
            updated("\"v1\"", fixture_body()),
            Ok(ProviderReply::NotModified),
            updated("\"v2\"", r#"{"profiles": []}"#.to_string()),
        ]);
        group.update(&provider).expect("initial");
        group.profiles[0].pinned = true;
        group.profiles[0].last_test = Some(ProfileTest {
            ok: true,
            latency_ms: 42,
            at: "2026-12-14T09:13:00+03:30".to_string(),
        });
        let before = group.profiles.clone();

        let not_modified = group.update(&provider).expect("304");
        assert!(!not_modified.changed);
        assert_eq!(not_modified.unchanged, vec!["p-01J8", "p-02"]);
        assert_eq!(group.profiles, before);
        assert_eq!(group.etag.as_deref(), Some("\"v1\""));

        let empty = group.update(&provider).expect("empty body");
        assert!(!empty.changed);
        assert_eq!(group.profiles, before);
        assert_eq!(group.etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            provider.calls(),
            vec![
                ("sha256:provider".to_string(), None),
                ("sha256:provider".to_string(), Some("\"v1\"".to_string())),
                ("sha256:provider".to_string(), Some("\"v1\"".to_string())),
            ]
        );
    }

    #[test]
    fn an_update_removes_old_profiles_keeps_unchanged_tests_and_pins_and_adopts_order() {
        let mut group = SubscriptionGroup::new("provider-a", "sha256:provider");
        let provider = ScriptedProvider::new(vec![
            updated("\"v1\"", fixture_body()),
            updated(
                "\"v2\"",
                body_with(&[("p-02", "b.example.net"), ("p-03", "c.example.net")]),
            ),
        ]);
        group.update(&provider).expect("initial");
        let test = ProfileTest {
            ok: true,
            latency_ms: 30,
            at: "2026-12-14T09:13:00+03:30".to_string(),
        };
        group.profiles[0].pinned = true;
        group.profiles[0].last_test = Some(test.clone());
        group.profiles[1].pinned = true;
        group.profiles[1].last_test = Some(test.clone());

        let report = group.update(&provider).expect("second update");
        assert!(report.changed);
        assert_eq!(report.added, vec!["p-03"]);
        assert!(report.updated.is_empty());
        assert_eq!(report.removed, vec!["p-01J8"]);
        assert_eq!(report.unchanged, vec!["p-02"]);
        assert_eq!(report.order, vec!["p-02", "p-03"]);

        assert_eq!(group.etag.as_deref(), Some("\"v2\""));
        assert_eq!(group.profiles.len(), 2);
        assert_eq!(group.profiles[0].id, "p-02");
        assert!(group.profiles[0].pinned, "pin survives the update");
        assert_eq!(
            group.profiles[0].last_test,
            Some(test),
            "test result survives unchanged content"
        );
        assert!(group.profiles[1].last_test.is_none());
        assert_eq!(
            group.profiles[1].origin,
            ProfileOrigin::Subscription {
                url_hash: "sha256:provider".to_string(),
                etag: Some("\"v2\"".to_string()),
            }
        );
    }

    #[test]
    fn local_edits_are_undone_and_changed_content_drops_the_old_test_result() {
        let mut group = SubscriptionGroup::new("provider-a", "sha256:provider");
        let provider = ScriptedProvider::new(vec![updated("\"v1\"", fixture_body())]);
        group.update(&provider).expect("initial");
        let original_test = Some(ProfileTest {
            ok: true,
            latency_ms: 10,
            at: "2026-12-14T09:13:00+03:30".to_string(),
        });
        group.profiles[0].outbound.server = "locally-edited.example".to_string();
        group.profiles[0].pinned = true;
        group.profiles[0].last_test = original_test.clone();

        // The provider sends different content for p-01J8 and the original unchanged p-02.
        let provider = ScriptedProvider::new(vec![updated(
            "\"v2\"",
            body_with(&[("p-01J8", "changed.example.net"), ("p-02", "b.example.net")]),
        )]);
        let report = group.update(&provider).expect("second update");
        assert!(!report.removed.contains(&"p-01J8".to_string()));
        assert_eq!(report.updated, vec!["p-01J8"]);
        assert_eq!(report.unchanged, vec!["p-02"]);
        assert_eq!(group.profiles[0].outbound.server, "changed.example.net");
        assert!(group.profiles[0].pinned);
        assert!(
            group.profiles[0].last_test.is_none(),
            "changed content invalidates the old test"
        );

        // A local-only edit is overwritten by identical provider content.
        group.profiles[1].outbound.server = "local-edit.example".to_string();
        let provider = ScriptedProvider::new(vec![updated("\"v3\"", fixture_body())]);
        let report = group.update(&provider).expect("third update");
        assert_eq!(report.updated, vec!["p-01J8", "p-02"]);
        assert_eq!(group.profiles[1].outbound.server, "b.example.net");
    }

    #[test]
    fn a_malformed_or_invalid_response_leaves_the_group_unchanged() {
        let mut group = SubscriptionGroup::new("provider-a", "sha256:provider");
        let provider = ScriptedProvider::new(vec![updated("\"v1\"", fixture_body())]);
        group.update(&provider).expect("initial");
        let before = group.profiles.clone();

        let provider = ScriptedProvider::new(vec![
            updated("\"v2\"", "{ not json".to_string()),
            updated("\"v2\"", r#"{"nothing": true}"#.to_string()),
            updated(
                "\"v2\"",
                r#"{"profiles": [{ "id": "bad", "group": "g", "type": "vless", "engine": "ordonnanz", "outbound": { "server": "x", "port": 443 }, "revision": 1, "updated_at": "t", "origin": { "kind": "manual" } }]}"#.to_string(),
            ),
            Err(SubscriptionError::Provider("timeout".to_string())),
        ]);
        assert!(matches!(
            group.update(&provider),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            group.update(&provider),
            Err(SubscriptionError::Malformed(_))
        ));
        assert!(matches!(
            group.update(&provider),
            Err(SubscriptionError::InvalidProfile(_))
        ));
        assert!(matches!(
            group.update(&provider),
            Err(SubscriptionError::Provider(_))
        ));
        assert_eq!(group.profiles, before);
        assert_eq!(group.etag.as_deref(), Some("\"v1\""));
    }
}
