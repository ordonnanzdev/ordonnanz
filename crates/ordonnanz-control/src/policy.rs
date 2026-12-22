//! Split policy engine (`D-05`).
//!
//! Destination classes map to a route action and a resolver class derived from it, never an
//! independent DNS switch: `tunnel` uses the remote slot and captures 53/853, `direct` uses
//! the local slot and releases capture for the destination, and `block` synthesizes the
//! answer with no resolver. Policy rows are stored in the control database's `policy` table
//! alongside the D-01 catalog, validated against installed countries and resolvers, and each
//! update bumps an epoch so callers can see which policy generation decided a flow.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Route action of one destination class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    /// Send the flow through the tunnel exit.
    Tunnel,
    /// Send the flow over the physical path.
    Direct,
    /// Reject the flow before a socket reaches the network.
    Block,
}

impl PolicyMode {
    /// Wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "tunnel" => Some(Self::Tunnel),
            "direct" => Some(Self::Direct),
            "block" => Some(Self::Block),
            _ => None,
        }
    }
}

/// Which DNS resolver slot answers a name for this policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResolverClass {
    /// Resolver slot reached over the physical link.
    Local,
    /// Resolver slot reached through the tunnel exit.
    Remote,
    /// No resolver is consulted; the answer is synthesized locally.
    None,
}

/// What the firewall does for this destination class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallState {
    /// Capture ports 53/853 and keep the destination off the direct path.
    Capture,
    /// Release captured ports for this destination and allow LAN/physical paths.
    ReleaseCapture,
    /// Reject before any resolver or socket is consulted.
    Reject,
}

impl PolicyMode {
    /// The resolver slot paired with this mode.
    pub const fn resolver_class(self) -> ResolverClass {
        match self {
            Self::Tunnel => ResolverClass::Remote,
            Self::Direct => ResolverClass::Local,
            Self::Block => ResolverClass::None,
        }
    }

    /// The firewall state paired with this mode.
    pub const fn firewall(self) -> FirewallState {
        match self {
            Self::Tunnel => FirewallState::Capture,
            Self::Direct => FirewallState::ReleaseCapture,
            Self::Block => FirewallState::Reject,
        }
    }
}

/// A built-in destination class from the policy resolution table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationClass {
    /// Stable class name used as the `matcher` value.
    pub class: String,
    /// Route action.
    pub mode: PolicyMode,
    /// Resolver slot derived from the mode.
    pub resolver_class: ResolverClass,
    /// Firewall behaviour derived from the mode.
    pub firewall: FirewallState,
    /// Short description of the verification probe.
    pub verification: String,
}

/// One stored policy row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    /// Row identifier.
    pub id: i64,
    /// Destination class, domain suffix, CIDR or policy matcher.
    pub matcher: String,
    /// Route action.
    pub mode: PolicyMode,
    /// Named resolver override, when set.
    pub resolver_override: Option<String>,
    /// Exit country ISO code, when set.
    pub exit_country: Option<String>,
    /// Policy epoch this row was last written in.
    pub epoch: u64,
    /// Update timestamp.
    pub updated_at: String,
}

/// What policy resolves a destination class to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyResolution {
    /// Matcher that matched (class name).
    pub matcher: String,
    /// Route action.
    pub mode: PolicyMode,
    /// Resolver slot.
    pub resolver_class: ResolverClass,
    /// Firewall state.
    pub firewall: FirewallState,
    /// Resolver override, if stored.
    pub resolver_override: Option<String>,
    /// Exit country, if stored.
    pub exit_country: Option<String>,
    /// Policy epoch that produced this answer (`0` for the built-in default table).
    pub epoch: u64,
    /// Stored rule id, `None` when the built-in default table was used.
    pub rule_id: Option<i64>,
}

/// Why a policy operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(String),
    /// The matcher is empty.
    #[error("policy matcher must not be empty")]
    EmptyMatcher,
    /// The mode name is not one of tunnel, direct or block.
    #[error("unsupported policy mode `{0}`")]
    InvalidMode(String),
    /// The exit country is not installed in the catalog.
    #[error("exit country `{0}` is not in the resolver catalog")]
    UnknownCountry(String),
    /// The resolver override is not installed or has been revoked.
    #[error("resolver `{0}` is not an active catalog resolver")]
    UnknownResolver(String),
    /// A block rule cannot carry a resolver or exit country.
    #[error("block policy cannot name a resolver or exit country")]
    BlockWithResolver,
}

impl From<rusqlite::Error> for PolicyError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.to_string())
    }
}

/// Built-in destination class table from the DNS-per-country specification.
pub fn default_destination_classes() -> Vec<DestinationClass> {
    vec![
        destination_class(
            "streaming",
            PolicyMode::Tunnel,
            "geo echo through exit; canary answer region matches",
        ),
        destination_class(
            "national-service",
            PolicyMode::Tunnel,
            "bank hostname resolves only via the selected slot",
        ),
        destination_class("lan", PolicyMode::Direct, "no query leaves for *.local"),
        destination_class(
            "corporate-split",
            PolicyMode::Tunnel,
            "pinned suffix resolves locally by policy, not by failure",
        ),
        destination_class(
            "blocked",
            PolicyMode::Block,
            "zero queries observed in the window",
        ),
        destination_class("default", PolicyMode::Tunnel, "DNS-2 triple matches"),
    ]
}

fn destination_class(class: &str, mode: PolicyMode, verification: &str) -> DestinationClass {
    DestinationClass {
        class: class.to_string(),
        mode,
        resolver_class: mode.resolver_class(),
        firewall: mode.firewall(),
        verification: verification.to_string(),
    }
}

/// List stored policy rows ordered by id.
///
/// # Errors
///
/// Returns [`PolicyError`] on SQLite or stored-enum corruption.
pub fn list_rules(connection: &Connection) -> Result<Vec<PolicyRule>, PolicyError> {
    let mut statement = connection.prepare(
        "SELECT id, matcher, mode, resolver_override, exit_country, epoch, updated_at
         FROM policy ORDER BY id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rules = Vec::with_capacity(rows.len());
    for (id, matcher, mode, resolver_override, exit_country, epoch, updated_at) in rows {
        let mode =
            PolicyMode::parse(&mode).ok_or_else(|| PolicyError::InvalidMode(mode.clone()))?;
        rules.push(PolicyRule {
            id,
            matcher,
            mode,
            resolver_override,
            exit_country,
            epoch: u64::try_from(epoch).unwrap_or(0),
            updated_at,
        });
    }
    Ok(rules)
}

/// Insert or replace a policy row by matcher, bumping the global epoch.
///
/// # Errors
///
/// Returns [`PolicyError`] when the matcher is empty, the mode is invalid, the exit country
/// or resolver is not installed, or a block rule names a resolver/exit.
pub fn set_rule(
    connection: &Connection,
    matcher: &str,
    mode: &str,
    resolver_override: Option<&str>,
    exit_country: Option<&str>,
    updated_at: &str,
) -> Result<PolicyRule, PolicyError> {
    let matcher = matcher.trim();
    if matcher.is_empty() {
        return Err(PolicyError::EmptyMatcher);
    }
    let mode_value =
        PolicyMode::parse(mode).ok_or_else(|| PolicyError::InvalidMode(mode.to_string()))?;
    if mode_value == PolicyMode::Block && (resolver_override.is_some() || exit_country.is_some()) {
        return Err(PolicyError::BlockWithResolver);
    }
    if let Some(country) = exit_country {
        let exists: i64 = connection.query_row(
            "SELECT COUNT(*) FROM country WHERE iso = ?1",
            [country],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Err(PolicyError::UnknownCountry(country.to_string()));
        }
    }
    if let Some(resolver) = resolver_override {
        let active: Option<Option<String>> = connection
            .query_row(
                "SELECT revoked_at FROM resolver WHERE id = ?1",
                [resolver],
                |row| row.get(0),
            )
            .optional()?;
        match active {
            Some(None) => {}
            _ => return Err(PolicyError::UnknownResolver(resolver.to_string())),
        }
    }

    let transaction = connection.unchecked_transaction()?;
    let epoch: i64 = transaction.query_row(
        "SELECT COALESCE(MAX(epoch), 0) + 1 FROM policy",
        [],
        |row| row.get(0),
    )?;
    let existing: Option<i64> = transaction
        .query_row(
            "SELECT id FROM policy WHERE matcher = ?1",
            [matcher],
            |row| row.get(0),
        )
        .optional()?;
    let id = match existing {
        Some(id) => {
            transaction.execute(
                "UPDATE policy
                 SET mode = ?2, resolver_override = ?3, exit_country = ?4, epoch = ?5, updated_at = ?6
                 WHERE id = ?1",
                params![id, mode_value.as_str(), resolver_override, exit_country, epoch, updated_at],
            )?;
            id
        }
        None => {
            transaction.execute(
                "INSERT INTO policy (matcher, mode, resolver_override, exit_country, epoch, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![matcher, mode_value.as_str(), resolver_override, exit_country, epoch, updated_at],
            )?;
            transaction.last_insert_rowid()
        }
    };
    transaction.commit()?;
    Ok(PolicyRule {
        id,
        matcher: matcher.to_string(),
        mode: mode_value,
        resolver_override: resolver_override.map(str::to_string),
        exit_country: exit_country.map(str::to_string),
        epoch: u64::try_from(epoch).unwrap_or(0),
        updated_at: updated_at.to_string(),
    })
}

/// Resolve a destination class using stored rows, falling back to the built-in table.
///
/// # Errors
///
/// Returns [`PolicyError`] on SQLite or stored-enum corruption.
pub fn resolve_class(
    connection: &Connection,
    matcher: &str,
) -> Result<PolicyResolution, PolicyError> {
    let stored = list_rules(connection)?
        .into_iter()
        .find(|rule| rule.matcher == matcher);
    if let Some(rule) = stored {
        return Ok(PolicyResolution {
            matcher: rule.matcher,
            mode: rule.mode,
            resolver_class: rule.mode.resolver_class(),
            firewall: rule.mode.firewall(),
            resolver_override: rule.resolver_override,
            exit_country: rule.exit_country,
            epoch: rule.epoch,
            rule_id: Some(rule.id),
        });
    }
    let built_in = default_destination_classes()
        .into_iter()
        .find(|class| class.class == matcher)
        .unwrap_or_else(|| {
            destination_class("default", PolicyMode::Tunnel, "DNS-2 triple matches")
        });
    Ok(PolicyResolution {
        matcher: built_in.class,
        mode: built_in.mode,
        resolver_class: built_in.resolver_class,
        firewall: built_in.firewall,
        resolver_override: None,
        exit_country: None,
        epoch: 0,
        rule_id: None,
    })
}

/// A simple in-memory view for callers that need deterministic lookup by class name.
#[derive(Debug, Clone, Default)]
pub struct PolicyTable {
    rules: BTreeMap<String, PolicyRule>,
}

impl PolicyTable {
    /// Build a table from loaded rules (later rows replace earlier ones with the same matcher).
    pub fn from_rules(rules: &[PolicyRule]) -> Self {
        let mut table = Self::default();
        for rule in rules {
            table.rules.insert(rule.matcher.clone(), rule.clone());
        }
        table
    }

    /// Look up a destination class, falling back to the built-in table.
    pub fn resolve(&self, matcher: &str) -> PolicyResolution {
        if let Some(rule) = self.rules.get(matcher) {
            return PolicyResolution {
                matcher: rule.matcher.clone(),
                mode: rule.mode,
                resolver_class: rule.mode.resolver_class(),
                firewall: rule.mode.firewall(),
                resolver_override: rule.resolver_override.clone(),
                exit_country: rule.exit_country.clone(),
                epoch: rule.epoch,
                rule_id: Some(rule.id),
            };
        }
        let built_in = default_destination_classes()
            .into_iter()
            .find(|class| class.class == matcher)
            .unwrap_or_else(|| {
                destination_class("default", PolicyMode::Tunnel, "DNS-2 triple matches")
            });
        PolicyResolution {
            matcher: built_in.class,
            mode: built_in.mode,
            resolver_class: built_in.resolver_class,
            firewall: built_in.firewall,
            resolver_override: None,
            exit_country: None,
            epoch: 0,
            rule_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    const CATALOG: &str = include_str!("../../../tests/fixtures/dns/catalog-seed.json");
    const TABLE_FIXTURE: &str = include_str!("../../../tests/fixtures/dns/policy-table.json");

    #[derive(Debug, Deserialize)]
    struct TableFixture {
        classes: Vec<DestinationClass>,
    }

    #[test]
    fn built_in_table_matches_the_policy_resolution_fixture() {
        let fixture: TableFixture = serde_json::from_str(TABLE_FIXTURE).expect("fixture");
        assert_eq!(default_destination_classes(), fixture.classes);
        let table = PolicyTable::default();
        for expected in &fixture.classes {
            let resolved = table.resolve(&expected.class);
            assert_eq!(resolved.resolver_class, expected.resolver_class);
            assert_eq!(resolved.firewall, expected.firewall);
            assert_eq!(resolved.mode, expected.mode);
            assert_eq!(resolved.epoch, 0);
        }
        let unknown = table.resolve("custom-class");
        assert_eq!(unknown.mode, PolicyMode::Tunnel);
        assert_eq!(unknown.matcher, "default");
    }

    #[test]
    fn set_rule_validates_catalog_and_bumps_epoch() {
        let database = Database::open_in_memory().expect("migrates");
        crate::catalog::load_seed(database.connection(), CATALOG).expect("seed loads");

        let first = set_rule(
            database.connection(),
            "streaming",
            "tunnel",
            Some("cz-nic-odvr"),
            Some("CZ"),
            "2026-12-15T00:00:00Z",
        )
        .expect("rule set");
        assert_eq!(first.epoch, 1);
        assert_eq!(first.mode, PolicyMode::Tunnel);
        let resolved = resolve_class(database.connection(), "streaming").expect("resolves");
        assert_eq!(resolved.resolver_class, ResolverClass::Remote);
        assert_eq!(resolved.firewall, FirewallState::Capture);
        assert_eq!(resolved.resolver_override.as_deref(), Some("cz-nic-odvr"));
        assert_eq!(resolved.exit_country.as_deref(), Some("CZ"));
        assert_eq!(resolved.epoch, 1);
        assert_eq!(resolved.rule_id, Some(first.id));

        let second = set_rule(
            database.connection(),
            "national-service",
            "direct",
            None,
            None,
            "2026-12-15T00:01:00Z",
        )
        .expect("second rule");
        assert_eq!(second.epoch, 2);
        let direct = resolve_class(database.connection(), "national-service").expect("resolves");
        assert_eq!(direct.resolver_class, ResolverClass::Local);
        assert_eq!(direct.firewall, FirewallState::ReleaseCapture);

        let updated = set_rule(
            database.connection(),
            "streaming",
            "block",
            None,
            None,
            "2026-12-15T00:02:00Z",
        )
        .expect("replace by matcher");
        assert_eq!(updated.id, first.id, "matcher is the stable key");
        assert_eq!(updated.epoch, 3);
        let blocked = resolve_class(database.connection(), "streaming").expect("resolves");
        assert_eq!(blocked.mode, PolicyMode::Block);
        assert_eq!(blocked.resolver_class, ResolverClass::None);
        assert_eq!(blocked.firewall, FirewallState::Reject);
        assert_eq!(list_rules(database.connection()).expect("list").len(), 2);
    }

    #[test]
    fn invalid_rules_are_refused_without_writing() {
        let database = Database::open_in_memory().expect("migrates");
        crate::catalog::load_seed(database.connection(), CATALOG).expect("seed loads");

        assert_eq!(
            set_rule(database.connection(), " ", "tunnel", None, None, "t").expect_err("empty"),
            PolicyError::EmptyMatcher
        );
        assert!(matches!(
            set_rule(database.connection(), "streaming", "proxy", None, None, "t"),
            Err(PolicyError::InvalidMode(_))
        ));
        assert_eq!(
            set_rule(
                database.connection(),
                "streaming",
                "tunnel",
                None,
                Some("DE"),
                "t"
            )
            .expect_err("unknown country"),
            PolicyError::UnknownCountry("DE".to_string())
        );
        assert_eq!(
            set_rule(
                database.connection(),
                "streaming",
                "tunnel",
                Some("missing-resolver"),
                Some("CZ"),
                "t"
            )
            .expect_err("unknown resolver"),
            PolicyError::UnknownResolver("missing-resolver".to_string())
        );
        assert_eq!(
            set_rule(
                database.connection(),
                "blocked",
                "block",
                Some("cz-nic-odvr"),
                None,
                "t"
            )
            .expect_err("block with resolver"),
            PolicyError::BlockWithResolver
        );
        assert!(list_rules(database.connection()).expect("list").is_empty());
    }
}
