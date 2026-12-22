//! Resolver catalog schema and seed loader (D-01).
//!
//! The catalog lives in the control SQLite database alongside inbounds and clients. A seed
//! bundle is all-or-nothing: every resolver, network and country is validated before the
//! transaction commits, a bundle version must be strictly newer than the installed one, and
//! every resolver must carry an `https://` operator source URL, an observed date, confidence
//! and coverage. Rows without provenance are refused instead of imported silently.

use std::collections::BTreeSet;
use std::net::IpAddr;

use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;

const BUNDLED_SEED: &str = include_str!("../seeds/resolvers-v1.json");
const BUNDLE_VERSION_KEY: &str = "catalog_bundle_version";

/// Resolver role in the per-country catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolverRole {
    /// ISP-operated resolver.
    Isp,
    /// National public resolver.
    National,
    /// Global public resolver.
    Global,
    /// Private/local resolver.
    Private,
}

impl ResolverRole {
    /// Wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isp => "isp",
            Self::National => "national",
            Self::Global => "global",
            Self::Private => "private",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "isp" => Some(Self::Isp),
            "national" => Some(Self::National),
            "global" => Some(Self::Global),
            "private" => Some(Self::Private),
            _ => None,
        }
    }
}

/// Confidence in a catalog row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// Operator-published and verified.
    High,
    /// Documented but partially verified.
    Medium,
    /// Low-confidence observation.
    Low,
}

impl Confidence {
    /// Wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }
}

/// Catalog coverage grade for a country.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Coverage {
    /// Only global resolvers are known.
    L0,
    /// Adds a documented national resolver.
    L1,
    /// Adds documented ISP resolvers for major networks.
    L2,
    /// Adds long-tail on-device observations.
    L3,
}

impl Coverage {
    /// Wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "L0" => Some(Self::L0),
            "L1" => Some(Self::L1),
            "L2" => Some(Self::L2),
            "L3" => Some(Self::L3),
            _ => None,
        }
    }
}

/// Transport protocol of one resolver endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointProto {
    /// UDP port 53.
    Udp53,
    /// TCP port 53.
    Tcp53,
    /// DNS over TLS.
    Dot,
    /// DNS over HTTPS.
    Doh,
    /// DNS over QUIC.
    Doq,
}

impl EndpointProto {
    /// Wire/storage name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp53 => "udp53",
            Self::Tcp53 => "tcp53",
            Self::Dot => "dot",
            Self::Doh => "doh",
            Self::Doq => "doq",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "udp53" => Some(Self::Udp53),
            "tcp53" => Some(Self::Tcp53),
            "dot" => Some(Self::Dot),
            "doh" => Some(Self::Doh),
            "doq" => Some(Self::Doq),
            _ => None,
        }
    }
}

/// One endpoint row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointRecord {
    /// IP literal or hostname.
    pub ip: String,
    /// Preferred IP family (4 or 6).
    pub family: u8,
    /// Transport protocol.
    pub proto: EndpointProto,
    /// UDP/TCP port.
    pub port: u16,
    /// TLS SNI, when the endpoint needs one.
    pub sni: Option<String>,
    /// HTTP path for DoH endpoints.
    pub http_path: Option<String>,
}

/// One resolver row with its endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverRecord {
    /// Stable identifier.
    pub id: String,
    /// Role.
    pub role: ResolverRole,
    /// Operating organization.
    pub operator: String,
    /// Service country, or `None` for global anycast.
    pub country_iso: Option<String>,
    /// Operating network ASN, when known.
    pub asn: Option<i64>,
    /// Operator source URL.
    pub source_url: String,
    /// Observation date.
    pub observed_at: String,
    /// Confidence in the row.
    pub confidence: Confidence,
    /// Coverage grade contributed by this row.
    pub coverage: Coverage,
    /// Revocation timestamp, when withdrawn.
    pub revoked_at: Option<String>,
    /// Free-form note.
    pub notes: Option<String>,
    /// Endpoints of the resolver.
    pub endpoints: Vec<EndpointRecord>,
}

/// What loading a seed bundle inserted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedReport {
    /// Bundle version installed.
    pub version: u64,
    /// Countries inserted.
    pub countries: usize,
    /// Networks inserted.
    pub networks: usize,
    /// Resolvers inserted.
    pub resolvers: usize,
    /// Endpoints inserted.
    pub endpoints: usize,
}

/// Why a catalog operation failed.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    /// SQLite returned an error.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// The seed text is not valid JSON.
    #[error("invalid catalog JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// The seed schema version is not supported.
    #[error("unsupported catalog seed schema {0}")]
    UnsupportedSchema(u32),
    /// A bundle is not newer than the installed one.
    #[error("catalog bundle version {offered} is not newer than installed {installed}")]
    Rollback {
        /// Installed version.
        installed: u64,
        /// Offered version.
        offered: u64,
    },
    /// The bundle-level metadata is invalid.
    #[error("invalid catalog bundle: {0}")]
    InvalidBundle(String),
    /// A country row is invalid.
    #[error("invalid catalog country `{0}`: {1}")]
    InvalidCountry(String, String),
    /// A network row is invalid.
    #[error("invalid catalog network `{0}`: {1}")]
    InvalidNetwork(String, String),
    /// A resolver row is invalid.
    #[error("invalid catalog resolver `{id}`: {reason}")]
    InvalidResolver {
        /// Resolver id.
        id: String,
        /// What is wrong.
        reason: String,
    },
    /// An endpoint row is invalid.
    #[error("invalid catalog endpoint for `{resolver}`: {reason}")]
    InvalidEndpoint {
        /// Resolver id.
        resolver: String,
        /// What is wrong.
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct SeedFile {
    schema: u32,
    bundle: SeedBundle,
    #[serde(default)]
    countries: Vec<SeedCountry>,
    #[serde(default)]
    networks: Vec<SeedNetwork>,
    resolvers: Vec<SeedResolver>,
}

#[derive(Debug, Deserialize)]
struct SeedBundle {
    version: u64,
    generated_at: String,
}

#[derive(Debug, Deserialize)]
struct SeedCountry {
    iso: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct SeedNetwork {
    asn: i64,
    org: String,
    #[serde(default)]
    country: Option<String>,
    source_url: String,
}

#[derive(Debug, Deserialize)]
struct SeedResolver {
    id: String,
    role: String,
    #[serde(default)]
    country: Option<String>,
    operator: String,
    #[serde(default)]
    asn: Option<i64>,
    source_url: String,
    observed_at: String,
    confidence: String,
    coverage: String,
    #[serde(default)]
    revoked_at: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    endpoints: Vec<SeedEndpoint>,
}

#[derive(Debug, Deserialize)]
struct SeedEndpoint {
    ip: String,
    #[serde(default)]
    family: Option<u8>,
    proto: String,
    port: u16,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    http_path: Option<String>,
}

fn valid_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
}

fn valid_iso(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 2 && bytes.iter().all(u8::is_ascii_uppercase)
}

fn valid_https_url(value: &str) -> bool {
    value.starts_with("https://") && value.len() > "https://".len()
}

fn endpoint_family(ip: &str, explicit: Option<u8>) -> Result<u8, String> {
    let inferred = match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Some(4),
        Ok(IpAddr::V6(_)) => Some(6),
        Err(_) => None,
    };
    match (explicit, inferred) {
        (Some(family), Some(actual)) if family != actual => Err(format!(
            "endpoint `{ip}` declares family {family} but is IPv{actual}"
        )),
        (Some(family), _) if family == 4 || family == 6 => Ok(family),
        (Some(family), _) => Err(format!("family {family} is not 4 or 6")),
        (None, Some(family)) => Ok(family),
        // Hostnames serve both families; 4 is the default preference when none is declared.
        (None, None) => Ok(4),
    }
}

/// Load and install the bundled resolver seed.
///
/// # Errors
///
/// Returns [`CatalogError`] when the bundled seed is invalid or not newer than the database.
pub fn seed_bundled(connection: &Connection) -> Result<SeedReport, CatalogError> {
    load_seed(connection, BUNDLED_SEED)
}

/// The installed bundle version, if a seed has been loaded.
///
/// # Errors
///
/// Returns the SQLite error when the metadata table cannot be read.
pub fn bundle_version(connection: &Connection) -> Result<Option<u64>, CatalogError> {
    let value: Option<String> = connection
        .query_row(
            "SELECT value FROM schema_meta WHERE key = ?1",
            [BUNDLE_VERSION_KEY],
            |row| row.get(0),
        )
        .optional()?;
    value
        .map(|text| {
            text.parse::<u64>().map_err(|_| {
                CatalogError::InvalidBundle(format!(
                    "stored bundle version `{text}` is not a number"
                ))
            })
        })
        .transpose()
}

/// Validate and install a JSON seed bundle atomically.
///
/// # Errors
///
/// Returns [`CatalogError`] for malformed JSON, an unsupported schema, a version that is not
/// strictly newer than installed, or any invalid country, network, resolver or endpoint. On
/// error the transaction is rolled back and no rows are changed.
pub fn load_seed(connection: &Connection, json: &str) -> Result<SeedReport, CatalogError> {
    let seed: SeedFile = serde_json::from_str(json)?;
    if seed.schema != 1 {
        return Err(CatalogError::UnsupportedSchema(seed.schema));
    }
    if seed.bundle.generated_at.trim().is_empty() || !valid_date(&seed.bundle.generated_at) {
        return Err(CatalogError::InvalidBundle(
            "generated_at must be YYYY-MM-DD".to_string(),
        ));
    }
    let installed = bundle_version(connection)?.unwrap_or(0);
    if seed.bundle.version <= installed {
        return Err(CatalogError::Rollback {
            installed,
            offered: seed.bundle.version,
        });
    }

    let mut country_codes = BTreeSet::new();
    for country in &seed.countries {
        if !valid_iso(&country.iso) {
            return Err(CatalogError::InvalidCountry(
                country.iso.clone(),
                "ISO code must be two uppercase letters".to_string(),
            ));
        }
        if country.name.trim().is_empty() {
            return Err(CatalogError::InvalidCountry(
                country.iso.clone(),
                "name is empty".to_string(),
            ));
        }
        if !country_codes.insert(country.iso.clone()) {
            return Err(CatalogError::InvalidCountry(
                country.iso.clone(),
                "duplicate ISO code".to_string(),
            ));
        }
    }
    let mut network_ids = BTreeSet::new();
    for network in &seed.networks {
        if network.asn <= 0 {
            return Err(CatalogError::InvalidNetwork(
                network.asn.to_string(),
                "ASN must be positive".to_string(),
            ));
        }
        if network.org.trim().is_empty() || !valid_https_url(&network.source_url) {
            return Err(CatalogError::InvalidNetwork(
                network.asn.to_string(),
                "organization and https source_url are required".to_string(),
            ));
        }
        if let Some(country) = &network.country {
            if !valid_iso(country) {
                return Err(CatalogError::InvalidNetwork(
                    network.asn.to_string(),
                    "invalid country code".to_string(),
                ));
            }
        }
        if !network_ids.insert(network.asn) {
            return Err(CatalogError::InvalidNetwork(
                network.asn.to_string(),
                "duplicate ASN".to_string(),
            ));
        }
    }

    // Validate every resolver before opening the transaction, so a bad row never touches
    // the database.
    let mut resolver_ids = BTreeSet::new();
    let mut endpoint_count = 0_usize;
    let mut parsed_resolvers = Vec::with_capacity(seed.resolvers.len());
    for resolver in &seed.resolvers {
        let id = resolver.id.trim().to_string();
        if id.is_empty() {
            return Err(CatalogError::InvalidResolver {
                id: id.clone(),
                reason: "id is empty".to_string(),
            });
        }
        if !resolver_ids.insert(id.clone()) {
            return Err(CatalogError::InvalidResolver {
                id,
                reason: "duplicate resolver id".to_string(),
            });
        }
        let role =
            ResolverRole::parse(&resolver.role).ok_or_else(|| CatalogError::InvalidResolver {
                id: id.clone(),
                reason: format!("unknown role `{}`", resolver.role),
            })?;
        let confidence = Confidence::parse(&resolver.confidence).ok_or_else(|| {
            CatalogError::InvalidResolver {
                id: id.clone(),
                reason: format!("unknown confidence `{}`", resolver.confidence),
            }
        })?;
        let coverage =
            Coverage::parse(&resolver.coverage).ok_or_else(|| CatalogError::InvalidResolver {
                id: id.clone(),
                reason: format!("unknown coverage `{}`", resolver.coverage),
            })?;
        if resolver.operator.trim().is_empty() {
            return Err(CatalogError::InvalidResolver {
                id,
                reason: "operator is empty".to_string(),
            });
        }
        if !valid_https_url(&resolver.source_url) {
            return Err(CatalogError::InvalidResolver {
                id,
                reason: "source_url must be an https:// operator page".to_string(),
            });
        }
        if !valid_date(&resolver.observed_at) {
            return Err(CatalogError::InvalidResolver {
                id,
                reason: "observed_at must be YYYY-MM-DD".to_string(),
            });
        }
        if let Some(revoked_at) = &resolver.revoked_at {
            if !valid_date(revoked_at) {
                return Err(CatalogError::InvalidResolver {
                    id,
                    reason: "revoked_at must be YYYY-MM-DD".to_string(),
                });
            }
        }
        if let Some(country) = &resolver.country {
            if !valid_iso(country) {
                return Err(CatalogError::InvalidResolver {
                    id,
                    reason: "invalid country code".to_string(),
                });
            }
        }
        if resolver.endpoints.is_empty() {
            return Err(CatalogError::InvalidResolver {
                id,
                reason: "resolver has no endpoints".to_string(),
            });
        }
        let mut endpoints = Vec::with_capacity(resolver.endpoints.len());
        let mut endpoint_keys = BTreeSet::new();
        for endpoint in &resolver.endpoints {
            let proto = EndpointProto::parse(&endpoint.proto).ok_or_else(|| {
                CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: format!("unknown proto `{}`", endpoint.proto),
                }
            })?;
            if endpoint.port == 0 || endpoint.ip.trim().is_empty() {
                return Err(CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: "ip and a non-zero port are required".to_string(),
                });
            }
            let family = endpoint_family(&endpoint.ip, endpoint.family).map_err(|reason| {
                CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason,
                }
            })?;
            if !endpoint_keys.insert((endpoint.ip.clone(), proto.as_str(), endpoint.port)) {
                return Err(CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: "duplicate endpoint".to_string(),
                });
            }
            endpoints.push((
                endpoint.ip.clone(),
                family,
                proto,
                endpoint.port,
                endpoint.sni.clone(),
                endpoint.http_path.clone(),
            ));
        }
        endpoint_count += endpoints.len();
        parsed_resolvers.push((
            id,
            role,
            resolver.operator.trim().to_string(),
            resolver.country.clone(),
            resolver.asn,
            resolver.source_url.clone(),
            resolver.observed_at.clone(),
            confidence,
            coverage,
            resolver.revoked_at.clone(),
            resolver.notes.clone(),
            endpoints,
        ));
    }

    let transaction = connection.unchecked_transaction()?;
    for country in &seed.countries {
        transaction.execute(
            "INSERT INTO country (iso, name) VALUES (?1, ?2)
             ON CONFLICT(iso) DO UPDATE SET name = excluded.name",
            params![country.iso, country.name.trim()],
        )?;
    }
    for network in &seed.networks {
        let country_exists = match &network.country {
            Some(country) => country_row_exists(&transaction, country)?,
            None => true,
        };
        if !country_exists {
            return Err(CatalogError::InvalidNetwork(
                network.asn.to_string(),
                "country does not exist in the catalog".to_string(),
            ));
        }
        transaction.execute(
            "INSERT INTO network (asn, org, country_iso, source_url) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(asn) DO UPDATE SET
                org = excluded.org,
                country_iso = excluded.country_iso,
                source_url = excluded.source_url",
            params![
                network.asn,
                network.org.trim(),
                network.country,
                network.source_url
            ],
        )?;
    }
    for (
        id,
        role,
        operator,
        country,
        asn,
        source_url,
        observed_at,
        confidence,
        coverage,
        revoked_at,
        notes,
        endpoints,
    ) in &parsed_resolvers
    {
        if let Some(country) = country {
            if !country_row_exists(&transaction, country)? {
                return Err(CatalogError::InvalidResolver {
                    id: id.clone(),
                    reason: format!("country `{country}` does not exist in the catalog"),
                });
            }
        }
        if let Some(asn) = asn {
            let exists: i64 = transaction.query_row(
                "SELECT COUNT(*) FROM network WHERE asn = ?1",
                [*asn],
                |row| row.get(0),
            )?;
            if exists == 0 {
                return Err(CatalogError::InvalidResolver {
                    id: id.clone(),
                    reason: format!("network ASN {asn} does not exist in the catalog"),
                });
            }
        }
        transaction.execute(
            "INSERT INTO resolver
                (id, role, operator, country_iso, asn, source_url, observed_at, confidence, coverage, revoked_at, notes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                role = excluded.role,
                operator = excluded.operator,
                country_iso = excluded.country_iso,
                asn = excluded.asn,
                source_url = excluded.source_url,
                observed_at = excluded.observed_at,
                confidence = excluded.confidence,
                coverage = excluded.coverage,
                revoked_at = excluded.revoked_at,
                notes = excluded.notes",
            params![
                id,
                role.as_str(),
                operator,
                country,
                asn,
                source_url,
                observed_at,
                confidence.as_str(),
                coverage.as_str(),
                revoked_at,
                notes
            ],
        )?;
        transaction.execute("DELETE FROM endpoint WHERE resolver_id = ?1", [id])?;
        for (ip, family, proto, port, sni, http_path) in endpoints {
            transaction.execute(
                "INSERT INTO endpoint (resolver_id, ip, family, proto, port, sni, http_path)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    id,
                    ip,
                    i64::from(*family),
                    proto.as_str(),
                    i64::from(*port),
                    sni,
                    http_path
                ],
            )?;
        }
    }
    transaction.execute(
        "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![BUNDLE_VERSION_KEY, seed.bundle.version.to_string()],
    )?;
    transaction.commit()?;
    Ok(SeedReport {
        version: seed.bundle.version,
        countries: seed.countries.len(),
        networks: seed.networks.len(),
        resolvers: parsed_resolvers.len(),
        endpoints: endpoint_count,
    })
}

fn country_row_exists(connection: &Connection, iso: &str) -> Result<bool, CatalogError> {
    let count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM country WHERE iso = ?1",
        [iso],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

/// List resolvers, optionally restricted to one country, newest rows first by id.
///
/// # Errors
///
/// Returns [`CatalogError`] on SQLite or stored-enum corruption.
pub fn list_resolvers(
    connection: &Connection,
    country: Option<&str>,
) -> Result<Vec<ResolverRecord>, CatalogError> {
    let mut records = Vec::new();
    struct StoredResolver {
        id: String,
        role: String,
        operator: String,
        country_iso: Option<String>,
        asn: Option<i64>,
        source_url: String,
        observed_at: String,
        confidence: String,
        coverage: String,
        revoked_at: Option<String>,
        notes: Option<String>,
    }

    let collect = |row: &rusqlite::Row<'_>| -> rusqlite::Result<StoredResolver> {
        Ok(StoredResolver {
            id: row.get(0)?,
            role: row.get(1)?,
            operator: row.get(2)?,
            country_iso: row.get(3)?,
            asn: row.get(4)?,
            source_url: row.get(5)?,
            observed_at: row.get(6)?,
            confidence: row.get(7)?,
            coverage: row.get(8)?,
            revoked_at: row.get(9)?,
            notes: row.get(10)?,
        })
    };
    let rows = match country {
        Some(iso) => {
            let mut statement = connection.prepare(
                "SELECT id, role, operator, country_iso, asn, source_url, observed_at, confidence, coverage, revoked_at, notes
                 FROM resolver WHERE country_iso = ?1 ORDER BY id",
            )?;
            statement
                .query_map([iso], collect)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        None => {
            let mut statement = connection.prepare(
                "SELECT id, role, operator, country_iso, asn, source_url, observed_at, confidence, coverage, revoked_at, notes
                 FROM resolver ORDER BY id",
            )?;
            statement
                .query_map([], collect)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
    };
    for StoredResolver {
        id,
        role,
        operator,
        country_iso,
        asn,
        source_url,
        observed_at,
        confidence,
        coverage,
        revoked_at,
        notes,
    } in rows
    {
        let role = ResolverRole::parse(&role).ok_or_else(|| CatalogError::InvalidResolver {
            id: id.clone(),
            reason: format!("stored role `{role}` is invalid"),
        })?;
        let confidence =
            Confidence::parse(&confidence).ok_or_else(|| CatalogError::InvalidResolver {
                id: id.clone(),
                reason: format!("stored confidence `{confidence}` is invalid"),
            })?;
        let coverage = Coverage::parse(&coverage).ok_or_else(|| CatalogError::InvalidResolver {
            id: id.clone(),
            reason: format!("stored coverage `{coverage}` is invalid"),
        })?;
        let mut endpoint_statement = connection.prepare(
            "SELECT ip, family, proto, port, sni, http_path FROM endpoint
             WHERE resolver_id = ?1 ORDER BY ip, proto, port",
        )?;
        let endpoint_rows = endpoint_statement
            .query_map([id.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut endpoints = Vec::with_capacity(endpoint_rows.len());
        for (ip, family, proto, port, sni, http_path) in endpoint_rows {
            let proto =
                EndpointProto::parse(&proto).ok_or_else(|| CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: format!("stored proto `{proto}` is invalid"),
                })?;
            endpoints.push(EndpointRecord {
                ip,
                family: u8::try_from(family).map_err(|_| CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: format!("stored family {family} is invalid"),
                })?,
                proto,
                port: u16::try_from(port).map_err(|_| CatalogError::InvalidEndpoint {
                    resolver: id.clone(),
                    reason: format!("stored port {port} is invalid"),
                })?,
                sni,
                http_path,
            });
        }
        records.push(ResolverRecord {
            id,
            role,
            operator,
            country_iso,
            asn,
            source_url,
            observed_at,
            confidence,
            coverage,
            revoked_at,
            notes,
            endpoints,
        });
    }
    Ok(records)
}

/// Highest non-revoked coverage grade installed for a country (`L0` by default).
///
/// # Errors
///
/// Returns [`CatalogError`] on SQLite failure.
pub fn coverage(connection: &Connection, country_iso: &str) -> Result<Coverage, CatalogError> {
    let rank: Option<i64> = connection.query_row(
        "SELECT MAX(CASE coverage
             WHEN 'L3' THEN 3 WHEN 'L2' THEN 2 WHEN 'L1' THEN 1 ELSE 0 END)
         FROM resolver WHERE country_iso = ?1 AND revoked_at IS NULL",
        [country_iso],
        |row| row.get(0),
    )?;
    Ok(match rank.unwrap_or(0) {
        3 => Coverage::L3,
        2 => Coverage::L2,
        1 => Coverage::L1,
        _ => Coverage::L0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Database;

    const FIXTURE: &str = include_str!("../../../tests/fixtures/dns/catalog-seed.json");

    #[test]
    fn migration_creates_the_catalog_tables() {
        let database = Database::open_in_memory().expect("migrates");
        for table in [
            "schema_meta",
            "country",
            "network",
            "resolver",
            "endpoint",
            "probe",
            "score",
            "policy",
            "local_observation",
        ] {
            let count: i64 = database
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    [table],
                    |row| row.get(0),
                )
                .expect("query");
            assert_eq!(count, 1, "table {table} exists");
        }
    }

    #[test]
    fn seed_query_returns_resolvers_endpoints_and_coverage() {
        let database = Database::open_in_memory().expect("migrates");
        let report = load_seed(database.connection(), FIXTURE).expect("seed loads");
        assert_eq!(report.version, 1);
        assert_eq!(report.countries, 1);
        assert_eq!(report.resolvers, 4);
        assert_eq!(report.endpoints, 21);
        assert_eq!(
            bundle_version(database.connection()).expect("version"),
            Some(1)
        );

        let all = list_resolvers(database.connection(), None).expect("list");
        assert_eq!(all.len(), 4);
        let ids: Vec<&str> = all.iter().map(|resolver| resolver.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "cz-nic-odvr",
                "global-cloudflare",
                "global-google",
                "global-quad9"
            ]
        );
        for resolver in &all {
            assert!(
                resolver.source_url.starts_with("https://"),
                "{} has an operator source URL",
                resolver.id
            );
            assert!(!resolver.observed_at.is_empty());
            assert!(
                matches!(
                    resolver.coverage,
                    Coverage::L0 | Coverage::L1 | Coverage::L2 | Coverage::L3
                ),
                "{} carries a coverage level",
                resolver.id
            );
        }
        let google = all
            .iter()
            .find(|resolver| resolver.id == "global-google")
            .expect("google resolver");
        assert_eq!(google.endpoints.len(), 6);
        assert!(google.endpoints.iter().any(|endpoint| {
            endpoint.ip == "2001:4860:4860::8888"
                && endpoint.proto == EndpointProto::Udp53
                && endpoint.family == 6
        }));

        let czech = list_resolvers(database.connection(), Some("CZ")).expect("list CZ");
        assert_eq!(czech.len(), 1);
        let odvr = &czech[0];
        assert_eq!(odvr.role, ResolverRole::National);
        assert_eq!(odvr.operator, "CZ.NIC");
        assert_eq!(odvr.coverage, Coverage::L1);
        assert_eq!(odvr.endpoints.len(), 6);
        assert!(odvr.endpoints.iter().any(|endpoint| {
            endpoint.ip == "193.17.47.1"
                && endpoint.proto == EndpointProto::Udp53
                && endpoint.family == 4
        }));
        assert!(odvr.endpoints.iter().any(|endpoint| {
            endpoint.ip == "odvr.nic.cz"
                && endpoint.proto == EndpointProto::Doh
                && endpoint.http_path.as_deref() == Some("/dns-query")
        }));
        assert_eq!(
            coverage(database.connection(), "CZ").expect("coverage"),
            Coverage::L1
        );
        assert_eq!(
            coverage(database.connection(), "DE").expect("coverage"),
            Coverage::L0
        );

        // The bundled seed and the fixture agree.
        assert_eq!(BUNDLED_SEED, FIXTURE);
    }

    #[test]
    fn rollback_and_invalid_bundles_are_refused_without_writing() {
        let database = Database::open_in_memory().expect("migrates");
        load_seed(database.connection(), FIXTURE).expect("seed loads");
        assert!(matches!(
            load_seed(database.connection(), FIXTURE),
            Err(CatalogError::Rollback {
                installed: 1,
                offered: 1
            })
        ));
        assert_eq!(
            list_resolvers(database.connection(), None)
                .expect("list")
                .len(),
            4
        );

        let next = FIXTURE.replace("\"version\": 1", "\"version\": 2");
        let report = load_seed(database.connection(), &next).expect("next seed");
        assert_eq!(report.version, 2);
        assert!(matches!(
            load_seed(database.connection(), FIXTURE),
            Err(CatalogError::Rollback {
                installed: 2,
                offered: 1
            })
        ));

        let invalid_url = FIXTURE
            .replace("\"version\": 1", "\"version\": 9")
            .replace("https://www.nic.cz/odvr/", "http://www.nic.cz/odvr/");
        assert!(matches!(
            load_seed(database.connection(), &invalid_url),
            Err(CatalogError::InvalidResolver { .. })
        ));
        assert_eq!(
            bundle_version(database.connection()).expect("version"),
            Some(2)
        );

        let unknown_country = FIXTURE
            .replace("\"version\": 1", "\"version\": 9")
            .replace("\"country\": \"CZ\"", "\"country\": \"XX\"");
        assert!(matches!(
            load_seed(database.connection(), &unknown_country),
            Err(CatalogError::InvalidResolver { .. })
        ));

        let fresh = Database::open_in_memory().expect("migrates");
        assert!(matches!(
            load_seed(fresh.connection(), &invalid_url),
            Err(CatalogError::InvalidResolver { .. })
        ));
        assert_eq!(bundle_version(fresh.connection()).expect("version"), None);
        assert!(
            list_resolvers(fresh.connection(), None)
                .expect("list")
                .is_empty()
        );
    }

    #[test]
    fn schema_version_and_dates_are_validated() {
        let database = Database::open_in_memory().expect("migrates");
        let bad_schema = FIXTURE.replace("\"schema\": 1", "\"schema\": 2");
        assert!(matches!(
            load_seed(database.connection(), &bad_schema),
            Err(CatalogError::UnsupportedSchema(2))
        ));
        let bad_date = FIXTURE.replace(
            "\"observed_at\": \"2026-12-14\"",
            "\"observed_at\": \"14/12/2026\"",
        );
        assert!(matches!(
            load_seed(database.connection(), &bad_date),
            Err(CatalogError::InvalidResolver { .. })
        ));
        let bad_family = FIXTURE.replace("\"version\": 1", "\"version\": 9").replace(
            "{ \"ip\": \"1.1.1.1\", \"proto\": \"udp53\", \"port\": 53 }",
            "{ \"ip\": \"1.1.1.1\", \"family\": 6, \"proto\": \"udp53\", \"port\": 53 }",
        );
        assert!(matches!(
            load_seed(database.connection(), &bad_family),
            Err(CatalogError::InvalidEndpoint { .. })
        ));
    }
}
