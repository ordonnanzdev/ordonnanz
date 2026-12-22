//! DNS catalog and exit UX commands (`D-08`): `dns list`, `dns test`, `route set`.
//!
//! The commands operate on the control SQLite database (the XDG state default, or
//! `--database`). When the resolver catalog has not been seeded yet, the bundled seed is
//! installed so a fresh machine can inspect countries without an extra setup step.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use ordonnanz_control::Database;
use ordonnanz_control::catalog::{self, EndpointProto, ResolverRecord};
use ordonnanz_control::measurement::{MeasurementEvidence, ProbeSample, measure};
use ordonnanz_control::policy;
use ordonnanz_control::scoring::{Ecs, Observation, score};
use serde_json::json;

use crate::paths::XdgPaths;

/// `ordonnanz dns ...`
#[derive(Debug, Args)]
pub struct DnsArgs {
    #[command(subcommand)]
    command: DnsCommand,
}

#[derive(Debug, Subcommand)]
enum DnsCommand {
    /// List catalog resolvers for a country and the global fallbacks.
    List(DnsListArgs),
    /// Measure candidates and select one deterministic resolver.
    Test(DnsTestArgs),
    /// Show the active daemon DNS state.
    Status(DnsDaemonArgs),
    /// Flush the active daemon DNS cache.
    Flush(DnsDaemonArgs),
}

#[derive(Debug, Args)]
struct DnsDaemonArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DnsListArgs {
    /// Country ISO code, for example `cz`.
    #[arg(long)]
    country: String,
    /// Path to the control SQLite database.
    #[arg(long)]
    database: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct DnsTestArgs {
    /// Country ISO code to select national candidates for (plus global anycast candidates).
    #[arg(long)]
    country: String,
    /// Exit country ISO code to report against the selected resolver.
    #[arg(long)]
    exit: Option<String>,
    /// Number of probe samples per candidate.
    #[arg(long, default_value_t = 20)]
    samples: u16,
    /// Per-query timeout in milliseconds.
    #[arg(long, default_value_t = 3000)]
    timeout_ms: u64,
    /// Path to the control SQLite database.
    #[arg(long)]
    database: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

/// `ordonnanz route ...`
#[derive(Debug, Args)]
pub struct RouteArgs {
    #[command(subcommand)]
    command: RouteCommand,
}

#[derive(Debug, Subcommand)]
enum RouteCommand {
    /// Insert or replace a destination-class policy row.
    Set(RouteSetArgs),
    /// List stored destination-class policy rows.
    List(RouteListArgs),
    /// Resolve one flow against the daemon's active routing table.
    Test(RouteTestArgs),
}

#[derive(Debug, Args)]
struct RouteListArgs {
    /// Path to the control SQLite database.
    #[arg(long)]
    database: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RouteTestArgs {
    /// Domain name or IP address.
    target: String,
    /// Transport to evaluate.
    #[arg(long, value_enum, default_value_t = RouteNetworkArg::Tcp)]
    network: RouteNetworkArg,
    /// Destination port.
    #[arg(long, default_value_t = 443)]
    port: u16,
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RouteNetworkArg {
    Tcp,
    Udp,
}

#[derive(Debug, Args)]
struct RouteSetArgs {
    /// Destination class or matcher, for example `streaming`.
    #[arg(long)]
    dest: String,
    /// Route action.
    #[arg(long, value_enum)]
    mode: PolicyModeArg,
    /// Exit country ISO code.
    #[arg(long)]
    exit: Option<String>,
    /// Resolver override id.
    #[arg(long)]
    resolver: Option<String>,
    /// Path to the control SQLite database.
    #[arg(long)]
    database: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PolicyModeArg {
    Tunnel,
    Direct,
    Block,
}

impl PolicyModeArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::Direct => "direct",
            Self::Block => "block",
        }
    }
}

pub fn run_dns(args: &DnsArgs) -> Result<ExitCode> {
    match &args.command {
        DnsCommand::List(args) => dns_list(args),
        DnsCommand::Test(args) => dns_test(args),
        DnsCommand::Status(args) => Ok(dns_daemon_status(args)),
        DnsCommand::Flush(args) => Ok(dns_daemon_flush(args)),
    }
}

pub fn run_route(args: &RouteArgs) -> Result<ExitCode> {
    match &args.command {
        RouteCommand::Set(args) => route_set(args),
        RouteCommand::List(args) => route_list(args),
        RouteCommand::Test(args) => Ok(route_test(args)),
    }
}

fn route_list(args: &RouteListArgs) -> Result<ExitCode> {
    let database = open_database(args.database.as_deref())?;
    let rules =
        policy::list_rules(database.connection()).map_err(|error| anyhow::anyhow!("{error}"))?;
    if args.json {
        let rows: Vec<serde_json::Value> = rules
            .iter()
            .map(|rule| {
                json!({
                    "id": rule.id,
                    "matcher": rule.matcher,
                    "mode": rule.mode.as_str(),
                    "resolver_override": rule.resolver_override,
                    "exit_country": rule.exit_country,
                    "epoch": rule.epoch,
                    "updated_at": rule.updated_at,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
    } else if rules.is_empty() {
        println!("no stored policy rows (built-in defaults apply)");
    } else {
        for rule in &rules {
            println!(
                "{}  {} -> {}{}{}  epoch {}",
                rule.id,
                rule.matcher,
                rule.mode.as_str(),
                rule.exit_country
                    .as_deref()
                    .map_or_else(String::new, |exit| format!(" via {exit}")),
                rule.resolver_override
                    .as_deref()
                    .map_or_else(String::new, |resolver| format!(" resolver {resolver}")),
                rule.epoch
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn dns_daemon_status(args: &DnsDaemonArgs) -> ExitCode {
    let client = match crate::daemon_cli::client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("ordonnanz: {error:#}");
            return ExitCode::from(1);
        }
    };
    match client.dns_status() {
        Ok(status) => {
            if args.json {
                match serde_json::to_string_pretty(&status) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(error) => {
                        eprintln!("ordonnanz: cannot encode DNS status: {error}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("mode: {}", status.mode);
                println!("generation: {}", status.generation);
                println!("cache entries: {}", status.cache_entries);
                println!(
                    "udp dns: {}",
                    if status.udp_dns_available {
                        "available"
                    } else {
                        "unavailable (encrypted DNS required)"
                    }
                );
                if status.encrypted_dns_fallback {
                    println!("encrypted dns fallback: enabled");
                }
                for server in &status.servers {
                    println!("server: {} = {}", server.tag, server.address);
                }
                if let Some(final_server) = &status.final_server {
                    println!("final: {final_server}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => crate::daemon_cli::report_error(error),
    }
}

fn dns_daemon_flush(args: &DnsDaemonArgs) -> ExitCode {
    let client = match crate::daemon_cli::client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("ordonnanz: {error:#}");
            return ExitCode::from(1);
        }
    };
    match client.dns_flush() {
        Ok(result) => {
            if args.json {
                match serde_json::to_string_pretty(&result) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(error) => {
                        eprintln!("ordonnanz: cannot encode DNS flush result: {error}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("entries dropped: {}", result.entries_dropped);
            }
            ExitCode::SUCCESS
        }
        Err(error) => crate::daemon_cli::report_error(error),
    }
}

fn route_test(args: &RouteTestArgs) -> ExitCode {
    let client = match crate::daemon_cli::client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => {
            eprintln!("ordonnanz: {error:#}");
            return ExitCode::from(1);
        }
    };
    let network = match args.network {
        RouteNetworkArg::Tcp => "tcp",
        RouteNetworkArg::Udp => "udp",
    };
    match client.resolve_route(&args.target, network, args.port) {
        Ok(result) => {
            if args.json {
                match serde_json::to_string_pretty(&result) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(error) => {
                        eprintln!("ordonnanz: cannot encode route result: {error}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "{} -> {} (stage {}, rule {}, generation {})",
                    result.target,
                    result.outbound,
                    result.stage,
                    result
                        .rule
                        .map_or_else(|| "final".to_string(), |rule| rule.to_string()),
                    result.generation
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => crate::daemon_cli::report_error(error),
    }
}

fn database_path(path: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = path {
        return Ok(path.to_path_buf());
    }
    let paths = XdgPaths::from_env().context("cannot resolve XDG state path")?;
    Ok(paths.state_dir.join("control.db"))
}

fn open_database(path: Option<&Path>) -> Result<Database> {
    let path = database_path(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let database =
        Database::open(&path).with_context(|| format!("cannot open {}", path.display()))?;
    if catalog::bundle_version(database.connection())
        .context("cannot read the resolver catalog version")?
        .is_none()
    {
        catalog::seed_bundled(database.connection())
            .context("cannot install the bundled catalog")?;
    }
    Ok(database)
}

fn country_code(value: &str) -> String {
    value.trim().to_ascii_uppercase()
}

fn render_endpoint(endpoint: &catalog::EndpointRecord) -> String {
    match (endpoint.proto, &endpoint.http_path, &endpoint.sni) {
        (EndpointProto::Doh, Some(path), _) => format!("{}{path}", endpoint.ip),
        (EndpointProto::Dot, _, Some(sni)) => format!("{}:{}/{}", endpoint.ip, endpoint.port, sni),
        _ => format!("{}:{}", endpoint.ip, endpoint.port),
    }
}

fn dns_list(args: &DnsListArgs) -> Result<ExitCode> {
    let country = country_code(&args.country);
    let database = open_database(args.database.as_deref())?;
    let resolvers = catalog::list_resolvers(database.connection(), None)
        .map_err(|error| anyhow::anyhow!(error))?;
    let coverage = catalog::coverage(database.connection(), &country)
        .map_err(|error| anyhow::anyhow!(error))?;
    let filtered: Vec<ResolverRecord> = resolvers
        .iter()
        .filter(|resolver| {
            resolver.country_iso.as_deref() == Some(country.as_str())
                || matches!(resolver.role, catalog::ResolverRole::Global)
        })
        .cloned()
        .collect();

    if args.json {
        let rows: Vec<serde_json::Value> = filtered
            .iter()
            .map(|resolver| {
                json!({
                    "id": resolver.id,
                    "role": resolver.role.as_str(),
                    "operator": resolver.operator,
                    "country": resolver.country_iso,
                    "coverage": resolver.coverage.as_str(),
                    "confidence": resolver.confidence.as_str(),
                    "observed_at": resolver.observed_at,
                    "source_url": resolver.source_url,
                    "endpoints": resolver.endpoints.iter().map(|endpoint| json!({
                        "ip": endpoint.ip,
                        "family": endpoint.family,
                        "proto": endpoint.proto.as_str(),
                        "port": endpoint.port,
                        "sni": endpoint.sni,
                        "http_path": endpoint.http_path,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "country": country,
                "coverage": coverage.as_str(),
                "resolvers": rows,
            }))?
        );
    } else {
        println!("{country} coverage: {}", coverage.as_str());
        println!(
            "ROLE       OPERATOR         ENDPOINTS                                PROTO        CONF    OBSERVED"
        );
        let mut national = false;
        for resolver in &filtered {
            if resolver.country_iso.as_deref() == Some(country.as_str()) {
                national = true;
            }
            let endpoints: Vec<String> = resolver.endpoints.iter().map(render_endpoint).collect();
            let protos: Vec<&str> = {
                let mut values: Vec<&str> = resolver
                    .endpoints
                    .iter()
                    .map(|endpoint| endpoint.proto.as_str())
                    .collect();
                values.sort_unstable();
                values.dedup();
                values
            };
            println!(
                "{:<10} {:<16} {:<40} {:<12} {:<7} {}",
                resolver.role.as_str(),
                resolver.operator,
                endpoints.join(", "),
                protos.join("/"),
                resolver.confidence.as_str(),
                resolver.observed_at
            );
        }
        if !national {
            println!(
                "national   —                not in catalog                           —            —       —"
            );
            println!(
                "           discovery target: run `ordonnanz dns test --country {}`",
                country.to_ascii_lowercase()
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn route_set(args: &RouteSetArgs) -> Result<ExitCode> {
    let database = open_database(args.database.as_deref())?;
    let exit = args.exit.as_deref().map(country_code);
    let timestamp = format!(
        "unix:{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs())
    );
    let rule = policy::set_rule(
        database.connection(),
        &args.dest,
        args.mode.as_str(),
        args.resolver.as_deref(),
        exit.as_deref(),
        &timestamp,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": rule.id,
                "matcher": rule.matcher,
                "mode": rule.mode.as_str(),
                "resolver_override": rule.resolver_override,
                "exit_country": rule.exit_country,
                "epoch": rule.epoch,
                "updated_at": rule.updated_at,
                "note": "live flows keep the previous mode until they close; DNS cache for this class is dropped",
            }))?
        );
    } else {
        let mut line = format!("policy updated: {} -> {}", rule.matcher, rule.mode.as_str());
        if let Some(exit) = &rule.exit_country {
            line.push_str(&format!(" via {exit}"));
        }
        if let Some(resolver) = &rule.resolver_override {
            line.push_str(&format!(", resolver {resolver}"));
        }
        println!("{line}; epoch {}", rule.epoch);
        println!(
            "live flows keep the previous mode until they close; DNS cache for this class is dropped"
        );
    }
    Ok(ExitCode::SUCCESS)
}

struct CandidateReport {
    resolver: String,
    report: ordonnanz_control::MeasurementReport,
    score: f64,
}

fn build_query(transaction: u16, name: &str) -> Result<Vec<u8>> {
    let mut query = Vec::with_capacity(12 + name.len() + 6);
    query.extend_from_slice(&transaction.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00]);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            anyhow::bail!("probe name label is invalid");
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(query)
}

fn parse_answers(transaction: u16, response: &[u8]) -> Result<Vec<IpAddr>> {
    if response.len() < 12 {
        anyhow::bail!("truncated DNS response");
    }
    if u16::from_be_bytes([response[0], response[1]]) != transaction {
        anyhow::bail!("transaction mismatch");
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 || flags & 0x000F != 0 {
        anyhow::bail!("DNS response error");
    }
    let questions = usize::from(u16::from_be_bytes([response[4], response[5]]));
    let answers = usize::from(u16::from_be_bytes([response[6], response[7]]));
    let mut cursor = 12_usize;
    let skip_name = |bytes: &[u8], mut offset: usize| -> Result<usize> {
        loop {
            let length = *bytes.get(offset).context("truncated name")?;
            offset += 1;
            if length == 0 {
                return Ok(offset);
            }
            if length & 0xC0 == 0xC0 {
                return Ok(offset + 1);
            }
            if length & 0xC0 != 0 {
                anyhow::bail!("bad name label");
            }
            offset += usize::from(length);
            if offset > bytes.len() {
                anyhow::bail!("truncated name");
            }
        }
    };
    for _ in 0..questions {
        cursor = skip_name(response, cursor)? + 4;
    }
    let mut result = Vec::new();
    for _ in 0..answers {
        cursor = skip_name(response, cursor)?;
        if cursor + 10 > response.len() {
            anyhow::bail!("truncated answer");
        }
        let record_type = u16::from_be_bytes([response[cursor], response[cursor + 1]]);
        let rdlength = usize::from(u16::from_be_bytes([
            response[cursor + 8],
            response[cursor + 9],
        ]));
        let data = cursor + 10;
        if data + rdlength > response.len() {
            anyhow::bail!("truncated answer data");
        }
        match (record_type, rdlength) {
            (1, 4) => result.push(IpAddr::V4(Ipv4Addr::new(
                response[data],
                response[data + 1],
                response[data + 2],
                response[data + 3],
            ))),
            (28, 16) => {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&response[data..data + 16]);
                result.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        cursor = data + rdlength;
    }
    Ok(result)
}

fn probe_candidate(
    resolver: &ResolverRecord,
    samples: u16,
    timeout: Duration,
) -> Option<CandidateReport> {
    let endpoint = resolver
        .endpoints
        .iter()
        .find(|endpoint| endpoint.proto == EndpointProto::Udp53)?;
    let address = if let Ok(ip) = endpoint.ip.parse::<IpAddr>() {
        SocketAddr::new(ip, endpoint.port)
    } else {
        (endpoint.ip.as_str(), endpoint.port)
            .to_socket_addrs()
            .ok()?
            .next()?
    };
    let query_template = build_query(0x2B1D, "canary.example").ok()?;
    let mut probe_samples = Vec::with_capacity(usize::from(samples));
    for _ in 0..samples {
        let socket = match UdpSocket::bind(if address.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }) {
            Ok(socket) => socket,
            Err(_) => {
                probe_samples.push(ProbeSample {
                    success: false,
                    rtt_ms: None,
                    answers: Vec::new(),
                });
                continue;
            }
        };
        let _ = socket.set_read_timeout(Some(timeout));
        let _ = socket.set_write_timeout(Some(timeout));
        let started = Instant::now();
        let ok = socket.send_to(&query_template, address).is_ok();
        let mut buffer = [0_u8; 1024];
        let parsed = if ok {
            socket
                .recv_from(&mut buffer)
                .ok()
                .and_then(|(length, _)| parse_answers(0x2B1D, &buffer[..length]).ok())
        } else {
            None
        };
        match parsed {
            Some(answers) => probe_samples.push(ProbeSample {
                success: true,
                rtt_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
                answers,
            }),
            None => probe_samples.push(ProbeSample {
                success: false,
                rtt_ms: None,
                answers: Vec::new(),
            }),
        }
    }
    let evidence = MeasurementEvidence {
        dnssec_ad: false,
        dnssec_bogus_servfail: false,
        ecs: Some(Ecs::Unknown),
        identity: None,
    };
    let report = measure(&probe_samples, &evidence).ok()?;
    let best = 1.0_f64;
    let observation = Observation {
        rtt_p95_ms: report.rtt_p95_ms,
        fail_rate: report.fail_rate,
        consistency: report.consistency,
        dnssec: report.dnssec,
        ecs: report.ecs,
    };
    let score = score(&observation, best);
    Some(CandidateReport {
        resolver: resolver.id.clone(),
        report,
        score,
    })
}

fn dns_test(args: &DnsTestArgs) -> Result<ExitCode> {
    let country = country_code(&args.country);
    let database = open_database(args.database.as_deref())?;
    let exit = args.exit.as_deref().map(country_code);
    if let Some(exit) = &exit {
        let exists: bool = database
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM country WHERE iso = ?1)",
                [exit],
                |row| row.get::<_, i64>(0).map(|value| value != 0),
            )
            .unwrap_or(false);
        if !exists {
            anyhow::bail!("exit country `{exit}` is not in the resolver catalog");
        }
    }
    let all = catalog::list_resolvers(database.connection(), None)
        .map_err(|error| anyhow::anyhow!(error))?;
    let candidates: Vec<ResolverRecord> = all
        .into_iter()
        .filter(|resolver| {
            resolver.country_iso.as_deref() == Some(country.as_str())
                || matches!(resolver.role, catalog::ResolverRole::Global)
        })
        .filter(|resolver| {
            resolver
                .endpoints
                .iter()
                .any(|endpoint| endpoint.proto == EndpointProto::Udp53)
        })
        .collect();
    let samples = args.samples.max(1);
    let timeout = Duration::from_millis(args.timeout_ms.max(1));
    let mut reports: Vec<CandidateReport> = candidates
        .iter()
        .filter_map(|resolver| probe_candidate(resolver, samples, timeout))
        .filter(|candidate| candidate.report.responses > 0)
        .collect();
    if reports.is_empty() {
        anyhow::bail!("no resolver candidate answered probe queries");
    }
    let best_p95 = reports
        .iter()
        .map(|candidate| candidate.report.rtt_p95_ms)
        .fold(f64::INFINITY, f64::min);
    for candidate in &mut reports {
        let observation = Observation {
            rtt_p95_ms: candidate.report.rtt_p95_ms,
            fail_rate: candidate.report.fail_rate,
            consistency: candidate.report.consistency,
            dnssec: candidate.report.dnssec,
            ecs: candidate.report.ecs,
        };
        candidate.score = score(&observation, best_p95);
    }
    reports.sort_by(|left, right| {
        right
            .score
            .partial_cmp(&left.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| left.resolver.cmp(&right.resolver))
    });
    let selected = &reports[0];
    let mut mismatched = false;
    if let Some(exit) = &exit {
        let selected_country = candidates
            .iter()
            .find(|resolver| resolver.id == selected.resolver)
            .and_then(|resolver| resolver.country_iso.clone());
        if selected_country
            .as_deref()
            .is_some_and(|resolver_country| !resolver_country.eq_ignore_ascii_case(exit))
        {
            mismatched = true;
        }
    }
    let note = if mismatched {
        "resolver country differs from the chosen exit; pin a resolver in the exit country for tunnelled names"
    } else if exit.is_none() {
        "no exit country supplied; selected on measured score only"
    } else {
        "selected resolver satisfies the requested country pairing"
    };
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "candidates": reports.len(),
                "selected": selected.resolver,
                "rtt_p95_ms": selected.report.rtt_p95_ms,
                "fail_rate": selected.report.fail_rate,
                "consistency": selected.report.consistency,
                "dnssec": selected.report.dnssec,
                "ecs": format!("{:?}", selected.report.ecs).to_lowercase(),
                "exit": exit,
                "switch": "none",
                "note": note,
                "ranking": reports.iter().map(|candidate| json!({
                    "id": candidate.resolver,
                    "score": candidate.score,
                    "rtt_p95_ms": candidate.report.rtt_p95_ms,
                    "fail_rate": candidate.report.fail_rate,
                })).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!(
            "selected {} (p95 {:.1} ms, fail {:.2}, consistency {:.2})",
            selected.resolver,
            selected.report.rtt_p95_ms,
            selected.report.fail_rate,
            selected.report.consistency
        );
        println!("{note}");
    }
    if mismatched {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}
