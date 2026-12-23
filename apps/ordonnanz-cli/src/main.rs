//! `ordonnanz`: the operator command-line interface.
//!
//! The command tree grows with `X-04`; `check` and `version` exist from the first commit
//! because CI and the editor extension both need them.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use ordonnanz_config::{
    Checked, Diagnostic, Severity, TEMPLATES, check_str, format_source, line_column, migrate,
    template,
};

#[cfg(not(target_os = "android"))]
mod daemon_cli;
#[cfg(not(target_os = "android"))]
mod dns_cli;
mod paths;
#[cfg(not(target_os = "android"))]
mod tui;

/// Check, explain and operate an ordonnanz profile.
#[derive(Debug, Parser)]
#[command(
    name = "ordonnanz",
    bin_name = "ordonnanz",
    version,
    about,
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and validate a configuration file.
    Check(CheckArgs),
    /// Rewrite a configuration file in canonical form, keeping every comment.
    Fmt(FmtArgs),
    /// Migrate a configuration file to the current `config_version`.
    Migrate(MigrateArgs),
    /// List the shipped templates, or print one.
    Template(TemplateArgs),
    /// Trace where a flow would go under a configuration.
    Explain(ExplainArgs),
    /// Import a share link into a canonical configuration profile.
    Import(ImportArgs),
    /// Print the XDG paths ordonnanz uses.
    Paths(PathsArgs),
    /// Inspect the resolver catalog and run resolver measurements.
    #[cfg(not(target_os = "android"))]
    Dns(dns_cli::DnsArgs),
    /// Update the split routing policy database.
    #[cfg(not(target_os = "android"))]
    Route(dns_cli::RouteArgs),
    /// Speak the Language Server Protocol over stdio; editors launch this.
    Lsp,
    /// Query or control the running client daemon.
    #[cfg(not(target_os = "android"))]
    Status(daemon_cli::StatusArgs),
    /// Coordinate a native installer with the active tunnel (prepare, version, abort).
    #[cfg(not(target_os = "android"))]
    LiveUpdate {
        /// Installer transaction ID (32 hexadecimal digits).
        transaction: String,
        /// prepare, abort, or the expected installed version.
        action: String,
    },
    /// Ask the daemon to activate a profile.
    #[cfg(not(target_os = "android"))]
    Up(daemon_cli::UpArgs),
    /// Ask the daemon to tear the tunnel down.
    #[cfg(not(target_os = "android"))]
    Down(daemon_cli::DownArgs),
    /// Validate and apply a configuration through the daemon.
    #[cfg(not(target_os = "android"))]
    Apply(daemon_cli::ApplyArgs),
    /// List profiles through the daemon.
    #[cfg(not(target_os = "android"))]
    Profile(daemon_cli::ProfileArgs),
    /// Read daemon logs over the control socket.
    #[cfg(not(target_os = "android"))]
    Logs(daemon_cli::LogsArgs),
    /// Run daemon probes.
    #[cfg(not(target_os = "android"))]
    Probe(daemon_cli::ProbeArgs),
    /// Read daemon state-change events over the control socket.
    #[cfg(not(target_os = "android"))]
    Events(daemon_cli::EventsArgs),
    /// Generate shell completion scripts.
    #[cfg(not(target_os = "android"))]
    Completions(daemon_cli::CompletionsArgs),
    /// Open the terminal dashboard over the daemon control socket.
    #[cfg(not(target_os = "android"))]
    Tui(tui::TuiArgs),
    /// Print the build version.
    Version,
}

#[derive(Debug, clap::Args)]
struct CheckArgs {
    /// Configuration file to check.
    path: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,

    /// Rule-set directory whose freshness metadata should be checked too.
    #[arg(long)]
    rule_sets: Option<PathBuf>,

    /// Date used for rule-set freshness (YYYY-MM-DD); defaults to today in UTC.
    #[arg(long)]
    as_of: Option<String>,

    /// Maximum rule-set age in days before ORD4106.
    #[arg(long, default_value_t = 30)]
    max_age_days: u32,
}

#[derive(Debug, clap::Args)]
struct ImportArgs {
    /// Share link to import (`vless://...`).
    link: String,
    /// Output profile path; defaults to the XDG profiles directory.
    #[arg(long)]
    output: Option<PathBuf>,
    /// Print the result as one JSON document.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct PathsArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
}

#[derive(Debug, clap::Args)]
struct ExplainArgs {
    /// Configuration file to simulate.
    pub path: PathBuf,

    /// Hostname of the flow.
    #[arg(long)]
    pub domain: Option<String>,

    /// Destination address of the flow.
    #[arg(long)]
    pub ip: Option<std::net::IpAddr>,

    /// Destination port.
    #[arg(long, default_value_t = 443)]
    pub port: u16,

    /// Transport of the flow.
    #[arg(long, value_enum, default_value_t = NetworkArg::Tcp)]
    pub network: NetworkArg,

    /// Process that opened the flow.
    #[arg(long)]
    pub process: Option<String>,

    /// Sniffed application protocol.
    #[arg(long)]
    pub protocol: Option<String>,

    /// Inbound tag that received the flow, when known.
    #[arg(long)]
    pub inbound: Option<String>,

    /// Directory holding geosite.<tag>.txt and geoip.<tag>.txt files.
    #[arg(long)]
    pub rule_sets: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum NetworkArg {
    /// Stream.
    Tcp,
    /// Datagram.
    Udp,
}

#[derive(Debug, clap::Args)]
struct FmtArgs {
    /// Configuration file to format.
    path: PathBuf,

    /// Rewrite the file in place.
    #[arg(long)]
    write: bool,

    /// Exit with code 1 when the file is not already formatted.
    #[arg(long)]
    check: bool,
}

#[derive(Debug, clap::Args)]
struct MigrateArgs {
    /// Configuration file to migrate.
    path: PathBuf,

    /// Rewrite the file in place.
    #[arg(long)]
    write: bool,

    /// Exit with code 1 when a migration is needed.
    #[arg(long)]
    check: bool,
}

#[derive(Debug, clap::Args)]
struct TemplateArgs {
    /// Template to print; omit to list the available templates.
    name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    /// One line per diagnostic with `line:column`, then a summary.
    Human,
    /// The machine-readable report described in `67-config-checker-and-lsp.md`.
    Json,
    /// SARIF 2.1.0 for code scanning.
    Sarif,
}

#[derive(Debug, Default)]
struct Counts {
    errors: usize,
    warnings: usize,
    infos: usize,
    hints: usize,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!(
                "ordonnanz: {}",
                ordonnanz_observe::redaction::redact(&format!("{error:#}"))
            );
            ExitCode::from(1)
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let stderr = error.use_stderr();
            let _ = error.print();
            return Ok(if stderr {
                ExitCode::from(64)
            } else {
                ExitCode::SUCCESS
            });
        }
    };
    match cli.command {
        Command::Version => {
            println!("ordonnanz {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        Command::Check(args) => check(&args),
        Command::Fmt(args) => fmt(&args),
        Command::Migrate(args) => migrate_file(&args),
        Command::Template(args) => show_template(&args),
        Command::Explain(args) => explain(&args),
        Command::Import(args) => Ok(import_link(&args)),
        Command::Paths(args) => Ok(paths_command(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Dns(args) => dns_cli::run_dns(&args),
        #[cfg(not(target_os = "android"))]
        Command::Route(args) => dns_cli::run_route(&args),
        #[cfg(not(target_os = "android"))]
        Command::Status(args) => Ok(daemon_cli::run_status(&args)),
        #[cfg(not(target_os = "android"))]
        Command::LiveUpdate {
            transaction,
            action,
        } => {
            let request = ordonnanz_control::daemon::LiveUpdateRequest {
                transaction,
                action,
            };
            anyhow::ensure!(
                daemon_cli::client(None)?.live_update(&request)?,
                "handoff refused"
            );
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(not(target_os = "android"))]
        Command::Up(args) => Ok(daemon_cli::run_up(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Down(args) => Ok(daemon_cli::run_down(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Apply(args) => Ok(daemon_cli::run_apply(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Profile(args) => Ok(daemon_cli::run_profile(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Logs(args) => Ok(daemon_cli::run_logs(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Probe(args) => Ok(daemon_cli::run_probe(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Events(args) => Ok(daemon_cli::run_events(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Completions(args) => Ok(daemon_cli::run_completions(&args)),
        #[cfg(not(target_os = "android"))]
        Command::Tui(args) => Ok(tui::run(&args)),
        Command::Lsp => {
            ordonnanz_lsp::serve_stdio_blocking().context("the language server stopped")?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn check(args: &CheckArgs) -> anyhow::Result<ExitCode> {
    let source = std::fs::read_to_string(&args.path)
        .with_context(|| format!("cannot read {}", args.path.display()))?;
    let mut checked = check_str(&source);
    if let Some(directory) = &args.rule_sets {
        let mut catalog = ordonnanz_route::RuleSetCatalog::new();
        catalog
            .load_dir(directory)
            .with_context(|| format!("cannot load rule sets from {}", directory.display()))?;
        let as_of = args.as_of.clone().unwrap_or_else(today_utc);
        checked
            .diagnostics
            .extend(ordonnanz_config::check_rule_sets(
                &catalog,
                &as_of,
                args.max_age_days,
            ));
        ordonnanz_config::sort_diagnostics(&mut checked.diagnostics);
    }

    match args.format {
        OutputFormat::Human => print_human(&args.path, &source, &checked),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json_report(&args.path, &source, &checked))?
        ),
        OutputFormat::Sarif => println!(
            "{}",
            serde_json::to_string_pretty(&sarif_report(&args.path, &source, &checked))?
        ),
    }

    if checked.has_errors() {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn today_utc() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64);
    let z = seconds / 86_400 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}")
}

fn count(diagnostics: &[Diagnostic]) -> Counts {
    let mut counts = Counts::default();
    for diagnostic in diagnostics {
        match diagnostic.severity {
            Severity::Error => counts.errors += 1,
            Severity::Warning => counts.warnings += 1,
            Severity::Info => counts.infos += 1,
            Severity::Hint => counts.hints += 1,
        }
    }
    counts
}

fn position(source: &str, diagnostic: &Diagnostic) -> Option<(u32, u32)> {
    diagnostic.span.map(|span| line_column(source, span.start))
}

fn print_human(path: &Path, source: &str, checked: &Checked) {
    let display = path.display();
    for diagnostic in &checked.diagnostics {
        let location = match position(source, diagnostic) {
            Some((line, column)) => format!("{display}:{line}:{column}"),
            None => format!("{display}:{}", diagnostic.pointer),
        };
        println!(
            "{location}: {} {}: {}",
            diagnostic.code,
            diagnostic.severity.as_str(),
            diagnostic.message
        );
        if let Some(fix) = diagnostic.fixes.first() {
            println!("    fix: {}", fix.title);
        }
    }
    let counts = count(&checked.diagnostics);
    println!(
        "{display}: {} error(s), {} warning(s)",
        counts.errors, counts.warnings
    );
}

fn json_report(path: &Path, source: &str, checked: &Checked) -> serde_json::Value {
    let counts = count(&checked.diagnostics);
    let diagnostics: Vec<serde_json::Value> = checked
        .diagnostics
        .iter()
        .map(|diagnostic| {
            let (line, column) = match position(source, diagnostic) {
                Some((line, column)) => (serde_json::json!(line), serde_json::json!(column)),
                None => (serde_json::Value::Null, serde_json::Value::Null),
            };
            let fix = diagnostic.fixes.first().map(|fix| {
                serde_json::json!({
                    "title": fix.title,
                    "edits": fix.edits.iter().map(|edit| serde_json::json!({
                        "span": { "start": edit.span.start, "end": edit.span.end },
                        "text": edit.text,
                    })).collect::<Vec<_>>(),
                })
            });

            serde_json::json!({
                "code": diagnostic.code.as_str(),
                "severity": diagnostic.severity.as_str(),
                "layer": diagnostic.layer().as_str(),
                "path": diagnostic.pointer.as_str(),
                "span": diagnostic.span.map(|span| serde_json::json!({
                    "start": span.start,
                    "end": span.end,
                })),
                "line": line,
                "column": column,
                "message": diagnostic.message.as_str(),
                "detail": diagnostic.detail.as_deref(),
                "fix": fix,
                "docs": diagnostic.docs_url(),
            })
        })
        .collect();

    serde_json::json!({
        "schema_version": 1,
        "tool": {
            "name": "ordonnanz",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "config": {
            "path": path.display().to_string(),
            "config_version": checked.config.as_ref().map(|config| config.config().config_version),
        },
        "summary": {
            "errors": counts.errors,
            "warnings": counts.warnings,
            "infos": counts.infos,
            "hints": counts.hints,
        },
        "diagnostics": diagnostics,
    })
}

fn sarif_report(path: &Path, source: &str, checked: &Checked) -> serde_json::Value {
    let mut rule_codes: Vec<(&str, &str)> = checked
        .diagnostics
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.layer().as_str()))
        .collect();
    rule_codes.sort_unstable();
    rule_codes.dedup_by(|left, right| left.0 == right.0);

    let rules: Vec<serde_json::Value> = rule_codes
        .iter()
        .map(|(code, layer)| {
            serde_json::json!({
                "id": code,
                "name": code,
                "shortDescription": { "text": format!("ordonnanz {layer} diagnostic {code}") },
                "helpUri": format!("https://ordonnanz.dev/diagnostics/{code}"),
                "properties": { "layer": layer },
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = checked
        .diagnostics
        .iter()
        .map(|diagnostic| {
            let locations = match diagnostic.span {
                Some(span) => {
                    let (start_line, start_column) = line_column(source, span.start);
                    let (end_line, end_column) = line_column(source, span.end);
                    serde_json::json!([{
                        "physicalLocation": {
                            "artifactLocation": { "uri": path.display().to_string() },
                            "region": {
                                "startLine": start_line,
                                "startColumn": start_column,
                                "endLine": end_line,
                                "endColumn": end_column,
                            },
                        }
                    }])
                }
                None => serde_json::json!([]),
            };

            serde_json::json!({
                "ruleId": diagnostic.code.as_str(),
                "level": diagnostic.severity.sarif_level(),
                "message": { "text": diagnostic.message },
                "locations": locations,
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ordonnanz",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://ordonnanz.dev",
                    "rules": rules,
                }
            },
            "results": results,
        }],
    })
}

fn fmt(args: &FmtArgs) -> anyhow::Result<ExitCode> {
    let source = std::fs::read_to_string(&args.path)
        .with_context(|| format!("cannot read {}", args.path.display()))?;
    let formatted =
        format_source(&source).with_context(|| format!("cannot format {}", args.path.display()))?;

    if args.check {
        if formatted == source {
            println!("{}: already formatted", args.path.display());
            return Ok(ExitCode::SUCCESS);
        }
        println!("{}: would be reformatted", args.path.display());
        return Ok(ExitCode::from(1));
    }

    if args.write {
        if formatted == source {
            println!("{}: unchanged", args.path.display());
        } else {
            std::fs::write(&args.path, &formatted)
                .with_context(|| format!("cannot write {}", args.path.display()))?;
            println!("{}: formatted", args.path.display());
        }
        return Ok(ExitCode::SUCCESS);
    }

    print!("{formatted}");
    Ok(ExitCode::SUCCESS)
}

fn migrate_file(args: &MigrateArgs) -> anyhow::Result<ExitCode> {
    let source = std::fs::read_to_string(&args.path)
        .with_context(|| format!("cannot read {}", args.path.display()))?;
    let migrated =
        migrate(&source).with_context(|| format!("cannot migrate {}", args.path.display()))?;

    match migrated {
        None => {
            println!(
                "{}: already at the current config_version",
                args.path.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Some(migrated) => {
            if args.check {
                println!("{}: migration needed", args.path.display());
                return Ok(ExitCode::from(1));
            }
            if args.write {
                std::fs::write(&args.path, &migrated)
                    .with_context(|| format!("cannot write {}", args.path.display()))?;
                println!("{}: migrated", args.path.display());
            } else {
                print!("{migrated}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn show_template(args: &TemplateArgs) -> anyhow::Result<ExitCode> {
    match args.name.as_deref() {
        None => {
            for entry in TEMPLATES {
                println!("{:<12} {}", entry.name, entry.summary);
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(name) => match template(name) {
            Some(entry) => {
                print!("{}", entry.body);
                Ok(ExitCode::SUCCESS)
            }
            None => {
                let names: Vec<&str> = TEMPLATES.iter().map(|entry| entry.name).collect();
                anyhow::bail!("unknown template `{name}`; available: {}", names.join(", "))
            }
        },
    }
}

fn import_link(args: &ImportArgs) -> ExitCode {
    let outcome = match ordonnanz_config::import_share_link(&args.link) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("ordonnanz: {error}");
            return ExitCode::from(78);
        }
    };
    let path = match &args.output {
        Some(path) => path.clone(),
        None => match paths::XdgPaths::from_env() {
            Ok(paths) => {
                let safe: String = outcome
                    .tag
                    .chars()
                    .map(|character| {
                        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
                        {
                            character
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let safe = if safe.trim_matches('_').is_empty() {
                    "profile".to_string()
                } else {
                    safe
                };
                paths.profiles_dir().join(format!("{safe}.ordn"))
            }
            Err(error) => {
                eprintln!("ordonnanz: {error}");
                return ExitCode::from(78);
            }
        },
    };
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            eprintln!("ordonnanz: cannot create {}: {error}", parent.display());
            return ExitCode::FAILURE;
        }
    }
    let rendered = match serde_json::to_string_pretty(&outcome.config) {
        Ok(rendered) => format!("{rendered}\n"),
        Err(error) => {
            eprintln!("ordonnanz: cannot render the profile: {error}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = std::fs::write(&path, rendered) {
        eprintln!("ordonnanz: cannot write {}: {error}", path.display());
        return ExitCode::FAILURE;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    if args.json {
        let report = serde_json::json!({
            "path": path.to_string_lossy(),
            "tag": outcome.tag,
            "losses": outcome.losses,
        });
        println!("{report}");
    } else {
        println!("wrote {} (outbound {})", path.display(), outcome.tag);
        for loss in &outcome.losses {
            let severity = match loss.severity {
                ordonnanz_config::LossSeverity::Lossy => "lossy",
                ordonnanz_config::LossSeverity::Approximated => "approximated",
                ordonnanz_config::LossSeverity::Ignored => "ignored",
                ordonnanz_config::LossSeverity::Rejected => "rejected",
            };
            println!("loss [{severity}] {}: {}", loss.pointer, loss.reason);
        }
    }
    ExitCode::SUCCESS
}

fn paths_command(args: &PathsArgs) -> ExitCode {
    match args.format {
        OutputFormat::Sarif => {
            eprintln!("ordonnanz: paths supports --format human or json");
            return ExitCode::from(64);
        }
        OutputFormat::Human | OutputFormat::Json => {}
    }
    match paths::XdgPaths::from_env() {
        Ok(paths) => {
            if args.format == OutputFormat::Json {
                println!("{}", paths::render_json(&paths));
            } else {
                print!("{}", paths::render_table(&paths));
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("ordonnanz: {error}");
            ExitCode::from(78)
        }
    }
}

fn explain(args: &ExplainArgs) -> anyhow::Result<ExitCode> {
    let source = std::fs::read_to_string(&args.path)
        .with_context(|| format!("cannot read {}", args.path.display()))?;
    let checked = check_str(&source);
    if checked.has_errors() {
        print_human(&args.path, &source, &checked);
        return Ok(ExitCode::from(1));
    }
    let Some(config) = checked.config else {
        print_human(&args.path, &source, &checked);
        return Ok(ExitCode::from(1));
    };

    let route = &config.config().route;
    if route.uses_balancing() && route.rules.iter().any(|rule| !rule.domain_regex.is_empty()) {
        anyhow::bail!("cannot explain balanced routing with a domain regular expression");
    }

    let (source_indexes, rules): (Vec<_>, Vec<_>) = route
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| {
            rule.inbound_tag.is_empty()
                || args
                    .inbound
                    .as_ref()
                    .is_some_and(|tag| rule.inbound_tag.contains(tag))
        })
        .filter_map(|(index, rule)| {
            let outbound = rule.outbound.clone().or_else(|| rule.balancer.clone())?;
            Some((
                index,
                ordonnanz_route::Rule {
                    outbound,
                    domains: rule.domain.clone(),
                    domain_suffixes: rule.domain_suffix.clone(),
                    domain_keywords: rule.domain_keyword.clone(),
                    cidrs: rule.ip_cidr.clone(),
                    geosites: rule.geosite.clone(),
                    geoips: rule.geoip.clone(),
                    network: rule.network.map(|network| match network {
                        ordonnanz_config::Network::Tcp => ordonnanz_route::Network::Tcp,
                        ordonnanz_config::Network::Udp => ordonnanz_route::Network::Udp,
                    }),
                    processes: rule.process_name.clone(),
                    protocols: rule.protocol.clone().into_iter().collect(),
                },
            ))
        })
        .unzip();

    let final_target = route
        .final_outbound
        .as_deref()
        .or(route.final_balancer.as_deref())
        .unwrap_or(ordonnanz_config::DIRECT_OUTBOUND);
    let mut catalog = ordonnanz_route::RuleSetCatalog::new();
    if let Some(directory) = &args.rule_sets {
        catalog
            .load_dir(directory)
            .with_context(|| format!("cannot load rule-sets from {}", directory.display()))?;
    }
    let router = ordonnanz_route::Router::compile_with_catalog(&rules, final_target, &catalog)
        .context("pass --rule-sets <dir> with geosite.<tag>.txt and geoip.<tag>.txt files")?;

    let network = match args.network {
        NetworkArg::Tcp => ordonnanz_route::Network::Tcp,
        NetworkArg::Udp => ordonnanz_route::Network::Udp,
    };
    let query = ordonnanz_route::Query {
        domain: args.domain.as_deref(),
        ip: args.ip,
        port: args.port,
        network,
        process: args.process.as_deref(),
        protocol: args.protocol.as_deref(),
    };
    let mut trace = router.trace(&query);
    let lookup_group = |tag: &str| route.balancers.iter().find(|group| group.tag == tag);
    trace.decision.rule = trace
        .decision
        .rule
        .and_then(|index| source_indexes.get(index).copied());
    for candidate in &mut trace.matches {
        if let Some(index) = source_indexes.get(candidate.rule) {
            candidate.rule = *index;
        }
    }

    let mut decision = serde_json::json!({
        "matched_rule": trace.decision.rule,
        "stage": trace.decision.stage,
        "final": route.final_balancer.is_none().then_some(final_target),
        "outbound": trace.decision.outbound,
    });
    if let Some(tag) = &route.final_balancer {
        decision["final_balancer"] = serde_json::json!(tag);
    }
    let mut rendered_trace = serde_json::to_value(&trace)?;
    let mut has_group_target = false;
    for (index, candidate) in trace.matches.iter().enumerate() {
        if lookup_group(&candidate.outbound).is_some() {
            has_group_target = true;
            rendered_trace["matches"][index]["balancer"] = serde_json::json!(candidate.outbound);
            rendered_trace["matches"][index]["outbound"] = serde_json::Value::Null;
        }
    }
    if let Some(group) = lookup_group(&trace.decision.outbound) {
        has_group_target = true;
        let outbounds = config
            .config()
            .outbounds
            .iter()
            .map(|outbound| outbound.tag.clone())
            .collect::<Vec<_>>();
        let compiled = group.compile(&outbounds)?;
        decision["outbound"] = serde_json::Value::Null;
        decision["balancer"] = serde_json::json!({
            "tag": group.tag,
            "strategy": group.strategy,
            "members": compiled.members().collect::<Vec<_>>(),
            "health": "unknown",
            "fallback": group.fallback,
        });
        rendered_trace["decision"]["action"] = serde_json::json!("balance");
        rendered_trace["decision"]["outbound"] = serde_json::Value::Null;
        rendered_trace["decision"]["balancer"] = serde_json::json!(group.tag);
    }

    let mut report = serde_json::json!({
        "query": {
            "domain": args.domain,
            "ip": args.ip.map(|ip| ip.to_string()),
            "port": args.port,
            "network": network.as_str(),
            "process": args.process,
            "protocol": args.protocol,
        },
        "decision": decision,
        "diagnostics": [],
    });
    if let Some(inbound) = &args.inbound {
        report["query"]["inbound"] = serde_json::json!(inbound);
    }
    if has_group_target {
        report["policy_trace"] = rendered_trace;
    } else {
        report["trace"] = rendered_trace;
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(ExitCode::SUCCESS)
}
