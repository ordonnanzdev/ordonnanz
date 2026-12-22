//! The control plane: argument parsing, database open and the HTTP listener.
//!
//! `serve` opens (and migrates) the database, builds the control API router and listens. The
//! API needs a bearer token for everything except `/healthz`; tokens are created here with
//! `token create`, printed once, and stored hashed.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use clap::{Parser, Subcommand};
use ordonnanz_control::{
    AppState, ClientStatsView, Database, InboundStatsView, OnlineClientView, RoutingPolicy, Scope,
    Stats, auth, router, server_policy,
};
use ordonnanz_route::HotServerRouter;
use ordonnanz_server_core::{
    ClientLimits, Credential, InboundConfig, Meter, OutboundRegistry, Protocol, RunningInbound,
    TrafficCallback, engine,
};

#[derive(Debug, Parser)]
#[command(name = "ordonnanz-server", version, about = "The ordonnanz server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Open the database and serve the control API.
    Serve(ServeArgs),
    /// Print the schema version of a database file.
    Check(CheckArgs),
    /// Copy the database into a verified backup.
    Backup(BackupArgs),
    /// Replace the database with a verified backup. Stop the server first.
    Restore(RestoreArgs),
    /// Manage API tokens.
    Token {
        /// What to do with tokens.
        #[command(subcommand)]
        command: TokenCommand,
    },
}

#[derive(Debug, Subcommand)]
enum TokenCommand {
    /// Create a token and print its secret once.
    Create(TokenCreateArgs),
    /// List tokens without their secrets.
    List(TokenListArgs),
    /// Revoke a token.
    Revoke(TokenRevokeArgs),
}

#[derive(Debug, clap::Args)]
struct ServeArgs {
    /// SQLite database file; created and migrated when missing.
    #[arg(long)]
    database: PathBuf,
    /// Address to bind. Loopback unless `--allow-remote` is passed.
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: SocketAddr,
    /// Permit binding a non-loopback address (the API is authenticated, but there is no TLS).
    #[arg(long)]
    allow_remote: bool,
    /// Directory holding the credential files named by TLS inbound settings.
    #[arg(long)]
    tls_credentials_dir: Option<PathBuf>,
}

#[derive(Debug, clap::Args)]
struct BackupArgs {
    /// SQLite database file.
    #[arg(long)]
    database: PathBuf,
    /// Destination for the copy; must not exist.
    #[arg(long)]
    to: PathBuf,
}

#[derive(Debug, clap::Args)]
struct RestoreArgs {
    /// Database file to replace.
    #[arg(long)]
    database: PathBuf,
    /// Verified backup to restore from.
    #[arg(long)]
    from: PathBuf,
}

#[derive(Debug, clap::Args)]
struct CheckArgs {
    /// SQLite database file.
    #[arg(long)]
    database: PathBuf,
}

#[derive(Debug, clap::Args)]
struct TokenCreateArgs {
    /// SQLite database file.
    #[arg(long)]
    database: PathBuf,
    /// Operator-facing name.
    #[arg(long)]
    name: String,
    /// Comma-separated scopes: read, write.
    #[arg(long, default_value = "read,write")]
    scopes: String,
}

#[derive(Debug, clap::Args)]
struct TokenListArgs {
    /// SQLite database file.
    #[arg(long)]
    database: PathBuf,
}

#[derive(Debug, clap::Args)]
struct TokenRevokeArgs {
    /// SQLite database file.
    #[arg(long)]
    database: PathBuf,
    /// Token id.
    #[arg(long)]
    id: i64,
}

/// Entry point for a non-Android build.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => serve(args),
        Command::Check(args) => check(args),
        Command::Backup(args) => backup(args),
        Command::Restore(args) => restore(args),
        Command::Token { command } => token(command),
    }
}

fn serve(args: ServeArgs) -> ExitCode {
    if !args.listen.ip().is_loopback() && !args.allow_remote {
        eprintln!(
            "ordonnanz-server: refusing to bind {} without --allow-remote; the API is authenticated but not served over TLS",
            args.listen
        );
        return ExitCode::from(3);
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("ordonnanz-server: cannot start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };

    runtime.block_on(async move {
        match run(args).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!(
                    "ordonnanz-server: {}",
                    ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                );
                ExitCode::FAILURE
            }
        }
    })
}

async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let database = Database::open(&args.database)
        .with_context(|| format!("cannot open {}", args.database.display()))?;
    let database = Arc::new(Mutex::new(database));

    let routing = {
        let guarded = match database.lock() {
            Ok(guarded) => guarded,
            Err(poisoned) => poisoned.into_inner(),
        };
        let (policy, generation) = match server_policy::load(guarded.connection()) {
            Ok(Some(stored)) => (stored.policy, stored.generation),
            Ok(None) => (RoutingPolicy::default(), 0),
            Err(error) => {
                return Err(error).context("cannot load the server routing policy");
            }
        };
        let compiled = server_policy::compile(&policy, generation).map_err(|error| {
            anyhow::anyhow!("cannot compile the stored routing policy: {error}")
        })?;
        Arc::new(HotServerRouter::new(compiled))
    };

    let stats = Arc::new(EngineStats::default());
    let accounting_database = Arc::clone(&database);
    let on_client_traffic: TrafficCallback = Arc::new(move |email: &str, up: u64, down: u64| {
        let sampled_at = now();
        let result = match accounting_database.lock() {
            Ok(guarded) => ordonnanz_control::accounting::record_usage(
                guarded.connection(),
                email,
                up,
                down,
                sampled_at,
            ),
            Err(poisoned) => ordonnanz_control::accounting::record_usage(
                poisoned.into_inner().connection(),
                email,
                up,
                down,
                sampled_at,
            ),
        };
        if let Err(error) = result {
            eprintln!("ordonnanz-server: cannot persist usage for {email}: {error}");
        }
    });
    let running = start_inbounds(
        &database,
        &stats,
        on_client_traffic,
        &routing,
        args.tls_credentials_dir.as_deref(),
    )
    .await;
    let (observed, changes) = tokio::sync::watch::channel(routing.snapshot());
    let observer = tokio::spawn(crate::observatory::watch(changes));
    let observed_routing = Arc::clone(&routing);
    let app = router(
        AppState::shared(database)
            .with_stats(stats)
            .with_routing(routing)
            .with_routing_hook(Arc::new(move |_| {
                let next = observed_routing.snapshot();
                observed.send_if_modified(|active| {
                    if next.generation() <= active.generation() {
                        return false;
                    }
                    *active = next;
                    true
                });
            })),
    );

    let listener = tokio::net::TcpListener::bind(args.listen)
        .await
        .with_context(|| format!("cannot bind {}", args.listen))?;
    println!(
        "ordonnanz-server: control API on http://{} (database {})",
        args.listen,
        args.database.display()
    );
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .context("serving the API");
    observer.abort();
    for inbound in running {
        inbound.stop();
    }
    served
}

fn check(args: CheckArgs) -> ExitCode {
    match Database::open(&args.database) {
        Ok(database) => match database.schema_version() {
            Ok(version) => {
                println!("{}: schema version {version}", args.database.display());
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!(
                    "ordonnanz-server: {}",
                    ordonnanz_observe::redaction::redact(&error.to_string())
                );
                ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn backup(args: BackupArgs) -> ExitCode {
    let database = match Database::open(&args.database) {
        Ok(database) => database,
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            return ExitCode::FAILURE;
        }
    };
    match ordonnanz_control::backup(&database, &args.to) {
        Ok(report) => {
            println!(
                "backup of {} written to {} (integrity {})",
                args.database.display(),
                report.path.display(),
                report.integrity
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn restore(args: RestoreArgs) -> ExitCode {
    match ordonnanz_control::restore(&args.from, &args.database) {
        Ok(report) => {
            println!(
                "restored {} into {} at schema version {}",
                args.from.display(),
                report.target.display(),
                report.schema_version
            );
            if let Some(replaced) = report.replaced {
                println!("the previous database was moved to {}", replaced.display());
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn token(command: TokenCommand) -> ExitCode {
    match command {
        TokenCommand::Create(args) => token_create(args),
        TokenCommand::List(args) => token_list(args),
        TokenCommand::Revoke(args) => token_revoke(args),
    }
}

fn token_create(args: TokenCreateArgs) -> ExitCode {
    let scopes: Vec<Scope> = match args
        .scopes
        .split(',')
        .map(Scope::parse)
        .collect::<Option<Vec<_>>>()
    {
        Some(scopes) if !scopes.is_empty() => scopes,
        _ => {
            eprintln!("ordonnanz-server: scopes must be a comma-separated list of read and write");
            return ExitCode::from(2);
        }
    };

    let database = match Database::open(&args.database) {
        Ok(database) => database,
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            return ExitCode::FAILURE;
        }
    };

    match auth::create_token(database.connection(), &args.name, &scopes, now()) {
        Ok((record, secret)) => {
            println!("token {} created for {}", record.id, record.name);
            println!("secret: {secret}");
            println!("the secret is stored hashed and cannot be shown again");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn token_list(args: TokenListArgs) -> ExitCode {
    let database = match Database::open(&args.database) {
        Ok(database) => database,
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            return ExitCode::FAILURE;
        }
    };
    match auth::list_tokens(database.connection()) {
        Ok(tokens) => {
            for token in tokens {
                let scopes: Vec<&str> = token.scopes.iter().map(|scope| scope.name()).collect();
                let used = token
                    .last_used_at
                    .map_or_else(|| "never".to_string(), |at| at.to_string());
                println!(
                    "{}  {}  {}  last used {used}",
                    token.id,
                    token.name,
                    scopes.join(",")
                );
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn token_revoke(args: TokenRevokeArgs) -> ExitCode {
    let database = match Database::open(&args.database) {
        Ok(database) => database,
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            return ExitCode::FAILURE;
        }
    };
    match auth::revoke_token(database.connection(), args.id) {
        Ok(()) => {
            println!("token {} revoked", args.id);
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "ordonnanz-server: {}",
                ordonnanz_observe::redaction::redact(&error.to_string())
            );
            ExitCode::FAILURE
        }
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

#[derive(Default)]
struct EngineStats {
    meters: Mutex<HashMap<String, Arc<Meter>>>,
}

impl EngineStats {
    fn register(&self, tag: &str, meter: Arc<Meter>) {
        let mut meters = match self.meters.lock() {
            Ok(meters) => meters,
            Err(poisoned) => poisoned.into_inner(),
        };
        meters.insert(tag.to_string(), meter);
    }
}

impl Stats for EngineStats {
    fn snapshot(&self) -> Vec<InboundStatsView> {
        let meters = match self.meters.lock() {
            Ok(meters) => meters,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut stats: Vec<InboundStatsView> = meters
            .iter()
            .map(|(tag, meter)| InboundStatsView {
                tag: tag.clone(),
                bytes_up: meter.bytes_up(),
                bytes_down: meter.bytes_down(),
                connections: meter.connections(),
                rejected: meter.rejected(),
            })
            .collect();
        stats.sort_by(|left, right| left.tag.cmp(&right.tag));
        stats
    }

    fn online_snapshot(&self) -> Vec<OnlineClientView> {
        let meters = match self.meters.lock() {
            Ok(meters) => meters,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut online = Vec::new();
        for (tag, meter) in meters.iter() {
            for (email, active_connections) in meter.online_clients() {
                online.push(OnlineClientView {
                    inbound_tag: tag.clone(),
                    email,
                    active_connections,
                });
            }
        }
        online.sort_by(|left, right| {
            left.inbound_tag
                .cmp(&right.inbound_tag)
                .then_with(|| left.email.cmp(&right.email))
        });
        online
    }

    fn client_snapshot(&self) -> Vec<ClientStatsView> {
        let meters = match self.meters.lock() {
            Ok(meters) => meters,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut stats = Vec::new();
        for (tag, meter) in meters.iter() {
            for (email, counters) in meter.clients() {
                stats.push(ClientStatsView {
                    inbound_tag: tag.clone(),
                    email,
                    bytes_up: counters.bytes_up,
                    bytes_down: counters.bytes_down,
                    connections: counters.connections,
                });
            }
        }
        stats.sort_by(|left, right| {
            left.inbound_tag
                .cmp(&right.inbound_tag)
                .then_with(|| left.email.cmp(&right.email))
        });
        stats
    }
}

/// Start one listener per inbound row the database describes.
///
/// A row this build cannot serve is reported and skipped: guessing a protocol or a credential
/// would be worse than not listening.
async fn start_inbounds(
    database: &Arc<Mutex<Database>>,
    stats: &EngineStats,
    on_client_traffic: TrafficCallback,
    routing: &Arc<HotServerRouter>,
    tls_credentials_dir: Option<&std::path::Path>,
) -> Vec<RunningInbound> {
    // Read every row while holding the lock briefly; no await happens under it.
    let prepared = {
        let guarded = match database.lock() {
            Ok(guarded) => guarded,
            Err(poisoned) => poisoned.into_inner(),
        };
        let connection = guarded.connection();
        let inbounds = match ordonnanz_control::inbounds::list(connection) {
            Ok(inbounds) => inbounds,
            Err(error) => {
                eprintln!("ordonnanz-server: cannot list inbounds: {error}");
                return Vec::new();
            }
        };

        let mut prepared = Vec::new();
        for inbound in inbounds {
            if inbound.protocol != "trojan" {
                eprintln!(
                    "ordonnanz-server: inbound {}: protocol {} is not served yet",
                    inbound.tag, inbound.protocol
                );
                continue;
            }
            let Some(port) = inbound.port else {
                eprintln!("ordonnanz-server: inbound {} has no port", inbound.tag);
                continue;
            };
            let listen_ip: IpAddr = inbound
                .listen
                .as_deref()
                .and_then(|listen| listen.parse().ok())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let credential = match ordonnanz_control::inbounds::credential(connection, &inbound.tag)
            {
                Ok(Some(credential)) => credential,
                Ok(None) => {
                    eprintln!(
                        "ordonnanz-server: inbound {} has no credential; not starting it",
                        inbound.tag
                    );
                    continue;
                }
                Err(error) => {
                    eprintln!("ordonnanz-server: inbound {}: {error}", inbound.tag);
                    continue;
                }
            };

            let mut credentials = vec![Credential {
                client: None,
                password: String::from_utf8_lossy(credential.expose()).to_string(),
                limits: None,
            }];
            match ordonnanz_control::clients::enabled_credentials(connection, inbound.id) {
                Ok(clients) => {
                    for (email, secret, limits) in clients {
                        let password = String::from_utf8_lossy(secret.expose()).to_string();
                        if credentials
                            .iter()
                            .any(|credential| credential.password == password)
                        {
                            continue;
                        }
                        credentials.push(Credential {
                            client: Some(email),
                            password,
                            limits: Some(ClientLimits {
                                total_bytes: limits.total_bytes,
                                used_bytes: limits.used_bytes,
                                expires_at: limits.expires_at,
                                ip_limit: limits.ip_limit,
                            }),
                        });
                    }
                }
                Err(error) => {
                    eprintln!(
                        "ordonnanz-server: inbound {}: cannot list client credentials: {error}",
                        inbound.tag
                    );
                    continue;
                }
            }

            let config = InboundConfig {
                tag: inbound.tag.clone(),
                protocol: Protocol::Trojan { credentials },
                listen: SocketAddr::new(listen_ip, port),
                fallback: None,
                on_client_traffic: Some(Arc::clone(&on_client_traffic)),
                routing: Some(Arc::clone(routing)),
                outbounds: Arc::new(OutboundRegistry::new()),
            };
            let tls = inbound.settings.and_then(|settings| settings.tls);
            prepared.push((inbound.tag, inbound.protocol, config, tls));
        }
        prepared
    };

    let mut running = Vec::new();
    for (tag, protocol, config, tls) in prepared {
        let listen = config.listen;
        let started = if let Some(tls) = tls {
            match crate::inbound_tls::load(tls_credentials_dir, tls).await {
                Ok(security) => engine::start_secure(config, security).await,
                Err(error) => {
                    eprintln!(
                        "ordonnanz-server: inbound {tag}: {}",
                        ordonnanz_observe::redaction::redact(&error.to_string())
                    );
                    continue;
                }
            }
        } else {
            engine::start(config).await
        };
        match started {
            Ok(handle) => {
                println!(
                    "ordonnanz-server: inbound {tag} ({protocol}) listening on {}",
                    handle.address()
                );
                stats.register(&tag, handle.meter());
                running.push(handle);
            }
            Err(error) => {
                eprintln!("ordonnanz-server: inbound {tag} cannot bind {listen}: {error}");
            }
        }
    }
    running
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_control::{RoutingOutbound, RoutingOutboundKind};

    #[test]
    fn compiled_router_pins_direct_and_named_outbounds() {
        let policy = RoutingPolicy {
            outbounds: vec![RoutingOutbound {
                tag: "via-if".to_string(),
                kind: RoutingOutboundKind::Direct,
                source: None,
                interface: Some("lo0".to_string()),
                mark: None,
            }],
            ..RoutingPolicy::default()
        };
        let compiled = server_policy::compile(&policy, 1).expect("compiles");
        let outbounds = compiled
            .named_outbounds()
            .expect("has configured outbounds");
        assert!(outbounds.contains_key("direct"));
        assert!(outbounds.contains_key("via-if"));
        assert_eq!(outbounds.len(), 2);
    }

    #[test]
    fn compiled_router_refuses_an_invalid_outbound_egress() {
        let policy = RoutingPolicy {
            outbounds: vec![RoutingOutbound {
                tag: "bad".to_string(),
                kind: RoutingOutboundKind::Direct,
                source: Some("not-an-ip".to_string()),
                interface: None,
                mark: None,
            }],
            ..RoutingPolicy::default()
        };
        assert!(server_policy::compile(&policy, 1).is_err());
    }
}
