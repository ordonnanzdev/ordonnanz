//! Daemon control socket CLI commands (`status`, `up`, `down`, `apply`, `profile`, `logs`,
//! `probe`, `events`, and `route test` / `dns status` helpers).
//!
//! Every command speaks the versioned `/v1` HTTP API over the Unix control socket and maps
//! the daemon error envelope's `exit` field straight to the process status.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(not(windows))]
use anyhow::Context;
use clap::{Args, CommandFactory as _, Subcommand, ValueEnum};
use ordonnanz_control::daemon::{
    ApplyRequest, DaemonClient, DaemonClientError, DownRequest, ProbeRequest, UpRequest,
};

#[cfg(not(windows))]
use crate::paths::XdgPaths;

/// Resolve the control endpoint path, defaulting to the platform daemon endpoint.
pub fn socket_path(override_path: Option<&Path>) -> anyhow::Result<PathBuf> {
    if let Some(path) = override_path {
        return Ok(path.to_path_buf());
    }
    #[cfg(not(windows))]
    {
        let paths = XdgPaths::from_env().context("cannot resolve XDG runtime path")?;
        Ok(paths.control_socket())
    }
    #[cfg(windows)]
    {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let state = std::env::var_os("XDG_STATE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let domain = std::env::var("USERDOMAIN").ok();
        let user = std::env::var("USERNAME")
            .ok()
            .or_else(|| std::env::var("USER").ok());
        Ok(ordonnanz_control::daemon::control_endpoint(
            None,
            state.as_deref(),
            home.as_deref(),
            domain.as_deref(),
            user.as_deref(),
        ))
    }
}

pub fn client(override_path: Option<&Path>) -> anyhow::Result<DaemonClient> {
    Ok(DaemonClient::new(socket_path(override_path)?))
}

/// Print a client error and return the exit status carried by the daemon envelope.
pub fn report_error(error: DaemonClientError) -> ExitCode {
    eprintln!("ordonnanz: {error}");
    ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1))
}

pub(crate) fn finish_anyhow(error: anyhow::Error) -> ExitCode {
    eprintln!(
        "ordonnanz: {}",
        ordonnanz_observe::redaction::redact(&format!("{error:#}"))
    );
    ExitCode::from(1)
}

fn print_status(status: &ordonnanz_control::StatusResponse, json: bool) {
    if json {
        match serde_json::to_string_pretty(status) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => eprintln!("ordonnanz: cannot encode status: {error}"),
        }
        return;
    }
    println!("state: {}", status.state);
    if let Some(security) = &status.post_quantum {
        use ordonnanz_control::daemon::{
            PostQuantumAuthentication as Authentication, PostQuantumKeyExchange as Exchange,
            PostQuantumPolicy,
        };
        let key_exchange = match security.key_exchange {
            Exchange::Hybrid => "Hybrid key exchange verified",
            Exchange::Classical => "Classical key exchange",
            Exchange::SymmetricPsk => "Shared-key protection",
            Exchange::None => "No encrypted key exchange",
            Exchange::Unknown => "Key exchange unverified",
        };
        let identity = match security.authentication {
            Authentication::PostQuantum => "Post-quantum peer authentication",
            Authentication::Classical => "Classical peer authentication",
            Authentication::SymmetricPsk => "Shared-key peer authentication",
            Authentication::None => "No cryptographic peer authentication",
            Authentication::Unknown => "Peer authentication unverified",
        };
        let policy = match security.policy {
            PostQuantumPolicy::Warn => "Warn",
            PostQuantumPolicy::Require => "Require",
        };
        println!("security: {key_exchange}. {identity}. Policy {policy}.");
        if security.downgraded == Some(true) {
            println!("security warning: the peer selected a classical group after a hybrid offer");
        }
    }

    println!("profile: {}", status.profile.as_deref().unwrap_or("(none)"));
    println!("generation: {}", status.generation);
    if let Some(resolver) = &status.resolver {
        println!("resolver: {resolver}");
    }
    println!("bytes: {} up, {} down", status.bytes_up, status.bytes_down);
    if let Some(reason) = &status.last_exit_reason {
        println!("last exit: {reason}");
    }
    for observed in &status.tls_negotiations {
        let exchange = match observed.key_exchange {
            ordonnanz_control::daemon::TlsKeyExchangeStatus::Hybrid => "hybrid X25519 + ML-KEM-768",
            ordonnanz_control::daemon::TlsKeyExchangeStatus::Classical => {
                "classical X25519 (no post-quantum key exchange)"
            }
        };
        println!("TLS key exchange for {:?}: {exchange}", observed.outbound);
        if observed.reality_pqv_verified {
            println!("post-quantum peer authentication verified");
        }
    }
}

/// `ordonnanz status`
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
    /// Refresh every SECS seconds (default 1 when the flag is bare).
    #[arg(long, num_args = 0..=1, default_missing_value = "1", value_name = "SECS")]
    pub watch: Option<u64>,
}

pub fn run_status(args: &StatusArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    loop {
        match client.status() {
            Ok(status) => {
                print_status(&status, args.json);
                use std::io::Write as _;
                let _ = std::io::stdout().flush();
            }
            Err(error) => return report_error(error),
        }
        let Some(interval) = args.watch else {
            return ExitCode::SUCCESS;
        };
        std::thread::sleep(std::time::Duration::from_secs(interval.max(1)));
    }
}

/// `ordonnanz up`
#[derive(Debug, Args)]
pub struct UpArgs {
    /// Profile name to activate.
    #[arg(value_name = "PROFILE")]
    pub profile: Option<String>,
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Do not wait for a final state.
    #[arg(long, alias = "no-wait", conflicts_with = "wait")]
    pub detach: bool,
    /// Wait for the final state, optionally bounded by SECS.
    #[arg(long, num_args = 0..=1, default_missing_value = "30", value_name = "SECS")]
    pub wait: Option<u64>,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
}

pub fn run_up(args: &UpArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    let request = UpRequest {
        profile: args.profile.clone(),
        wait: Some(!args.detach),
        ..UpRequest::default()
    };
    match client.up(&request) {
        Ok(status) => {
            print_status(&status, args.json);
            ExitCode::SUCCESS
        }
        Err(error) => report_error(error),
    }
}

/// `ordonnanz down`
#[derive(Debug, Args)]
pub struct DownArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Skip graceful teardown.
    #[arg(long)]
    pub force: bool,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
}

pub fn run_down(args: &DownArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    let request = DownRequest {
        force: args.force.then_some(true),
        reconcile: None,
    };
    match client.down(&request) {
        Ok(status) => {
            print_status(&status, args.json);
            ExitCode::SUCCESS
        }
        Err(error) => report_error(error),
    }
}

/// `ordonnanz apply`
#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Configuration document to validate/apply.
    pub path: PathBuf,
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Validate and diff without applying.
    #[arg(long)]
    pub dry_run: bool,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
}

pub fn run_apply(args: &ApplyArgs) -> ExitCode {
    let raw = if args.path == Path::new("-") {
        let mut raw = String::new();
        match std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw) {
            Ok(_) => raw,
            Err(error) => return finish_anyhow(anyhow::anyhow!("cannot read stdin: {error}")),
        }
    } else {
        match std::fs::read_to_string(&args.path) {
            Ok(raw) => raw,
            Err(error) => {
                return finish_anyhow(anyhow::anyhow!(
                    "cannot read {}: {error}",
                    args.path.display()
                ));
            }
        }
    };
    let config: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(config) => config,
        Err(error) => {
            eprintln!(
                "ordonnanz: {}: invalid JSON configuration: {error}",
                args.path.display()
            );
            return ExitCode::from(78);
        }
    };
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    let request = ApplyRequest {
        config,
        dry_run: args.dry_run,
    };
    let response = match client.apply(&request) {
        Ok(response) => response,
        Err(error) => return report_error(error),
    };
    if args.json {
        match serde_json::to_string_pretty(&response) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => eprintln!("ordonnanz: cannot encode apply result: {error}"),
        }
    } else {
        for diagnostic in &response.diagnostics {
            println!(
                "{} {} {}: {}",
                diagnostic.code, diagnostic.severity, diagnostic.pointer, diagnostic.message
            );
        }
        for line in &response.diff {
            println!("diff: {line}");
        }
        println!(
            "valid: {} (applied: {}, generation {})",
            response.valid, response.applied, response.generation
        );
    }
    if response.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(78)
    }
}

/// `ordonnanz profile ...`
#[derive(Debug, Args)]
pub struct ProfileArgs {
    #[command(subcommand)]
    pub command: ProfileCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List profiles visible to the daemon.
    List(ProfileListArgs),
}

#[derive(Debug, Args)]
pub struct ProfileListArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
}

pub fn run_profile(args: &ProfileArgs) -> ExitCode {
    match &args.command {
        ProfileCommand::List(list) => {
            let client = match client(list.socket.as_deref()) {
                Ok(client) => client,
                Err(error) => return finish_anyhow(error),
            };
            match client.profiles() {
                Ok(profiles) => {
                    if list.json {
                        match serde_json::to_string_pretty(&profiles) {
                            Ok(rendered) => println!("{rendered}"),
                            Err(error) => {
                                eprintln!("ordonnanz: cannot encode profiles: {error}");
                                return ExitCode::from(1);
                            }
                        }
                    } else {
                        for profile in profiles {
                            let marker = if profile.active { "*" } else { " " };
                            let validity = if profile.valid { "valid" } else { "invalid" };
                            println!("{marker} {} ({validity})", profile.name);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(error) => report_error(error),
            }
        }
    }
}

/// `ordonnanz logs`
#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Follow new entries (the transport returns current entries).
    #[arg(long)]
    pub follow: bool,
    /// Start at this log index.
    #[arg(long)]
    pub since: Option<usize>,
    /// Emit NDJSON (the default; accepted for command-tree symmetry).
    #[arg(long)]
    pub json: bool,
}

pub fn run_logs(args: &LogsArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    match client.logs(args.follow, args.since) {
        Ok(entries) => {
            for entry in entries {
                match serde_json::to_string(&entry) {
                    Ok(line) => println!("{line}"),
                    Err(error) => {
                        eprintln!("ordonnanz: cannot encode log entry: {error}");
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => report_error(error),
    }
}

/// `ordonnanz probe`
#[derive(Debug, Args)]
pub struct ProbeArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Per-probe timeout in seconds.
    #[arg(long)]
    pub timeout_secs: Option<u64>,
    /// Print one JSON document.
    #[arg(long)]
    pub json: bool,
}

pub fn run_probe(args: &ProbeArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    let request = ProbeRequest {
        timeout_secs: args.timeout_secs,
    };
    match client.probe(&request) {
        Ok(response) => {
            if args.json {
                match serde_json::to_string_pretty(&response) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(error) => eprintln!("ordonnanz: cannot encode probe result: {error}"),
                }
            } else {
                println!("timeout: {}s", response.timeout_secs);
                for probe in response.probes {
                    println!(
                        "{}: {} ({})",
                        probe.name,
                        if probe.ok { "ok" } else { "failed" },
                        probe.detail
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => report_error(error),
    }
}

/// `ordonnanz events`
#[derive(Debug, Args)]
pub struct EventsArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

pub fn run_events(args: &EventsArgs) -> ExitCode {
    let client = match client(args.socket.as_deref()) {
        Ok(client) => client,
        Err(error) => return finish_anyhow(error),
    };
    match client.events() {
        Ok(entries) => {
            for entry in entries {
                match serde_json::to_string(&entry) {
                    Ok(line) => println!("{line}"),
                    Err(error) => {
                        eprintln!("ordonnanz: cannot encode event: {error}");
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => report_error(error),
    }
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompletionShell {
    /// Bash completions.
    Bash,
    /// Zsh completions.
    Zsh,
    /// Fish completions.
    Fish,
}

impl From<CompletionShell> for clap_complete::Shell {
    fn from(shell: CompletionShell) -> Self {
        match shell {
            CompletionShell::Bash => Self::Bash,
            CompletionShell::Zsh => Self::Zsh,
            CompletionShell::Fish => Self::Fish,
        }
    }
}

pub fn run_completions(args: &CompletionsArgs) -> ExitCode {
    let mut command = crate::Cli::command();
    let shell: clap_complete::Shell = args.shell.into();
    clap_complete::generate(shell, &mut command, "ordonnanz", &mut std::io::stdout());
    ExitCode::SUCCESS
}
