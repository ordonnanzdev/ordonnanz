//! `ordonnanzd`: the client daemon.
//!
//! The daemon owns tunnel state, the local control API and the probe subsystem. Today it can
//! bring a tunnel up through the privileged helper, verify it against the leak invariants,
//! and tear it down. There is no data-plane transport yet, so the honest result of `up` is
//! "not connected" with the failing invariants named; the daemon never reports a state the
//! probes did not prove.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

#[cfg(not(target_os = "android"))]
mod attribution;
#[cfg(not(target_os = "android"))]
mod balancer_status;
#[cfg(not(target_os = "android"))]
mod client_import;
#[cfg(not(target_os = "android"))]
mod control;
#[cfg(not(target_os = "android"))]
mod detected_apps;
#[cfg(any(test, target_os = "windows"))]
mod direct_egress_cache;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod dns_region;
#[cfg(target_os = "linux")]
mod driver;
#[cfg(target_os = "macos")]
mod driver_macos;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod driver_session;
#[cfg(target_os = "windows")]
mod driver_windows;
#[cfg(not(target_os = "android"))]
mod fs_secure;
#[cfg(not(target_os = "android"))]
mod gaming;
#[cfg(not(target_os = "android"))]
mod http_security;
#[cfg(not(target_os = "android"))]
mod local_proxy;
#[cfg(not(target_os = "android"))]
mod monitoring;
#[cfg(all(unix, not(target_os = "android")))]
mod ne_server;
#[cfg(target_os = "macos")]
mod ne_xpc;
#[cfg(not(target_os = "android"))]
mod network_map;
#[cfg(not(target_os = "android"))]
mod optimizer_geo;
#[cfg(not(target_os = "android"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod post_quantum;
#[cfg(not(target_os = "android"))]
mod profile;
#[cfg(not(target_os = "android"))]
mod profile_test_path;
#[cfg(not(target_os = "android"))]
#[allow(dead_code)] // Pure contracts and preflight core; wired into the daemon engine by AR-06.
mod recovery;
#[cfg(not(target_os = "android"))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod reload;
#[cfg(not(target_os = "android"))]
mod resolver_catalog;
#[cfg(not(target_os = "android"))]
mod routing_bypass;
#[cfg(not(target_os = "android"))]
mod routing_log;
#[cfg(target_os = "macos")]
mod startup_dns;
#[cfg(not(target_os = "android"))]
mod subscription_feed;
#[cfg(not(target_os = "android"))]
mod traces;
#[cfg(not(target_os = "android"))]
mod traffic;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod tun_routing;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod update_worker;

#[derive(Debug, Parser)]
#[command(name = "ordonnanzd", version, about = "The ordonnanz client daemon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[command(hide = true)]
    UpdateWorker,
    /// Bring the tunnel up through the helper, probe it, and tear it down again.
    Up(UpArgs),
    /// Serve the local control socket API.
    Serve(ServeArgs),
}

/// Arguments for serving the local control socket.
#[derive(Debug, Clone, Args)]
pub struct ServeArgs {
    /// Control socket path; defaults to the XDG runtime path.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Directory holding profile files; defaults to the XDG profiles directory.
    #[arg(long)]
    pub profiles_dir: Option<PathBuf>,
    /// Directory for persisted daemon state; defaults to the XDG state directory.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Optional Linux helper socket; when set, POST /v1/up runs the helper/TUN/probe lifecycle.
    #[arg(long)]
    pub helper_socket: Option<PathBuf>,
    /// Do not modify the operating system's system-proxy settings in system-proxy mode.
    #[arg(long)]
    pub no_os_proxy: bool,
    /// Optional Unix socket path for the local unsigned Network Extension dev IPC server.
    #[arg(long)]
    pub ne_socket: Option<PathBuf>,
    /// Optional macOS Network Extension XPC Mach service name used by signed providers.
    #[arg(long)]
    pub ne_mach_service: Option<String>,
    /// TUN interface name used with `--helper-socket`.
    #[arg(long, default_value = "ordnzt0")]
    pub interface: String,
    /// Tunnel MTU used with `--helper-socket`.
    #[arg(long, default_value_t = 1420)]
    pub mtu: u16,
    /// DNS probe target used with `--helper-socket`.
    #[arg(long, default_value = "1.1.1.1:53")]
    pub probe_dns: Option<std::net::SocketAddr>,
    /// STUN probe target used with `--helper-socket`.
    #[arg(long, default_value = "74.125.250.129:19302")]
    pub probe_stun: Option<std::net::SocketAddr>,
    /// TCP echo canary target used with `--helper-socket`.
    #[arg(long, default_value = "45.79.112.203:4242")]
    pub probe_canary: Option<std::net::SocketAddr>,
    /// Domain queried by the DNS probe.
    #[arg(long, default_value = "example.com")]
    pub canary_domain: String,
    /// Per-probe timeout in seconds.
    #[arg(long, default_value_t = 15)]
    pub probe_timeout_secs: u64,
    /// Exit cleanly when standard input closes; a `keep` line detaches the watcher.
    #[arg(long, hide = true)]
    pub watch_stdin: bool,
}

/// Arguments for bringing a tunnel up.
#[derive(Debug, Clone, Args)]
pub struct UpArgs {
    /// Unix socket the privileged helper listens on.
    #[arg(long)]
    pub helper_socket: PathBuf,
    /// Directory for persisted Linux resolver snapshots; defaults to the XDG state directory.
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Name of the TUN interface the helper creates.
    #[arg(long)]
    pub interface: String,
    /// Profile file to dial through; omitted keeps the honest probe-only mode.
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Server endpoint that may leave outside the tunnel; defaults to the profile's outbound.
    #[arg(long)]
    pub server: Option<String>,
    /// Tunnel MTU.
    #[arg(long, default_value_t = 1420)]
    pub mtu: u16,
    /// Resolver to query for the DNS identity probe; omitted means no DNS probe.
    #[arg(long)]
    pub probe_dns: Option<std::net::SocketAddr>,
    /// STUN server for the egress probe; omitted means no STUN probe.
    #[arg(long)]
    pub probe_stun: Option<std::net::SocketAddr>,
    /// TCP echo canary for the MTU probe; omitted means no canary probe.
    #[arg(long)]
    pub probe_canary: Option<std::net::SocketAddr>,
    /// Name queried by the DNS probe.
    #[arg(long, default_value = "canary.example")]
    pub canary_domain: String,
    /// Per-probe timeout in seconds.
    #[arg(long, default_value_t = 3)]
    pub probe_timeout_secs: u64,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        Command::UpdateWorker => update_worker::serve(),
        Command::Up(args) => up(&args),
        Command::Serve(args) => serve(&args),
    }
}

fn serve(args: &ServeArgs) -> ExitCode {
    #[cfg(not(target_os = "android"))]
    {
        match control::serve(args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!(
                    "ordonnanzd: {}",
                    ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                );
                ExitCode::from(2)
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        let _ = args;
        eprintln!("ordonnanzd: 'serve' is unavailable on this target");
        ExitCode::from(4)
    }
}

fn up(args: &UpArgs) -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        match driver::up(args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!(
                    "ordonnanzd: {}",
                    ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                );
                ExitCode::from(2)
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        match driver_windows::up(args) {
            Ok(code) => code,
            Err(error) => {
                eprintln!(
                    "ordonnanzd: {}",
                    ordonnanz_observe::redaction::redact(&format!("{error:#}"))
                );
                ExitCode::from(2)
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = args;
        eprintln!(
            "ordonnanzd: CLI 'up' uses the Linux or Windows helper; on macOS use 'ordonnanzd serve --ne-socket <path>' with the signed Network Extension provider or system-proxy mode"
        );
        ExitCode::from(4)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_defaults_configure_documented_probe_targets() {
        let cli = Cli::try_parse_from(["ordonnanzd", "serve"]).expect("parse serve");
        let Command::Serve(args) = cli.command else {
            panic!("expected serve command");
        };
        assert_eq!(
            args.probe_dns,
            Some("1.1.1.1:53".parse().expect("dns address"))
        );
        assert_eq!(
            args.probe_stun,
            Some("74.125.250.129:19302".parse().expect("stun address"))
        );
        assert_eq!(
            args.probe_canary,
            Some("45.79.112.203:4242".parse().expect("canary address"))
        );
        assert_eq!(args.canary_domain, "example.com");
        assert_eq!(args.probe_timeout_secs, 15);
    }
}
