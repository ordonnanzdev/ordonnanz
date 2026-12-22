//! `ordonnanz-mcp`: MCP server over stdio (default) or streamable HTTP.
//!
//! The server is a thin adapter over `ordonnanz_config` validation and the daemon control
//! socket (`--socket`); it never embeds the data plane or writes routes itself.

#[cfg(not(target_os = "android"))]
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(not(target_os = "android"))]
use std::sync::{Arc, Mutex};

#[cfg(not(target_os = "android"))]
use ordonnanz_agent::{
    ControlApiBackend, HttpToken, McpServer, run_evaluation, serve_http, serve_stdio,
};

fn main() -> ExitCode {
    #[cfg(not(target_os = "android"))]
    {
        let mut http: Option<String> = None;
        let mut socket: Option<PathBuf> = None;
        let mut eval = false;

        let mut args = std::env::args().skip(1);
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--http" => {
                    let Some(address) = args.next() else {
                        eprintln!(
                            "usage: ordonnanz-mcp [--stdio] [--http ADDR] [--socket PATH] [--eval]"
                        );
                        return ExitCode::from(64);
                    };
                    http = Some(address);
                }
                "--socket" => {
                    let Some(path) = args.next() else {
                        eprintln!("usage: ordonnanz-mcp [--stdio] [--http ADDR] [--socket PATH]");
                        return ExitCode::from(64);
                    };
                    socket = Some(PathBuf::from(path));
                }
                "--stdio" => {}
                "--eval" => {
                    eval = true;
                }
                "-h" | "--help" => {
                    println!("usage: ordonnanz-mcp [--stdio] [--http ADDR] [--socket PATH]");
                    println!(
                        "HTTP requires a loopback IP:PORT and ORDONNANZ_MCP_TOKEN (64 random hex digits). Only validation and protocol recommendations are available."
                    );
                    return ExitCode::SUCCESS;
                }
                _ => {
                    eprintln!("ordonnanz-mcp: unknown argument, see --help");
                    return ExitCode::from(64);
                }
            }
        }
        if eval {
            return match run_evaluation(None) {
                Ok(report) => {
                    match serde_json::to_string_pretty(&report) {
                        Ok(rendered) => println!("{rendered}"),
                        Err(error) => {
                            eprintln!("ordonnanz-mcp: cannot encode evaluation report: {error}");
                            return ExitCode::from(1);
                        }
                    }
                    if report.passed == report.total && report.total > 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(error) => {
                    eprintln!("ordonnanz-mcp: evaluation failed: {error}");
                    ExitCode::from(1)
                }
            };
        }
        let socket = socket.unwrap_or_else(default_socket);
        let backend = Arc::new(ControlApiBackend::new(socket));
        let mut server = McpServer::new(backend);
        if let Some(address) = http {
            let socket_address: std::net::SocketAddr = match address.parse() {
                Ok(address) => address,
                Err(_) => {
                    eprintln!("ordonnanz-mcp: --http expects an IP:PORT socket address");
                    return ExitCode::from(64);
                }
            };
            if !socket_address.ip().is_loopback() {
                eprintln!("ordonnanz-mcp: refusing to bind non-loopback address");
                return ExitCode::from(64);
            }
            let Some(token) = std::env::var("ORDONNANZ_MCP_TOKEN")
                .ok()
                .and_then(HttpToken::new)
            else {
                eprintln!(
                    "ordonnanz-mcp: set ORDONNANZ_MCP_TOKEN to 64 random hex digits dedicated to local MCP"
                );
                return ExitCode::from(64);
            };
            let listener = match std::net::TcpListener::bind(socket_address) {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("ordonnanz-mcp: cannot bind {address}: {error}");
                    return ExitCode::from(1);
                }
            };
            eprintln!(
                "ordonnanz-mcp: HTTP listening on {}",
                listener
                    .local_addr()
                    .map_or(address, |addr| addr.to_string())
            );
            let server = Arc::new(Mutex::new(server));
            match serve_http(listener, server, token) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ordonnanz-mcp: {error}");
                    ExitCode::from(1)
                }
            }
        } else {
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            match serve_stdio(&mut server, stdin.lock(), &mut stdout.lock()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ordonnanz-mcp: {error}");
                    ExitCode::from(1)
                }
            }
        }
    }
    #[cfg(target_os = "android")]
    {
        eprintln!("ordonnanz-mcp: the control socket backend is unavailable on this target");
        ExitCode::from(4)
    }
}

#[cfg(not(target_os = "android"))]
fn default_socket() -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|home| home.join(".local/state")));
    let user = std::env::var("USERNAME")
        .ok()
        .or_else(|| std::env::var("USER").ok());
    ordonnanz_control::daemon::control_endpoint(
        runtime.as_deref(),
        state.as_deref(),
        home.as_deref(),
        std::env::var("USERDOMAIN").ok().as_deref(),
        user.as_deref(),
    )
}
