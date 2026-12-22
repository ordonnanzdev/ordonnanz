//! `ordonnanz-helper`: the privileged side of the tunnel.
//!
//! The core runs unprivileged and asks this process, over a Unix socket, to create the TUN
//! device, install routes and firewall rules, and turn DNS capture on. The helper parses
//! nothing from the network and never sees packet payloads.
//!
//! Every request is a versioned envelope carrying the configuration snapshot it was built
//! for; a request for an older snapshot is refused, because applying it would remove routes
//! the current snapshot still needs.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "windows")]
mod windows;

fn main() -> ExitCode {
    #[cfg(target_os = "windows")]
    {
        windows::main(std::env::args().skip(1))
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut arguments = std::env::args().skip(1);
        let Some(socket) = arguments.next() else {
            eprintln!("usage: ordonnanz-helper <unix-socket-path> [allowed-uid]");
            return ExitCode::from(2);
        };
        let allowed_uid = arguments.next().and_then(|value| value.parse::<u32>().ok());

        #[cfg(target_os = "linux")]
        {
            let _ = allowed_uid;
            match linux::run(&socket) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ordonnanz-helper: {error:#}");
                    ExitCode::FAILURE
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let Some(allowed_uid) = allowed_uid else {
                eprintln!("usage: ordonnanz-helper <unix-socket-path> <allowed-uid>");
                return ExitCode::from(2);
            };
            match macos::run(&socket, allowed_uid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("ordonnanz-helper: {error:#}");
                    ExitCode::FAILURE
                }
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (socket, allowed_uid);
            eprintln!("ordonnanz-helper: this build supports Linux and macOS only");
            ExitCode::from(4)
        }
    }
}
