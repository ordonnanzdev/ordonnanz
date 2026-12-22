//! `ordonnanz-server`: the control plane, served on Linux and macOS.
//!
//! The server is not an Android artifact, so the Android build carries only this stub: the
//! store needs bundled SQLite and the server never runs on a phone.

#[cfg(not(target_os = "android"))]
mod control;
#[cfg(not(target_os = "android"))]
mod inbound_tls;
#[cfg(not(target_os = "android"))]
mod observatory;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(not(target_os = "android"))]
    {
        control::main()
    }

    #[cfg(target_os = "android")]
    {
        eprintln!("ordonnanz-server: the control plane is not an Android artifact");
        ExitCode::from(4)
    }
}
