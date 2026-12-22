//! Per-OS bindings: the TUN device, routes, firewall, DNS capture and sleep/wake.
//!
//! Invariants: this crate depends on core types and never the reverse; a platform
//! implementation never reads a configuration file and never decides policy. Only apps may
//! choose a concrete implementation.
//!
//! Linux, macOS, Windows and OpenWrt backends implement the platform seam: TUN devices,
//! route and firewall application, DNS capture and state recording. Only apps choose a
//! concrete implementation.

pub mod attribution;
pub mod linux_resolver;
pub mod linux_system_proxy;
pub mod ne_ipc;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod helper_client;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "linux")]
pub use linux::network::{LinuxNetwork, guard_table};

#[cfg(target_os = "linux")]
pub use linux::tun::LinuxTun;

#[cfg(target_os = "macos")]
pub mod macos;

pub mod openwrt;
pub mod windows;
pub mod windows_helper;
pub mod windows_packet;
pub mod windows_recovery;
pub mod windows_system_proxy;
pub mod windows_wfp;

#[cfg(target_os = "macos")]
pub use macos::{MacosNetwork, MacosPlatform, MacosSystemProxy, UtunDevice};
