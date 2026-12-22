//! Native protocol codecs: WireGuard, Shadowsocks 2022, Trojan, VLESS, VMess and the QUIC family.
//!
//! Invariants: a codec sees bytes, a target and a credential set. It never depends on
//! routing, the client core or the server core.

pub mod address;
pub mod anytls;
pub mod hysteria2;
pub mod mkcp;
pub mod mux;
pub mod reality;
pub mod ss2022;
pub mod trojan;
pub mod tuic;
pub mod vision;
pub mod vless;
pub mod vmess;
pub mod wireguard;
