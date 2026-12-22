//! Shared vocabulary for every crate: identifiers, errors and time.
//!
//! Invariants: this crate performs no I/O, reads no environment variables, and depends
//! on nothing but `serde` and `thiserror`.

pub mod crypto;
pub mod error;
pub mod ids;
pub mod priority;
pub mod target;
pub mod time;
pub mod vless_encryption;

pub use crypto::{Aead, AeadAlgorithm, CryptoError, HashAlgorithm, Secret};
pub use error::CoreError;
pub use ids::{FlowId, Tag};
pub use target::{Host, Target};
pub use time::UnixMillis;
