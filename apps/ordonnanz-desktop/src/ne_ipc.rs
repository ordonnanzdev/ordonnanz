//! Compatibility re-export of the shared Network Extension IPC codec.
//!
//! The codec lives in `ordonnanz-platform` so the daemon and desktop host share one
//! implementation.

#[allow(unused_imports)]
pub use ordonnanz_platform::ne_ipc::*;
