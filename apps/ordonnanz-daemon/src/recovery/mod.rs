//! Auto Recovery engine and read-only preflight prediction.
//!
//! Invariants: the catalog, snapshot and evaluator in this module are pure (no I/O and no
//! system mutation); the shared wire contracts live in `ordonnanz_control::recovery`. The
//! daemon recovery loop, helper primitives and control API consume these decisions without
//! re-implementing them.

pub mod budget;
pub mod classify;
pub mod engine;
pub mod preflight;
pub mod snapshot;
