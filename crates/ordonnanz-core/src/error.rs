//! Errors that every crate can produce before it knows which subsystem failed.

use thiserror::Error;

/// A failure of shared vocabulary: a malformed name or a buffer too small for its job.
///
/// Subsystem crates wrap this in their own error enums rather than widening it, so a
/// transport error never reads like a configuration error.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    /// A tag was empty; tags are the only names a configuration can reference.
    #[error("tag must not be empty")]
    EmptyTag,

    /// A tag contained whitespace, which makes it unquotable in logs and references.
    #[error("tag \"{0}\" must not contain whitespace")]
    TagContainsWhitespace(String),

    /// A fixed buffer was offered fewer bytes than a frame requires.
    #[error("buffer of {available} bytes is too small for {needed} bytes")]
    BufferTooSmall {
        /// Bytes the operation requires.
        needed: usize,
        /// Bytes the caller supplied.
        available: usize,
    },
}
