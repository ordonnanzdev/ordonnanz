//! Identifier newtypes shared across the workspace.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// A user-visible name for an inbound, outbound, resolver or rule-set.
///
/// Tags are the only names a configuration can reference, so they are validated once
/// here instead of at every reference site.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Tag(String);

impl Tag {
    /// Validate and build a tag.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::EmptyTag`] for an empty value and
    /// [`CoreError::TagContainsWhitespace`] when the value contains whitespace.
    pub fn new(raw: impl Into<String>) -> Result<Self, CoreError> {
        let raw = raw.into();
        if raw.is_empty() {
            return Err(CoreError::EmptyTag);
        }
        if raw.chars().any(char::is_whitespace) {
            return Err(CoreError::TagContainsWhitespace(raw));
        }
        Ok(Self(raw))
    }

    /// The tag as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Identifier of one flow through the data plane.
///
/// Ids are allocated by the core, never by a protocol codec, so accounting and tracing
/// agree on what a flow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FlowId(u64);

impl FlowId {
    /// Build an id from a raw counter value.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw counter value, for logs, metrics and the wire.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}
