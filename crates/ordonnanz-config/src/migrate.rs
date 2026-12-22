//! Forward-only configuration migrations.
//!
//! A migration is a set of span edits, not a re-serialisation: comments, key order and
//! unknown fields survive because only the bytes that describe the version change. A
//! version this build does not know is refused rather than guessed.

use crate::cst::Node;
use crate::diagnostic::TextEdit;
use crate::model::SUPPORTED_CONFIG_VERSION;
use crate::parser::{ParseError, parse};

/// The version of a document that never declared one.
pub const UNVERSIONED: u32 = 0;

/// One step from an older version to the current one.
#[derive(Debug, Clone)]
pub struct Migration {
    /// Version the document declared.
    pub from: u32,
    /// Version it will declare after the edits.
    pub to: u32,
    /// Range replacements to apply.
    pub edits: Vec<TextEdit>,
}

/// Why a document cannot be migrated.
#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    /// The document does not parse.
    #[error("configuration syntax error: {0}")]
    Syntax(#[from] ParseError),

    /// The root value is not an object, so it cannot carry a version.
    #[error("the root value must be an object")]
    NotAnObject,

    /// The version is not a non-negative integer.
    #[error("`{0}` is not a version number")]
    UnreadableVersion(String),

    /// The document declares a version newer than this build understands.
    #[error("config_version {0} is newer than this build understands ({SUPPORTED_CONFIG_VERSION})")]
    UnknownVersion(u32),
}

/// Plan the migration a document needs, if any.
///
/// # Errors
///
/// Returns [`MigrateError`] when the document cannot be parsed, is not an object, or
/// declares a version this build cannot migrate.
pub fn plan(source: &str) -> Result<Option<Migration>, MigrateError> {
    let parsed = parse(source)?;
    let Node::Object(root) = &parsed.root else {
        return Err(MigrateError::NotAnObject);
    };

    let declared = root
        .entry("config_version")
        .or_else(|| root.entry("version"));

    match declared {
        Some(entry) => {
            let version = read_version(&entry.value)?;
            if version == SUPPORTED_CONFIG_VERSION {
                if entry.key == "config_version" {
                    return Ok(None);
                }
                // Right value, old key name.
                return Ok(Some(Migration {
                    from: UNVERSIONED,
                    to: SUPPORTED_CONFIG_VERSION,
                    edits: vec![TextEdit {
                        span: entry.key_span,
                        text: "\"config_version\"".to_string(),
                    }],
                }));
            }
            if version > SUPPORTED_CONFIG_VERSION {
                return Err(MigrateError::UnknownVersion(version));
            }
            // A declared older version: rewrite the value, and the key when it still
            // carries the pre-1 name.
            let mut edits = vec![TextEdit {
                span: entry.value.span(),
                text: SUPPORTED_CONFIG_VERSION.to_string(),
            }];
            if entry.key == "version" {
                edits.push(TextEdit {
                    span: entry.key_span,
                    text: "\"config_version\"".to_string(),
                });
            }
            Ok(Some(Migration {
                from: version,
                to: SUPPORTED_CONFIG_VERSION,
                edits,
            }))
        }
        None => {
            let insertion = if root.entries.is_empty() {
                "\n  \"config_version\": 1\n"
            } else {
                "\n  \"config_version\": 1,"
            };
            Ok(Some(Migration {
                from: UNVERSIONED,
                to: SUPPORTED_CONFIG_VERSION,
                edits: vec![TextEdit {
                    span: crate::cst::Span::at(root.span.start + 1),
                    text: insertion.to_string(),
                }],
            }))
        }
    }
}

/// Apply the planned migration, returning `None` when the document is already current.
///
/// # Errors
///
/// Returns [`MigrateError`] under the same conditions as [`plan`].
pub fn migrate(source: &str) -> Result<Option<String>, MigrateError> {
    let Some(migration) = plan(source)? else {
        return Ok(None);
    };
    Ok(Some(apply(source, &migration)))
}

/// Apply a migration's edits from the last range to the first, so earlier offsets stay
/// valid even when one edit changes the document's length.
pub fn apply(source: &str, migration: &Migration) -> String {
    let mut migrated = source.to_string();
    let mut edits: Vec<&TextEdit> = migration.edits.iter().collect();
    edits.sort_by_key(|edit| std::cmp::Reverse(edit.span.start));
    for edit in edits {
        let start = edit.span.start as usize;
        let end = edit.span.end as usize;
        migrated.replace_range(start..end, &edit.text);
    }
    migrated
}

fn read_version(node: &Node) -> Result<u32, MigrateError> {
    match node {
        Node::Scalar(crate::cst::Scalar::Number { raw, .. }) => raw
            .parse::<u32>()
            .map_err(|_| MigrateError::UnreadableVersion(raw.clone())),
        Node::Scalar(_) => Err(MigrateError::UnreadableVersion(
            "a non-numeric value".to_string(),
        )),
        _ => Err(MigrateError::UnreadableVersion(
            "a non-scalar value".to_string(),
        )),
    }
}
