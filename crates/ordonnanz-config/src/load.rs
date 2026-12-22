//! Parsing and the public check entry points.
//!
//! Pipeline: bytes -> lossless tree (syntax) -> JSON projection -> typed model (schema) ->
//! semantic checks, with spans attached at every layer. A layer that cannot run leaves the
//! earlier findings intact instead of blanking the report.

use crate::cst::{Node, Span, resolve};
use crate::diagnostic::{DiagCode, Diagnostic, Fix, Severity, sort_diagnostics};
use crate::model::RootConfig;
use crate::parser::{self, Parsed};
use crate::schema_check;
use crate::validate::{Validated, validate};

/// The result of checking a document: every diagnostic, plus the validated value when the
/// document has no error.
#[derive(Debug)]
pub struct Checked {
    /// Present when the typed model could be built and semantic validation passed.
    ///
    /// A recoverable syntax finding such as a duplicate key leaves this populated, so a
    /// tool can still read the configuration version; [`Checked::has_errors`] remains the
    /// authority on whether the document may be applied.
    pub config: Option<Validated>,

    /// Diagnostics in deterministic order.
    pub diagnostics: Vec<Diagnostic>,
}

impl Checked {
    /// Whether any diagnostic is an error.
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    }
}

/// Parse and validate a document.
///
/// A syntax error becomes one `ORD1xxx` diagnostic instead of aborting, and recoverable
/// findings such as duplicate keys keep the rest of the report alive. The same bytes always
/// produce the same diagnostics.
pub fn check_str(raw: &str) -> Checked {
    let Parsed {
        root,
        mut diagnostics,
        ..
    } = match parser::parse(raw) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Checked {
                config: None,
                diagnostics: vec![error.to_diagnostic()],
            };
        }
    };

    let config = match typed_config(&root) {
        Ok(config) => config,
        Err(error) => {
            diagnostics.push(error);
            sort_diagnostics(&mut diagnostics);
            return Checked {
                config: None,
                diagnostics,
            };
        }
    };

    diagnostics.extend(schema_check::check_unknown_fields(&root));
    diagnostics.extend(crate::leaks::analyze(&config, Some(&root)));
    diagnostics.extend(crate::route_analysis::analyze(&config, Some(&root)));
    let (config, semantic) = validate(config, Some(&root));
    diagnostics.extend(semantic);
    sort_diagnostics(&mut diagnostics);

    Checked {
        config,
        diagnostics,
    }
}

/// Parse and validate, treating any error diagnostic as a failure.
///
/// # Errors
///
/// Returns [`ConfigError::Syntax`] when the bytes are not parseable and
/// [`ConfigError::Invalid`] when the document has at least one error diagnostic.
pub fn load_str(raw: &str) -> Result<Validated, ConfigError> {
    let checked = check_str(raw);
    if !checked.has_errors() {
        if let Some(config) = checked.config {
            return Ok(config);
        }
    }
    match checked.diagnostics.first() {
        Some(diagnostic) if diagnostic.code == DiagCode::Ord1001 => {
            Err(ConfigError::Syntax(diagnostic.message.clone()))
        }
        Some(diagnostic) if diagnostic.code == DiagCode::Ord1005 => {
            Err(ConfigError::Syntax(diagnostic.message.clone()))
        }
        _ => Err(ConfigError::Invalid(checked.diagnostics.len())),
    }
}

fn typed_config(root: &Node) -> Result<RootConfig, Diagnostic> {
    let result: Result<RootConfig, _> = serde_path_to_error::deserialize(root.to_json());
    match result {
        Ok(config) => Ok(config),
        Err(error) => {
            let pointer = pointer_from_path(&error.path().to_string());
            let node = resolve(root, &pointer);
            let span = node.map(Node::span);
            let message = error.into_inner().to_string();
            let mut diagnostic = Diagnostic::error(DiagCode::Ord2007, pointer, message)
                .with_span(span)
                .with_detail(
                    "the value does not match the shape in spec/schema/config.schema.json",
                );
            if let Some(fix) = literal_fix(node) {
                diagnostic = diagnostic.with_fixes(vec![fix]);
            }
            Err(diagnostic)
        }
    }
}

fn literal_fix(node: Option<&Node>) -> Option<Fix> {
    let Some(Node::Scalar(crate::cst::Scalar::String { value, span })) = node else {
        return None;
    };
    let trimmed = value.trim();
    if trimmed.parse::<i64>().is_err() && trimmed != "true" && trimmed != "false" {
        return None;
    }
    let replacement = trimmed.to_string();
    Some(Fix::new(
        "replace the string with the literal it spells",
        *span,
        replacement,
    ))
}

/// Convert a `serde_path_to_error` path (`route.rules[0].outbound`) into a JSON Pointer.
fn pointer_from_path(path: &str) -> String {
    let mut pointer = String::new();
    let mut token = String::new();
    let flush = |pointer: &mut String, token: &mut String| {
        if !token.is_empty() {
            pointer.push('/');
            pointer.push_str(&token.replace('~', "~0").replace('/', "~1"));
            token.clear();
        }
    };

    for character in path.chars() {
        match character {
            '.' | '[' | ']' => flush(&mut pointer, &mut token),
            _ => token.push(character),
        }
    }
    flush(&mut pointer, &mut token);

    if pointer.is_empty() {
        "/".to_string()
    } else {
        pointer
    }
}

/// Why a document could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The bytes are not parseable.
    #[error("configuration syntax error: {0}")]
    Syntax(String),

    /// The document is well-formed but failed validation.
    #[error("configuration has {0} error diagnostic(s)")]
    Invalid(usize),
}

/// A span for a pointer, for callers that render their own reports.
pub fn span_for(root: &Node, pointer: &str) -> Option<Span> {
    resolve(root, pointer).map(Node::span)
}
