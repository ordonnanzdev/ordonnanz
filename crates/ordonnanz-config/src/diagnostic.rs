//! The diagnostic vocabulary: stable codes, severities, layers, spans and fixes.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::cst::Span;

/// A stable diagnostic identifier.
///
/// Codes are never reused for a different meaning: SARIF suppressions, CI baselines and
/// editor settings all reference them by name, so a recycled code is a silent false
/// negative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiagCode {
    /// The bytes are not a parseable document.
    #[serde(rename = "ORD1001")]
    Ord1001,
    /// Two members of one object share a key.
    #[serde(rename = "ORD1002")]
    Ord1002,
    /// A string or block comment never terminates.
    #[serde(rename = "ORD1005")]
    Ord1005,
    /// A key is not part of the schema.
    #[serde(rename = "ORD2001")]
    Ord2001,
    /// The document declares a version this build does not understand.
    #[serde(rename = "ORD2003")]
    Ord2003,
    /// A value has the wrong type or an unknown enum member.
    #[serde(rename = "ORD2007")]
    Ord2007,
    /// A tag is empty where a name is required.
    #[serde(rename = "ORD3101")]
    Ord3101,
    /// Two definitions share one tag.
    #[serde(rename = "ORD3102")]
    Ord3102,
    /// Two listeners bind the same address and port.
    #[serde(rename = "ORD3103")]
    Ord3103,
    /// A route matcher value cannot be compiled.
    #[serde(rename = "ORD3104")]
    Ord3104,
    /// A reference points at a tag that is not defined.
    #[serde(rename = "ORD3105")]
    Ord3105,
    /// An outbound chain loops instead of terminating.
    #[serde(rename = "ORD3108")]
    Ord3108,
    /// Outbound balancer or observatory settings are inconsistent.
    #[serde(rename = "ORD3110")]
    Ord3110,
    /// This build cannot enforce the requested post-quantum policy.
    #[serde(rename = "ORD3111")]
    Ord3111,
    /// The pinned TLS certificate fingerprint is malformed or conflicts with REALITY.
    #[serde(rename = "ORD3112")]
    Ord3112,
    /// A VLESS Encryption value is unsupported or conflicts with the configured flow.
    #[serde(rename = "ORD3113")]
    Ord3113,
    /// An outbound is defined but never selected.
    #[serde(rename = "ORD3201")]
    Ord3201,
    /// A rule can never match because an earlier rule covers every flow it accepts.
    #[serde(rename = "ORD4102")]
    Ord4102,
    /// A rule's conditions contradict each other.
    #[serde(rename = "ORD4104")]
    Ord4104,
    /// A referenced rule-set has no freshness metadata.
    #[serde(rename = "ORD4105")]
    Ord4105,
    /// A referenced rule-set is older than the freshness limit.
    #[serde(rename = "ORD4106")]
    Ord4106,
    /// A rule-set metadata sidecar is incomplete or invalid.
    #[serde(rename = "ORD4107")]
    Ord4107,
    /// A direct route resolves its name through a tunneled resolver.
    #[serde(rename = "ORD5201")]
    Ord5201,
    /// A tunneled route resolves its name through a physical or local resolver.
    #[serde(rename = "ORD5202")]
    Ord5202,
    /// IPv4 is routed by CIDR while nothing captures IPv4.
    #[serde(rename = "ORD5301")]
    Ord5301,
    /// An address family the tunnel does not capture.
    #[serde(rename = "ORD5302")]
    Ord5302,
    /// A TUN inbound exists with no route action selecting a tunnel outbound.
    #[serde(rename = "ORD5303")]
    Ord5303,
}

impl DiagCode {
    /// The code as it appears in output, for example `ORD3105`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ord1001 => "ORD1001",
            Self::Ord1002 => "ORD1002",
            Self::Ord1005 => "ORD1005",
            Self::Ord2001 => "ORD2001",
            Self::Ord2003 => "ORD2003",
            Self::Ord2007 => "ORD2007",
            Self::Ord3101 => "ORD3101",
            Self::Ord3102 => "ORD3102",
            Self::Ord3103 => "ORD3103",
            Self::Ord3104 => "ORD3104",
            Self::Ord3105 => "ORD3105",
            Self::Ord3108 => "ORD3108",
            Self::Ord3110 => "ORD3110",
            Self::Ord3111 => "ORD3111",
            Self::Ord3112 => "ORD3112",
            Self::Ord3113 => "ORD3113",
            Self::Ord3201 => "ORD3201",
            Self::Ord4102 => "ORD4102",
            Self::Ord4104 => "ORD4104",
            Self::Ord4105 => "ORD4105",
            Self::Ord4106 => "ORD4106",
            Self::Ord4107 => "ORD4107",
            Self::Ord5201 => "ORD5201",
            Self::Ord5202 => "ORD5202",
            Self::Ord5301 => "ORD5301",
            Self::Ord5302 => "ORD5302",
            Self::Ord5303 => "ORD5303",
        }
    }

    /// The analysis layer that produces the code.
    pub const fn layer(self) -> DiagLayer {
        match self {
            Self::Ord1001 | Self::Ord1002 | Self::Ord1005 => DiagLayer::Syntax,
            Self::Ord2001 | Self::Ord2003 | Self::Ord2007 => DiagLayer::Schema,
            Self::Ord3101
            | Self::Ord3102
            | Self::Ord3103
            | Self::Ord3104
            | Self::Ord3105
            | Self::Ord3108
            | Self::Ord3110
            | Self::Ord3111
            | Self::Ord3112
            | Self::Ord3113
            | Self::Ord3201 => DiagLayer::Semantics,
            Self::Ord4102 | Self::Ord4104 | Self::Ord4105 | Self::Ord4106 | Self::Ord4107 => {
                DiagLayer::Routing
            }
            Self::Ord5201 | Self::Ord5202 | Self::Ord5301 | Self::Ord5302 | Self::Ord5303 => {
                DiagLayer::Leak
            }
        }
    }

    /// The documentation page for this code.
    pub fn docs_url(self) -> String {
        format!("https://ordonnanz.dev/diagnostics/{}", self.as_str())
    }
}

impl fmt::Display for DiagCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The layer that produced a diagnostic.
///
/// Each layer proves something different and degrades instead of failing, so one syntax
/// error does not blank the whole report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagLayer {
    /// The bytes form a document.
    Syntax,
    /// The document matches the generated schema.
    Schema,
    /// Tags, ports, references and chains resolve.
    Semantics,
    /// Rules are reachable and non-shadowed.
    Routing,
    /// No decision creates an egress path outside the tunnel.
    Leak,
    /// Every requested capability exists on the target.
    Platform,
}

impl DiagLayer {
    /// The layer name used in JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Schema => "schema",
            Self::Semantics => "semantics",
            Self::Routing => "routing",
            Self::Leak => "leak",
            Self::Platform => "platform",
        }
    }
}

/// How much a diagnostic matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// The configuration cannot be applied.
    Error,
    /// The configuration applies, with a consequence the user should know.
    Warning,
    /// A fact, not a problem.
    Info,
    /// A suggestion.
    Hint,
}

impl Severity {
    /// The severity name used in JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
            Self::Hint => "hint",
        }
    }

    /// The SARIF level for this severity.
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info | Self::Hint => "note",
        }
    }
}

/// One replacement of a source range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TextEdit {
    /// Range to replace. An empty range inserts at that offset.
    pub span: Span,
    /// Replacement text.
    pub text: String,
}

/// A machine-applicable repair.
///
/// A fix is data, not an action: the CLI prints it, the LSP turns it into a workspace edit,
/// and nothing applies it without the user or the agent asking.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Fix {
    /// What the repair does, phrased as an imperative.
    pub title: String,
    /// Edits to apply together.
    pub edits: Vec<TextEdit>,
}

impl Fix {
    /// Build a fix from a title and one edit.
    pub fn new(title: impl Into<String>, span: Span, text: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            edits: vec![TextEdit {
                span,
                text: text.into(),
            }],
        }
    }
}

/// One finding about one configuration document.
///
/// The pointer is a JSON Pointer so tools never parse line numbers; the span is the exact
/// byte range, so a renderer can print `line:column` and an editor can annotate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    /// Stable code.
    pub code: DiagCode,
    /// How much it matters.
    pub severity: Severity,
    /// JSON Pointer to the offending value.
    pub pointer: String,
    /// Byte range in the source, when the finding has a location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
    /// One line, no path, no timestamp, no hostname.
    pub message: String,
    /// Why, in at most two sentences, with the decision path that led here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Repairs a tool may offer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixes: Vec<Fix>,
}

impl Diagnostic {
    /// Build an error.
    pub fn error(code: DiagCode, pointer: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            severity: Severity::Error,
            pointer: pointer.into(),
            span: None,
            message: message.into(),
            detail: None,
            fixes: Vec::new(),
        }
    }

    /// Build a warning.
    pub fn warning(code: DiagCode, pointer: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            ..Self::error(code, pointer, message)
        }
    }

    /// Attach a byte range.
    pub fn with_span(mut self, span: Option<Span>) -> Self {
        self.span = span;
        self
    }

    /// Attach an explanation.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Attach repairs.
    pub fn with_fixes(mut self, fixes: Vec<Fix>) -> Self {
        self.fixes = fixes;
        self
    }

    /// The analysis layer that produced this diagnostic.
    pub const fn layer(&self) -> DiagLayer {
        self.code.layer()
    }

    /// The documentation page for this diagnostic's code.
    pub fn docs_url(&self) -> String {
        self.code.docs_url()
    }
}

/// Sort and deduplicate diagnostics deterministically.
///
/// Order is (pointer, span start, code): the same document produces byte-identical output
/// on every machine, which is what makes the JSON report snapshot-testable.
pub fn sort_diagnostics(diagnostics: &mut Vec<Diagnostic>) {
    diagnostics.sort_by(|left, right| {
        left.pointer
            .cmp(&right.pointer)
            .then_with(|| {
                left.span
                    .map(|span| span.start)
                    .cmp(&right.span.map(|span| span.start))
            })
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.message.cmp(&right.message))
    });
    diagnostics.dedup();
}
