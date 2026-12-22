//! Lossless concrete syntax tree for JSONC.
//!
//! Every node keeps the byte range it was parsed from, so a diagnostic, a quick fix or an
//! editor annotation points at the exact bytes. Comments and whitespace are not modelled as
//! nodes: they live in the retained source, which is what makes the round trip
//! byte-identical. An edit replaces one range and re-emits the surrounding source.
//!
//! Invariants: spans are byte offsets into the UTF-8 source and always satisfy
//! `start <= end`; a node never borrows outside its parent's span.

use serde::{Deserialize, Serialize};

/// A byte range in the source document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Span {
    /// First byte of the range.
    pub start: u32,
    /// One past the last byte of the range.
    pub end: u32,
}

impl Span {
    /// Build a span.
    pub const fn new(start: u32, end: u32) -> Self {
        Self { start, end }
    }

    /// An empty range at `offset`, used for insertions.
    pub const fn at(offset: u32) -> Self {
        Self {
            start: offset,
            end: offset,
        }
    }

    /// Length in bytes.
    pub const fn len(self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    /// Whether the span contains no bytes.
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// What kind of comment a trivia item is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriviaKind {
    /// A `// ...` comment, which ends at the line break.
    LineComment,
    /// A `/* ... */` comment, which may span lines.
    BlockComment,
}

/// A comment attached to the node that follows it.
///
/// Only the span is stored; the text is sliced from the retained source, so formatting
/// never rewrites a comment the user wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trivia {
    /// Line or block.
    pub kind: TriviaKind,
    /// Span of the comment including its delimiters.
    pub span: Span,
}

/// One value in the document.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// A `{ ... }` value.
    Object(Object),
    /// A `[ ... ]` value.
    Array(Array),
    /// A string, number, boolean or null.
    Scalar(Scalar),
}

impl Node {
    /// The byte range this value covers.
    pub fn span(&self) -> Span {
        match self {
            Self::Object(object) => object.span,
            Self::Array(array) => array.span,
            Self::Scalar(scalar) => scalar.span(),
        }
    }

    /// Project the tree onto a strict JSON value.
    ///
    /// Duplicate keys are collapsed the way a JSON parser collapses them (last wins); the
    /// parser reports `ORD1002` separately so the projection never hides the problem.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Object(object) => {
                let mut map = serde_json::Map::new();
                for entry in &object.entries {
                    map.insert(entry.key.clone(), entry.value.to_json());
                }
                serde_json::Value::Object(map)
            }
            Self::Array(array) => serde_json::Value::Array(
                array
                    .items
                    .iter()
                    .map(|item| item.value.to_json())
                    .collect(),
            ),
            Self::Scalar(scalar) => scalar.to_json(),
        }
    }

    /// The object inside, when this node is an object.
    pub fn as_object(&self) -> Option<&Object> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    /// The array inside, when this node is an array.
    pub fn as_array(&self) -> Option<&Array> {
        match self {
            Self::Array(array) => Some(array),
            _ => None,
        }
    }
}

/// An object value with its members in source order.
#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    /// Members, in the order they appear. Duplicates are kept here and reported by the
    /// parser; [`Node::to_json`] keeps the last one.
    pub entries: Vec<Entry>,
    /// Comments that sit after the last member, before the closing brace.
    pub trailing: Vec<Trivia>,
    /// Span from `{` through `}`.
    pub span: Span,
}

impl Object {
    /// The last member with this key, matching the JSON projection.
    pub fn entry(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().rev().find(|entry| entry.key == key)
    }
}

/// One object member.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Decoded key.
    pub key: String,
    /// Span of the quoted key.
    pub key_span: Span,
    /// The value.
    pub value: Node,
    /// Span from the key through the end of the value.
    pub span: Span,
    /// Comments that precede this member.
    pub leading: Vec<Trivia>,
}

/// One array element, with the comments that precede it.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    /// The value.
    pub value: Node,
    /// Comments that precede this element.
    pub leading: Vec<Trivia>,
}

/// An array value.
#[derive(Debug, Clone, PartialEq)]
pub struct Array {
    /// Items in source order.
    pub items: Vec<Item>,
    /// Comments that sit after the last item, before the closing bracket.
    pub trailing: Vec<Trivia>,
    /// Span from `[` through `]`.
    pub span: Span,
}

/// A scalar value, keeping the raw text where it matters.
#[derive(Debug, Clone, PartialEq)]
pub enum Scalar {
    /// A string with escapes already decoded.
    String {
        /// Decoded value.
        value: String,
        /// Span including both quotes.
        span: Span,
    },
    /// A number, kept as written so no precision is lost on a round trip.
    Number {
        /// The literal as it appears in the document.
        raw: String,
        /// Span of the literal.
        span: Span,
    },
    /// `true` or `false`.
    Bool {
        /// Decoded value.
        value: bool,
        /// Span of the literal.
        span: Span,
    },
    /// `null`.
    Null {
        /// Span of the literal.
        span: Span,
    },
}

impl Scalar {
    /// The byte range this scalar covers.
    pub fn span(&self) -> Span {
        match self {
            Self::String { span, .. }
            | Self::Number { span, .. }
            | Self::Bool { span, .. }
            | Self::Null { span } => *span,
        }
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            Self::String { value, .. } => serde_json::Value::String(value.clone()),
            Self::Number { raw, .. } => raw
                .parse::<serde_json::Number>()
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
            Self::Bool { value, .. } => serde_json::Value::Bool(*value),
            Self::Null { .. } => serde_json::Value::Null,
        }
    }
}

/// Resolve a JSON Pointer against the tree.
///
/// Object segments take the last member with that key, matching [`Node::to_json`]; array
/// segments must be decimal indices. `""` and `"/"` both mean the root.
pub fn resolve<'a>(root: &'a Node, pointer: &str) -> Option<&'a Node> {
    if pointer.is_empty() || pointer == "/" {
        return Some(root);
    }
    let mut current = root;
    for raw_segment in pointer.trim_start_matches('/').split('/') {
        let segment = decode_segment(raw_segment);
        current = match current {
            Node::Object(object) => &object.entry(&segment)?.value,
            Node::Array(array) => &array.items.get(segment.parse::<usize>().ok()?)?.value,
            Node::Scalar(_) => return None,
        };
    }
    Some(current)
}

fn decode_segment(segment: &str) -> String {
    segment.replace("~1", "/").replace("~0", "~")
}

/// 1-based line and character column of a byte offset.
///
/// The column counts characters, not bytes, so a multi-byte character before the offset
/// does not shift the reported position.
pub fn line_column(source: &str, offset: u32) -> (u32, u32) {
    let offset = offset as usize;
    let mut line = 1_u32;
    let mut column = 1_u32;
    for (index, character) in source.char_indices() {
        if index >= offset {
            break;
        }
        if character == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}
