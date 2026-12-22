//! JSONC parser: comments, trailing commas and span-carrying nodes.
//!
//! The grammar is JSON with `//` and `/* */` comments and trailing commas, which is the
//! dialect editors already implement. Error recovery is deliberately small on this pass: a
//! hard syntax error stops the parse and reports one diagnostic with its exact range. The
//! editor path can still show the previous tree while the user types.
//!
//! Invariants: the parser never panics on arbitrary bytes, never allocates proportional to
//! nesting depth squared, and reports duplicate keys instead of silently dropping one.

use std::fmt;

use crate::cst::{Array, Entry, Item, Node, Object, Scalar, Span, Trivia, TriviaKind, line_column};
use crate::diagnostic::{DiagCode, Diagnostic, Fix};

/// Why a document could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The document ended inside a value.
    UnexpectedEnd {
        /// Offset where the value was expected or the input ended.
        offset: u32,
    },
    /// A byte appeared where the grammar forbids it.
    UnexpectedByte {
        /// Offset of the byte.
        offset: u32,
    },
    /// A string literal has no closing quote.
    UnterminatedString {
        /// Offset of the opening quote.
        start: u32,
        /// Offset where scanning stopped.
        end: u32,
    },
    /// A block comment has no closing delimiter.
    UnterminatedComment {
        /// Offset of `/*`.
        start: u32,
        /// Offset where scanning stopped.
        end: u32,
    },
    /// A number does not follow the JSON grammar.
    InvalidNumber {
        /// Offset where the number starts.
        offset: u32,
    },
    /// An escape sequence is not one of the ones JSON defines.
    InvalidEscape {
        /// Offset of the backslash.
        offset: u32,
    },
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnexpectedEnd { offset } => {
                write!(formatter, "unexpected end of document at byte {offset}")
            }
            Self::UnexpectedByte { offset } => {
                write!(formatter, "unexpected character at byte {offset}")
            }
            Self::UnterminatedString { start, .. } => {
                write!(formatter, "unterminated string starting at byte {start}")
            }
            Self::UnterminatedComment { start, .. } => {
                write!(
                    formatter,
                    "unterminated block comment starting at byte {start}"
                )
            }
            Self::InvalidNumber { offset } => {
                write!(formatter, "invalid number at byte {offset}")
            }
            Self::InvalidEscape { offset } => {
                write!(formatter, "invalid escape sequence at byte {offset}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

impl ParseError {
    /// Render the error as a diagnostic with a range and, where it exists, a repair.
    pub fn to_diagnostic(&self) -> Diagnostic {
        match *self {
            Self::UnexpectedEnd { offset } => Diagnostic::error(
                DiagCode::Ord1001,
                "/",
                "the document ends before the value is complete",
            )
            .with_span(Some(Span::at(offset))),
            Self::UnexpectedByte { offset } => Diagnostic::error(
                DiagCode::Ord1001,
                "/",
                "unexpected character; a value, `,`, `:` or a closing bracket was expected",
            )
            .with_span(Some(Span::at(offset))),
            Self::InvalidNumber { offset } => Diagnostic::error(
                DiagCode::Ord1001,
                "/",
                "number does not follow the JSON grammar; no leading zero, no empty fraction",
            )
            .with_span(Some(Span::at(offset))),
            Self::InvalidEscape { offset } => Diagnostic::error(
                DiagCode::Ord1001,
                "/",
                "invalid escape sequence in a string",
            )
            .with_span(Some(Span::at(offset))),
            Self::UnterminatedString { start, end } => Diagnostic::error(
                DiagCode::Ord1005,
                "/",
                "unterminated string; the closing quote is missing",
            )
            .with_span(Some(Span::new(start, end)))
            .with_fixes(vec![Fix::new(
                "close the string at the end of the document",
                Span::at(end),
                "\"",
            )]),
            Self::UnterminatedComment { start, end } => Diagnostic::error(
                DiagCode::Ord1005,
                "/",
                "unterminated block comment; the closing delimiter is missing",
            )
            .with_span(Some(Span::new(start, end)))
            .with_fixes(vec![Fix::new(
                "close the comment at the end of the document",
                Span::at(end),
                "*/",
            )]),
        }
    }
}

/// The tree and the diagnostics that do not stop the parse.
#[derive(Debug, Clone)]
pub struct Parsed {
    /// Comments before the root value.
    pub leading: Vec<Trivia>,
    /// Root value.
    pub root: Node,
    /// Comments after the root value.
    pub trailing: Vec<Trivia>,
    /// Recoverable findings, currently duplicate keys.
    pub diagnostics: Vec<Diagnostic>,
}

/// Parse a JSONC document.
///
/// # Errors
///
/// Returns the first error that prevents building a complete tree.
pub fn parse(source: &str) -> Result<Parsed, ParseError> {
    let mut parser = Parser::new(source);
    parser.skip_trivia()?;
    let leading = std::mem::take(&mut parser.pending);
    let root = parser.parse_value()?;
    parser.skip_trivia()?;
    let trailing = std::mem::take(&mut parser.pending);
    if parser.peek().is_some() {
        return Err(ParseError::UnexpectedByte {
            offset: parser.position as u32,
        });
    }
    Ok(Parsed {
        leading,
        root,
        trailing,
        diagnostics: parser.diagnostics,
    })
}

struct Parser<'a> {
    source: &'a str,
    bytes: &'a [u8],
    position: usize,
    diagnostics: Vec<Diagnostic>,
    /// Comments seen since the last node took ownership of them.
    pending: Vec<Trivia>,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            position: 0,
            diagnostics: Vec::new(),
            pending: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.position + offset).copied()
    }

    fn parse_value(&mut self) -> Result<Node, ParseError> {
        self.skip_trivia()?;
        match self.peek() {
            None => Err(ParseError::UnexpectedEnd {
                offset: self.position as u32,
            }),
            Some(b'{') => self.parse_object().map(Node::Object),
            Some(b'[') => self.parse_array().map(Node::Array),
            Some(b'"') => {
                let (value, span) = self.parse_string_literal()?;
                Ok(Node::Scalar(Scalar::String { value, span }))
            }
            Some(b't') => self.parse_bool(b"true", true),
            Some(b'f') => self.parse_bool(b"false", false),
            Some(b'n') => self.parse_null(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(_) => Err(ParseError::UnexpectedByte {
                offset: self.position as u32,
            }),
        }
    }

    fn parse_object(&mut self) -> Result<Object, ParseError> {
        let start = self.position;
        self.position += 1;
        let mut entries: Vec<Entry> = Vec::new();
        let mut trailing: Vec<Trivia> = Vec::new();

        loop {
            self.skip_trivia()?;
            match self.peek() {
                None => {
                    return Err(ParseError::UnexpectedEnd {
                        offset: self.position as u32,
                    });
                }
                Some(b'}') => {
                    trailing = std::mem::take(&mut self.pending);
                    self.position += 1;
                    break;
                }
                Some(_) => {}
            }

            let leading = std::mem::take(&mut self.pending);
            let (key, key_span) = self.parse_string_literal()?;
            self.skip_trivia()?;
            if self.peek() != Some(b':') {
                return Err(ParseError::UnexpectedByte {
                    offset: self.position as u32,
                });
            }
            self.position += 1;

            let value = self.parse_value()?;
            let entry_span = Span::new(key_span.start, value.span().end);

            if let Some(first) = entries.iter().find(|entry| entry.key == key) {
                let (line, column) = line_column(self.source, first.key_span.start);
                let duplicate = self.deletion_span(entry_span);
                let original = self.deletion_span(first.span);
                self.diagnostics.push(
                    Diagnostic::error(
                        DiagCode::Ord1002,
                        "/",
                        format!(
                            "duplicate key \"{key}\" in this object (first defined at {line}:{column})"
                        ),
                    )
                    .with_span(Some(entry_span))
                    .with_fixes(vec![
                        Fix::new("remove the later definition", duplicate, ""),
                        Fix::new("remove the earlier definition", original, ""),
                    ]),
                );
            }

            entries.push(Entry {
                key,
                key_span,
                value,
                span: entry_span,
                leading,
            });

            self.skip_trivia()?;
            match self.peek() {
                None => {
                    return Err(ParseError::UnexpectedEnd {
                        offset: self.position as u32,
                    });
                }
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    break;
                }
                Some(_) => {
                    return Err(ParseError::UnexpectedByte {
                        offset: self.position as u32,
                    });
                }
            }
        }

        Ok(Object {
            entries,
            trailing,
            span: Span::new(start as u32, self.position as u32),
        })
    }

    fn parse_array(&mut self) -> Result<Array, ParseError> {
        let start = self.position;
        self.position += 1;
        let mut items: Vec<Item> = Vec::new();
        let mut trailing: Vec<Trivia> = Vec::new();

        loop {
            self.skip_trivia()?;
            match self.peek() {
                None => {
                    return Err(ParseError::UnexpectedEnd {
                        offset: self.position as u32,
                    });
                }
                Some(b']') => {
                    trailing = std::mem::take(&mut self.pending);
                    self.position += 1;
                    break;
                }
                Some(_) => {}
            }

            let leading = std::mem::take(&mut self.pending);
            let value = self.parse_value()?;
            items.push(Item { value, leading });

            self.skip_trivia()?;
            match self.peek() {
                None => {
                    return Err(ParseError::UnexpectedEnd {
                        offset: self.position as u32,
                    });
                }
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    break;
                }
                Some(_) => {
                    return Err(ParseError::UnexpectedByte {
                        offset: self.position as u32,
                    });
                }
            }
        }

        Ok(Array {
            items,
            trailing,
            span: Span::new(start as u32, self.position as u32),
        })
    }

    fn parse_string_literal(&mut self) -> Result<(String, Span), ParseError> {
        let start = self.position;
        if self.peek() != Some(b'"') {
            return Err(ParseError::UnexpectedByte {
                offset: self.position as u32,
            });
        }
        self.position += 1;
        let mut value = String::new();

        loop {
            match self.peek() {
                None => {
                    return Err(ParseError::UnterminatedString {
                        start: start as u32,
                        end: self.position as u32,
                    });
                }
                Some(b'"') => {
                    self.position += 1;
                    return Ok((value, Span::new(start as u32, self.position as u32)));
                }
                Some(b'\\') => self.parse_escape(&mut value)?,
                Some(b'\n' | b'\r') => {
                    return Err(ParseError::UnterminatedString {
                        start: start as u32,
                        end: self.position as u32,
                    });
                }
                Some(byte) if byte < 0x20 => {
                    return Err(ParseError::UnexpectedByte {
                        offset: self.position as u32,
                    });
                }
                Some(_) => {
                    let rest = &self.source[self.position..];
                    let Some(character) = rest.chars().next() else {
                        return Err(ParseError::UnterminatedString {
                            start: start as u32,
                            end: self.position as u32,
                        });
                    };
                    value.push(character);
                    self.position += character.len_utf8();
                }
            }
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), ParseError> {
        let escape_start = self.position;
        self.position += 1;
        let Some(byte) = self.peek() else {
            return Err(ParseError::UnterminatedString {
                start: escape_start as u32,
                end: self.position as u32,
            });
        };
        self.position += 1;

        match byte {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let unit = self.parse_hex4()?;
                if (0xD800..=0xDBFF).contains(&unit) {
                    if self.peek() == Some(b'\\') && self.peek_at(1) == Some(b'u') {
                        self.position += 2;
                        let low = self.parse_hex4()?;
                        let scalar = 0x1_0000
                            + ((u32::from(unit) - 0xD800) << 10)
                            + (u32::from(low).wrapping_sub(0xDC00));
                        out.push(char::from_u32(scalar).unwrap_or('\u{FFFD}'));
                    } else {
                        out.push('\u{FFFD}');
                    }
                } else {
                    out.push(char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'));
                }
            }
            _ => {
                return Err(ParseError::InvalidEscape {
                    offset: escape_start as u32,
                });
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let start = self.position;
        let mut unit = 0_u16;
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(ParseError::InvalidEscape {
                    offset: start as u32,
                });
            };
            let Some(digit) = (byte as char).to_digit(16) else {
                return Err(ParseError::InvalidEscape {
                    offset: start as u32,
                });
            };
            unit = unit * 16 + digit as u16;
            self.position += 1;
        }
        Ok(unit)
    }

    fn parse_bool(&mut self, literal: &[u8], value: bool) -> Result<Node, ParseError> {
        let start = self.position;
        if !self.bytes[self.position..].starts_with(literal) {
            return Err(ParseError::UnexpectedByte {
                offset: start as u32,
            });
        }
        self.position += literal.len();
        Ok(Node::Scalar(Scalar::Bool {
            value,
            span: Span::new(start as u32, self.position as u32),
        }))
    }

    fn parse_null(&mut self) -> Result<Node, ParseError> {
        let start = self.position;
        if !self.bytes[self.position..].starts_with(b"null") {
            return Err(ParseError::UnexpectedByte {
                offset: start as u32,
            });
        }
        self.position += 4;
        Ok(Node::Scalar(Scalar::Null {
            span: Span::new(start as u32, self.position as u32),
        }))
    }

    fn parse_number(&mut self) -> Result<Node, ParseError> {
        let start = self.position;

        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        match self.peek() {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => {
                return Err(ParseError::InvalidNumber {
                    offset: start as u32,
                });
            }
        }

        if self.peek() == Some(b'.') {
            self.position += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ParseError::InvalidNumber {
                    offset: start as u32,
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(ParseError::InvalidNumber {
                    offset: start as u32,
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }

        Ok(Node::Scalar(Scalar::Number {
            raw: self.source[start..self.position].to_string(),
            span: Span::new(start as u32, self.position as u32),
        }))
    }

    fn skip_trivia(&mut self) -> Result<(), ParseError> {
        loop {
            match self.peek() {
                Some(byte) if byte.is_ascii_whitespace() => self.position += 1,
                Some(b'/') => match self.peek_at(1) {
                    Some(b'/') => {
                        let start = self.position;
                        self.position += 2;
                        while let Some(byte) = self.peek() {
                            if byte == b'\n' {
                                break;
                            }
                            self.position += 1;
                        }
                        self.pending.push(Trivia {
                            kind: TriviaKind::LineComment,
                            span: Span::new(start as u32, self.position as u32),
                        });
                    }
                    Some(b'*') => {
                        let start = self.position;
                        self.position += 2;
                        let mut closed = false;
                        while self.position + 1 < self.bytes.len() {
                            if self.bytes[self.position] == b'*'
                                && self.bytes[self.position + 1] == b'/'
                            {
                                self.position += 2;
                                closed = true;
                                break;
                            }
                            self.position += 1;
                        }
                        if !closed {
                            return Err(ParseError::UnterminatedComment {
                                start: start as u32,
                                end: self.bytes.len() as u32,
                            });
                        }
                        self.pending.push(Trivia {
                            kind: TriviaKind::BlockComment,
                            span: Span::new(start as u32, self.position as u32),
                        });
                    }
                    _ => {
                        return Err(ParseError::UnexpectedByte {
                            offset: self.position as u32,
                        });
                    }
                },
                _ => return Ok(()),
            }
        }
    }

    /// Widen a member's range so deleting it leaves a valid document: swallow the comma
    /// that follows it, or, for the last member, the comma that precedes it.
    fn deletion_span(&self, span: Span) -> Span {
        let mut forward = span.end as usize;
        while let Some(byte) = self.bytes.get(forward) {
            if byte.is_ascii_whitespace() {
                forward += 1;
            } else {
                break;
            }
        }
        if self.bytes.get(forward) == Some(&b',') {
            return Span::new(span.start, (forward + 1) as u32);
        }

        let mut backward = span.start as usize;
        while backward > 0 {
            if self.bytes[backward - 1].is_ascii_whitespace() {
                backward -= 1;
            } else {
                break;
            }
        }
        if backward > 0 && self.bytes[backward - 1] == b',' {
            return Span::new((backward - 1) as u32, span.end);
        }
        span
    }
}
