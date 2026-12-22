//! The formatter: canonical layout that keeps every comment.
//!
//! Formatting is a pure function of the source text, so two runs produce identical output
//! and a diff after `fmt` contains only the change the user made. Comments are re-emitted
//! from their spans; their text is never rewritten.

use crate::cst::{Node, Object, Scalar, Trivia};
use crate::parser::{ParseError, parse};

const INDENT: &str = "  ";

/// Format a document, or report why it cannot be parsed.
///
/// # Errors
///
/// Returns the parser's first error; an unparseable document is never reformatted.
pub fn format_source(source: &str) -> Result<String, ParseError> {
    let parsed = parse(source)?;
    let mut output = String::new();

    for trivia in &parsed.leading {
        write_trivia(&mut output, source, *trivia, 0);
    }
    write_node(&mut output, source, &parsed.root, 0);
    output.push('\n');
    for trivia in &parsed.trailing {
        write_trivia(&mut output, source, *trivia, 0);
    }

    Ok(output)
}

/// Whether the document is already in canonical form.
///
/// # Errors
///
/// Returns the parser's first error; an unparseable document cannot be formatted.
pub fn is_formatted(source: &str) -> Result<bool, ParseError> {
    Ok(format_source(source)? == source)
}

fn write_node(output: &mut String, source: &str, node: &Node, indent: usize) {
    match node {
        Node::Object(object) => write_object(output, source, object, indent),
        Node::Array(array) => {
            if array.items.is_empty() && array.trailing.is_empty() {
                output.push_str("[]");
                return;
            }

            let inline = array
                .items
                .iter()
                .all(|item| item.leading.is_empty() && matches!(item.value, Node::Scalar(_)));

            if inline {
                output.push('[');
                for (index, item) in array.items.iter().enumerate() {
                    if index > 0 {
                        output.push_str(", ");
                    }
                    write_node(output, source, &item.value, indent);
                }
                output.push(']');
                return;
            }

            output.push_str("[\n");
            let last = array.items.len().saturating_sub(1);
            let mut previous_end = array.span.start + 1;
            for (index, item) in array.items.iter().enumerate() {
                let anchor = item
                    .leading
                    .first()
                    .map_or(item.value.span().start, |trivia| trivia.span.start);
                push_gap(output, source, previous_end, anchor);
                for trivia in &item.leading {
                    write_trivia(output, source, *trivia, indent + 1);
                }
                push_indent(output, indent + 1);
                write_node(output, source, &item.value, indent + 1);
                if index != last {
                    output.push(',');
                }
                output.push('\n');
                previous_end = item.value.span().end;
            }
            for trivia in &array.trailing {
                write_trivia(output, source, *trivia, indent + 1);
            }
            push_indent(output, indent);
            output.push(']');
        }
        Node::Scalar(scalar) => write_scalar(output, scalar),
    }
}

fn write_object(output: &mut String, source: &str, object: &Object, indent: usize) {
    if object.entries.is_empty() && object.trailing.is_empty() {
        output.push_str("{}");
        return;
    }

    output.push_str("{\n");
    let last = object.entries.len().saturating_sub(1);
    let mut previous_end = object.span.start + 1;
    for (index, entry) in object.entries.iter().enumerate() {
        let anchor = entry
            .leading
            .first()
            .map_or(entry.key_span.start, |trivia| trivia.span.start);
        push_gap(output, source, previous_end, anchor);
        for trivia in &entry.leading {
            write_trivia(output, source, *trivia, indent + 1);
        }
        push_indent(output, indent + 1);
        output.push_str(&quote(&entry.key));
        output.push_str(": ");
        write_node(output, source, &entry.value, indent + 1);
        if index != last {
            output.push(',');
        }
        output.push('\n');
        previous_end = entry.span.end;
    }
    for trivia in &object.trailing {
        write_trivia(output, source, *trivia, indent + 1);
    }
    push_indent(output, indent);
    output.push('}');
}

fn write_scalar(output: &mut String, scalar: &Scalar) {
    match scalar {
        Scalar::String { value, .. } => output.push_str(&quote(value)),
        Scalar::Number { raw, .. } => output.push_str(raw),
        Scalar::Bool { value, .. } => {
            output.push_str(if *value { "true" } else { "false" });
        }
        Scalar::Null { .. } => output.push_str("null"),
    }
}

fn write_trivia(output: &mut String, source: &str, trivia: Trivia, indent: usize) {
    let text = &source[trivia.span.start as usize..trivia.span.end as usize];
    push_indent(output, indent);
    output.push_str(text.trim_end());

    // A comment always owns its line in canonical form. A block comment's internal
    // newlines stay as the user wrote them.
    output.push('\n');
}

/// Preserve one blank line between members: grouping is content the user wrote.
fn push_gap(output: &mut String, source: &str, previous_end: u32, next_start: u32) {
    if previous_end >= next_start {
        return;
    }
    let gap = &source[previous_end as usize..next_start as usize];
    if gap.matches('\n').count() >= 2 {
        output.push('\n');
    }
}

fn push_indent(output: &mut String, indent: usize) {
    for _ in 0..indent {
        output.push_str(INDENT);
    }
}

fn quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\u{0008}' => quoted.push_str("\\b"),
            '\u{000C}' => quoted.push_str("\\f"),
            character if (character as u32) < 0x20 => {
                quoted.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}
