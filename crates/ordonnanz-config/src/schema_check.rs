//! The schema layer: keys the typed model does not know about.
//!
//! The generated JSON Schema is the source of truth for known keys, so a field added to the
//! model cannot be forgotten here. Unknown keys are preserved in the typed value and
//! reported as a warning: a profile written by a newer build still applies, and the user
//! learns that the key is ignored.

use std::sync::OnceLock;

use serde_json::Value;

use crate::cst::Node;
use crate::diagnostic::{DiagCode, Diagnostic, Fix};

/// Report every key that is not part of the schema.
pub fn check_unknown_fields(root: &Node) -> Vec<Diagnostic> {
    let Some(schema) = cached_schema() else {
        return Vec::new();
    };
    let mut diagnostics = Vec::new();
    walk(root, schema, "", schema, &mut diagnostics);
    diagnostics
}

static SCHEMA: OnceLock<Value> = OnceLock::new();

fn cached_schema() -> Option<&'static Value> {
    let value =
        SCHEMA.get_or_init(|| serde_json::to_value(crate::schema::schema()).unwrap_or(Value::Null));
    if value.is_null() { None } else { Some(value) }
}

fn walk(
    node: &Node,
    schema: &Value,
    pointer: &str,
    root: &Value,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(schema) = dereference(schema, root) else {
        return;
    };

    match node {
        Node::Object(object) => {
            let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
                return;
            };
            for entry in &object.entries {
                let child_pointer = format!("{pointer}/{}", escape(&entry.key));
                match properties.get(&entry.key) {
                    Some(child) => walk(&entry.value, child, &child_pointer, root, diagnostics),
                    None => {
                        let candidate = closest(&entry.key, properties.keys());
                        let message = match candidate {
                            Some(candidate) => format!(
                                "unknown field \"{}\"; did you mean \"{candidate}\"?",
                                entry.key
                            ),
                            None => format!(
                                "unknown field \"{}\"; it is preserved but has no effect",
                                entry.key
                            ),
                        };
                        let mut diagnostic =
                            Diagnostic::warning(DiagCode::Ord2001, child_pointer, message)
                                .with_span(Some(entry.key_span));
                        if let Some(candidate) = candidate {
                            diagnostic = diagnostic.with_fixes(vec![Fix::new(
                                format!("rename to \"{candidate}\""),
                                entry.key_span,
                                format!("\"{candidate}\""),
                            )]);
                        }
                        diagnostics.push(diagnostic);
                    }
                }
            }
        }
        Node::Array(array) => {
            if let Some(items) = schema.get("items") {
                for (index, item) in array.items.iter().enumerate() {
                    walk(
                        &item.value,
                        items,
                        &format!("{pointer}/{index}"),
                        root,
                        diagnostics,
                    );
                }
            }
        }
        Node::Scalar(_) => {}
    }
}

fn dereference<'a>(schema: &'a Value, root: &'a Value) -> Option<&'a Value> {
    let mut current = schema;
    for _ in 0..16 {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            return Some(current);
        };
        let name = reference.strip_prefix("#/$defs/")?;
        current = root.get("$defs")?.get(name)?;
    }
    None
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn closest<'a>(key: &str, candidates: impl Iterator<Item = &'a String>) -> Option<&'a str> {
    let limit = (key.chars().count() / 3).max(1);
    let mut best: Option<(&str, usize)> = None;

    for candidate in candidates {
        let distance = edit_distance(key, candidate);
        if distance <= limit && best.is_none_or(|(_, best_distance)| distance < best_distance) {
            best = Some((candidate.as_str(), distance));
        }
    }

    best.map(|(candidate, _)| candidate)
}

fn edit_distance(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![0; right.len() + 1];

    for (row, left_character) in left.iter().enumerate() {
        current[0] = row + 1;
        for (column, right_character) in right.iter().enumerate() {
            let substitution = previous[column] + usize::from(left_character != right_character);
            let insertion = current[column] + 1;
            let deletion = previous[column + 1] + 1;
            current[column + 1] = substitution.min(insertion).min(deletion);
        }
        std::mem::swap(&mut previous, &mut current);
    }

    previous[right.len()]
}
