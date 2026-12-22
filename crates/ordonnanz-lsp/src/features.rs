//! Editor features over the generated schema and the lossless CST: completion, hover,
//! quick-fix code actions, incremental document edits, document symbols and semantic tokens.
//!
//! Completion and hover read the same JSON Schema the checker validates against, so a field
//! added to the model appears there without a second edit. The functions take bytes and an
//! offset and return protocol values; they never touch the client.

use std::collections::BTreeSet;

use async_lsp::lsp_types::{
    CodeAction, CodeActionKind, CompletionItem, CompletionItemKind, CompletionResponse,
    DocumentSymbol, Documentation, Hover, HoverContents, MarkupContent, MarkupKind, Position,
    Range, SemanticToken, SemanticTokenModifier, SemanticTokenType, SemanticTokens,
    SemanticTokensLegend, SymbolKind, TextDocumentContentChangeEvent, TextEdit, Url, WorkspaceEdit,
};
use ordonnanz_config::{Node, Span, cst, line_column, parse};
use serde_json::Value;

/// Completion items for the object under the cursor, or the enum of the value under it.
pub fn completions(source: &str, offset: u32) -> Vec<CompletionItem> {
    let Ok(parsed) = parse(source) else {
        return Vec::new();
    };
    let Some((pointer, node)) = deepest(&parsed.root, offset) else {
        return Vec::new();
    };
    let Some(schema) = schema_at(&parsed.root, &pointer) else {
        return Vec::new();
    };

    match node {
        Node::Object(object) => {
            let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
                return Vec::new();
            };
            let present: BTreeSet<&str> = object
                .entries
                .iter()
                .map(|entry| entry.key.as_str())
                .collect();

            properties
                .iter()
                .filter(|(name, _)| !present.contains(name.as_str()))
                .map(|(name, property)| CompletionItem {
                    label: name.clone(),
                    kind: Some(CompletionItemKind::PROPERTY),
                    detail: Some(type_label(property)),
                    documentation: description(property).map(|text| {
                        Documentation::MarkupContent(MarkupContent {
                            kind: MarkupKind::Markdown,
                            value: text,
                        })
                    }),
                    insert_text: Some(format!("\"{name}\": ")),
                    ..CompletionItem::default()
                })
                .collect()
        }
        Node::Scalar(_) => enum_choices(&schema)
            .into_iter()
            .map(|choice| CompletionItem {
                label: choice.value.clone(),
                kind: Some(CompletionItemKind::ENUM_MEMBER),
                documentation: choice.description.map(|text| {
                    Documentation::MarkupContent(MarkupContent {
                        kind: MarkupKind::Markdown,
                        value: text,
                    })
                }),
                insert_text: Some(format!("\"{}\"", choice.value)),
                ..CompletionItem::default()
            })
            .collect(),
        Node::Array(_) => Vec::new(),
    }
}

/// The completion response shape an editor expects, or `None` when there is nothing to add.
pub fn completion_response(source: &str, offset: u32) -> Option<CompletionResponse> {
    let items = completions(source, offset);
    if items.is_empty() {
        None
    } else {
        Some(CompletionResponse::Array(items))
    }
}

/// Hover for the key or value under the cursor.
pub fn hover(source: &str, offset: u32) -> Option<Hover> {
    let parsed = parse(source).ok()?;

    if let Some((pointer, entry)) = entry_at(&parsed.root, offset) {
        let schema = schema_at(&parsed.root, &pointer)?;
        let mut value = format!("**`{}`**", entry.key);
        let type_label = type_label(&schema);
        if !type_label.is_empty() {
            value.push_str(&format!(" `{type_label}`"));
        }
        if let Some(text) = description(&schema) {
            value.push_str(&format!("\n\n{text}"));
        }
        let choices = enum_choices(&schema);
        if !choices.is_empty() {
            let rendered: Vec<String> = choices
                .iter()
                .map(|choice| format!("`{}`", choice.value))
                .collect();
            value.push_str(&format!("\n\nAllowed values: {}", rendered.join(", ")));
        }
        if let Some(default) = schema.get("default") {
            value.push_str(&format!("\n\nDefault: `{default}`"));
        }

        return Some(Hover {
            contents: HoverContents::Markup(MarkupContent {
                kind: MarkupKind::Markdown,
                value,
            }),
            range: Some(range(source, entry.key_span)),
        });
    }

    let (pointer, node) = deepest(&parsed.root, offset)?;
    if matches!(node, Node::Object(_) | Node::Array(_)) {
        return None;
    }
    let schema = schema_at(&parsed.root, &pointer)?;
    let mut value = format!("`{}`", type_label(&schema));
    if let Some(text) = description(&schema) {
        value.push_str(&format!("\n\n{text}"));
    }
    if let Node::Scalar(cst::Scalar::String { value: scalar, .. }) = node {
        if let Some(choice) = enum_choices(&schema)
            .into_iter()
            .find(|choice| choice.value == *scalar)
        {
            if let Some(text) = choice.description {
                value.push_str(&format!("\n\n{text}"));
            }
        }
    }

    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value,
        }),
        range: Some(range(source, node.span())),
    })
}

/// Quick fixes for every diagnostic that overlaps `range`.
pub fn code_actions(uri: &Url, source: &str, range: Range) -> Vec<CodeAction> {
    let checked = ordonnanz_config::check_str(source);
    let mut actions = Vec::new();

    for diagnostic in &checked.diagnostics {
        let Some(span) = diagnostic.span else {
            continue;
        };
        if !overlaps(source, span, range) {
            continue;
        }

        for (index, fix) in diagnostic.fixes.iter().enumerate() {
            let edits: Vec<TextEdit> = fix
                .edits
                .iter()
                .map(|edit| TextEdit {
                    range: range_of(source, edit.span),
                    new_text: edit.text.clone(),
                })
                .collect();

            actions.push(CodeAction {
                title: fix.title.clone(),
                kind: Some(CodeActionKind::QUICKFIX),
                diagnostics: Some(vec![super::to_lsp(source, diagnostic)]),
                edit: Some(WorkspaceEdit {
                    changes: Some(std::collections::HashMap::from([(uri.clone(), edits)])),
                    document_changes: None,
                    change_annotations: None,
                }),
                is_preferred: Some(index == 0),
                ..CodeAction::default()
            });
        }
    }

    actions
}

/// Convert an LSP position (UTF-16 units) into a byte offset, clamped to the document.
pub fn offset_of(source: &str, position: Position) -> u32 {
    let mut line = 0_u32;
    let mut units = 0_u32;

    for (index, scalar) in source.char_indices() {
        if line == position.line && units >= position.character {
            return index as u32;
        }
        if scalar == '\n' {
            if line == position.line {
                return index as u32;
            }
            line += 1;
            units = 0;
        } else if line == position.line {
            units += scalar.len_utf16() as u32;
        }
    }

    source.len() as u32
}

fn schema_at(document: &Node, pointer: &str) -> Option<Value> {
    let root = serde_json::to_value(ordonnanz_config::schema()).ok()?;
    let mut current = deref(&root, &root)?;
    let mut path = String::new();

    for raw in pointer
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
    {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        let node = cst::resolve(document, &path);
        current = schema_for_node(&root, current, node)?;
        if segment == "mode" {
            if let Some(variants) = current.get("oneOf").and_then(Value::as_array) {
                let choices: Vec<_> = variants
                    .iter()
                    .filter_map(|variant| variant.pointer("/properties/mode/const").cloned())
                    .collect();
                if !choices.is_empty() {
                    return Some(serde_json::json!({"type": "string", "enum": choices}));
                }
            }
        }
        let branch = object_variant(current, node);
        let next = match branch.get("properties") {
            Some(properties) => properties.get(&segment),
            None => {
                // Array indices all share one item schema.
                segment.parse::<usize>().ok()?;
                branch.get("items")
            }
        };
        path.push('/');
        path.push_str(raw);
        current = next?;
    }

    let node = cst::resolve(document, &path);
    Some(object_variant(schema_for_node(&root, current, node)?, node).clone())
}

fn schema_for_node<'a>(
    root: &'a Value,
    schema: &'a Value,
    node: Option<&Node>,
) -> Option<&'a Value> {
    let schema = deref(root, schema)?;
    if matches!(node, Some(Node::Object(_) | Node::Array(_))) {
        if let Some(variants) = schema.get("anyOf").and_then(Value::as_array) {
            let mut non_null = variants
                .iter()
                .filter(|variant| variant.get("type").and_then(Value::as_str) != Some("null"));
            if let Some(variant) = non_null.next() {
                if non_null.next().is_none() {
                    return deref(root, variant);
                }
            }
        }
    }
    Some(schema)
}

fn object_variant<'a>(schema: &'a Value, node: Option<&Node>) -> &'a Value {
    let Some(Node::Object(object)) = node else {
        return schema;
    };
    let Some(variants) = schema.get("oneOf").and_then(Value::as_array) else {
        return schema;
    };
    variants.iter().find(|variant| {
        let Some(properties) = variant.get("properties").and_then(Value::as_object) else {
            return false;
        };
        properties.iter().any(|(key, property)| {
            let Some(expected) = property.get("const").and_then(Value::as_str) else {
                return false;
            };
            object.entries.iter().any(|entry| {
                entry.key == *key
                    && matches!(&entry.value, Node::Scalar(cst::Scalar::String { value, .. }) if value == expected)
            })
        })
    }).unwrap_or(schema)
}

fn deref<'a>(root: &'a Value, schema: &'a Value) -> Option<&'a Value> {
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

fn type_label(schema: &Value) -> String {
    if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
        return reference.rsplit('/').next().unwrap_or("object").to_string();
    }
    if let Some(kind) = schema.get("type") {
        return match kind {
            Value::String(kind) => kind.clone(),
            Value::Array(kinds) => kinds
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" | "),
            _ => String::new(),
        };
    }
    if schema.get("enum").is_some() {
        return "enum".to_string();
    }
    String::new()
}

fn description(schema: &Value) -> Option<String> {
    schema
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
}

struct EnumChoice {
    value: String,
    description: Option<String>,
}

fn enum_choices(schema: &Value) -> Vec<EnumChoice> {
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        return values
            .iter()
            .map(|value| EnumChoice {
                value: match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                },
                description: None,
            })
            .collect();
    }

    let Some(variants) = schema.get("oneOf").and_then(Value::as_array) else {
        return Vec::new();
    };

    variants
        .iter()
        .filter_map(|variant| {
            let constant = variant.get("const")?;
            Some(EnumChoice {
                value: match constant {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                },
                description: variant
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            })
        })
        .collect()
}

/// The deepest node containing the offset, with its JSON Pointer.
fn deepest(root: &Node, offset: u32) -> Option<(String, &Node)> {
    let mut best = None;
    let mut pointer = String::new();
    walk_deepest(root, offset, &mut pointer, &mut best);
    best
}

fn walk_deepest<'a>(
    node: &'a Node,
    offset: u32,
    pointer: &mut String,
    best: &mut Option<(String, &'a Node)>,
) {
    let span = node.span();
    if offset < span.start || offset > span.end {
        return;
    }
    *best = Some((pointer.clone(), node));

    match node {
        Node::Object(object) => {
            for entry in &object.entries {
                let length = pointer.len();
                pointer.push('/');
                pointer.push_str(&escape(&entry.key));
                walk_deepest(&entry.value, offset, pointer, best);
                pointer.truncate(length);
            }
        }
        Node::Array(array) => {
            for (index, item) in array.items.iter().enumerate() {
                let length = pointer.len();
                pointer.push('/');
                pointer.push_str(&index.to_string());
                walk_deepest(&item.value, offset, pointer, best);
                pointer.truncate(length);
            }
        }
        Node::Scalar(_) => {}
    }
}

/// The innermost member whose key contains the offset, with the pointer to its value.
fn entry_at(root: &Node, offset: u32) -> Option<(String, &cst::Entry)> {
    let mut best = None;
    let mut pointer = String::new();
    walk_entries(root, offset, &mut pointer, &mut best);
    best
}

fn walk_entries<'a>(
    node: &'a Node,
    offset: u32,
    pointer: &mut String,
    best: &mut Option<(String, &'a cst::Entry)>,
) {
    match node {
        Node::Object(object) => {
            for entry in &object.entries {
                let length = pointer.len();
                pointer.push('/');
                pointer.push_str(&escape(&entry.key));
                if entry.key_span.start <= offset && offset <= entry.key_span.end {
                    *best = Some((pointer.clone(), entry));
                }
                walk_entries(&entry.value, offset, pointer, best);
                pointer.truncate(length);
            }
        }
        Node::Array(array) => {
            for (index, item) in array.items.iter().enumerate() {
                let length = pointer.len();
                pointer.push('/');
                pointer.push_str(&index.to_string());
                walk_entries(&item.value, offset, pointer, best);
                pointer.truncate(length);
            }
        }
        Node::Scalar(_) => {}
    }
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn range(source: &str, span: Span) -> Range {
    range_of(source, span)
}

/// Convert a byte span into an LSP range.
pub fn range_of(source: &str, span: Span) -> Range {
    let (start_line, start_column) = line_column(source, span.start);
    let (end_line, end_column) = line_column(source, span.end);
    Range::new(
        Position::new(start_line - 1, start_column - 1),
        Position::new(end_line - 1, end_column - 1),
    )
}

fn overlaps(source: &str, span: Span, requested: Range) -> bool {
    let span_range = range_of(source, span);
    span_range.start <= requested.end && requested.start <= span_range.end
}

/// Apply one incremental or full text change to a document buffer.
pub fn apply_change(source: &mut String, change: &TextDocumentContentChangeEvent) {
    let Some(range) = change.range else {
        *source = change.text.clone();
        return;
    };
    let start = offset_of(source, range.start) as usize;
    let end = offset_of(source, range.end) as usize;
    if start <= end && start <= source.len() && end <= source.len() {
        source.replace_range(start..end, &change.text);
    }
}

/// Semantic token types advertised in the server legend.
pub fn semantic_token_types() -> Vec<SemanticTokenType> {
    vec![
        SemanticTokenType::PROPERTY,
        SemanticTokenType::STRING,
        SemanticTokenType::NUMBER,
        SemanticTokenType::KEYWORD,
        SemanticTokenType::COMMENT,
    ]
}

/// Semantic token modifiers advertised in the server legend.
pub fn semantic_token_modifiers() -> Vec<SemanticTokenModifier> {
    Vec::new()
}

/// Build the semantic tokens legend matching token type indices in `semantic_tokens`.
pub fn semantic_tokens_legend() -> SemanticTokensLegend {
    SemanticTokensLegend {
        token_types: semantic_token_types(),
        token_modifiers: semantic_token_modifiers(),
    }
}

const TOKEN_PROPERTY: u32 = 0;
const TOKEN_STRING: u32 = 1;
const TOKEN_NUMBER: u32 = 2;
const TOKEN_KEYWORD: u32 = 3;
const TOKEN_COMMENT: u32 = 4;

/// Hierarchical document symbols for object members and nested object/array items.
pub fn document_symbols(source: &str) -> Vec<DocumentSymbol> {
    let Ok(parsed) = parse(source) else {
        return Vec::new();
    };
    match &parsed.root {
        Node::Object(object) => object
            .entries
            .iter()
            .filter_map(|entry| entry_symbol(source, entry))
            .collect(),
        _ => Vec::new(),
    }
}

fn entry_symbol(source: &str, entry: &cst::Entry) -> Option<DocumentSymbol> {
    let (kind, detail) = node_kind(&entry.value);
    Some(make_symbol(
        source,
        entry.key.clone(),
        detail,
        kind,
        entry.span,
        entry.key_span,
        node_children(source, &entry.value),
    ))
}

fn node_children(source: &str, node: &Node) -> Vec<DocumentSymbol> {
    match node {
        Node::Object(object) => object
            .entries
            .iter()
            .filter_map(|entry| entry_symbol(source, entry))
            .collect(),
        Node::Array(array) => array
            .items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| match &item.value {
                Node::Object(_) | Node::Array(_) => {
                    let (kind, detail) = node_kind(&item.value);
                    Some(make_symbol(
                        source,
                        format!("[{index}]"),
                        detail,
                        kind,
                        item.value.span(),
                        item.value.span(),
                        node_children(source, &item.value),
                    ))
                }
                Node::Scalar(_) => None,
            })
            .collect(),
        Node::Scalar(_) => Vec::new(),
    }
}

fn node_kind(node: &Node) -> (SymbolKind, String) {
    match node {
        Node::Object(_) => (SymbolKind::OBJECT, "object".to_string()),
        Node::Array(_) => (SymbolKind::ARRAY, "array".to_string()),
        Node::Scalar(cst::Scalar::String { .. }) => (SymbolKind::STRING, "string".to_string()),
        Node::Scalar(cst::Scalar::Number { .. }) => (SymbolKind::NUMBER, "number".to_string()),
        Node::Scalar(cst::Scalar::Bool { .. }) => (SymbolKind::BOOLEAN, "boolean".to_string()),
        Node::Scalar(cst::Scalar::Null { .. }) => (SymbolKind::NULL, "null".to_string()),
    }
}

#[allow(deprecated)]
fn make_symbol(
    source: &str,
    name: String,
    detail: String,
    kind: SymbolKind,
    range_span: Span,
    selection_span: Span,
    children: Vec<DocumentSymbol>,
) -> DocumentSymbol {
    DocumentSymbol {
        name,
        detail: Some(detail),
        kind,
        tags: None,
        deprecated: None,
        range: range_of(source, range_span),
        selection_range: range_of(source, selection_span),
        children: (!children.is_empty()).then_some(children),
    }
}

/// Semantic tokens for keys, scalar values and comments across the document.
pub fn semantic_tokens(source: &str) -> Option<SemanticTokens> {
    let parsed = parse(source).ok()?;
    let mut spans: Vec<(Span, u32)> = Vec::new();
    trivia_tokens(&parsed.leading, &mut spans);
    node_tokens(&parsed.root, &mut spans);
    trivia_tokens(&parsed.trailing, &mut spans);
    spans.sort_by_key(|(span, token_type)| (span.start, span.end, *token_type));
    spans.dedup_by_key(|(span, _)| (span.start, span.end));

    let mut tokens = Vec::new();
    for (span, token_type) in spans {
        span_tokens(source, span, token_type, &mut tokens);
    }
    tokens.sort_by_key(|token| (token.line, token.character));
    tokens.dedup_by_key(|token| (token.line, token.character, token.length, token.token_type));

    let mut data = Vec::with_capacity(tokens.len());
    let mut previous_line = 0_u32;
    let mut previous_character = 0_u32;
    for token in tokens {
        let delta_line = token.line.saturating_sub(previous_line);
        let delta_start = if delta_line == 0 {
            token.character.saturating_sub(previous_character)
        } else {
            token.character
        };
        data.push(SemanticToken {
            delta_line,
            delta_start,
            length: token.length,
            token_type: token.token_type,
            token_modifiers_bitset: 0,
        });
        previous_line = token.line;
        previous_character = token.character;
    }
    Some(SemanticTokens {
        result_id: None,
        data,
    })
}

struct LineToken {
    line: u32,
    character: u32,
    length: u32,
    token_type: u32,
}

fn trivia_tokens(trivia: &[cst::Trivia], output: &mut Vec<(Span, u32)>) {
    for comment in trivia {
        output.push((comment.span, TOKEN_COMMENT));
    }
}

fn node_tokens(node: &Node, output: &mut Vec<(Span, u32)>) {
    match node {
        Node::Object(object) => {
            for entry in &object.entries {
                trivia_tokens(&entry.leading, output);
                output.push((entry.key_span, TOKEN_PROPERTY));
                node_tokens(&entry.value, output);
            }
            trivia_tokens(&object.trailing, output);
        }
        Node::Array(array) => {
            for item in &array.items {
                trivia_tokens(&item.leading, output);
                node_tokens(&item.value, output);
            }
            trivia_tokens(&array.trailing, output);
        }
        Node::Scalar(scalar) => {
            let token_type = match scalar {
                cst::Scalar::String { .. } => TOKEN_STRING,
                cst::Scalar::Number { .. } => TOKEN_NUMBER,
                cst::Scalar::Bool { .. } | cst::Scalar::Null { .. } => TOKEN_KEYWORD,
            };
            output.push((scalar.span(), token_type));
        }
    }
}

fn span_tokens(source: &str, span: Span, token_type: u32, output: &mut Vec<LineToken>) {
    let start = span.start as usize;
    let end = span.end as usize;
    if start >= end
        || end > source.len()
        || !source.is_char_boundary(start)
        || !source.is_char_boundary(end)
    {
        return;
    }
    let start_position = super::position(source, span.start);
    let mut line = start_position.line;
    let mut first = true;
    for segment in source[start..end].split('\n') {
        let segment = segment.trim_end_matches('\r');
        let length = segment.encode_utf16().count() as u32;
        if length > 0 {
            output.push(LineToken {
                line,
                character: if first { start_position.character } else { 0 },
                length,
                token_type,
            });
        }
        line = line.saturating_add(1);
        first = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"{
  "config_version": 1,
  "outbounds": [
    { "type": "vless", "tag": "proxy" }
  ],
  "route": { "rules": [], "final": "proxy" }
}"#;

    #[test]
    fn completion_offers_fields_that_are_missing() {
        let source = "{\n  \"config_version\": 1,\n  \"outbounds\": [{ \"type\": \"vless\", \"tag\": \"proxy\" }]\n}";
        let offset = source.find("\"outbounds\"").expect("fixture") as u32;
        let items = completions(source, offset);
        let labels: Vec<&str> = items.iter().map(|item| item.label.as_str()).collect();
        assert!(labels.contains(&"route"));
        assert!(labels.contains(&"inbounds"));
        assert!(
            !labels.contains(&"outbounds"),
            "present fields are not offered"
        );
        let route = items
            .iter()
            .find(|item| item.label == "route")
            .expect("route is offered");
        assert!(route.documentation.is_some());
    }

    #[test]
    fn completion_offers_enum_members_for_a_value() {
        let source = r#"{ "config_version": 1, "log": { "level": "" } }"#;
        let offset = source.find("\"\"").expect("fixture") as u32 + 1;
        let items = completions(source, offset);
        let labels: Vec<&str> = items.iter().map(|item| item.label.as_str()).collect();
        assert!(labels.contains(&"info"));
        assert!(labels.contains(&"trace"));
    }

    #[test]
    fn completion_offers_balancer_settings_and_burst_probe_fields() {
        let source = r#"{ "route": {
            "balancers": [{ "strategy": "", "settings": {} }],
            "observatory": { "mode": "burst", "probe": {} }
        } }"#;
        let strategy = source.find("\"\"").expect("strategy value") as u32 + 1;
        assert!(
            completions(source, strategy)
                .iter()
                .any(|item| item.label == "least_load")
        );
        let settings = source.find("{}").expect("settings object") as u32 + 1;
        assert!(
            completions(source, settings)
                .iter()
                .any(|item| item.label == "max_rtt")
        );
        let probe = source.rfind("{}").expect("probe object") as u32 + 1;
        assert!(
            completions(source, probe)
                .iter()
                .any(|item| item.label == "timeout")
        );
    }

    #[test]
    fn hover_explains_a_key() {
        let offset = PROFILE.find("\"final\"").expect("fixture") as u32 + 1;
        let hover = hover(PROFILE, offset).expect("final has documentation");
        let HoverContents::Markup(markup) = hover.contents else {
            panic!("expected markdown hover");
        };
        assert!(markup.value.contains("final"));
        assert!(markup.value.contains("Outbound used when no rule matches"));
    }

    #[test]
    fn hover_explains_a_value_type() {
        let offset = PROFILE.find("\"vless\"").expect("fixture") as u32 + 1;
        let hover = hover(PROFILE, offset).expect("the protocol has documentation");
        let HoverContents::Markup(markup) = hover.contents else {
            panic!("expected markdown hover");
        };
        assert!(markup.value.contains("VLESS"));
    }

    #[test]
    fn code_actions_turn_fixes_into_edits() {
        let source = r#"{ "config_version": 1, "config_version": 1 }"#;
        let uri = Url::parse("file:///tmp/profile.ordn").expect("uri");
        let whole = Range::new(Position::new(0, 0), Position::new(0, 40));
        let actions = code_actions(&uri, source, whole);
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0].kind, Some(CodeActionKind::QUICKFIX));
        assert_eq!(actions[0].is_preferred, Some(true));
        let edit = actions[0]
            .edit
            .as_ref()
            .expect("the action carries an edit");
        let changes = edit.changes.as_ref().expect("changes are set");
        assert_eq!(changes.len(), 1);
    }

    #[test]
    fn code_actions_include_semantic_fixes() {
        let source = r#"{ "config_version": 1, "outbunds": [] }"#;
        let uri = Url::parse("file:///tmp/profile.ordn").expect("uri");
        let whole = Range::new(Position::new(0, 0), Position::new(0, 60));
        let actions = code_actions(&uri, source, whole);
        assert!(
            actions
                .iter()
                .any(|action| action.title.contains("rename to \"outbounds\"")),
            "actions: {:?}",
            actions
                .iter()
                .map(|action| &action.title)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn incremental_change_replaces_utf16_range() {
        let mut source = "{\n  \"tag\": \"ایران 😀\",\n  \"x\": 1\n}".to_string();
        let target = "\"ایران 😀\"";
        let start_byte = source.find(target).expect("fixture string") as u32;
        let end_byte = start_byte + target.len() as u32;
        let change = TextDocumentContentChangeEvent {
            range: Some(Range::new(
                crate::position(&source, start_byte),
                crate::position(&source, end_byte),
            )),
            range_length: None,
            text: "\"فرانسه\"".to_string(),
        };
        apply_change(&mut source, &change);
        assert!(source.contains("\"فرانسه\""));
        assert!(!source.contains("ایران"));
        let full = TextDocumentContentChangeEvent {
            range: None,
            range_length: None,
            text: "{}".to_string(),
        };
        apply_change(&mut source, &full);
        assert_eq!(source, "{}");
    }

    #[test]
    fn document_symbols_are_nested_for_objects_and_arrays() {
        let symbols = document_symbols(PROFILE);
        let names: Vec<&str> = symbols.iter().map(|symbol| symbol.name.as_str()).collect();
        assert_eq!(names, vec!["config_version", "outbounds", "route"]);
        assert_eq!(symbols[0].kind, SymbolKind::NUMBER);
        let route = symbols
            .iter()
            .find(|symbol| symbol.name == "route")
            .expect("route symbol");
        let children = route.children.as_ref().expect("route children");
        let child_names: Vec<&str> = children.iter().map(|child| child.name.as_str()).collect();
        assert_eq!(child_names, vec!["rules", "final"]);
        let outbounds = symbols
            .iter()
            .find(|symbol| symbol.name == "outbounds")
            .expect("outbounds symbol");
        let item = &outbounds.children.as_ref().expect("array items")[0];
        assert_eq!(item.name, "[0]");
        assert_eq!(item.kind, SymbolKind::OBJECT);
        assert_eq!(
            item.children
                .as_ref()
                .expect("object members")
                .iter()
                .map(|child| child.name.as_str())
                .collect::<Vec<_>>(),
            vec!["type", "tag"]
        );
    }

    #[test]
    fn semantic_tokens_cover_keys_values_and_comments() {
        let source = "{\n  // note\n  \"config_version\": 1,\n  \"tag\": \"ایران 😀\"\n}";
        let tokens = semantic_tokens(source).expect("tokens");
        assert!(!tokens.data.is_empty());
        assert_eq!(tokens.data.len() % 5, 0);
        let mut line = 0_u32;
        let mut character = 0_u32;
        let mut types = BTreeSet::new();
        for token in &tokens.data {
            if token.delta_line > 0 {
                line += token.delta_line;
                character = token.delta_start;
            } else {
                character += token.delta_start;
            }
            assert!(token.length > 0);
            types.insert(token.token_type);
            assert!(line < source.lines().count() as u32);
            let width = source
                .lines()
                .nth(line as usize)
                .expect("line")
                .encode_utf16()
                .count() as u32;
            assert!(character + token.length <= width);
        }
        assert!(types.contains(&TOKEN_PROPERTY));
        assert!(types.contains(&TOKEN_STRING));
        assert!(types.contains(&TOKEN_NUMBER));
        assert!(types.contains(&TOKEN_COMMENT));
        assert!(semantic_tokens("{ broken").is_none());
    }

    #[test]
    fn offsets_round_trip_through_utf16_positions() {
        let source = "{\n  \"tag\": \"ایران\",\n  \"x\": 1\n}";
        let offset = source.find("\"x\"").expect("fixture") as u32;
        let (line, column) = line_column(source, offset);
        let position = Position::new(line - 1, column - 1);
        assert_eq!(offset_of(source, position), offset);
    }
}
