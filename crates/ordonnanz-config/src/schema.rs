//! Schema generation: one artifact derived from the model, consumed by every front door.

use crate::model::RootConfig;

/// The generated JSON Schema for [`RootConfig`] (draft 2020-12).
pub fn schema() -> schemars::Schema {
    schemars::schema_for!(RootConfig)
}

/// The generated JSON Schema, pretty-printed with a trailing newline for stable diffs.
///
/// # Errors
///
/// Returns a serialization error only if the generated schema cannot be rendered as
/// JSON, which would be a bug in the schema generator.
pub fn schema_json() -> Result<String, serde_json::Error> {
    let mut rendered = serde_json::to_string_pretty(&schema())?;
    rendered.push('\n');
    Ok(rendered)
}
