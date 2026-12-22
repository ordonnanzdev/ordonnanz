//! Formatting must be idempotent and must not lose a comment.

use ordonnanz_config::{format_source, is_formatted};

const MESSY: &str = r#"// top of file
{
  "config_version":1, // version
  "outbounds":[{"type":"vless","tag":"proxy"}],
  /* keep this block */
  "route":{"rules":[],"final":"proxy",},
}
"#;

#[test]
fn formatting_is_idempotent() {
    let once = format_source(MESSY).expect("messy document parses");
    let twice = format_source(&once).expect("formatted document parses");
    assert_eq!(once, twice);
    assert!(is_formatted(&once).expect("formatted document parses"));
    assert!(!is_formatted(MESSY).expect("messy document parses"));
}

#[test]
fn formatting_keeps_every_comment() {
    let formatted = format_source(MESSY).expect("messy document parses");
    assert!(formatted.contains("// top of file"));
    assert!(formatted.contains("// version"));
    assert!(formatted.contains("/* keep this block */"));
}

#[test]
fn formatting_produces_a_canonical_shape() {
    let formatted = format_source(MESSY).expect("messy document parses");
    assert!(formatted.starts_with("// top of file\n{\n"));
    assert!(formatted.contains("  \"config_version\": 1,"));
    assert!(formatted.contains("  \"route\": {"));
    // trailing commas are dropped and nested scalars stay inline
    assert!(!formatted.contains(",}"));
    assert!(formatted.contains("[\n"));
    assert!(formatted.contains("\"rules\": []"));
    assert!(formatted.ends_with("}\n"));
}

#[test]
fn a_parse_error_is_not_reformatted() {
    assert!(format_source("{ not json").is_err());
}
