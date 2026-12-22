//! Migrations are forward-only and edit the bytes that describe the version, so comments
//! and unknown fields survive.

use ordonnanz_config::{MigrateError, check_str, migrate, plan};

#[test]
fn a_v0_document_with_the_old_key_migrates() {
    let source = r#"{
  // written by an older build
  "version": 0,
  "outbounds": [{ "type": "vless", "tag": "proxy" }],
  "route": { "final": "proxy" }
}
"#;
    assert!(check_str(source).has_errors());

    let migrated = migrate(source)
        .expect("migration plans")
        .expect("migration applies");
    assert!(migrated.contains("// written by an older build"));
    assert!(migrated.contains("\"config_version\": 1"));
    assert!(!migrated.contains("\"version\""));

    let checked = check_str(&migrated);
    assert!(
        !checked.has_errors(),
        "diagnostics: {:?}",
        checked.diagnostics
    );
}

#[test]
fn an_unversioned_document_gets_a_version() {
    let source = r#"{
  "outbounds": [{ "type": "trojan", "tag": "proxy" }],
  "route": { "final": "proxy" }
}
"#;
    let migrated = migrate(source)
        .expect("migration plans")
        .expect("migration applies");
    assert!(migrated.contains("\"config_version\": 1"));
    assert!(!check_str(&migrated).has_errors());
}

#[test]
fn a_current_document_needs_no_migration() {
    let source = r#"{ "config_version": 1, "route": { "final": "direct" } }"#;
    assert!(plan(source).expect("planning succeeds").is_none());
    assert!(migrate(source).expect("migration succeeds").is_none());
}

#[test]
fn a_future_version_is_refused() {
    let source = r#"{ "config_version": 99 }"#;
    match plan(source) {
        Err(MigrateError::UnknownVersion(99)) => {}
        other => panic!("expected UnknownVersion(99), got {other:?}"),
    }
}

#[test]
fn a_non_object_document_is_refused() {
    assert!(matches!(plan("[]"), Err(MigrateError::NotAnObject)));
}
