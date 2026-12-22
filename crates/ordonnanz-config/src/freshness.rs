//! Rule-set freshness diagnostics (`ORD4105`–`ORD4107`).
//!
//! A rule-set sidecar (`<tag>.meta.json`) records its source, version, generation date and
//! signature marker. A catalog entry without metadata is flagged as unknown-age
//! (`ORD4105`), one older than the configured age limit as stale (`ORD4106`), and a malformed
//! or incomplete sidecar (missing source/version/signature or bad date) as invalid
//! (`ORD4107`). The check takes an explicit `as_of` date so reports are deterministic and
//! never read the system clock inside the configuration crate.

use crate::diagnostic::{DiagCode, Diagnostic};
use ordonnanz_route::ruleset::RuleSetCatalog;

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn parse_date(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = value[0..4].parse().ok()?;
    let month: i64 = value[5..7].parse().ok()?;
    let day: i64 = value[8..10].parse().ok()?;
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) || day < 1 {
        return None;
    }
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if day > days_in_month {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let adjusted_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * adjusted_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Analyse a loaded rule-set catalog for missing, stale or invalid freshness metadata.
pub fn check_rule_sets(
    catalog: &RuleSetCatalog,
    as_of: &str,
    max_age_days: u32,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let Some(as_of_days) = parse_date(as_of) else {
        diagnostics.push(
            Diagnostic::warning(
                DiagCode::Ord4107,
                "/rule-sets".to_string(),
                format!("cannot evaluate rule-set freshness: invalid as_of date `{as_of}`"),
            )
            .with_detail(
                "supply --as-of in YYYY-MM-DD form; freshness is checked without reading the clock",
            ),
        );
        return diagnostics;
    };
    for tag in catalog.tags() {
        let pointer = format!("/rule-sets/{tag}");
        let Some(metadata) = catalog.metadata(tag) else {
            diagnostics.push(
                Diagnostic::warning(
                    DiagCode::Ord4105,
                    pointer,
                    format!(
                        "rule-set `{tag}` has no freshness metadata; source, version, generation date and signature are unknown"
                    ),
                )
                .with_detail(format!(
                    "add `{tag}.meta.json` with source_url, version, generated_at and signature so staleness and provenance can be checked"
                )),
            );
            continue;
        };
        if metadata.verification == Some(ordonnanz_route::RuleSetVerification::LegacyEd25519) {
            diagnostics.push(Diagnostic::warning(
                DiagCode::Ord4107,
                pointer.clone(),
                format!("rule-set `{tag}` uses legacy Ed25519 verification; obtain a signed ORDR v2 release for hybrid verification"),
            ));
        }
        let mut problems = Vec::new();
        match metadata.source_url.as_deref() {
            Some(url) if url.trim().starts_with("https://") => {}
            Some(_) => problems.push("source_url must be https://"),
            None => problems.push("source_url is missing"),
        }
        if metadata
            .version
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            problems.push("version is missing");
        }
        if metadata
            .signature
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            problems.push("signature is missing");
        }
        let generated_days = match metadata.generated_at.as_deref() {
            Some(date) => match parse_date(date) {
                Some(days) => Some(days),
                None => {
                    problems.push("generated_at must be YYYY-MM-DD");
                    None
                }
            },
            None => {
                problems.push("generated_at is missing");
                None
            }
        };
        if !problems.is_empty() {
            diagnostics.push(
                Diagnostic::warning(
                    DiagCode::Ord4107,
                    pointer.clone(),
                    format!(
                        "rule-set `{tag}` metadata is incomplete: {}",
                        problems.join(", ")
                    ),
                )
                .with_detail("unsigned or incomplete rule-sets must be repaired or replaced before relying on their age"),
            );
        }
        if let Some(generated_days) = generated_days {
            let age = as_of_days - generated_days;
            if age < 0 {
                diagnostics.push(
                    Diagnostic::warning(
                        DiagCode::Ord4107,
                        pointer,
                        format!(
                            "rule-set `{tag}` generated_at {} is after as_of {as_of}",
                            metadata.generated_at.as_deref().unwrap_or_default()
                        ),
                    )
                    .with_detail("check the sidecar date or the --as-of value"),
                );
            } else if age > i64::from(max_age_days) {
                diagnostics.push(
                    Diagnostic::warning(
                        DiagCode::Ord4106,
                        pointer,
                        format!(
                            "rule-set `{tag}` is stale: generated_at {} is {age} days old at {as_of} (limit {max_age_days} days)",
                            metadata.generated_at.as_deref().unwrap_or_default()
                        ),
                    )
                    .with_detail("refresh the rule-set and its metadata sidecar, or raise the freshness limit explicitly"),
                );
            }
        }
    }
    diagnostics
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/rulesets/freshness")
    }

    #[test]
    fn verified_legacy_rule_set_has_an_explicit_upgrade_warning() {
        let bytes = include_bytes!("../../../tests/fixtures/rulesets/binary/sample.ordr");
        let manifest: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/rulesets/binary/manifest.json"
        ))
        .expect("fixture manifest");
        let hex = manifest["ordr"]["public_key"].as_str().expect("public key");
        let key = std::array::from_fn(|index| {
            u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("public key byte")
        });
        let mut catalog = RuleSetCatalog::new();
        catalog
            .insert_ordr("legacy", bytes, &key)
            .expect("legacy signature");
        let warnings = check_rule_sets(&catalog, "2026-12-20", 30);
        assert!(
            warnings
                .iter()
                .any(|item| item.pointer == "/rule-sets/legacy"
                    && item.message.contains("legacy Ed25519"))
        );
    }

    #[test]
    fn freshness_fixture_flags_missing_stale_and_incomplete_metadata() {
        let mut catalog = RuleSetCatalog::new();
        let directory = fixture_dir();
        let loaded = catalog.load_dir(&directory).expect("fixture loads");
        assert!(loaded >= 4);
        let diagnostics = check_rule_sets(&catalog, "2026-12-15", 30);
        let codes: Vec<DiagCode> = diagnostics.iter().map(|item| item.code).collect();
        assert!(codes.contains(&DiagCode::Ord4105), "{diagnostics:?}");
        assert!(codes.contains(&DiagCode::Ord4106), "{diagnostics:?}");
        assert!(codes.contains(&DiagCode::Ord4107), "{diagnostics:?}");
        assert!(
            diagnostics
                .iter()
                .any(|item| item.pointer == "/rule-sets/missing" && item.code == DiagCode::Ord4105)
        );
        assert!(
            diagnostics
                .iter()
                .any(|item| item.pointer == "/rule-sets/stale" && item.code == DiagCode::Ord4106)
        );
        assert!(
            diagnostics
                .iter()
                .any(|item| item.pointer == "/rule-sets/unsigned" && item.code == DiagCode::Ord4107)
        );
        assert!(
            diagnostics
                .iter()
                .all(|item| item.pointer != "/rule-sets/fresh"),
            "complete fresh metadata is clean: {diagnostics:?}"
        );
        assert!(parse_date("2026-02-29").is_none());
        assert!(parse_date("2024-02-29").is_some());
        let bad_as_of = check_rule_sets(&catalog, "15/12/2026", 30);
        assert_eq!(bad_as_of.len(), 1);
        assert_eq!(bad_as_of[0].code, DiagCode::Ord4107);
    }
}
