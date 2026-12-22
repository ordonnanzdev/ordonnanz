//! DNS exit consistency (`D-07`).
//!
//! A clean DNS result is not just an answer: the resolver identity, the egress address the
//! resolver saw, and the connection exit must agree, and the resolver country must match the
//! exit country (DNS-2). Missing fields are inconclusive, never clean; mismatches report the
//! exact differing values so the UI can say "resolver country cz != exit de".

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// The expected triple for one query: operator identity, exit egress address and country.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedTriple {
    /// Expected resolver operator identity (`HOSTNAME.BIND` or canary attribution).
    pub resolver_identity: String,
    /// Expected exit egress address observed by the resolver/canary.
    pub exit_egress: IpAddr,
    /// Expected exit country ISO code.
    pub exit_country: String,
}

/// One query's observed evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryEvidence {
    /// Queried name or label (for reports; never contains a secret).
    pub name: String,
    /// Identity reported by the resolver, when observed.
    #[serde(default)]
    pub resolver_identity: Option<String>,
    /// Egress address the resolver-side canary saw for the query, when observed.
    #[serde(default)]
    pub resolver_egress: Option<IpAddr>,
    /// Resolver country ISO code, when observed.
    #[serde(default)]
    pub resolver_country: Option<String>,
    /// Egress address observed by the connection exit, when observed.
    #[serde(default)]
    pub connection_egress: Option<IpAddr>,
    /// Connection exit country ISO code, when observed.
    #[serde(default)]
    pub exit_country: Option<String>,
}

/// Result of checking one query's exit consistency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum QueryVerdict {
    /// Every required field matched the expected triple and DNS-2 parity.
    Clean,
    /// One or more observations disagree with the expected triple.
    Mismatch {
        /// Exact mismatch explanations.
        reasons: Vec<String>,
    },
    /// Required observations are missing; never treated as clean.
    Inconclusive {
        /// Missing observation field names.
        missing: Vec<String>,
    },
}

/// Result of a full probe run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunVerdict {
    /// Every query is clean.
    Clean {
        /// Number of clean queries.
        queries: usize,
    },
    /// At least one query mismatched (mismatch outranks inconclusive).
    Failed {
        /// Number of clean queries.
        clean: usize,
        /// Number of mismatched queries.
        mismatched: usize,
        /// Number of inconclusive queries.
        inconclusive: usize,
    },
    /// No mismatches, but at least one query was inconclusive.
    Inconclusive {
        /// Number of clean queries.
        clean: usize,
        /// Number of inconclusive queries.
        inconclusive: usize,
    },
}

/// Check one query against the expected triple.
pub fn check_query(evidence: &QueryEvidence, expected: &ExpectedTriple) -> QueryVerdict {
    let mut missing = Vec::new();
    if evidence
        .resolver_identity
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        missing.push("resolver_identity".to_string());
    }
    if evidence.resolver_egress.is_none() {
        missing.push("resolver_egress".to_string());
    }
    if evidence
        .resolver_country
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        missing.push("resolver_country".to_string());
    }
    if evidence.connection_egress.is_none() {
        missing.push("connection_egress".to_string());
    }
    if evidence
        .exit_country
        .as_deref()
        .is_none_or(|value| value.trim().is_empty())
    {
        missing.push("exit_country".to_string());
    }
    if !missing.is_empty() {
        return QueryVerdict::Inconclusive { missing };
    }

    let mut reasons = Vec::new();
    let identity = evidence.resolver_identity.as_deref().unwrap_or_default();
    if identity != expected.resolver_identity {
        reasons.push(format!(
            "resolver identity {identity} != expected {}",
            expected.resolver_identity
        ));
    }
    if let (Some(query_exit), Some(connection_exit)) =
        (evidence.resolver_egress, evidence.connection_egress)
        && query_exit != connection_exit
    {
        reasons.push(format!(
            "query egress {query_exit} != connection egress {connection_exit}"
        ));
    }
    if let Some(connection_exit) = evidence.connection_egress
        && connection_exit != expected.exit_egress
    {
        reasons.push(format!(
            "connection egress {connection_exit} != expected exit {}",
            expected.exit_egress
        ));
    }
    let resolver_country = evidence.resolver_country.as_deref().unwrap_or_default();
    let exit_country = evidence.exit_country.as_deref().unwrap_or_default();
    if !resolver_country.eq_ignore_ascii_case(exit_country) {
        reasons.push(format!(
            "resolver country {resolver_country} != exit {exit_country}"
        ));
    }
    if !exit_country.eq_ignore_ascii_case(&expected.exit_country) {
        reasons.push(format!(
            "exit country {exit_country} != expected {}",
            expected.exit_country
        ));
    }
    if reasons.is_empty() {
        QueryVerdict::Clean
    } else {
        QueryVerdict::Mismatch { reasons }
    }
}

/// Check a full run of query evidence; mismatch outranks inconclusive.
pub fn evaluate_run(
    evidence: &[QueryEvidence],
    expected: &ExpectedTriple,
) -> (RunVerdict, Vec<(String, QueryVerdict)>) {
    let mut clean = 0_usize;
    let mut mismatched = 0_usize;
    let mut inconclusive = 0_usize;
    let mut rows = Vec::with_capacity(evidence.len());
    for query in evidence {
        let verdict = check_query(query, expected);
        match &verdict {
            QueryVerdict::Clean => clean += 1,
            QueryVerdict::Mismatch { .. } => mismatched += 1,
            QueryVerdict::Inconclusive { .. } => inconclusive += 1,
        }
        rows.push((query.name.clone(), verdict));
    }
    let run = if evidence.is_empty() {
        RunVerdict::Inconclusive {
            clean: 0,
            inconclusive: 0,
        }
    } else if mismatched > 0 {
        RunVerdict::Failed {
            clean,
            mismatched,
            inconclusive,
        }
    } else if inconclusive > 0 {
        RunVerdict::Inconclusive {
            clean,
            inconclusive,
        }
    } else {
        RunVerdict::Clean {
            queries: evidence.len(),
        }
    };
    (run, rows)
}

/// Render a run verdict and per-query rows for CLI/report output.
pub fn render_run(verdict: &RunVerdict, rows: &[(String, QueryVerdict)]) -> String {
    let mut output = String::new();
    for (name, query_verdict) in rows {
        match query_verdict {
            QueryVerdict::Clean => output.push_str(&format!("{name}: clean\n")),
            QueryVerdict::Mismatch { reasons } => {
                output.push_str(&format!("{name}: MISMATCH: {}\n", reasons.join("; ")));
            }
            QueryVerdict::Inconclusive { missing } => {
                output.push_str(&format!(
                    "{name}: INCONCLUSIVE: missing {}\n",
                    missing.join(", ")
                ));
            }
        }
    }
    match verdict {
        RunVerdict::Clean { queries } => {
            output.push_str(&format!(
                "clean: {queries} query(ies) matched the expected triple\n"
            ));
        }
        RunVerdict::Failed {
            clean,
            mismatched,
            inconclusive,
        } => output.push_str(&format!(
            "failed: {mismatched} mismatch(es), {clean} clean, {inconclusive} inconclusive\n"
        )),
        RunVerdict::Inconclusive {
            clean,
            inconclusive,
        } => output.push_str(&format!(
            "inconclusive: {inconclusive} query(ies) missing evidence, {clean} clean\n"
        )),
    }
    output
}

/// Address-only parity check used by the LI-11 egress equality invariant.
pub fn check_exit_parity(
    query_exit: Option<IpAddr>,
    connection_exit: Option<IpAddr>,
) -> Option<bool> {
    match (query_exit, connection_exit) {
        (Some(left), Some(right)) => Some(left == right),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        expected: ExpectedTriple,
        cases: Vec<Case>,
        run_expect: String,
    }

    #[derive(Debug, Deserialize)]
    struct Case {
        name: String,
        evidence: QueryEvidence,
        expect: String,
        reason_contains: Option<String>,
    }

    #[test]
    fn consistency_fixture_detects_country_egress_and_missing_evidence() {
        let raw = include_str!("../../../tests/fixtures/dns/consistency.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture parses");
        let mut evidence = Vec::new();
        for case in &fixture.cases {
            let verdict = check_query(&case.evidence, &fixture.expected);
            match verdict {
                QueryVerdict::Clean => assert_eq!(case.expect, "clean", "case {}", case.name),
                QueryVerdict::Mismatch { reasons } => {
                    assert_eq!(case.expect, "mismatch", "case {}", case.name);
                    if let Some(needle) = &case.reason_contains {
                        assert!(
                            reasons.iter().any(|reason| reason.contains(needle)),
                            "case {}: {reasons:?}",
                            case.name
                        );
                    }
                }
                QueryVerdict::Inconclusive { missing } => {
                    assert_eq!(case.expect, "inconclusive", "case {}", case.name);
                    assert!(!missing.is_empty());
                }
            }
            evidence.push(case.evidence.clone());
        }
        let (run, rows) = evaluate_run(&evidence, &fixture.expected);
        let kind = match &run {
            RunVerdict::Clean { .. } => "clean",
            RunVerdict::Failed { .. } => "failed",
            RunVerdict::Inconclusive { .. } => "inconclusive",
        };
        assert_eq!(kind, fixture.run_expect);
        let rendered = render_run(&run, &rows);
        assert!(rendered.contains("MISMATCH: resolver country cz != exit de"));
        assert!(rendered.contains("INCONCLUSIVE: missing resolver_identity"));
        assert_eq!(check_exit_parity(None, None), None);
        assert_eq!(
            check_exit_parity(
                Some("203.0.113.1".parse().expect("addr")),
                Some("203.0.113.2".parse().expect("addr"))
            ),
            Some(false)
        );
    }
}
