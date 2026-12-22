//! Log and error redaction pass (`O-04`).
//!
//! Redaction masks credential-bearing fields (tokens, secrets, passwords, cookies,
//! authorization headers, CSRF headers), UUIDs, long hex/base64 token material and PEM
//! private-key blocks before text reaches a log sink or crash report. The pass is deliberately
//! conservative and deterministic; `scan` reports any residual sensitive pattern so tests can
//! prove a redacted log contains none.

use serde::{Deserialize, Serialize};

const MASK: &str = "<redacted>";
const SENSITIVE_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "set-cookie",
    "x-csrf-token",
    "csrf_token",
    "session",
    "private_key",
    "preshared_key",
    "preshared-key",
    "pw",
];

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    SENSITIVE_KEYS
        .iter()
        .any(|sensitive| normalized == *sensitive || normalized.ends_with(&format!("_{sensitive}")))
}

fn hex_char(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn uuid_at(bytes: &[u8], start: usize) -> bool {
    let Some(candidate) = bytes.get(start..start + 36) else {
        return false;
    };
    for (index, byte) in candidate.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !hex_char(*byte) {
            return false;
        }
    }
    true
}

fn token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
}

fn long_token_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut end = start;
    while end < bytes.len() && token_char(bytes[end]) {
        end += 1;
    }
    let length = end - start;
    if length >= 32 { Some(end) } else { None }
}

fn quote_closed(text: &str) -> bool {
    text.starts_with('"') || text.starts_with('\'')
}

fn redact_value_at(line: &str, start: usize, delimiter: Option<u8>) -> Option<(usize, usize)> {
    let bytes = line.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    if quote_closed(&line[start..]) {
        let quote = bytes[start];
        let end = line[start + 1..]
            .find(quote as char)
            .map(|offset| start + 1 + offset + 1)?;
        return Some((start, end));
    }
    let mut end = start;
    while end < bytes.len() {
        let byte = bytes[end];
        let stop = byte.is_ascii_whitespace()
            || matches!(byte, b',' | b')' | b'}' | b';')
            || delimiter == Some(byte);
        if stop {
            break;
        }
        end += 1;
    }
    Some((start, end))
}

fn redact_inline(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let lower = line.to_ascii_lowercase();
    let mut index = 0_usize;
    while index < bytes.len() {
        let rest = &lower[index..];
        if rest.starts_with("authorization:")
            || rest.starts_with("set-cookie:")
            || rest.starts_with("cookie:")
        {
            let header_len = if rest.starts_with("authorization:") {
                14
            } else if rest.starts_with("set-cookie:") {
                11
            } else {
                7
            };
            result.push_str(&line[index..index + header_len]);
            result.push(' ');
            result.push_str(MASK);
            break;
        }
        if uuid_at(bytes, index) {
            result.push_str("<redacted-uuid>");
            index += 36;
            continue;
        }
        if let Some(end) = long_token_at(bytes, index) {
            result.push_str(MASK);
            index = end;
            continue;
        }
        // key=value or "key":"value" patterns at a word boundary.
        let boundary =
            index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_');
        if boundary {
            let mut key_end = index;
            while key_end < bytes.len()
                && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
            {
                key_end += 1;
            }
            if key_end > index {
                let key = &line[index..key_end];
                let mut separator = key_end;
                while separator < bytes.len() && matches!(bytes[separator], b' ' | b'"' | b'\'') {
                    separator += 1;
                }
                if separator < bytes.len()
                    && matches!(bytes[separator], b'=' | b':')
                    && is_sensitive_key(key)
                {
                    result.push_str(&line[index..=separator]);
                    let mut value_start = separator + 1;
                    while value_start < bytes.len() && bytes[value_start] == b' ' {
                        result.push(' ');
                        value_start += 1;
                    }
                    let delimiter = if bytes[separator] == b'=' {
                        Some(b'&')
                    } else {
                        None
                    };
                    if let Some((value_start, value_end)) =
                        redact_value_at(line, value_start, delimiter)
                    {
                        let _ = value_start;
                        result.push_str(MASK);
                        index = value_end;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = line[index..].chars().next() else {
            break;
        };
        result.push(ch);
        index += ch.len_utf8();
    }
    result
}

/// Redaction categories found by [`scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A token/secret/password/cookie/authorization field.
    CredentialField,
    /// A UUID-shaped identifier.
    Uuid,
    /// Long hex or base64 token/key material.
    TokenMaterial,
    /// A PEM private-key block.
    PrivateKey,
}

/// One residual sensitive finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Category found.
    pub kind: FindingKind,
    /// 1-based line number.
    pub line: usize,
}

/// Redact one text block, including multi-line PEM private key blocks.
#[must_use]
pub fn redact(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut in_private_key = false;
    let mut first = true;
    for line in text.split('\n') {
        if in_private_key {
            if line.contains("-----END") && line.contains("PRIVATE KEY-----") {
                in_private_key = false;
            }
            continue;
        }
        if !first {
            output.push('\n');
        }
        first = false;
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            in_private_key = true;
            output.push_str("[redacted-private-key]");
            continue;
        }
        output.push_str(&redact_inline(line));
    }
    output
}

/// Redact one log line.
#[must_use]
pub fn redact_line(line: &str) -> String {
    redact(line)
}

/// Scan text for residual sensitive patterns after redaction.
#[must_use]
pub fn scan(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut in_private_key = false;
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            in_private_key = true;
            findings.push(Finding {
                kind: FindingKind::PrivateKey,
                line: line_number,
            });
            continue;
        }
        if in_private_key {
            if line.contains("-----END") && line.contains("PRIVATE KEY-----") {
                in_private_key = false;
            }
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let credential_leak = [
            "authorization:",
            "bearer ",
            "password=",
            "password\":",
            "secret=",
            "secret\":",
            "token=",
            "token\":",
            "cookie:",
            "set-cookie:",
            "x-csrf-token",
        ]
        .iter()
        .any(|needle| {
            let mut rest = lower.as_str();
            while let Some(position) = rest.find(needle) {
                let after = rest[position + needle.len()..].trim_start();
                if !after.starts_with("<redacted") {
                    return true;
                }
                rest = &rest[position + needle.len()..];
            }
            false
        });
        if credential_leak {
            findings.push(Finding {
                kind: FindingKind::CredentialField,
                line: line_number,
            });
        }
        let bytes = line.as_bytes();
        for start in 0..bytes.len() {
            if uuid_at(bytes, start) {
                findings.push(Finding {
                    kind: FindingKind::Uuid,
                    line: line_number,
                });
                break;
            }
            if long_token_at(bytes, start).is_some() {
                findings.push(Finding {
                    kind: FindingKind::TokenMaterial,
                    line: line_number,
                });
                break;
            }
        }
    }
    findings.dedup();
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Fixture {
        cases: Vec<Case>,
        forbidden: Vec<String>,
    }

    #[derive(Debug, Deserialize)]
    struct Case {
        name: String,
        input: String,
        expected: String,
        finding: FindingKind,
    }

    #[test]
    fn redaction_fixture_masks_credentials_and_scan_is_clean() {
        let raw = include_str!("../../../tests/fixtures/logs/redaction.json");
        let fixture: Fixture = serde_json::from_str(raw).expect("fixture");
        for case in fixture.cases {
            let findings = scan(&case.input);
            assert!(
                findings.iter().any(|finding| finding.kind == case.finding),
                "case {} should detect {:?}: {findings:?}",
                case.name,
                case.finding
            );
            let redacted = redact(&case.input);
            assert_eq!(redacted, case.expected, "case {}", case.name);
            for forbidden in &fixture.forbidden {
                assert!(
                    !redacted.contains(forbidden),
                    "case {} leaked `{forbidden}`: {redacted}",
                    case.name
                );
            }
            assert!(
                scan(&redacted).is_empty(),
                "case {} still has residual findings: {:?} in {redacted}",
                case.name,
                scan(&redacted)
            );
        }
        let pem = "before\n-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\nafter";
        let redacted = redact(pem);
        assert_eq!(redacted, "before\n[redacted-private-key]\nafter");
        assert!(scan(&redacted).is_empty());
    }
}
