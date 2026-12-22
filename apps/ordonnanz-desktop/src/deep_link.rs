//! Validated `ordonnanz://` deep links.
//!
//! Invariants: only the `ordonnanz` scheme and an allowlisted action are accepted; bounded
//! parameters are percent-decoded exactly once; no deep link activates a profile or imports
//! a share link without explicit user confirmation.

use serde::{Deserialize, Serialize};

const MAX_LINK_LEN: usize = 4096;
const SCREENS: &[&str] = &[
    "connection",
    "profiles",
    "logs",
    "connections",
    "gaming",
    "testing",
    "routing",
    "route-tester",
    "network-testing",
    "dns",
    "core",
    "settings",
    "onboarding",
    "diagnostics",
];
const SHARE_SCHEMES: &[&str] = &[
    "vless://",
    "trojan://",
    "ss://",
    "vmess://",
    "hysteria2://",
    "hy2://",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DeepLinkAction {
    Show {
        screen: String,
    },
    Import {
        link: String,
        requires_confirmation: bool,
    },
    Connect {
        profile: Option<String>,
        requires_confirmation: bool,
    },
    RouteTest {
        target: String,
        network: String,
        port: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepLink {
    pub action: DeepLinkAction,
}

fn percent_decode(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("truncated percent escape".to_string());
                }
                let high = (bytes[index + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid percent escape".to_string())?;
                let low = (bytes[index + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| "invalid percent escape".to_string())?;
                output.push(((high << 4) | low) as u8);
                index += 3;
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(output).map_err(|_| "percent-decoded value is not UTF-8".to_string())
}

fn parse_query(query: Option<&str>) -> Result<Vec<(String, String)>, String> {
    let Some(query) = query else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.push((percent_decode(key)?, percent_decode(value)?));
    }
    Ok(pairs)
}

fn query_value<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(candidate, _)| candidate == key)
        .map(|(_, value)| value.as_str())
}

fn valid_plain(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

pub fn parse_deep_link(input: &str) -> Result<DeepLink, String> {
    let text = input.trim();
    if text.is_empty() || text.len() > MAX_LINK_LEN {
        return Err("deep link is empty or too long".to_string());
    }
    if text
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        return Err("deep link contains control characters or whitespace".to_string());
    }
    let rest = text
        .strip_prefix("ordonnanz://")
        .ok_or_else(|| "deep link scheme must be ordonnanz://".to_string())?;
    let without_fragment = rest.split('#').next().unwrap_or("");
    let (path, query) = match without_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (without_fragment, None),
    };
    let pairs = parse_query(query)?;
    let mut segments = path.split('/');
    let action = segments.next().unwrap_or("");
    let remainder: Vec<&str> = segments.filter(|segment| !segment.is_empty()).collect();
    match action {
        "show" => {
            let screen = if !remainder.is_empty() {
                percent_decode(remainder[0])?
            } else {
                query_value(&pairs, "screen")
                    .ok_or_else(|| "show requires a screen".to_string())?
                    .to_string()
            };
            if remainder.len() > 1 || !SCREENS.contains(&screen.as_str()) {
                return Err("deep link screen is not allowlisted".to_string());
            }
            Ok(DeepLink {
                action: DeepLinkAction::Show { screen },
            })
        }
        "import" => {
            if !remainder.is_empty() {
                return Err("import takes a query parameter, not a path".to_string());
            }
            let link = query_value(&pairs, "link")
                .ok_or_else(|| "import requires a link parameter".to_string())?;
            if link.len() > MAX_LINK_LEN
                || link.chars().any(char::is_control)
                || !SHARE_SCHEMES.iter().any(|scheme| link.starts_with(scheme))
            {
                return Err("import link is invalid or has an unsupported scheme".to_string());
            }
            Ok(DeepLink {
                action: DeepLinkAction::Import {
                    link: link.to_string(),
                    requires_confirmation: true,
                },
            })
        }
        "connect" => {
            if !remainder.is_empty() {
                return Err("connect does not take a path".to_string());
            }
            let profile = match query_value(&pairs, "profile") {
                Some(value) => {
                    if !valid_plain(value, 64)
                        || !value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                        })
                    {
                        return Err("connect profile name is invalid".to_string());
                    }
                    Some(value.to_string())
                }
                None => None,
            };
            Ok(DeepLink {
                action: DeepLinkAction::Connect {
                    profile,
                    requires_confirmation: true,
                },
            })
        }
        "route" | "route-test" => {
            if !remainder.is_empty() {
                return Err("route deep link takes query parameters".to_string());
            }
            let target = query_value(&pairs, "target")
                .filter(|value| valid_plain(value, 253))
                .ok_or_else(|| "route deep link requires a valid target".to_string())?;
            let network = query_value(&pairs, "network").unwrap_or("tcp");
            if !matches!(network, "tcp" | "udp") {
                return Err("route network must be tcp or udp".to_string());
            }
            let port = match query_value(&pairs, "port") {
                Some(value) => value
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| "route port is invalid".to_string())?,
                None => 443,
            };
            Ok(DeepLink {
                action: DeepLinkAction::RouteTest {
                    target: target.to_string(),
                    network: network.to_string(),
                    port,
                },
            })
        }
        _ => Err("unsupported deep-link action".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_links_accept_allowlisted_actions_and_bounded_parameters() {
        assert_eq!(
            parse_deep_link("ordonnanz://show/settings").expect("show"),
            DeepLink {
                action: DeepLinkAction::Show {
                    screen: "settings".to_string()
                }
            }
        );
        for screen in ["network-testing", "testing", "route-tester"] {
            assert_eq!(
                parse_deep_link(&format!("ordonnanz://show/{screen}")).expect("show testing"),
                DeepLink {
                    action: DeepLinkAction::Show {
                        screen: screen.to_string()
                    }
                }
            );
        }
        let import = parse_deep_link(
            "ordonnanz://import?link=vless%3A%2F%2F00112233-4455-6677-8899-aabbccddeeff%40example.net%3A443%23work",
        )
        .expect("import");
        assert!(matches!(
            import.action,
            DeepLinkAction::Import {
                requires_confirmation: true,
                ..
            }
        ));
        let connect = parse_deep_link("ordonnanz://connect?profile=work-1").expect("connect");
        assert_eq!(
            connect.action,
            DeepLinkAction::Connect {
                profile: Some("work-1".to_string()),
                requires_confirmation: true,
            }
        );
        let route = parse_deep_link("ordonnanz://route?target=example.com&network=udp&port=8443")
            .expect("route");
        assert_eq!(
            route.action,
            DeepLinkAction::RouteTest {
                target: "example.com".to_string(),
                network: "udp".to_string(),
                port: 8443,
            }
        );
    }

    #[test]
    fn deep_links_reject_unknown_schemes_actions_screens_and_bad_parameters() {
        assert!(parse_deep_link("https://example.com").is_err());
        assert!(parse_deep_link("ordonnanz://show/unknown").is_err());
        assert!(parse_deep_link("ordonnanz://show/profile-editor").is_err());
        assert!(parse_deep_link("ordonnanz://show/subscriptions").is_err());
        assert!(parse_deep_link("ordonnanz://exec?cmd=sh").is_err());
        assert!(parse_deep_link("ordonnanz://import?link=https%3A%2F%2Fexample.com").is_err());
        assert!(parse_deep_link("ordonnanz://import?link=bad%ZZ").is_err());
        assert!(parse_deep_link("ordonnanz://connect?profile=../escape").is_err());
        assert!(parse_deep_link("ordonnanz://route?target=example.com&port=0").is_err());
        assert!(parse_deep_link(&format!("ordonnanz://show/{}", "a".repeat(5000))).is_err());
    }
}
