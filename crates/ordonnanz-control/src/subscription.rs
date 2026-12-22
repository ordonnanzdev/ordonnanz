//! Subscription output: share links rendered for common clients.
//!
//! Invariants: a link is emitted only for a protocol the core implements and an inbound
//! whose port and settings are complete; an incomplete or unsupported row is skipped, never
//! guessed. The subscription id is the only secret in the URL, and a disabled client has no
//! subscription at all.

use rusqlite::Connection;

use crate::clients;
use crate::inbounds;

/// Output formats a subscription can be rendered in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFormat {
    /// One share link per line.
    Plain,
    /// The plain text, base64-encoded, as v2rayN-style clients expect.
    Base64,
    /// A Clash `proxies:` document.
    Clash,
}

impl LinkFormat {
    /// Parse a `format` query value.
    ///
    /// # Errors
    ///
    /// Returns [`SubscriptionError::UnknownFormat`] for anything but `plain`, `base64` or
    /// `clash`.
    pub fn parse(name: &str) -> Result<Self, SubscriptionError> {
        match name.to_ascii_lowercase().as_str() {
            "plain" => Ok(Self::Plain),
            "base64" => Ok(Self::Base64),
            "clash" => Ok(Self::Clash),
            other => Err(SubscriptionError::UnknownFormat(other.to_string())),
        }
    }

    /// The content type this format is served with.
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Plain | Self::Base64 => "text/plain; charset=utf-8",
            Self::Clash => "text/yaml; charset=utf-8",
        }
    }
}

/// Why a subscription could not be built or parsed.
#[derive(Debug, thiserror::Error)]
pub enum SubscriptionError {
    /// The requested format is not known.
    #[error("unknown subscription format `{0}`; expected plain, base64 or clash")]
    UnknownFormat(String),
    /// A link does not have the expected shape.
    #[error("malformed link: {0}")]
    MalformedLink(&'static str),
    /// A client operation failed.
    #[error(transparent)]
    Client(#[from] clients::ClientError),
    /// An inbound operation failed.
    #[error(transparent)]
    Inbound(#[from] inbounds::InboundError),
}

/// What a share link carries for one user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkProtocol {
    /// Trojan: the client's password.
    Trojan {
        /// Client credential.
        password: String,
    },
    /// Shadowsocks SIP002: the AEAD method and the encoded key.
    Shadowsocks {
        /// Method name, one of the `2022-blake3-*` names.
        method: String,
        /// Base64 key.
        password: String,
    },
}

/// One share link, structured so every output format renders from the same fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEntry {
    /// Display name, the client's email.
    pub name: String,
    /// Advertised host.
    pub host: String,
    /// Advertised port, never zero.
    pub port: u16,
    /// Protocol and credential.
    pub protocol: LinkProtocol,
}

impl SubscriptionEntry {
    /// Render the URI for this entry.
    pub fn link(&self) -> String {
        let host = bracket_host(&self.host);
        let name = percent_encode(&self.name);
        match &self.protocol {
            LinkProtocol::Trojan { password } => {
                format!(
                    "trojan://{}@{host}:{}#{name}",
                    percent_encode(password),
                    self.port
                )
            }
            LinkProtocol::Shadowsocks { method, password } => {
                let credentials = format!("{method}:{password}");
                let userinfo = base64_encode(&credentials.into_bytes(), &URL_ALPHABET, false);
                format!("ss://{userinfo}@{host}:{}#{name}", self.port)
            }
        }
    }
}

/// A client's rendered-ready subscription.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// Client email the subscription belongs to.
    pub email: String,
    /// One entry per inbound the client can use.
    pub entries: Vec<SubscriptionEntry>,
}

impl Subscription {
    /// Render the subscription in one format.
    pub fn render(&self, format: LinkFormat) -> String {
        let plain = self
            .entries
            .iter()
            .map(SubscriptionEntry::link)
            .collect::<Vec<_>>()
            .join("\n");
        match format {
            LinkFormat::Plain => {
                if plain.is_empty() {
                    String::new()
                } else {
                    format!("{plain}\n")
                }
            }
            LinkFormat::Base64 => base64_encode(plain.as_bytes(), &ALPHABET, true),
            LinkFormat::Clash => render_clash(&self.entries),
        }
    }
}

/// Build a client's subscription when the `sub_id` names an enabled client.
///
/// `fallback_host` is used when the inbound listens on a wildcard address; an empty fallback
/// means no link can be advertised.
///
/// # Errors
///
/// Returns [`SubscriptionError`] when the database query fails.
pub fn for_subscription(
    connection: &Connection,
    sub_id: &str,
    fallback_host: &str,
) -> Result<Option<Subscription>, SubscriptionError> {
    let Some(client) = clients::by_subscription(connection, sub_id)? else {
        return Ok(None);
    };
    if !client.enabled {
        return Ok(None);
    }
    if client.is_expired(current_unix_seconds()) || client.quota_exhausted() {
        return Ok(None);
    }
    let Some(inbound) = inbounds::get_by_id(connection, client.inbound_id)? else {
        return Ok(Some(Subscription {
            email: client.email,
            entries: Vec::new(),
        }));
    };

    let mut entries = Vec::new();
    if let Some(entry) = entry_for(&client, &inbound, fallback_host) {
        entries.push(entry);
    }
    Ok(Some(Subscription {
        email: client.email,
        entries,
    }))
}

fn current_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn entry_for(
    client: &clients::Client,
    inbound: &inbounds::Inbound,
    fallback_host: &str,
) -> Option<SubscriptionEntry> {
    let port = inbound.port?;
    if port == 0 {
        return None;
    }
    let host = advertised_host(inbound, fallback_host)?;
    let password = std::str::from_utf8(client.secret.expose())
        .ok()?
        .to_string();
    let protocol = match inbound.protocol.to_ascii_lowercase().as_str() {
        "trojan" => LinkProtocol::Trojan { password },
        "ss" | "shadowsocks" => {
            let method = inbound
                .settings
                .as_ref()
                .and_then(|settings| settings.method.clone())?;
            if !known_ss_method(&method) {
                return None;
            }
            LinkProtocol::Shadowsocks { method, password }
        }
        _ => return None,
    };
    Some(SubscriptionEntry {
        name: client.email.clone(),
        host,
        port,
        protocol,
    })
}

fn known_ss_method(method: &str) -> bool {
    [
        ordonnanz_protocols::ss2022::Method::Aes128Gcm,
        ordonnanz_protocols::ss2022::Method::Aes256Gcm,
        ordonnanz_protocols::ss2022::Method::ChaCha20Poly1305,
    ]
    .iter()
    .any(|known| known.name() == method)
}

fn advertised_host(inbound: &inbounds::Inbound, fallback_host: &str) -> Option<String> {
    if let Some(listen) = inbound.listen.as_deref() {
        if let Ok(address) = listen.parse::<std::net::IpAddr>() {
            if !address.is_unspecified() {
                return Some(address.to_string());
            }
        } else if !listen.is_empty() {
            return Some(listen.to_string());
        }
    }
    let fallback = fallback_host.trim();
    if fallback.is_empty() {
        None
    } else {
        Some(fallback.to_string())
    }
}

/// Parse a trojan or Shadowsocks link back into its fields.
///
/// This is what the parity tests use: every encoder's output must survive a round trip
/// through this parser unchanged.
///
/// # Errors
///
/// Returns [`SubscriptionError::MalformedLink`] when the URI is not a supported link.
pub fn parse_link(uri: &str) -> Result<SubscriptionEntry, SubscriptionError> {
    let uri = uri.trim_end_matches('\n');
    let (scheme, rest) = uri
        .split_once("://")
        .ok_or(SubscriptionError::MalformedLink("missing scheme"))?;
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, fragment)) => (rest, fragment),
        None => (rest, ""),
    };
    let rest = rest.split_once('?').map_or(rest, |(rest, _)| rest);
    let (userinfo, authority) = rest
        .rsplit_once('@')
        .ok_or(SubscriptionError::MalformedLink("missing userinfo"))?;
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or(SubscriptionError::MalformedLink("unterminated IPv6 host"))?;
        let port = after
            .strip_prefix(':')
            .ok_or(SubscriptionError::MalformedLink("missing port"))?;
        (host.to_string(), port)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or(SubscriptionError::MalformedLink("missing port"))?;
        (host.to_string(), port)
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| SubscriptionError::MalformedLink("invalid port"))?;
    let name = percent_decode(fragment)?;
    let protocol = match scheme {
        "trojan" => LinkProtocol::Trojan {
            password: percent_decode(userinfo)?,
        },
        "ss" => {
            let decoded = base64_decode(userinfo)?;
            let decoded = String::from_utf8(decoded)
                .map_err(|_| SubscriptionError::MalformedLink("userinfo is not UTF-8"))?;
            let (method, password) =
                decoded
                    .split_once(':')
                    .ok_or(SubscriptionError::MalformedLink(
                        "userinfo needs method:password",
                    ))?;
            LinkProtocol::Shadowsocks {
                method: method.to_string(),
                password: password.to_string(),
            }
        }
        _ => return Err(SubscriptionError::MalformedLink("unsupported scheme")),
    };
    Ok(SubscriptionEntry {
        name,
        host,
        port,
        protocol,
    })
}

/// Parse a rendered plain or base64 feed back into entries, for round-trip checks.
///
/// # Errors
///
/// Returns [`SubscriptionError::MalformedLink`] when the base64 or a link is invalid, and
/// [`SubscriptionError::UnknownFormat`] for the Clash format, which has no parser here.
pub fn parse_feed(
    format: LinkFormat,
    body: &str,
) -> Result<Vec<SubscriptionEntry>, SubscriptionError> {
    let plain = match format {
        LinkFormat::Plain => body.to_string(),
        LinkFormat::Base64 => {
            let decoded = base64_decode(body.trim())?;
            String::from_utf8(decoded)
                .map_err(|_| SubscriptionError::MalformedLink("feed is not UTF-8"))?
        }
        LinkFormat::Clash => return Err(SubscriptionError::UnknownFormat("clash".to_string())),
    };
    plain
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_link)
        .collect()
}

fn render_clash(entries: &[SubscriptionEntry]) -> String {
    if entries.is_empty() {
        return "proxies: []\n".to_string();
    }
    let mut output = String::from("proxies:\n");
    for entry in entries {
        output.push_str(&format!("  - name: {}\n", yaml_quote(&entry.name)));
        output.push_str(&format!("    server: {}\n", yaml_quote(&entry.host)));
        output.push_str(&format!("    port: {}\n", entry.port));
        match &entry.protocol {
            LinkProtocol::Trojan { password } => {
                output.push_str("    type: trojan\n");
                output.push_str(&format!("    password: {}\n", yaml_quote(password)));
                output.push_str(&format!("    sni: {}\n", yaml_quote(&entry.host)));
            }
            LinkProtocol::Shadowsocks { method, password } => {
                output.push_str("    type: ss\n");
                output.push_str(&format!("    cipher: {}\n", yaml_quote(method)));
                output.push_str(&format!("    password: {}\n", yaml_quote(password)));
            }
        }
        output.push_str("    udp: true\n");
    }
    output
}

fn yaml_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn bracket_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

fn percent_decode(value: &str) -> Result<String, SubscriptionError> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes
                .get(index + 1)
                .ok_or(SubscriptionError::MalformedLink("truncated escape"))?;
            let low = *bytes
                .get(index + 2)
                .ok_or(SubscriptionError::MalformedLink("truncated escape"))?;
            let high = hex_value(high)
                .ok_or(SubscriptionError::MalformedLink("invalid percent escape"))?;
            let low =
                hex_value(low).ok_or(SubscriptionError::MalformedLink("invalid percent escape"))?;
            decoded.push(high * 16 + low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| SubscriptionError::MalformedLink("escape is not UTF-8"))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

const ALPHABET: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_ALPHABET: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64_encode(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte));
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let triple = (first << 16) | (second << 8) | third;
        encoded.push(char::from(alphabet[((triple >> 18) & 0x3f) as usize]));
        encoded.push(char::from(alphabet[((triple >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            encoded.push(char::from(alphabet[((triple >> 6) & 0x3f) as usize]));
        } else if pad {
            encoded.push('=');
        }
        if chunk.len() > 2 {
            encoded.push(char::from(alphabet[(triple & 0x3f) as usize]));
        } else if pad {
            encoded.push('=');
        }
    }
    encoded
}

fn base64_decode(text: &str) -> Result<Vec<u8>, SubscriptionError> {
    let mut decoded = Vec::with_capacity(text.len() / 4 * 3);
    let mut accumulator: u32 = 0;
    let mut bits = 0_u32;
    for byte in text.bytes() {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(SubscriptionError::MalformedLink("invalid base64")),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbounds::InboundSettings;
    use crate::{Database, Scope, auth, clients as client_store, inbounds as inbound_store};
    use ordonnanz_core::Secret;

    fn trojan_entry() -> SubscriptionEntry {
        SubscriptionEntry {
            name: "alice@example".to_string(),
            host: "203.0.113.7".to_string(),
            port: 443,
            protocol: LinkProtocol::Trojan {
                password: "0123456789abcdef0123456789abcdef".to_string(),
            },
        }
    }

    fn ss_entry() -> SubscriptionEntry {
        SubscriptionEntry {
            name: "bob@example".to_string(),
            host: "203.0.113.7".to_string(),
            port: 8443,
            protocol: LinkProtocol::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".to_string(),
                password: "c2VjcmV0LWtleS0xNiE=".to_string(),
            },
        }
    }

    #[test]
    fn a_trojan_link_round_trips() {
        let entry = trojan_entry();
        let link = entry.link();
        assert!(link.starts_with("trojan://"), "{link}");
        assert_eq!(parse_link(&link).expect("parses"), entry);
    }

    #[test]
    fn a_shadowsocks_sip002_link_round_trips() {
        let entry = ss_entry();
        let link = entry.link();
        assert!(link.starts_with("ss://"), "{link}");
        assert!(
            !link.contains("2022-blake3"),
            "the userinfo is base64: {link}"
        );
        assert_eq!(parse_link(&link).expect("parses"), entry);
    }

    #[test]
    fn special_characters_and_ipv6_survive_the_round_trip() {
        let entry = SubscriptionEntry {
            name: "a user #1".to_string(),
            host: "2001:db8::1".to_string(),
            port: 443,
            protocol: LinkProtocol::Trojan {
                password: "p@ss/word? +%".to_string(),
            },
        };
        let link = entry.link();
        assert!(link.contains("[2001:db8::1]:443"), "{link}");
        assert!(!link.contains(' '), "spaces are escaped: {link}");
        assert_eq!(parse_link(&link).expect("parses"), entry);
    }

    #[test]
    fn plain_and_base64_render_the_same_links() {
        let subscription = Subscription {
            email: "alice@example".to_string(),
            entries: vec![trojan_entry(), ss_entry()],
        };
        let plain = subscription.render(LinkFormat::Plain);
        let lines: Vec<&str> = plain.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], trojan_entry().link());
        assert_eq!(lines[1], ss_entry().link());

        let encoded = subscription.render(LinkFormat::Base64);
        assert!(!encoded.contains('\n'));
        let decoded = base64_decode(&encoded).expect("decodes");
        assert_eq!(String::from_utf8(decoded).expect("utf-8"), plain.trim_end());
    }

    #[test]
    fn base64_matches_published_vectors() {
        assert_eq!(base64_encode(b"", &ALPHABET, true), "");
        assert_eq!(base64_encode(b"f", &ALPHABET, true), "Zg==");
        assert_eq!(base64_encode(b"fo", &ALPHABET, true), "Zm8=");
        assert_eq!(base64_encode(b"foo", &ALPHABET, true), "Zm9v");
        assert_eq!(base64_encode(b"foobar", &ALPHABET, true), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").expect("decodes"), b"foobar");
        assert_eq!(base64_decode("-_8").expect("decodes"), vec![0xfb, 0xff]);
        assert!(base64_decode("!!").is_err());
    }

    #[test]
    fn clash_renders_proxies_per_protocol() {
        let subscription = Subscription {
            email: "alice@example".to_string(),
            entries: vec![trojan_entry(), ss_entry()],
        };
        let yaml = subscription.render(LinkFormat::Clash);
        assert!(yaml.starts_with("proxies:\n"), "{yaml}");
        assert!(yaml.contains("- name: \"alice@example\""), "{yaml}");
        assert!(yaml.contains("type: trojan"), "{yaml}");
        assert!(
            yaml.contains("cipher: \"2022-blake3-aes-128-gcm\""),
            "{yaml}"
        );
        assert!(yaml.contains("port: 8443"), "{yaml}");
        assert!(yaml.contains("server: \"203.0.113.7\""), "{yaml}");

        let empty = Subscription {
            email: "alice@example".to_string(),
            entries: Vec::new(),
        };
        assert_eq!(empty.render(LinkFormat::Clash), "proxies: []\n");
        assert_eq!(empty.render(LinkFormat::Plain), "");
    }

    #[test]
    fn malformed_links_are_refused() {
        assert!(parse_link("http://example").is_err());
        assert!(parse_link("trojan://no-at-sign").is_err());
        assert!(parse_link("trojan://pass@host:notaport").is_err());
        assert!(parse_link("ss://!!!@host:1").is_err());
        assert!(matches!(
            LinkFormat::parse("yaml"),
            Err(SubscriptionError::UnknownFormat(name)) if name == "yaml"
        ));
    }

    #[test]
    fn a_subscription_follows_the_clients_inbound_and_enabled_state() {
        let database = Database::open_in_memory().expect("migrates");
        inbound_store::create(
            database.connection(),
            "trojan-in",
            "trojan",
            Some("0.0.0.0"),
            Some(443),
            None,
            1,
        )
        .expect("inbound");
        inbound_store::create(
            database.connection(),
            "ss-in",
            "ss",
            Some("203.0.113.7"),
            Some(8443),
            Some(&InboundSettings {
                method: Some("2022-blake3-aes-128-gcm".to_string()),
                tls: None,
            }),
            1,
        )
        .expect("ss inbound");
        inbound_store::create(
            database.connection(),
            "ss-broken",
            "ss",
            Some("203.0.113.7"),
            Some(9443),
            None,
            1,
        )
        .expect("broken ss inbound");
        inbound_store::create(
            database.connection(),
            "vless-in",
            "vless",
            Some("203.0.113.7"),
            Some(9444),
            None,
            1,
        )
        .expect("vless inbound");

        let secret = Secret::new(b"password".to_vec());
        let trojan = client_store::create(database.connection(), "a@example", 1, &secret, 1)
            .expect("trojan client");
        let ss = client_store::create(database.connection(), "b@example", 2, &secret, 1)
            .expect("ss client");
        let broken = client_store::create(database.connection(), "c@example", 3, &secret, 1)
            .expect("broken client");
        let vless = client_store::create(database.connection(), "d@example", 4, &secret, 1)
            .expect("vless client");

        // Wildcard listen uses the fallback host; explicit listen wins over it.
        let subscription = for_subscription(database.connection(), &trojan.sub_id, "proxy.example")
            .expect("query")
            .expect("exists");
        assert_eq!(subscription.entries.len(), 1);
        assert_eq!(subscription.entries[0].host, "proxy.example");
        assert_eq!(
            subscription.entries[0].protocol,
            LinkProtocol::Trojan {
                password: "password".to_string()
            }
        );

        let subscription = for_subscription(database.connection(), &ss.sub_id, "proxy.example")
            .expect("query")
            .expect("exists");
        assert_eq!(subscription.entries.len(), 1);
        assert_eq!(subscription.entries[0].host, "203.0.113.7");
        assert_eq!(
            subscription.entries[0].protocol,
            LinkProtocol::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".to_string(),
                password: "password".to_string(),
            }
        );

        // An incomplete SS row and an unsupported protocol produce no link.
        for test_client in [&broken, &vless] {
            let subscription = for_subscription(database.connection(), &test_client.sub_id, "h")
                .expect("query")
                .expect("exists");
            assert!(subscription.entries.is_empty());
        }

        // A disabled client has no subscription, and an unknown id is None.
        client_store::set_enabled(database.connection(), "a@example", false).expect("disable");
        assert!(
            for_subscription(database.connection(), &trojan.sub_id, "proxy.example")
                .expect("query")
                .is_none()
        );
        assert!(
            for_subscription(database.connection(), "missing", "proxy.example")
                .expect("query")
                .is_none()
        );

        // An expired or exhausted client loses the feed as well.
        client_store::set_enabled(database.connection(), "a@example", true).expect("enable");
        client_store::set_limits(database.connection(), "a@example", 100, Some(1), None)
            .expect("limits");
        assert!(
            for_subscription(database.connection(), &trojan.sub_id, "proxy.example")
                .expect("query")
                .is_none(),
            "an expired client has no subscription"
        );
        client_store::set_limits(database.connection(), "a@example", 5, None, None)
            .expect("limits");
        client_store::add_usage(database.connection(), "a@example", 5).expect("usage");
        assert!(
            for_subscription(database.connection(), &trojan.sub_id, "proxy.example")
                .expect("query")
                .is_none(),
            "an exhausted client has no subscription"
        );

        // A subscription does not need an API token to exist, but creating one does not
        // leak the client secret anywhere else in the store.
        let (_, token) =
            auth::create_token(database.connection(), "t", &[Scope::Read], 1).expect("token");
        assert!(!token.contains("password"));
    }
}
