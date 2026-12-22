//! HTTPUpgrade transport (`T-04`): a bare HTTP/1.1 upgrade that carries unframed bytes
//! afterwards, with Xray-compatible `Sec-WebSocket-*` validation headers and optional
//! early write before the 101 response is read.
//!
//! Unlike WebSocket there is no frame layer: after the 101 response every byte belongs to
//! the inner protocol. The request/response parser reads byte-by-byte so payload bytes that
//! follow the handshake are never over-read and lost.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ws::{base64_encode, expected_accept};

/// Maximum handshake head accepted.
const MAX_HTTP_HEAD: usize = 16 * 1024;
/// Maximum early-write threshold accepted.
pub const MAX_EARLY_DATA: usize = 8192;

/// HTTPUpgrade client/server settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUpgradeConfig {
    /// Request path; normalized to start with `/`.
    pub path: String,
    /// Expected Host header; when set, the server requires a matching host.
    pub host: Option<String>,
    /// Early-data threshold in bytes: when nonzero, a first write up to this size is sent
    /// immediately after the request head, before the 101 response is read (`0` disables).
    pub early_data: usize,
}

impl Default for HttpUpgradeConfig {
    fn default() -> Self {
        Self {
            path: "/".to_string(),
            host: None,
            early_data: 0,
        }
    }
}

impl HttpUpgradeConfig {
    /// Build settings from canonical transport fields.
    ///
    /// # Errors
    ///
    /// Returns an invalid-input error for CR/LF in the path or host, or a threshold above
    /// [`MAX_EARLY_DATA`].
    pub fn new(path: Option<&str>, host: Option<&str>, early_data: usize) -> io::Result<Self> {
        let config = Self {
            path: path.unwrap_or("/").to_string(),
            host: host.map(str::to_string),
            early_data,
        };
        config.validate()?;
        Ok(config)
    }

    /// The normalized request path, always starting with `/`.
    pub fn normalized_path(&self) -> String {
        let trimmed = self.path.trim();
        if trimmed.is_empty() {
            "/".to_string()
        } else if trimmed.starts_with('/') {
            trimmed.to_string()
        } else {
            format!("/{trimmed}")
        }
    }

    fn validate(&self) -> io::Result<()> {
        if self.early_data > MAX_EARLY_DATA {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "early_data {} exceeds the maximum {MAX_EARLY_DATA}",
                    self.early_data
                ),
            ));
        }
        if self.normalized_path().contains(['\r', '\n', ' ', '\t']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTPUpgrade path contains an illegal character",
            ));
        }
        if let Some(host) = &self.host
            && host.contains(['\r', '\n'])
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "HTTPUpgrade host contains CR or LF",
            ));
        }
        Ok(())
    }
}

/// Build the client upgrade request head.
///
/// # Errors
///
/// Returns an invalid-input error when settings or authority contain illegal characters.
pub fn handshake_request(
    config: &HttpUpgradeConfig,
    authority: &str,
    key: &str,
) -> io::Result<Vec<u8>> {
    config.validate()?;
    if authority.contains(['\r', '\n']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "authority contains CR or LF",
        ));
    }
    let host = config.host.as_deref().unwrap_or(authority);
    let target = config.normalized_path();
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    Ok(request.into_bytes())
}

/// Build the server 101 response head.
pub fn handshake_response(key: Option<&str>) -> Vec<u8> {
    let mut response =
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            .to_string();
    if let Some(key) = key {
        response.push_str(&format!(
            "Sec-WebSocket-Accept: {}\r\n",
            expected_accept(key)
        ));
    }
    response.push_str("\r\n");
    response.into_bytes()
}

fn generate_key() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| io::Error::other(format!("cannot generate HTTPUpgrade key: {error}")))?;
    Ok(base64_encode(&bytes, false, true))
}

/// Connect over an established stream, performing the upgrade and validating the 101 response.
///
/// # Errors
///
/// Returns an error when the server rejects the upgrade or the response is malformed.
pub async fn connect<S>(stream: S, config: &HttpUpgradeConfig, authority: &str) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_with_first_write(stream, config, authority, &[])
        .await
        .map(|(stream, _)| stream)
}

/// Connect and optionally write the first payload immediately after the request head, before
/// reading the 101 response.
///
/// Returns the raw upgraded stream and how many bytes of `first_write` were written early
/// (all of them when non-empty and within `config.early_data`, otherwise zero).
///
/// # Errors
///
/// Returns an error when the server rejects the upgrade or the response is malformed.
pub async fn connect_with_first_write<S>(
    mut stream: S,
    config: &HttpUpgradeConfig,
    authority: &str,
    first_write: &[u8],
) -> io::Result<(S, usize)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let key = generate_key()?;
    let request = handshake_request(config, authority, &key)?;
    stream.write_all(&request).await?;
    let early = !first_write.is_empty() && first_write.len() <= config.early_data;
    if early {
        stream.write_all(first_write).await?;
    }
    stream.flush().await?;

    let head = read_http_head(&mut stream).await?;
    let (status, headers) = parse_response_head(&head)?;
    if status != 101 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTPUpgrade answered with HTTP {status}"),
        ));
    }
    if !header_equals(&headers, "upgrade", "websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTPUpgrade response lacks Upgrade: websocket",
        ));
    }
    if !header_equals(&headers, "connection", "upgrade") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTPUpgrade response lacks Connection: Upgrade",
        ));
    }
    let accept = header_first(&headers, "sec-websocket-accept").unwrap_or("");
    if accept != expected_accept(&key) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTPUpgrade Sec-WebSocket-Accept does not match the key",
        ));
    }
    Ok((stream, if early { first_write.len() } else { 0 }))
}

/// Accept an upgrade request and return the raw upgraded stream.
///
/// Validation checks the method, path, configured host, `Connection: Upgrade`,
/// `Upgrade: websocket` and `Sec-WebSocket-Version: 13` when present. A rejected request gets
/// an HTTP error response and returns an error.
///
/// # Errors
///
/// Returns an error for a malformed or rejected upgrade request.
pub async fn accept<S>(mut stream: S, config: &HttpUpgradeConfig) -> io::Result<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    config.validate()?;
    let head = match read_http_head(&mut stream).await {
        Ok(head) => head,
        Err(error) => return Err(error),
    };
    let (request_line, headers) = match parse_request_head(&head) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(error);
        }
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let expected_path = config.normalized_path();
    let target_path = target.split_once('?').map_or(target, |(path, _)| path);
    if method != "GET" || target_path != expected_path {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTPUpgrade path `{target_path}` does not match `{expected_path}`"),
        ));
    }
    if let Some(expected) = &config.host {
        let actual = header_first(&headers, "host").unwrap_or("");
        let ok = actual.eq_ignore_ascii_case(expected)
            || actual
                .strip_prefix(expected.as_str())
                .is_some_and(|rest| rest.starts_with(':'));
        if !ok {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPUpgrade Host does not match the configured host",
            ));
        }
    }
    if !header_equals(&headers, "connection", "upgrade")
        || !header_equals(&headers, "upgrade", "websocket")
    {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request is not an HTTPUpgrade handshake",
        ));
    }
    if let Some(version) = header_first(&headers, "sec-websocket-version")
        && version != "13"
    {
        let _ = stream
            .write_all(b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported Sec-WebSocket-Version",
        ));
    }
    let response = handshake_response(header_first(&headers, "sec-websocket-key"));
    stream.write_all(&response).await?;
    stream.flush().await?;
    Ok(stream)
}

fn header_first<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_equals(headers: &[(String, String)], name: &str, expected: &str) -> bool {
    headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case(name)
            && value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(expected))
    })
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0_u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTPUpgrade handshake head exceeds 16 KiB",
            ));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn parse_http_lines(head: &[u8]) -> io::Result<(String, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let first = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP start line"))?
        .to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header",
            ));
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok((first, headers))
}

fn parse_response_head(head: &[u8]) -> io::Result<(u16, Vec<(String, String)>)> {
    let (status_line, headers) = parse_http_lines(head)?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let status_text = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not an HTTP/1.x response",
        ));
    }
    let status = status_text
        .parse::<u16>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status"))?;
    Ok((status, headers))
}

fn parse_request_head(head: &[u8]) -> io::Result<(String, Vec<(String, String)>)> {
    let (request_line, headers) = parse_http_lines(head)?;
    let mut parts = request_line.split_whitespace();
    if parts.next().is_none()
        || parts.next().is_none()
        || !parts
            .next()
            .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    Ok((request_line, headers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::{TcpListener, TcpStream};

    const FIXTURE: &str = include_str!("../../../tests/fixtures/transports/httpupgrade.json");

    fn config() -> HttpUpgradeConfig {
        HttpUpgradeConfig::new(Some("/up"), Some("cdn.example.com"), 1024).expect("config")
    }

    #[test]
    fn request_and_response_match_the_pinned_fixture() {
        let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture JSON");
        let key = fixture["key"].as_str().expect("key");
        let accept = fixture["accept"].as_str().expect("accept");
        assert_eq!(expected_accept(key), accept);
        let request = handshake_request(&config(), "cdn.example.com", key).expect("request");
        let request = String::from_utf8(request).expect("utf8");
        assert!(request.starts_with("GET /up HTTP/1.1\r\nHost: cdn.example.com\r\n"));
        assert!(request.contains("Connection: Upgrade\r\n"));
        assert!(request.contains("Upgrade: websocket\r\n"));
        assert!(request.contains(&format!("Sec-WebSocket-Key: {key}\r\n")));
        assert!(request.contains("Sec-WebSocket-Version: 13\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
        let response = String::from_utf8(handshake_response(Some(key))).expect("response");
        assert!(response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(response.contains(&format!("Sec-WebSocket-Accept: {accept}\r\n")));

        let (status, headers) = parse_response_head(response.as_bytes()).expect("parses");
        assert_eq!(status, 101);
        assert!(header_equals(&headers, "upgrade", "websocket"));
        assert!(header_equals(&headers, "connection", "upgrade"));
        assert!(
            parse_response_head(b"HTTP/1.1 200 OK\r\n\r\n")
                .expect("parses")
                .0
                == 200
        );
        assert!(parse_response_head(b"not-http\r\n\r\n").is_err());
        assert!(parse_request_head(b"GET /up HTTP/1.1\r\nHost: x\r\n\r\n").is_ok());
        assert!(parse_request_head(b"GET /up\r\n\r\n").is_err());
    }

    async fn echo_server(config: HttpUpgradeConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut stream = accept(tcp, &config).await.expect("upgrade");
            let mut buffer = vec![0_u8; 1024];
            loop {
                let read = stream.read(&mut buffer).await.expect("server read");
                if read == 0 {
                    break;
                }
                stream
                    .write_all(&buffer[..read])
                    .await
                    .expect("server write");
            }
            let _ = stream.shutdown().await;
        });
        (address, task)
    }

    #[tokio::test]
    async fn upgrade_relays_bytes_with_and_without_early_write() {
        let (address, server) = echo_server(config()).await;
        let tcp = TcpStream::connect(address).await.expect("connect");
        let early = b"early-upgrade-bytes";
        let (mut client, consumed) =
            connect_with_first_write(tcp, &config(), "cdn.example.com", early)
                .await
                .expect("upgrade");
        assert_eq!(consumed, early.len());
        client.write_all(b" later").await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(&echoed[..early.len()], early);
        assert_eq!(&echoed[early.len()..], b" later");
        server.await.expect("server task");

        let (address, server) = echo_server(config()).await;
        let tcp = TcpStream::connect(address).await.expect("connect");
        let oversized = vec![b'x'; 1025];
        let (mut client, consumed) =
            connect_with_first_write(tcp, &config(), "cdn.example.com", &oversized)
                .await
                .expect("upgrade");
        assert_eq!(consumed, 0);
        client.write_all(&oversized).await.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        client.read_to_end(&mut echoed).await.expect("read");
        assert_eq!(echoed, oversized);
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn early_write_is_sent_before_the_client_reads_the_101_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            let head = read_http_head(&mut tcp).await.expect("request head");
            let key = String::from_utf8_lossy(&head)
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| value.trim().to_string())
                })
                .expect("key");
            let mut early = [0_u8; 12];
            tcp.read_exact(&mut early)
                .await
                .expect("early data arrives before response");
            assert_eq!(&early, b"early-before");
            tcp.write_all(&handshake_response(Some(&key)))
                .await
                .expect("response");
            tcp.write_all(b"after-101").await.expect("payload");
        });
        let tcp = TcpStream::connect(address).await.expect("connect");
        let mut config = config();
        config.early_data = 64;
        let (mut client, consumed) =
            connect_with_first_write(tcp, &config, "cdn.example.com", b"early-before")
                .await
                .expect("upgrade");
        assert_eq!(consumed, 12);
        let mut payload = Vec::new();
        client.read_to_end(&mut payload).await.expect("read");
        assert_eq!(payload, b"after-101");
        server.await.expect("server task");
    }

    #[tokio::test]
    async fn wrong_path_and_bad_response_are_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server_config = config();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let error = accept(tcp, &server_config).await.expect_err("wrong path");
            assert!(error.to_string().contains("/up"), "{error}");
        });
        let tcp = TcpStream::connect(address).await.expect("connect");
        let wrong =
            HttpUpgradeConfig::new(Some("/other"), Some("cdn.example.com"), 0).expect("config");
        let error = connect(tcp, &wrong, "cdn.example.com")
            .await
            .expect_err("mismatch");
        assert!(error.to_string().contains("404") || error.to_string().contains("101"));
        server.await.expect("server task");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.expect("accept");
            let _ = read_http_head(&mut tcp).await.expect("head");
            tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n")
                .await
                .expect("response");
        });
        let tcp = TcpStream::connect(address).await.expect("connect");
        let error = connect(tcp, &config(), "cdn.example.com")
            .await
            .expect_err("bad accept");
        assert!(error.to_string().contains("Accept"), "{error}");
        server.await.expect("server task");
    }
}
