//! Local HTTP accepts authenticated, read-only requests from native clients only.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::{McpServer, rpc_error};

/// Digest of the dedicated local bearer credential. Never use a provider key.
pub struct HttpToken([u8; 32]);

impl HttpToken {
    /// Accept a token encoded as exactly 64 hexadecimal digits.
    pub fn new(value: String) -> Option<Self> {
        let value = Zeroizing::new(value);
        (value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| Self(Sha256::digest(value.as_bytes()).into()))
    }

    fn accepts(&self, header: &str) -> bool {
        let Some(value) = header.strip_prefix("Bearer ") else {
            return false;
        };
        let candidate: [u8; 32] = Sha256::digest(value.as_bytes()).into();
        bool::from(self.0.ct_eq(&candidate))
    }
}

fn allowed_tool(name: &Value) -> bool {
    matches!(name.as_str(), Some("profile.validate" | "protocol.select"))
}

/// Dispatch an already authenticated local request. Only stateless tools are available.
pub fn handle_http_request(
    method: &str,
    path: &str,
    body: &[u8],
    server: &mut McpServer,
) -> (u16, String) {
    if method != "POST" {
        return (
            405,
            rpc_error(Value::Null, -32600, "use POST /mcp", None).to_string(),
        );
    }
    if path != "/mcp" {
        return (
            404,
            rpc_error(Value::Null, -32601, "unknown path", None).to_string(),
        );
    }
    let request: Value = match serde_json::from_slice(body) {
        Ok(request) => request,
        Err(error) => {
            return (
                400,
                rpc_error(Value::Null, -32700, &format!("parse error: {error}"), None).to_string(),
            );
        }
    };
    match request["method"].as_str() {
        Some("tools/list") => {
            let mut tools = McpServer::tool_definitions();
            if let Some(list) = tools.as_array_mut() {
                list.retain(|tool| allowed_tool(&tool["name"]));
            }
            return (
                200,
                serde_json::json!({"jsonrpc":"2.0","id":request["id"],"result":{"tools":tools}})
                    .to_string(),
            );
        }
        Some("tools/call") if allowed_tool(&request["params"]["name"]) => {}
        Some(
            "initialize" | "notifications/initialized" | "ping" | "prompts/list" | "resources/list",
        ) => {}
        _ => {
            return (
                403,
                rpc_error(Value::Null, -32601, "local read-only MCP", None).to_string(),
            );
        }
    }
    match server.handle(&request) {
        Some(response) => (200, response.to_string()),
        None => (202, String::new()),
    }
}

/// Serve the MCP HTTP endpoint until the listener fails.
///
/// # Errors
///
/// Returns an I/O error for accept/read/write failures.
pub fn serve_http(
    listener: std::net::TcpListener,
    server: Arc<Mutex<McpServer>>,
    token: HttpToken,
) -> io::Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local MCP requires loopback",
        ));
    }
    let token = Arc::new(token);
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("ordonnanz-mcp: accept failed: {error}");
                continue;
            }
        };
        // Each worker owns one token reference until its connection closes.
        if Arc::strong_count(&token) > 16 {
            continue;
        }
        let token = Arc::clone(&token);
        let server = Arc::clone(&server);
        std::thread::Builder::new().spawn(move || {
            let _ = handle_http_connection(stream, &server, &token);
        })?;
    }
    Ok(())
}

fn parse_headers(
    head: &str,
    address: std::net::SocketAddr,
    token: &HttpToken,
) -> Result<usize, u16> {
    let mut lines = head.split("\r\n");
    if lines.next() != Some("POST /mcp HTTP/1.1") {
        return Err(400);
    }
    let mut auth = None;
    let mut host = None;
    let mut length = None;
    let mut media = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(400_u16)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(400);
        }
        let field = match name.to_ascii_lowercase().as_str() {
            "authorization" => &mut auth,
            "host" => &mut host,
            "content-length" => &mut length,
            "content-type" => &mut media,
            "origin" => return Err(403),
            "transfer-encoding" => return Err(400),
            _ => continue,
        };
        if field.replace(value.trim()).is_some() {
            return Err(400);
        }
    }
    if !host
        .is_some_and(|h| h == address.to_string() || h == format!("localhost:{}", address.port()))
    {
        return Err(403);
    }
    if !auth.is_some_and(|a| token.accepts(a)) {
        return Err(401);
    }
    if !media.is_some_and(|m| {
        m.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return Err(415);
    }
    let size = length
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<usize>().ok())
        .ok_or(400_u16)?;
    if size > 1024 * 1024 {
        return Err(413);
    }
    Ok(size)
}

fn handle_http_connection(
    mut stream: std::net::TcpStream,
    server: &Mutex<McpServer>,
    token: &HttpToken,
) -> io::Result<()> {
    let timeout = std::time::Duration::from_secs(10);
    let start = std::time::Instant::now();
    stream.set_write_timeout(Some(timeout))?;
    let mut buffer = Zeroizing::new(Vec::with_capacity(16 * 1024 + 1024));
    let mut chunk = Zeroizing::new([0_u8; 1024]);
    let mut offset = 0;
    let header_end = loop {
        if let Some(position) = buffer[offset..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            break offset + position;
        }
        if buffer.len() >= 16 * 1024 {
            return write_http(&mut stream, 400, "{}");
        }
        offset = buffer.len().saturating_sub(3);
        stream.set_read_timeout(Some(timeout.saturating_sub(start.elapsed())))?;
        let read = stream.read(&mut chunk[..])?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let Ok(head) = std::str::from_utf8(&buffer[..header_end]) else {
        return write_http(&mut stream, 400, "{}");
    };
    let size = match parse_headers(head, stream.local_addr()?, token) {
        Ok(size) => size,
        Err(status) => return write_http(&mut stream, status, "{}"),
    };
    let initial = &buffer[header_end + 4..];
    if initial.len() > size {
        return write_http(&mut stream, 400, "{}");
    }
    let mut body = Zeroizing::new(vec![0; size]);
    body[..initial.len()].copy_from_slice(initial);
    let mut received = initial.len();
    while received < size {
        stream.set_read_timeout(Some(timeout.saturating_sub(start.elapsed())))?;
        let n = stream.read(&mut body[received..])?;
        if n == 0 {
            return write_http(&mut stream, 400, "{}");
        }
        received += n;
    }
    let method = "POST";
    let path = "/mcp";
    let (status, response) = {
        let mut guard = match server.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        handle_http_request(method, path, &body, &mut guard)
    };
    write_http(&mut stream, status, &response)
}

fn write_http(stream: &mut std::net::TcpStream, status: u16, body: &str) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        415 => "Unsupported Media Type",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    };
    let challenge = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n{challenge}Cache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    stream.shutdown(std::net::Shutdown::Write)?;
    if status >= 400 {
        // A rejected request may still be arriving. Let the peer see the response
        // before closing, without allocating or parsing the rejected body.
        let budget = std::time::Duration::from_millis(200);
        let start = std::time::Instant::now();
        let mut discard = Zeroizing::new([0_u8; 4096]);
        for _ in 0..256 {
            let Some(remaining) = budget.checked_sub(start.elapsed()) else {
                break;
            };
            stream.set_read_timeout(Some(remaining))?;
            if !matches!(stream.read(&mut discard[..]), Ok(n) if n > 0) {
                break;
            }
        }
    }
    Ok(())
}
