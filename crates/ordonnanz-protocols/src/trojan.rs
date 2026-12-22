//! Trojan: password authentication, CONNECT and UDP associate over any byte stream.
//!
//! The protocol assumes TLS underneath and is deliberately written against a generic
//! `AsyncRead + AsyncWrite`, so it is testable over a duplex and can be carried by whichever
//! TLS provider ADR-0007 settles on.
//!
//! Invariants: the password is compared in constant time, a malformed request returns the
//! bytes already read so the caller can fall back to a real web server, and UDP framing is
//! length-checked before a payload is allocated.

use std::io;

use ordonnanz_core::Target;
use ordonnanz_core::crypto::{self, HashAlgorithm};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::address;

/// CONNECT: carry a TCP stream to the target.
pub const CMD_CONNECT: u8 = 0x01;
/// UDP ASSOCIATE: carry datagrams for the target.
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;

/// What the client asks the server to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Open a TCP stream.
    Connect,
    /// Relay datagrams.
    UdpAssociate,
}

impl Command {
    /// The one-byte code on the wire.
    pub const fn code(self) -> u8 {
        match self {
            Self::Connect => CMD_CONNECT,
            Self::UdpAssociate => CMD_UDP_ASSOCIATE,
        }
    }

    /// Parse the one-byte code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            CMD_CONNECT => Some(Self::Connect),
            CMD_UDP_ASSOCIATE => Some(Self::UdpAssociate),
            _ => None,
        }
    }
}

/// A client request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// What to do with the connection.
    pub command: Command,
    /// Where to send it.
    pub target: Target,
}

/// The result of the server-side handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeOutcome {
    /// The request authenticated and was parsed.
    Authenticated(Request),
    /// The connection is not Trojan; `buffered` holds every byte read so the caller can
    /// replay them to a fallback server.
    Rejected {
        /// Bytes consumed while trying to authenticate.
        buffered: Vec<u8>,
    },
}

/// `hex(SHA-224(password))`, the credential Trojan sends.
pub fn password_hash(password: &str) -> String {
    let digest = crypto::hash(HashAlgorithm::Sha224, password.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Write the client handshake: credential, command, target, then the two line breaks that
/// end the header.
///
/// # Errors
///
/// Returns an I/O error when the write fails, and [`io::ErrorKind::InvalidInput`] when the
/// target cannot be encoded.
pub async fn client_handshake<S>(
    stream: &mut S,
    password: &str,
    request: &Request,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut header = Vec::with_capacity(64 + 1 + 259 + 2);
    header.extend_from_slice(password_hash(password).as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(request.command.code());
    header.extend_from_slice(
        &address::encode(&request.target)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
    );
    header.extend_from_slice(b"\r\n");

    stream.write_all(&header).await?;
    stream.flush().await
}

/// Read the server's acceptance: a bare CRLF.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] when the server answers with anything else, which
/// is how a Trojan server reports a failed connection.
pub async fn client_expect_accept<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut response = [0_u8; 2];
    stream.read_exact(&mut response).await?;
    if response == *b"\r\n" {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "trojan server did not accept the request",
    ))
}

/// Answer an accepted request with CRLF.
///
/// # Errors
///
/// Returns the write error.
pub async fn server_accept<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

/// Authenticate and parse a request.
///
/// # Errors
///
/// Returns an I/O error only for a real transport failure. A wrong password or a malformed
/// request is [`HandshakeOutcome::Rejected`], with the bytes already read.
pub async fn server_handshake<S>(stream: &mut S, password: &str) -> io::Result<HandshakeOutcome>
where
    S: AsyncRead + Unpin,
{
    Ok(
        match handshake_against(stream, &[password_hash(password)]).await? {
            IndexedHandshake::Authenticated { request, .. } => {
                HandshakeOutcome::Authenticated(request)
            }
            IndexedHandshake::Rejected { buffered } => HandshakeOutcome::Rejected { buffered },
        },
    )
}

/// Outcome of a multi-credential handshake that reports which credential matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexedHandshake {
    /// The credential at this index in the offered list matched.
    Authenticated {
        /// The parsed request.
        request: Request,
        /// Index into the offered credential list.
        credential: usize,
    },
    /// Wrong credential or malformed request; the bytes already read are kept for fallback.
    Rejected {
        /// Bytes read before the request was rejected.
        buffered: Vec<u8>,
    },
}

/// Authenticate against any of several passwords, such as an inbound credential plus its
/// clients' credentials.
///
/// Every candidate is compared, without stopping at the first match, so the time taken does
/// not reveal which credential matched.
///
/// # Errors
///
/// Returns an I/O error only for a real transport failure.
pub async fn server_handshake_any<S>(
    stream: &mut S,
    passwords: &[String],
) -> io::Result<HandshakeOutcome>
where
    S: AsyncRead + Unpin,
{
    Ok(match server_handshake_matching(stream, passwords).await? {
        IndexedHandshake::Authenticated { request, .. } => HandshakeOutcome::Authenticated(request),
        IndexedHandshake::Rejected { buffered } => HandshakeOutcome::Rejected { buffered },
    })
}

/// Authenticate against any of several passwords and report which one matched.
///
/// # Errors
///
/// Returns an I/O error only for a real transport failure.
pub async fn server_handshake_matching<S>(
    stream: &mut S,
    passwords: &[String],
) -> io::Result<IndexedHandshake>
where
    S: AsyncRead + Unpin,
{
    let hashes: Vec<String> = passwords
        .iter()
        .map(|password| password_hash(password))
        .collect();
    handshake_against(stream, &hashes).await
}

async fn handshake_against<S>(stream: &mut S, hashes: &[String]) -> io::Result<IndexedHandshake>
where
    S: AsyncRead + Unpin,
{
    let mut buffered = Vec::new();

    let credential = match read_line(stream, &mut buffered, 56).await? {
        Some(line) => line,
        None => return Ok(IndexedHandshake::Rejected { buffered }),
    };

    let mut matched: Option<usize> = None;
    for (index, expected) in hashes.iter().enumerate() {
        let equal = credential.len() == expected.len()
            && bool::from(credential.as_bytes().ct_eq(expected.as_bytes()));
        if equal && matched.is_none() {
            matched = Some(index);
        }
    }
    let Some(credential) = matched else {
        return Ok(IndexedHandshake::Rejected { buffered });
    };

    let Some(command) = Command::from_code(read_byte(stream, &mut buffered).await?) else {
        return Ok(IndexedHandshake::Rejected { buffered });
    };
    let Some(target) = read_address(stream, &mut buffered).await? else {
        return Ok(IndexedHandshake::Rejected { buffered });
    };

    let mut end = [0_u8; 2];
    if stream.read_exact(&mut end).await.is_err() || end != *b"\r\n" {
        buffered.extend_from_slice(&end);
        return Ok(IndexedHandshake::Rejected { buffered });
    }

    Ok(IndexedHandshake::Authenticated {
        request: Request { command, target },
        credential,
    })
}

/// Write one UDP datagram: target, length, CRLF, payload.
///
/// # Errors
///
/// Returns an I/O error on write failure, and [`io::ErrorKind::InvalidInput`] for a target
/// that cannot be encoded or a payload longer than 65535 bytes.
pub async fn write_datagram<S>(stream: &mut S, target: &Target, payload: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let length = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "datagram exceeds 65535 bytes"))?;

    let mut frame = Vec::with_capacity(259 + 4 + payload.len());
    frame.extend_from_slice(
        &address::encode(target)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
    );
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(payload);

    stream.write_all(&frame).await?;
    stream.flush().await
}

/// Read one UDP datagram.
///
/// # Errors
///
/// Returns an I/O error when the frame is truncated or the address is invalid.
pub async fn read_datagram<S>(stream: &mut S) -> io::Result<(Target, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut buffered = Vec::new();
    let target = read_address(stream, &mut buffered)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid datagram address"))?;

    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).await?;
    let length = usize::from(u16::from_be_bytes(length));

    let mut end = [0_u8; 2];
    stream.read_exact(&mut end).await?;
    if end != *b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "datagram header does not end with CRLF",
        ));
    }

    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).await?;
    Ok((target, payload))
}

async fn read_byte<S>(stream: &mut S, buffered: &mut Vec<u8>) -> io::Result<u8>
where
    S: AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).await?;
    buffered.push(byte[0]);
    Ok(byte[0])
}

/// Read a CRLF-terminated line of at most `limit` characters, excluding the line break.
async fn read_line<S>(
    stream: &mut S,
    buffered: &mut Vec<u8>,
    limit: usize,
) -> io::Result<Option<String>>
where
    S: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    loop {
        let byte = read_byte(stream, buffered).await?;
        if byte == b'\r' {
            let next = read_byte(stream, buffered).await?;
            if next == b'\n' && line.len() <= limit {
                return Ok(String::from_utf8(line).ok());
            }
            return Ok(None);
        }
        if line.len() >= limit {
            return Ok(None);
        }
        line.push(byte);
    }
}

/// Read ATYP, address and port, returning `None` when the encoding is not usable.
async fn read_address<S>(stream: &mut S, buffered: &mut Vec<u8>) -> io::Result<Option<Target>>
where
    S: AsyncRead + Unpin,
{
    let address_type = read_byte(stream, buffered).await?;
    let mut encoded = vec![address_type];
    let rest = match address_type {
        1 => 4,
        3 => {
            let length = read_byte(stream, buffered).await?;
            encoded.push(length);
            usize::from(length)
        }
        4 => 16,
        _ => return Ok(None),
    };
    let mut bytes = vec![0_u8; rest];
    stream.read_exact(&mut bytes).await?;
    encoded.extend_from_slice(&bytes);
    buffered.extend_from_slice(&bytes);

    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).await?;
    encoded.extend_from_slice(&port);
    buffered.extend_from_slice(&port);

    Ok(address::decode(&encoded).ok().map(|(target, _)| target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_core::Host;
    use std::net::Ipv4Addr;
    use tokio::io::duplex;

    fn target() -> Target {
        Target::new(Host::Domain("example.com".to_string()), 443)
    }

    #[test]
    fn the_password_hash_matches_sha224() {
        assert_eq!(
            password_hash("password"),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[tokio::test]
    async fn the_matching_credential_index_is_reported() {
        let (mut client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut server = server;
            let passwords = vec!["first".to_string(), "second".to_string()];
            server_handshake_matching(&mut server, &passwords).await
        });
        let request = Request {
            command: Command::Connect,
            target: Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 5)), 443),
        };
        client_handshake(&mut client, "second", &request)
            .await
            .expect("handshake");
        let outcome = server_task.await.expect("task").expect("outcome");
        assert_eq!(
            outcome,
            IndexedHandshake::Authenticated {
                request,
                credential: 1
            }
        );
    }

    #[tokio::test]
    async fn a_second_password_also_authenticates() {
        let (mut client, server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut server = server;
            let passwords = vec!["first".to_string(), "second".to_string()];
            server_handshake_any(&mut server, &passwords).await
        });
        let request = Request {
            command: Command::Connect,
            target: Target::new(Host::Ipv4(Ipv4Addr::new(203, 0, 113, 5)), 443),
        };
        client_handshake(&mut client, "second", &request)
            .await
            .expect("handshake");
        let outcome = server_task.await.expect("task").expect("outcome");
        assert_eq!(outcome, HandshakeOutcome::Authenticated(request));
    }

    #[tokio::test]
    async fn a_connect_request_authenticates() {
        let (mut client, mut server) = duplex(4096);
        let request = Request {
            command: Command::Connect,
            target: target(),
        };

        let server_task = tokio::spawn(async move {
            let outcome = server_handshake(&mut server, "password")
                .await
                .expect("handshake reads");
            server_accept(&mut server).await.expect("accepts");
            outcome
        });

        client_handshake(&mut client, "password", &request)
            .await
            .expect("client handshake writes");
        client_expect_accept(&mut client)
            .await
            .expect("server accepts");

        let outcome = server_task.await.expect("server task");
        assert_eq!(outcome, HandshakeOutcome::Authenticated(request));
    }

    #[tokio::test]
    async fn a_udp_associate_request_authenticates() {
        let (mut client, mut server) = duplex(4096);
        let request = Request {
            command: Command::UdpAssociate,
            target: target(),
        };

        let server_task = tokio::spawn(async move {
            server_handshake(&mut server, "password")
                .await
                .expect("handshake reads")
        });
        client_handshake(&mut client, "password", &request)
            .await
            .expect("client handshake writes");

        assert_eq!(
            server_task.await.expect("server task"),
            HandshakeOutcome::Authenticated(request)
        );
    }

    #[tokio::test]
    async fn a_wrong_password_is_rejected_with_the_bytes_already_read() {
        let (mut client, mut server) = duplex(4096);
        let request = Request {
            command: Command::Connect,
            target: target(),
        };

        let server_task = tokio::spawn(async move {
            server_handshake(&mut server, "right-password")
                .await
                .expect("handshake reads")
        });
        client_handshake(&mut client, "wrong-password", &request)
            .await
            .expect("client handshake writes");

        match server_task.await.expect("server task") {
            HandshakeOutcome::Rejected { buffered } => {
                let text = String::from_utf8_lossy(&buffered);
                assert!(text.starts_with(&password_hash("wrong-password")));
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_garbage_client_is_rejected_instead_of_closing() {
        let (mut client, mut server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            server_handshake(&mut server, "password")
                .await
                .expect("handshake reads")
        });

        client
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .expect("client writes");
        assert!(matches!(
            server_task.await.expect("server task"),
            HandshakeOutcome::Rejected { .. }
        ));
    }

    #[tokio::test]
    async fn datagrams_round_trip_both_ways() {
        let (mut client, mut server) = duplex(4096);

        let server_task = tokio::spawn(async move {
            let first = read_datagram(&mut server).await.expect("reads a datagram");
            write_datagram(&mut server, &first.0, b"pong")
                .await
                .expect("writes a datagram");
            first
        });

        write_datagram(&mut client, &target(), b"ping")
            .await
            .expect("writes a datagram");
        let (echo_target, payload) = read_datagram(&mut client).await.expect("reads a datagram");

        let (sent_target, sent_payload) = server_task.await.expect("server task");
        assert_eq!(sent_target, target());
        assert_eq!(sent_payload, b"ping");
        assert_eq!(echo_target, target());
        assert_eq!(payload, b"pong");
    }

    #[tokio::test]
    async fn a_short_response_is_an_error() {
        let (mut client, mut server) = duplex(64);

        let server_task = tokio::spawn(async move {
            let mut expected = [0_u8; 2];
            server.read_exact(&mut expected).await.expect("reads");
            server.write_all(b"\r").await.expect("writes");
            drop(server);
        });

        client.write_all(b"\r\n").await.expect("writes");
        assert!(client_expect_accept(&mut client).await.is_err());
        server_task.await.expect("server task");
    }
}
