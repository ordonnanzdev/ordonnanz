//! The probes that turn a configuration claim into evidence.
//!
//! Three measurements, each with a timeout and no external dependency:
//!
//! - a DNS query, whose answer source is the resolver that actually answered (LI-4);
//! - a STUN binding request, whose mapped address is the egress the internet sees (LI-11);
//! - a TCP canary that echoes a 1400-byte payload, which proves the path carries a full
//!   packet without relying on Path MTU Discovery (LI-13).
//!
//! Invariants: every probe is bounded by the caller's timeout, a malformed response is an
//! error rather than a guess, and no probe sends user traffic or a stable identifier.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

/// What a DNS probe observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsObservation {
    /// Address the answer came from, which is the resolver that really answered.
    pub source: SocketAddr,
    /// A records in the answer section.
    pub answers: Vec<Ipv4Addr>,
}

/// A STUN binding result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunObservation {
    /// Public address the STUN server saw.
    pub mapped: SocketAddr,
}

/// Ask `server` for the A records of `name`.
///
/// # Errors
///
/// Returns an I/O error on timeout or socket failure, and an invalid-data error for a
/// response that is not a DNS answer.
pub fn dns_query_a(
    server: SocketAddr,
    name: &str,
    timeout: Duration,
) -> std::io::Result<DnsObservation> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;

    let transaction = transaction_id();
    let query = build_query(transaction, name)?;
    socket.send_to(&query, server)?;

    let mut buffer = [0_u8; 512];
    let (length, source) = socket.recv_from(&mut buffer)?;
    let answers = parse_answer(transaction, &buffer[..length])?;
    Ok(DnsObservation { source, answers })
}

/// Check the tunnel's loopback resolver. Dropping this future closes the probe socket.
///
/// # Errors
///
/// Returns an error on timeout, a malformed reply or an answer without IPv4 records.
pub async fn check_local_dns(port: u16, name: &str, timeout: Duration) -> std::io::Result<()> {
    if local_dns_answers(port, name, timeout).await?.is_empty() {
        return Err(invalid("local DNS returned no IPv4 answers"));
    }
    Ok(())
}

/// Ask the tunnel's IPv4 loopback resolver and return its A records.
///
/// # Errors
///
/// Returns an error on timeout, an invalid name or a malformed DNS reply.
pub async fn local_dns_answers(
    port: u16,
    name: &str,
    timeout: Duration,
) -> std::io::Result<Vec<Ipv4Addr>> {
    let transaction = transaction_id();
    let query = build_query(transaction, name)?;
    let exchange = async {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        socket.connect((Ipv4Addr::LOCALHOST, port)).await?;
        socket.send(&query).await?;
        let mut buffer = [0; 4096];
        let length = socket.recv(&mut buffer).await?;
        parse_answer(transaction, &buffer[..length])
    };
    tokio::time::timeout(timeout, exchange).await.map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "tunnel DNS check timed out")
    })?
}

/// Read the egress address a STUN server observes.
///
/// # Errors
///
/// Returns an I/O error on timeout, and an invalid-data error when the response carries no
/// mapped address.
pub fn stun_binding(server: SocketAddr, timeout: Duration) -> std::io::Result<StunObservation> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;

    let (request, transaction) = stun_request();
    socket.send_to(&request, server)?;

    let mut buffer = [0_u8; 512];
    let (length, _source) = socket.recv_from(&mut buffer)?;
    let mapped = parse_stun_mapped(&buffer[..length], &transaction)?;
    Ok(StunObservation { mapped })
}

/// Read the tunnel egress by sending the STUN binding request through a VLESS UDP
/// association over the configured outbound (including REALITY/XHTTP).
///
/// # Errors
///
/// Returns an I/O error on timeout, outbound failure, or a malformed STUN response.
pub async fn stun_binding_through_outbound(
    config: &crate::connector::OutboundConfig,
    server: SocketAddr,
    timeout: Duration,
) -> std::io::Result<StunObservation> {
    let host = match server.ip() {
        IpAddr::V4(address) => ordonnanz_core::Host::Ipv4(address),
        IpAddr::V6(address) => ordonnanz_core::Host::Ipv6(address),
    };
    let target = ordonnanz_core::Target::new(host, server.port());
    let exchange = async {
        let mut client = crate::connector::connect_outbound_udp(config, target)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let (request, transaction) = stun_request();
        client
            .send(&request)
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let response = client
            .recv()
            .await
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        let mapped = parse_stun_mapped(&response, &transaction)?;
        Ok::<StunObservation, std::io::Error>(StunObservation { mapped })
    };
    match tokio::time::timeout(timeout, exchange).await {
        Ok(result) => result,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "tunnel STUN probe timed out",
        )),
    }
}

fn stun_request() -> (Vec<u8>, [u8; 12]) {
    let mut transaction = [0_u8; 12];
    for (chunk, slot) in transaction.chunks_mut(4).enumerate() {
        let word = u32::from(transaction_id()).rotate_left((chunk as u32) * 7);
        slot.copy_from_slice(&word.to_be_bytes());
    }
    let mut request = Vec::with_capacity(20);
    request.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    request.extend_from_slice(&0x2112_A442_u32.to_be_bytes());
    request.extend_from_slice(&transaction);
    (request, transaction)
}
/// Send a payload to a TCP canary and require the echo back.
///
/// # Errors
///
/// Returns an I/O error on timeout, connection failure, or an incomplete or mismatched echo.
pub fn canary_transfer(
    server: SocketAddr,
    payload: usize,
    timeout: Duration,
) -> std::io::Result<usize> {
    let mut stream = TcpStream::connect_timeout(&server, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let body = canary_payload(payload);
    stream.write_all(&body)?;
    stream.shutdown(std::net::Shutdown::Write)?;

    // An echo server can keep the connection open after delivering the reply.
    // The full matching payload is the evidence. The peer's FIN is independent.
    let mut echoed = vec![0; payload];
    stream.read_exact(&mut echoed)?;
    verify_canary_echo(&body, &echoed)
}

/// Send a TCP canary and verify the full echo using a cancellable socket.
///
/// The caller supplies the deadline so multiple attempts can share one budget.
///
/// # Errors
///
/// Returns an I/O error when the exchange fails or the reply differs from the payload.
pub async fn canary_transfer_async(server: SocketAddr, payload: usize) -> std::io::Result<usize> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(server).await?;
    let body = canary_payload(payload);
    stream.write_all(&body).await?;
    stream.shutdown().await?;
    let mut echoed = vec![0; payload];
    stream.read_exact(&mut echoed).await?;
    verify_canary_echo(&body, &echoed)
}

fn canary_payload(size: usize) -> Vec<u8> {
    let mut body = vec![0x5A_u8; size];
    // Line-delimited echo servers flush on a newline.
    if let Some(last) = body.last_mut() {
        *last = b'\n';
    }
    body
}

fn verify_canary_echo(body: &[u8], echoed: &[u8]) -> std::io::Result<usize> {
    if echoed != body {
        return Err(invalid("canary reply did not match the probe payload"));
    }
    Ok(echoed.len())
}

fn transaction_id() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0x4A21);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn build_query(transaction: u16, name: &str) -> std::io::Result<Vec<u8>> {
    if name.is_empty() || name.len() > 253 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "domain name must be 1 to 253 bytes",
        ));
    }

    let mut query = Vec::with_capacity(12 + name.len() + 6);
    query.extend_from_slice(&transaction.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00]);
    query.extend_from_slice(&[0x00, 0x01]);
    query.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "each label must be 1 to 63 bytes",
            ));
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(query)
}

fn parse_answer(transaction: u16, response: &[u8]) -> std::io::Result<Vec<Ipv4Addr>> {
    if response.len() < 12 {
        return Err(invalid("truncated DNS header"));
    }
    if u16::from_be_bytes([response[0], response[1]]) != transaction {
        return Err(invalid("DNS transaction id does not match"));
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 {
        return Err(invalid("DNS response bit is not set"));
    }
    if flags & 0x000F != 0 {
        return Err(invalid("DNS server returned an error"));
    }

    let questions = u16::from_be_bytes([response[4], response[5]]) as usize;
    let answers = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_name(response, offset)?;
        offset += 4;
        if offset > response.len() {
            return Err(invalid("truncated DNS question"));
        }
    }

    let mut records = Vec::new();
    for _ in 0..answers {
        offset = skip_name(response, offset)?;
        if offset + 10 > response.len() {
            return Err(invalid("truncated DNS answer"));
        }
        let record_type = u16::from_be_bytes([response[offset], response[offset + 1]]);
        let length = u16::from_be_bytes([response[offset + 8], response[offset + 9]]) as usize;
        offset += 10;
        if offset + length > response.len() {
            return Err(invalid("truncated DNS record"));
        }
        if record_type == 1 && length == 4 {
            records.push(Ipv4Addr::new(
                response[offset],
                response[offset + 1],
                response[offset + 2],
                response[offset + 3],
            ));
        }
        offset += length;
    }
    Ok(records)
}

fn skip_name(message: &[u8], mut offset: usize) -> std::io::Result<usize> {
    loop {
        let Some(&length) = message.get(offset) else {
            return Err(invalid("truncated DNS name"));
        };
        if length == 0 {
            return Ok(offset + 1);
        }
        if length & 0xC0 == 0xC0 {
            if offset + 2 > message.len() {
                return Err(invalid("truncated DNS pointer"));
            }
            return Ok(offset + 2);
        }
        offset += 1 + usize::from(length);
    }
}

fn parse_stun_mapped(response: &[u8], transaction: &[u8; 12]) -> std::io::Result<SocketAddr> {
    if response.len() < 20 {
        return Err(invalid("truncated STUN header"));
    }
    if response[0..2] != [0x01, 0x01] {
        return Err(invalid("STUN response is not a binding success"));
    }
    if response[8..20] != *transaction {
        return Err(invalid("STUN transaction id does not match"));
    }

    let length = u16::from_be_bytes([response[2], response[3]]) as usize;
    let body = response
        .get(20..20 + length)
        .ok_or_else(|| invalid("truncated STUN body"))?;

    let mut offset = 0;
    while offset + 4 <= body.len() {
        let attribute = u16::from_be_bytes([body[offset], body[offset + 1]]);
        let size = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        let value = body
            .get(offset + 4..offset + 4 + size)
            .ok_or_else(|| invalid("truncated STUN attribute"))?;

        if attribute == 0x0020 || attribute == 0x0001 {
            if value.len() < 8 {
                return Err(invalid("STUN address attribute is too short"));
            }
            let family = value[1];
            let port = u16::from_be_bytes([value[2], value[3]]);
            let port = if attribute == 0x0020 {
                port ^ 0x2112
            } else {
                port
            };

            let address = match family {
                1 if value.len() >= 8 => {
                    let raw = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
                    let raw = if attribute == 0x0020 {
                        raw ^ 0x2112_A442
                    } else {
                        raw
                    };
                    IpAddr::V4(Ipv4Addr::from(raw))
                }
                2 if value.len() >= 20 => {
                    let mut octets = [0_u8; 16];
                    octets.copy_from_slice(&value[4..20]);
                    if attribute == 0x0020 {
                        let mask = [0x21, 0x12, 0xA4, 0x42];
                        for (index, byte) in octets.iter_mut().enumerate() {
                            let key = if index < 4 {
                                mask[index]
                            } else {
                                transaction[index - 4]
                            };
                            *byte ^= key;
                        }
                    }
                    IpAddr::V6(Ipv6Addr::from(octets))
                }
                _ => return Err(invalid("unknown STUN address family")),
            };
            return Ok(SocketAddr::new(address, port));
        }

        offset += 4 + size + ((4 - (size % 4)) % 4);
    }

    Err(invalid("STUN response has no mapped address"))
}

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordonnanz_testkit::probe_servers::{CanaryServer, DnsServer, StunServer};

    const TIMEOUT: Duration = Duration::from_secs(3);

    #[test]
    fn the_dns_probe_records_the_resolver_and_the_answers() {
        let server = DnsServer::start(vec![
            Ipv4Addr::new(203, 0, 113, 7),
            Ipv4Addr::new(203, 0, 113, 8),
        ])
        .expect("binds");
        let observation =
            dns_query_a(server.address(), "canary.example", TIMEOUT).expect("query succeeds");
        assert_eq!(observation.source, server.address());
        assert_eq!(
            observation.answers,
            vec![Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(203, 0, 113, 8)]
        );
    }

    #[test]
    fn the_dns_probe_refuses_an_empty_name() {
        let server = DnsServer::start(vec![]).expect("binds");
        assert!(dns_query_a(server.address(), "", TIMEOUT).is_err());
        assert!(dns_query_a(server.address(), "a..b", TIMEOUT).is_err());
    }

    #[test]
    fn the_stun_probe_reads_the_mapped_address() {
        let mapped: SocketAddr = "198.51.100.9:50000".parse().expect("fixture");
        let server = StunServer::start(mapped).expect("binds");
        let observation = stun_binding(server.address(), TIMEOUT).expect("binding succeeds");
        assert_eq!(observation.mapped, mapped);
    }

    #[test]
    fn the_canary_requires_a_full_echo() {
        let server = CanaryServer::start().expect("binds");
        let echoed = canary_transfer(server.address(), 1400, TIMEOUT).expect("echo succeeds");
        assert_eq!(echoed, 1400);
    }

    #[test]
    fn canary_accepts_the_exact_echo_while_the_peer_stays_open() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let (finished, wait) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut payload = [0; 1400];
            stream.read_exact(&mut payload).expect("request");
            stream.write_all(&payload).expect("echo");
            wait.recv_timeout(TIMEOUT).expect("client finished");
        });
        let result = canary_transfer(address, 1400, Duration::from_secs(1));
        finished.send(()).expect("tell server to close");
        server.join().expect("server");
        assert_eq!(result.expect("full echo"), 1400);
    }

    #[test]
    fn canary_rejects_a_reply_with_the_same_length_and_different_bytes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut payload = [0; 1400];
            stream.read_exact(&mut payload).expect("request");
            payload[0] ^= 0xff;
            stream.write_all(&payload).expect("echo");
        });
        let result = canary_transfer(address, 1400, TIMEOUT);
        server.join().expect("server");
        assert_eq!(
            result.expect_err("bad echo").kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn tunnel_stun_probe_yields_to_other_tasks() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut header = [0_u8; 26];
            stream.read_exact(&mut header).await.expect("read header");
            stream.write_all(&[0_u8, 0_u8]).await.expect("response");
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let config = crate::outbound::VlessOutboundConfig {
            udp_mode: Default::default(),
            server: "127.0.0.1".to_string(),
            port: address.port(),
            uuid: "00112233-4455-6677-8899-aabbccddeeff".to_string(),
            flow: None,
            encryption: Some("none".to_string()),
            tls: None,
            xhttp: None,
            post_quantum: Default::default(),
            mark: None,
        };
        let ticks = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&ticks);
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(25)).await;
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        let target: SocketAddr = "203.0.113.9:3478".parse().expect("target");
        let result =
            stun_binding_through_outbound(&config.into(), target, Duration::from_secs(2)).await;
        ticker.abort();
        server.await.expect("server");
        assert!(result.is_err());
        assert!(
            ticks.load(Ordering::Relaxed) > 10,
            "ticker ran while tunnel STUN awaited"
        );
    }
    #[test]
    fn a_probe_times_out_instead_of_hanging() {
        let silent: SocketAddr = "127.0.0.1:9".parse().expect("fixture");
        let started = std::time::Instant::now();
        let result = dns_query_a(silent, "canary.example", Duration::from_millis(200));
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
