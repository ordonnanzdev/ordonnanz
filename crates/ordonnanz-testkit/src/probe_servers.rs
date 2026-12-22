//! Local, deterministic servers for probe tests.
//!
//! Each server answers exactly one request on `127.0.0.1` and then exits, so a test needs no
//! network, no external canary and no privileges. The wire formats are the real ones: a DNS
//! A response, a STUN Binding Success with XOR-MAPPED-ADDRESS, and a TCP echo.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::thread;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// A DNS server that answers one A query with the addresses it was built with.
pub struct DnsServer {
    address: SocketAddr,
}

impl DnsServer {
    /// Bind on `127.0.0.1` and answer the next query.
    pub fn start(answers: Vec<Ipv4Addr>) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let address = socket.local_addr()?;
        thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            if length < 12 {
                return;
            }

            let mut response = Vec::with_capacity(512);
            response.extend_from_slice(&buffer[0..2]);
            response.extend_from_slice(&[0x81, 0x80]);
            response.extend_from_slice(&[0x00, 0x01]);
            response.extend_from_slice(&[0x00, answers.len() as u8]);
            response.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            response.extend_from_slice(&buffer[12..length]);

            for answer in &answers {
                response.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                ]);
                response.extend_from_slice(&answer.octets());
            }

            let _ = socket.send_to(&response, peer);
        });
        Ok(Self { address })
    }

    /// Address the probe should query.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// A STUN server that answers one Binding Request with the mapped address it was built with.
pub struct StunServer {
    address: SocketAddr,
}

impl StunServer {
    /// Bind on `127.0.0.1` and answer the next binding request.
    pub fn start(mapped: SocketAddr) -> std::io::Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        let address = socket.local_addr()?;
        thread::spawn(move || {
            let mut buffer = [0_u8; 128];
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                return;
            };
            if length < 20 {
                return;
            }
            let transaction = &buffer[8..20];
            let SocketAddr::V4(mapped) = mapped else {
                return;
            };

            let mut response = Vec::with_capacity(32);
            response.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]);
            response.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            response.extend_from_slice(transaction);
            response.extend_from_slice(&[0x00, 0x20, 0x00, 0x08]);
            response.push(0x00);
            response.push(0x01);
            response.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
            let address = u32::from(*mapped.ip()) ^ STUN_MAGIC_COOKIE;
            response.extend_from_slice(&address.to_be_bytes());

            let _ = socket.send_to(&response, peer);
        });
        Ok(Self { address })
    }

    /// Address the probe should send its binding request to.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// A TCP echo server that answers one connection and closes when the peer half-closes.
pub struct CanaryServer {
    address: SocketAddr,
}

impl CanaryServer {
    /// Bind on `127.0.0.1` and echo the next connection.
    pub fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        thread::spawn(move || {
            let Ok((mut stream, _peer)) = listener.accept() else {
                return;
            };
            let mut received = Vec::new();
            if stream.read_to_end(&mut received).is_err() {
                return;
            }
            let _ = stream.write_all(&received);
            let _ = stream.flush();
        });
        Ok(Self { address })
    }

    /// Address the probe should connect to.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_servers_bind_loopback_ports() {
        let dns = DnsServer::start(vec![Ipv4Addr::new(203, 0, 113, 7)]).expect("binds");
        assert!(dns.address().ip().is_loopback());
        let stun =
            StunServer::start("198.51.100.9:50000".parse().expect("fixture")).expect("binds");
        assert!(stun.address().ip().is_loopback());
        let canary = CanaryServer::start().expect("binds");
        assert!(canary.address().ip().is_loopback());
    }
}
