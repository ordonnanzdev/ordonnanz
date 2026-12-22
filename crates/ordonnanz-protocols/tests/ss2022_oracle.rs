//! P-05: known-answer byte parity for SS2022 UDP against pinned shadowsocks-rust.

use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::ss2022::{
    DatagramHeader, Method, ServerDatagramHeader, decode_datagram, decode_server_datagram,
    encode_datagram, encode_server_datagram,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Fixture {
    method: String,
    key: String,
    client_session_id: String,
    server_session_id: String,
    client_packet_id: u64,
    server_packet_id: u64,
    timestamp: u64,
    target: String,
    client_payload: String,
    server_payload: String,
    client_packet: String,
    server_packet: String,
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "even hex length");
    (0..text.len() / 2)
        .map(|index| {
            u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid fixture hex"))
        })
        .collect()
}

#[test]
fn client_and_server_udp_packets_match_shadowsocks_rust_byte_for_byte() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../tests/fixtures/ss2022/shadowsocks-rust-udp.json"
    ))
    .expect("fixture parses");
    assert_eq!(fixture.method, Method::Aes128Gcm.name());
    let key = hex(&fixture.key);
    let method = Method::Aes128Gcm;
    let socket: std::net::SocketAddr = fixture.target.parse().expect("fixture target");
    let target = match socket {
        std::net::SocketAddr::V4(address) => Target::new(Host::Ipv4(*address.ip()), address.port()),
        std::net::SocketAddr::V6(_) => panic!("fixture target must be IPv4"),
    };
    let client_session = hex(&fixture.client_session_id);
    let server_session = hex(&fixture.server_session_id);
    let mut client_session_id = [0_u8; 8];
    client_session_id.copy_from_slice(&client_session);
    let mut server_session_id = [0_u8; 8];
    server_session_id.copy_from_slice(&server_session);
    let client_payload = fixture.client_payload.as_bytes();
    let server_payload = fixture.server_payload.as_bytes();

    let client_packet = encode_datagram(
        &DatagramHeader {
            method,
            psk: &key,
            session_id: client_session_id,
            packet_id: fixture.client_packet_id,
            timestamp: fixture.timestamp,
        },
        &target,
        &[],
        client_payload,
    )
    .expect("client datagram encodes");
    assert_eq!(hex(&fixture.client_packet), client_packet);

    let decoded_client =
        decode_datagram(method, &key, &client_packet, fixture.timestamp).expect("client packet");
    assert_eq!(decoded_client.session_id, client_session_id);
    assert_eq!(decoded_client.packet_id, fixture.client_packet_id);
    assert_eq!(decoded_client.target, target);
    assert_eq!(decoded_client.payload, client_payload);

    let server_packet = encode_server_datagram(
        &ServerDatagramHeader {
            method,
            psk: &key,
            server_session_id,
            client_session_id,
            packet_id: fixture.server_packet_id,
            timestamp: fixture.timestamp,
        },
        &target,
        &[],
        server_payload,
    )
    .expect("server datagram encodes");
    assert_eq!(hex(&fixture.server_packet), server_packet);

    let decoded_server = decode_server_datagram(method, &key, &server_packet, fixture.timestamp)
        .expect("server packet");
    assert_eq!(decoded_server.server_session_id, server_session_id);
    assert_eq!(decoded_server.client_session_id, client_session_id);
    assert_eq!(decoded_server.packet_id, fixture.server_packet_id);
    assert_eq!(decoded_server.target, target);
    assert_eq!(decoded_server.payload, server_payload);

    // The server-to-client packet must not decode as a client packet (type byte is 1).
    assert!(decode_datagram(method, &key, &server_packet, fixture.timestamp).is_err());
}
