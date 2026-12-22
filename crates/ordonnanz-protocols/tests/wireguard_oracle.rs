//! P-01: known-answer byte parity against pinned wireguard-go b3bc704 vectors.

use ordonnanz_protocols::wireguard::{
    Initiation, Response, StaticKeyPair, consume_initiation, create_initiation,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Fixture {
    initiator_private: String,
    responder_private: String,
    initiator_ephemeral_private: String,
    responder_ephemeral_private: String,
    initiator_index: u32,
    responder_index: u32,
    timestamp: String,
    initiator_payload: String,
    responder_payload: String,
    initiation: String,
    response: String,
    transport_initiator: String,
    transport_responder: String,
}

fn bytes(hex: &str) -> Vec<u8> {
    let value = hex.trim();
    assert!(value.len().is_multiple_of(2), "hex length is even");
    (0..value.len() / 2)
        .map(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .unwrap_or_else(|_| panic!("invalid fixture hex byte"))
        })
        .collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    let decoded = bytes(hex);
    let mut out = [0_u8; N];
    out.copy_from_slice(&decoded[..N]);
    out
}

#[test]
fn handshake_and_transport_match_wireguard_go_byte_for_byte() {
    let fixture: Fixture = serde_json::from_str(include_str!(
        "../../../tests/fixtures/wireguard/wireguard-go.json"
    ))
    .expect("fixture parses");

    let initiator = StaticKeyPair::from_private(array::<32>(&fixture.initiator_private));
    let responder = StaticKeyPair::from_private(array::<32>(&fixture.responder_private));
    let initiator_ephemeral = array::<32>(&fixture.initiator_ephemeral_private);
    let responder_ephemeral = array::<32>(&fixture.responder_ephemeral_private);
    let timestamp = array::<12>(&fixture.timestamp);

    let (initiation, pending) = create_initiation(
        initiator,
        responder.public_key(),
        initiator_ephemeral,
        fixture.initiator_index,
        timestamp,
        None,
    )
    .expect("initiation created");
    assert_eq!(bytes(&fixture.initiation), initiation.encode().to_vec());
    let decoded_initiation = Initiation::decode(&bytes(&fixture.initiation)).expect("decode");
    assert_eq!(decoded_initiation, initiation);

    let (response, mut responder_session) = consume_initiation(
        responder,
        &decoded_initiation,
        responder_ephemeral,
        fixture.responder_index,
        None,
        None,
    )
    .expect("initiation consumed");
    assert_eq!(bytes(&fixture.response), response.encode().to_vec());
    let decoded_response = Response::decode(&bytes(&fixture.response)).expect("decode response");
    assert_eq!(decoded_response, response);

    let mut initiator_session = pending
        .consume_response(&decoded_response)
        .expect("response consumed");
    let initiator_payload = bytes(&fixture.initiator_payload);
    let responder_payload = bytes(&fixture.responder_payload);

    let to_responder = initiator_session
        .encrypt(&initiator_payload)
        .expect("initiator encrypt");
    assert_eq!(bytes(&fixture.transport_initiator), to_responder.encode());
    assert_eq!(
        responder_session
            .decrypt(&to_responder)
            .expect("responder decrypt"),
        initiator_payload
    );

    let to_initiator = responder_session
        .encrypt(&responder_payload)
        .expect("responder encrypt");
    assert_eq!(bytes(&fixture.transport_responder), to_initiator.encode());
    assert_eq!(
        initiator_session
            .decrypt(&to_initiator)
            .expect("initiator decrypt"),
        responder_payload
    );
}
