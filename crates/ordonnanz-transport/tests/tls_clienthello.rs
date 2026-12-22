//! TLS ClientHello golden-fixture tests for browser profiles and REALITY sealing.

use ordonnanz_protocols::reality::{open_client_hello_session, x25519_shared_secret};
use ordonnanz_transport::tls::hello::{
    ClientHelloConfig, ClientHelloMaterial, FingerprintProfile, RealityHello, build_client_hello,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ProfileFixture {
    name: String,
    seed: u8,
    server_name: String,
    alpn: Vec<String>,
    expected_hex: String,
}

#[derive(Debug, Deserialize)]
struct RealityFixture {
    seed: u8,
    server_private_key: String,
    server_public_key: String,
    short_id: String,
    server_name: String,
    alpn: Vec<String>,
    expected_hex: String,
    expected_session_id: String,
    expected_auth_key: String,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    profiles: Vec<ProfileFixture>,
    reality: RealityFixture,
}

const FIXTURE: &str = include_str!("../../../tests/fixtures/tls/clienthello.json");

#[allow(clippy::expect_used)]
fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "hex must have even length");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii hex");
            u8::from_str_radix(pair, 16).expect("valid hex pair")
        })
        .collect()
}

#[allow(clippy::expect_used)]
fn material(seed: u8) -> ClientHelloMaterial {
    ClientHelloMaterial {
        random: [seed; 32],
        session_id: [seed.wrapping_add(1); 32],
        grease: 0x4a4a,
        unix_time: 1_800_000_000,
        mlkem_seed: [seed.wrapping_add(2); 64],
        hybrid_x25519_private: [seed.wrapping_add(3); 32],
        standalone_x25519_private: [seed.wrapping_add(4); 32],
        shuffle_seed: [seed.wrapping_add(5); 32],
    }
}

#[allow(clippy::expect_used)]
fn load_fixture() -> Fixture {
    serde_json::from_str(FIXTURE).expect("clienthello fixture JSON")
}

#[test]
#[allow(clippy::expect_used)]
fn profile_client_hellos_match_the_golden_bytes() {
    let fixture = load_fixture();
    assert_eq!(fixture.profiles.len(), 3);
    for entry in &fixture.profiles {
        let profile = FingerprintProfile::parse(&entry.name).expect("profile name");
        let config = ClientHelloConfig::new(&entry.server_name, profile)
            .expect("config")
            .with_alpn(entry.alpn.clone())
            .expect("alpn");
        let built = build_client_hello(&config, Some(material(entry.seed))).expect("hello");
        assert_eq!(
            built.message(),
            decode_hex(&entry.expected_hex).as_slice(),
            "profile {} diverged from the golden fixture",
            entry.name
        );
    }
}

#[test]
#[allow(clippy::expect_used)]
fn reality_client_hello_matches_the_golden_bytes_and_seals_the_session() {
    let fixture = load_fixture();
    let reality = &fixture.reality;
    let server_private: [u8; 32] = decode_hex(&reality.server_private_key)
        .try_into()
        .expect("32-byte server private key");
    let public_key: [u8; 32] = decode_hex(&reality.server_public_key)
        .try_into()
        .expect("32-byte public key");
    assert_eq!(
        public_key,
        ordonnanz_protocols::reality::x25519_public_key(&server_private)
    );
    let short_id = ordonnanz_protocols::reality::parse_short_id(&reality.short_id).expect("sid");
    let config = ClientHelloConfig::new(&reality.server_name, FingerprintProfile::Chrome)
        .expect("config")
        .with_alpn(reality.alpn.clone())
        .expect("alpn")
        .with_reality(RealityHello {
            public_key,
            short_id,
        });
    let built = build_client_hello(&config, Some(material(reality.seed))).expect("hello");
    assert_eq!(
        built.message(),
        decode_hex(&reality.expected_hex).as_slice()
    );
    assert_eq!(
        built.session_id().as_slice(),
        decode_hex(&reality.expected_session_id).as_slice()
    );
    assert_eq!(
        built.reality_auth_key().expect("auth key").as_slice(),
        decode_hex(&reality.expected_auth_key).as_slice()
    );

    // The standalone X25519 key share matches the deterministic private key, so the server
    // can derive the shared secret from the public key in the hello.
    let material_input = material(reality.seed);
    let standalone_public =
        ordonnanz_protocols::reality::x25519_public_key(&material_input.standalone_x25519_private);
    let shared = x25519_shared_secret(&server_private, &standalone_public).expect("shared");
    let session = open_client_hello_session(built.message(), built.random(), &shared)
        .expect("REALITY session opens");
    assert_eq!(session.short_id, short_id);
    assert_eq!(session.timestamp, material_input.unix_time);
}
