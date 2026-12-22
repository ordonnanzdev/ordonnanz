//! VLESS header byte fixtures: the committed bytes must match the encoder and decoder.

use std::net::IpAddr;

use ordonnanz_core::{Host, Target};
use ordonnanz_protocols::vless::{
    Addons, Command, Request, Response, VlessError, decode_udp_datagram, encode_udp_datagram,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Fixture {
    user_id: String,
    requests: Vec<Case>,
    udp_frames: Vec<FrameCase>,
}

#[derive(Debug, Deserialize)]
struct Case {
    name: String,
    command: String,
    host: Option<String>,
    port: Option<u16>,
    addons: Option<AddonsSpec>,
    request_hex: String,
    response_hex: String,
}

#[derive(Debug, Deserialize)]
struct AddonsSpec {
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    seed: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FrameCase {
    payload_hex: String,
    frame_hex: String,
}

fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length: {text}");
    (0..text.len())
        .step_by(2)
        .map(
            |index| match u8::from_str_radix(&text[index..index + 2], 16) {
                Ok(value) => value,
                Err(error) => panic!("hex at {index}: {error}"),
            },
        )
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn uuid(text: &str) -> [u8; 16] {
    let bytes = hex_decode(text);
    let mut id = [0_u8; 16];
    id.copy_from_slice(&bytes);
    id
}

fn command(name: &str) -> Command {
    match name {
        "tcp" => Command::Tcp,
        "udp" => Command::Udp,
        "mux" => Command::Mux,
        "rvs" => Command::Rvs,
        other => panic!("unknown command {other}"),
    }
}

fn target(host: &str, port: u16) -> Target {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => Host::Ipv4(address),
        Ok(IpAddr::V6(address)) => Host::Ipv6(address),
        Err(_) => Host::Domain(host.to_string()),
    };
    Target::new(host, port)
}

#[test]
fn the_vless_header_fixture_matches_byte_for_byte() {
    let path = format!(
        "{}/../../tests/fixtures/vless/headers.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
    let fixture: Fixture = serde_json::from_str(&raw).expect("fixture JSON");
    let user_id = uuid(&fixture.user_id);
    assert_eq!(fixture.requests.len(), 6);
    assert_eq!(fixture.udp_frames.len(), 2);

    for case in &fixture.requests {
        let cmd = command(&case.command);
        let decoded_target = case
            .host
            .as_ref()
            .zip(case.port)
            .map(|(host, port)| target(host, port));
        let addons = match &case.addons {
            Some(spec) => Addons {
                flow: spec.flow.clone(),
                seed: spec.seed.as_deref().map(hex_decode),
            },
            None => Addons::none(),
        };
        let request = Request {
            version: 0,
            user_id,
            addons,
            command: cmd,
            target: decoded_target.clone(),
        };
        let expected = hex_decode(&case.request_hex);
        let encoded = request
            .encode()
            .unwrap_or_else(|error| panic!("{}: {error}", case.name));
        assert_eq!(hex_encode(&encoded), case.request_hex, "case {}", case.name);

        let (decoded, consumed) =
            Request::decode(&expected).unwrap_or_else(|error| panic!("{}: {error}", case.name));
        assert_eq!(consumed, expected.len(), "case {}", case.name);
        assert_eq!(decoded, request, "case {}", case.name);

        let response = Response {
            version: 0,
            addons: Addons::none(),
        };
        let response_bytes = response.encode().expect("response encodes");
        assert_eq!(
            hex_encode(&response_bytes),
            case.response_hex,
            "case {}",
            case.name
        );
        let expected_response = hex_decode(&case.response_hex);
        let (decoded_response, consumed) =
            Response::decode(&expected_response, 0).expect("response decodes");
        assert_eq!(consumed, expected_response.len());
        assert_eq!(decoded_response, response);
    }

    for frame in &fixture.udp_frames {
        let payload = hex_decode(&frame.payload_hex);
        let encoded = encode_udp_datagram(&payload).expect("udp frame encodes");
        assert_eq!(hex_encode(&encoded), frame.frame_hex);
        let expected = hex_decode(&frame.frame_hex);
        let (decoded, consumed) = decode_udp_datagram(&expected).expect("udp frame decodes");
        assert_eq!(decoded, payload);
        assert_eq!(consumed, expected.len());
    }
}

#[test]
fn malformed_headers_and_frames_are_refused() {
    let user_id = uuid("00112233445566778899aabbccddeeff");
    let request = Request::connect(user_id, target("example.com", 443));
    let mut encoded = request.encode().expect("encodes");

    let mut bad_version = encoded.clone();
    bad_version[0] = 1;
    assert_eq!(
        Request::decode(&bad_version),
        Err(VlessError::UnsupportedVersion(1))
    );

    encoded[18] = 0x05;
    assert_eq!(
        Request::decode(&encoded),
        Err(VlessError::UnknownCommand(5))
    );

    // Truncated before the address completes.
    let mut truncated = request.encode().expect("encodes");
    truncated.pop();
    assert!(matches!(
        Request::decode(&truncated),
        Err(VlessError::Address(_))
    ));

    // A flow that carries an invalid UTF-8 byte inside the addons protobuf.
    let mut invalid_addons = vec![0_u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    invalid_addons.extend_from_slice(&[0x03, 0x0a, 0x01, 0xff, 0x01]);
    assert_eq!(
        Request::decode(&invalid_addons),
        Err(VlessError::MalformedAddons("flow is not UTF-8"))
    );

    // Oversized addons cannot fit the one-byte length.
    let mut big_addons = Request::connect(user_id, target("example.com", 443));
    big_addons.addons = Addons::flow("x".repeat(253));
    assert_eq!(big_addons.encode(), Err(VlessError::AddonsTooLong));

    // TCP without a target is refused; Mux ignores a supplied target.
    let mut missing = Request::connect(user_id, target("example.com", 443));
    missing.target = None;
    assert_eq!(missing.encode(), Err(VlessError::MissingTarget));
    let mux = Request {
        version: 0,
        user_id,
        addons: Addons::none(),
        command: Command::Mux,
        target: Some(target("example.com", 443)),
    };
    assert_eq!(
        hex_encode(&mux.encode().expect("mux encodes")),
        "0000112233445566778899aabbccddeeff0003"
    );

    // Response version must echo the request.
    assert_eq!(
        Response::decode(&[1, 0], 0),
        Err(VlessError::VersionMismatch {
            expected: 0,
            found: 1
        })
    );
    assert_eq!(Response::decode(&[], 0), Err(VlessError::Truncated));
    assert_eq!(
        Response::decode(&[0, 1, 0x0a], 0),
        Err(VlessError::Truncated)
    );

    // UDP frames: length longer than the buffer, and oversized payloads on encode.
    assert_eq!(decode_udp_datagram(&[0]), Err(VlessError::Truncated));
    assert_eq!(
        decode_udp_datagram(&[0, 4, 1, 2, 3]),
        Err(VlessError::Truncated)
    );
    assert_eq!(
        encode_udp_datagram(&vec![0_u8; 65_536]),
        Err(VlessError::DatagramTooLarge)
    );
}
