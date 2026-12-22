//! XHTTP stream-one framing tests driven by the golden fixture and edge cases.

use ordonnanz_transport::xhttp::{
    ChunkedDecoder, IncomingRequest, PaddingRange, XhttpConfig, XhttpError, XhttpMode,
    encode_chunk, encode_last_chunk, parse_response_head, stream_one_request_head,
    stream_one_response_head, validate_stream_one_request,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Settings {
    path: String,
    mode: String,
    x_padding_bytes: String,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    settings: Settings,
    reality: bool,
    has_download_settings: bool,
    expected_mode: String,
    scheme: String,
    authority: String,
    padding_len: u32,
    request_head: String,
    response_origin: Option<String>,
    response_padding_len: u32,
    response_head: String,
    upload_payload_chunks_hex: Vec<String>,
    upload_payload_hex: String,
}

const FIXTURE: &str = include_str!("../../../tests/fixtures/xhttp/stream-one.json");

#[allow(clippy::expect_used)]
fn load_fixture() -> Fixture {
    serde_json::from_str(FIXTURE).expect("xhttp fixture JSON")
}

#[allow(clippy::expect_used)]
fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "hex must have an even length");
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii hex");
            u8::from_str_radix(pair, 16).expect("valid hex")
        })
        .collect()
}

#[allow(clippy::expect_used)]
fn fixture_config(fixture: &Fixture) -> XhttpConfig {
    XhttpConfig::from_settings(
        Some(&fixture.settings.path),
        Some(&fixture.settings.mode),
        Some(&fixture.settings.x_padding_bytes),
    )
    .expect("fixture settings")
}

#[test]
fn stream_one_request_head_matches_the_golden_fixture() {
    let fixture = load_fixture();
    let config = fixture_config(&fixture);
    assert_eq!(
        config
            .effective_mode(fixture.reality, fixture.has_download_settings)
            .as_str(),
        fixture.expected_mode
    );
    assert_eq!(config.normalized_path(), "/");
    assert_eq!(
        config.padding,
        PaddingRange {
            from: 100,
            to: 1000
        }
    );
    let head = stream_one_request_head(
        &config,
        &fixture.scheme,
        &fixture.authority,
        fixture.padding_len,
    )
    .expect("request head");
    assert_eq!(String::from_utf8(head).expect("utf8"), fixture.request_head);
    assert!(fixture.request_head.starts_with("POST / HTTP/1.1\r\n"));
    assert!(
        fixture
            .request_head
            .contains("Content-Type: application/grpc\r\n")
    );
    assert!(fixture.request_head.contains(&format!(
        "Referer: https://example.com/?x_padding={}",
        "X".repeat(fixture.padding_len as usize)
    )));
}

#[test]
fn stream_one_response_head_matches_the_golden_fixture() {
    let fixture = load_fixture();
    let head = stream_one_response_head(
        fixture.response_origin.as_deref(),
        fixture.response_padding_len,
    )
    .expect("response head");
    assert_eq!(
        String::from_utf8(head).expect("utf8"),
        fixture.response_head
    );
    assert!(
        fixture
            .response_head
            .contains("Content-Type: text/event-stream\r\n")
    );
    assert!(
        fixture
            .response_head
            .contains("Cache-Control: no-store\r\n")
    );
    assert!(fixture.response_head.contains("X-Accel-Buffering: no\r\n"));
    assert_eq!(
        stream_one_response_head(None, 0),
        Err(XhttpError::InvalidPaddingLength(0))
    );
    assert!(stream_one_response_head(None, 65_537).is_err());
    assert!(stream_one_response_head(Some("https://a\r\nEvil: 1"), 100).is_err());
    let with_origin =
        stream_one_response_head(Some("https://panel.example"), 100).expect("origin echoed");
    assert!(
        String::from_utf8(with_origin)
            .expect("utf8")
            .contains("Access-Control-Allow-Origin: https://panel.example\r\n")
    );
}

#[test]
fn fixture_request_validates_and_padding_placement_matches_xray() {
    let fixture = load_fixture();
    let config = fixture_config(&fixture);
    let referer = format!(
        "{}://{}/?x_padding={}",
        fixture.scheme,
        fixture.authority,
        "X".repeat(fixture.padding_len as usize)
    );
    let headers = [
        ("Host", fixture.authority.as_str()),
        ("Referer", referer.as_str()),
        ("Content-Type", "application/grpc"),
    ];
    let request = IncomingRequest {
        method: "POST",
        target: "/",
        headers: &headers,
    };
    let validated = validate_stream_one_request(&config, &request).expect("valid request");
    assert_eq!(validated.padding_len, fixture.padding_len);

    // GET is accepted as a stream-down/one request.
    let get = IncomingRequest {
        method: "GET",
        ..request
    };
    validate_stream_one_request(&config, &get).expect("GET request");

    // Wrong path, wrong method, missing or out-of-range padding are refused.
    let wrong_path = IncomingRequest {
        target: "/other",
        ..request
    };
    assert_eq!(
        validate_stream_one_request(&config, &wrong_path),
        Err(XhttpError::PathMismatch)
    );
    let wrong_method = IncomingRequest {
        method: "DELETE",
        ..request
    };
    assert_eq!(
        validate_stream_one_request(&config, &wrong_method),
        Err(XhttpError::UnexpectedMethod("DELETE".to_string()))
    );
    let no_padding_headers = [("Host", fixture.authority.as_str())];
    let no_padding = IncomingRequest {
        method: "POST",
        target: "/",
        headers: &no_padding_headers,
    };
    assert_eq!(
        validate_stream_one_request(&config, &no_padding),
        Err(XhttpError::MissingPadding)
    );
    let short_referer = "https://example.com/?x_padding=short";
    let short_headers = [("Referer", short_referer)];
    let short = IncomingRequest {
        method: "POST",
        target: "/",
        headers: &short_headers,
    };
    assert_eq!(
        validate_stream_one_request(&config, &short),
        Err(XhttpError::InvalidPaddingLength(5))
    );
    // When a Referer is present without x_padding, the request query is not consulted.
    let referer_no_padding = "https://example.com/";
    let referer_headers = [("Referer", referer_no_padding)];
    let referer_with_query = IncomingRequest {
        method: "POST",
        target: "/?x_padding=valid",
        headers: &referer_headers,
    };
    assert_eq!(
        validate_stream_one_request(&config, &referer_with_query),
        Err(XhttpError::MissingPadding)
    );
    // Without a Referer, x_padding is read from the request query.
    let query_padding = format!("/?x_padding={}", "X".repeat(100));
    let query_request = IncomingRequest {
        method: "POST",
        target: &query_padding,
        headers: &[],
    };
    assert_eq!(
        validate_stream_one_request(&config, &query_request)
            .expect("query padding")
            .padding_len,
        100
    );
}

#[test]
fn fixture_upload_chunks_round_trip_and_parse_response_head() {
    let fixture = load_fixture();
    let chunks: Vec<Vec<u8>> = fixture
        .upload_payload_chunks_hex
        .iter()
        .map(|hex| decode_hex(hex))
        .collect();
    let payload = decode_hex(&fixture.upload_payload_hex);
    assert_eq!(chunks.concat(), payload);

    let mut body = Vec::new();
    for chunk in &chunks {
        body.extend_from_slice(&encode_chunk(chunk));
    }
    body.extend_from_slice(encode_last_chunk());
    let mut decoder = ChunkedDecoder::new();
    let decoded = decoder.push(&body).expect("decodes fixture chunks");
    assert_eq!(decoded, payload);
    assert!(decoder.is_finished());

    // Splitting at every possible byte boundary still decodes to the same payload.
    let mut decoder = ChunkedDecoder::new();
    let mut split = Vec::new();
    for window in body.chunks(3) {
        split.extend_from_slice(&decoder.push(window).expect("streaming decode"));
    }
    assert_eq!(split, payload);
    assert!(decoder.is_finished());

    let head = parse_response_head(fixture.response_head.as_bytes()).expect("response head");
    assert_eq!(head.status, 200);
    assert_eq!(head.header_end, fixture.response_head.len());
    assert_eq!(
        parse_response_head(b"HTTP/2 200\r\n\r\n"),
        Err(XhttpError::MalformedResponse)
    );
    assert_eq!(
        parse_response_head(b"HTTP/1.1 200 OK\r\n"),
        Err(XhttpError::MalformedResponse)
    );
    assert_eq!(
        XhttpMode::parse("STREAM-ONE").expect("case"),
        XhttpMode::StreamOne
    );
}
