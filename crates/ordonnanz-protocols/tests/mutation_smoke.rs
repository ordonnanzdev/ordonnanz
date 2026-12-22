//! Mutation smoke for every protocol decoder.
//!
//! Fixed-seed mutation, 20 000 cases per decoder, on the pinned stable toolchain. Coverage
//! guided fuzzing lives in `fuzz/` and runs in the nightly job.

use ordonnanz_protocols::address;
use ordonnanz_protocols::ss2022::{self, Method};
use ordonnanz_protocols::wireguard::{CookieReply, Initiation, Response, TransportMessage};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, limit: usize) -> usize {
        if limit == 0 {
            0
        } else {
            (self.next() % limit as u64) as usize
        }
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| (self.next() & 0xFF) as u8).collect()
    }
}

const PSK: [u8; 16] = [0x11; 16];
const NOW: u64 = 1_700_000_000;

#[test]
fn wireguard_decoders_never_panic() {
    let mut rng = Rng(0x1111_2222_3333_4444);
    for _ in 0..20_000 {
        let length = rng.below(200);
        let bytes = rng.bytes(length);
        let _ = Initiation::decode(&bytes);
        let _ = Response::decode(&bytes);
        let _ = CookieReply::decode(&bytes);
        let _ = TransportMessage::decode(&bytes);
    }
}

#[test]
fn ss2022_decoders_never_panic() {
    let mut rng = Rng(0x5555_6666_7777_8888);
    for _ in 0..20_000 {
        let length = rng.below(400);
        let bytes = rng.bytes(length);
        let _ = ss2022::decode_request(Method::Aes128Gcm, &PSK, &bytes, NOW);
        let _ = ss2022::decode_datagram(Method::Aes128Gcm, &PSK, &bytes, NOW);
        let _ = ss2022::decode_response(Method::Aes128Gcm, &PSK, &bytes, &[0_u8; 16], NOW);
        let _ = address::decode(&bytes);
    }
}

#[test]
fn ss2022_encoders_never_panic_on_arbitrary_targets() {
    use ordonnanz_core::{Host, Target};

    let mut rng = Rng(0x9999_AAAA_BBBB_CCCC);
    for _ in 0..2_000 {
        let name_length = rng.below(40);
        let name = String::from_utf8_lossy(&rng.bytes(name_length)).to_string();
        let target = Target::new(Host::Domain(name), (rng.next() & 0xFFFF) as u16);
        let payload_length = rng.below(64);
        let payload = rng.bytes(payload_length);
        let _ = ss2022::encode_request(
            Method::Aes128Gcm,
            &PSK,
            &[0x33; 16],
            NOW,
            &target,
            &[],
            &payload,
        );
    }
}

#[test]
fn vless_vmess_and_address_decoders_never_panic() {
    let mut rng = Rng(0xAAAA_BBBB_CCCC_DDDD);
    let key = [0x22_u8; 16];
    for _ in 0..20_000 {
        let length = rng.below(600);
        let bytes = rng.bytes(length);
        let _ = ordonnanz_protocols::vless::Request::decode(&bytes);
        let _ = ordonnanz_protocols::vless::Response::decode(&bytes, 0);
        let _ = ordonnanz_protocols::vless::decode_udp_datagram(&bytes);
        let _ = ordonnanz_protocols::vmess::RequestHeader::decode_inner(&bytes);
        let _ = ordonnanz_protocols::vmess::decode_chunk(&bytes);
        let mut auth_id = [0_u8; 16];
        let copy = bytes.len().min(16);
        auth_id[..copy].copy_from_slice(&bytes[..copy]);
        let _ = ordonnanz_protocols::vmess::decode_auth_id(&key, &auth_id);
        let mut replay = ordonnanz_protocols::vmess::ReplayFilter::new();
        let _ =
            ordonnanz_protocols::vmess::open_request_payload(&key, &bytes, 1_700_000, &mut replay);
        let _ = address::decode(&bytes);
        let _ = address::decode_port_then_address(&bytes);
        let _ = ordonnanz_protocols::mux::MuxFrame::decode(&bytes);
        let _ = ordonnanz_protocols::mux::XudpPacket::decode(&bytes);
        let _ = ordonnanz_protocols::mkcp::decode_packet(&bytes);
        let _ = ordonnanz_protocols::mkcp::Segment::decode(&bytes);
        let _ = ordonnanz_protocols::anytls::Frame::decode(&bytes);
        let _ = ordonnanz_protocols::anytls::verify_auth_request("synthetic", &bytes);
        let _ = ordonnanz_protocols::anytls::Settings::parse(&bytes);
        let _ = ordonnanz_protocols::vision::VisionBlock::decode(&bytes, None);
        let _ = ordonnanz_protocols::vision::VisionDecoder::new([0_u8; 16]).feed(&bytes);
        let _ = ordonnanz_protocols::hysteria2::decode_varint(&bytes);
        let _ = ordonnanz_protocols::hysteria2::TcpRequest::decode(&bytes);
        let _ = ordonnanz_protocols::hysteria2::TcpResponse::decode(&bytes);
        if let Ok(message) = ordonnanz_protocols::hysteria2::UdpMessage::decode(&bytes) {
            let _ = ordonnanz_protocols::hysteria2::Defragger::new().feed(message);
        }
        if let Ok(obfuscator) = ordonnanz_protocols::hysteria2::Salamander::new("synthetic") {
            let _ = obfuscator.deobfuscate(&bytes);
        }
        let _ = ordonnanz_protocols::tuic::Command::decode(&bytes);
        let _ = ordonnanz_protocols::tuic::TuicAddress::decode(&bytes);
        if let Ok((ordonnanz_protocols::tuic::Command::Packet(packet), _)) =
            ordonnanz_protocols::tuic::Command::decode(&bytes)
        {
            let _ = ordonnanz_protocols::tuic::UdpReassembler::new(4).feed(packet);
        }
    }
}
