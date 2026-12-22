#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use ordonnanz_core::crypto::pq::{MlDsa65VerifyingKey, MlKem768Key};
use ordonnanz_protocols::address;
use ordonnanz_protocols::anytls;
use ordonnanz_protocols::hysteria2;
use ordonnanz_protocols::mkcp;
use ordonnanz_protocols::mux;
use ordonnanz_protocols::reality;
use ordonnanz_protocols::ss2022::{self, Method};
use ordonnanz_protocols::tuic;
use ordonnanz_protocols::vision;
use ordonnanz_protocols::vless;
use ordonnanz_protocols::vmess;
use ordonnanz_protocols::wireguard::{CookieReply, Initiation, Response, TransportMessage};

const PSK: [u8; 16] = [0x11; 16];
const VESS_KEY: [u8; 16] = [0x22; 16];
const NOW: u64 = 1_700_000_000;
static SYNTHETIC_KEM_KEY: OnceLock<MlKem768Key> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let _ = Initiation::decode(data);
    let _ = Response::decode(data);
    let _ = CookieReply::decode(data);
    let _ = TransportMessage::decode(data);
    let _ = ss2022::decode_request(Method::Aes128Gcm, &PSK, data, NOW);
    let _ = ss2022::decode_response(Method::Aes128Gcm, &PSK, data, &[0_u8; 16], NOW);
    let _ = ss2022::decode_datagram(Method::Aes128Gcm, &PSK, data, NOW);
    let _ = vless::Request::decode(data);
    let _ = vless::Response::decode(data, 0);
    let _ = vless::decode_udp_datagram(data);
    let _ = vmess::RequestHeader::decode_inner(data);
    let _ = vmess::decode_chunk(data);
    let mut auth_id = [0_u8; 16];
    let copy = data.len().min(16);
    auth_id[..copy].copy_from_slice(&data[..copy]);
    let _ = vmess::decode_auth_id(&VESS_KEY, &auth_id);
    let mut replay = vmess::ReplayFilter::new();
    let _ = vmess::open_request_payload(&VESS_KEY, data, 1_700_000_000, &mut replay);
    let _ = mkcp::decode_packet(data);
    let _ = mkcp::Segment::decode(data);
    let _ = mux::MuxFrame::decode(data);
    let _ = mux::XudpPacket::decode(data);
    let _ = anytls::Frame::decode(data);
    let _ = anytls::verify_auth_request("synthetic", data);
    let _ = anytls::Settings::parse(data);
    let _ = vision::VisionBlock::decode(data, None);
    let _ = vision::VisionDecoder::new([0_u8; 16]).feed(data);
    let _ = hysteria2::decode_varint(data);
    let _ = hysteria2::TcpRequest::decode(data);
    let _ = hysteria2::TcpResponse::decode(data);
    if let Ok(message) = hysteria2::UdpMessage::decode(data) {
        let _ = hysteria2::Defragger::new().feed(message);
    }
    if let Ok(obfuscator) = hysteria2::Salamander::new("synthetic") {
        let _ = obfuscator.deobfuscate(data);
    }
    let _ = tuic::Command::decode(data);
    let _ = tuic::TuicAddress::decode(data);
    if let Ok((tuic::Command::Packet(packet), _)) = tuic::Command::decode(data) {
        let _ = tuic::UdpReassembler::new(4).feed(packet);
    }
    let _ = address::decode(data);
    let _ = address::decode_port_then_address(data);
    let text = String::from_utf8_lossy(data);
    let _ = reality::decode_public_key(&text);
    let _ = reality::decode_pqv(&text);
    let _ = vless::encryption::parse(Some(&text));
    let _ = MlDsa65VerifyingKey::decode(data);
    let _ = SYNTHETIC_KEM_KEY
        .get_or_init(|| MlKem768Key::from_seed(&[0x41; 64]))
        .decapsulate(data);
});
