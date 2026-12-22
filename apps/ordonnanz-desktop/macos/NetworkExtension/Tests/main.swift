// Local verification with synthetic frames. No extension activation or VPN preference writes.
import Foundation

let ack = try PacketTunnelIPC.encode(kind: .ack, sequence: 1, payload: Data("192.0.2.1".utf8))
let packet = try PacketTunnelIPC.encode(kind: .packet, sequence: 2, payload: Data([0x45, 0]))
let joined = ack + packet
guard (try? PacketTunnelIPC.decode(joined)) == nil else {
    print("Unexpected trailing frame accepted")
    exit(1)
}
let remaining = joined.dropFirst(ack.count)
let length = try PacketTunnelIPC.payloadLength(remaining)
let decoded = try PacketTunnelIPC.decode(remaining)
precondition(length == 2 && decoded.sequence == 2 && decoded.payload == Data([0x45, 0]))
precondition((try? PacketTunnelIPC.decode(packet.dropLast())) == nil)
print("Framing checks passed")
