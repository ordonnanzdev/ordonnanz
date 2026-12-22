import Foundation

/// Flat Apple packet batch codec: `[u32 big-endian len][u8 family][payload...]`.
enum BatchCodec {
    static func encode(packets: [Data], protocols: [NSNumber]) -> Data? {
        guard packets.count == protocols.count else { return nil }
        var batch = Data()
        for (index, packet) in packets.enumerated() {
            let family: UInt8
            switch protocols[index].int32Value {
            case AF_INET:
                family = 4
            case AF_INET6:
                family = 6
            default:
                continue
            }
            let length = UInt32(1 + packet.count)
            var big = length.bigEndian
            withUnsafeBytes(of: &big) { batch.append(contentsOf: $0) }
            batch.append(family)
            batch.append(packet)
        }
        return batch
    }

    static func decode(_ batch: Data) -> [(Data, NSNumber)]? {
        var output: [(Data, NSNumber)] = []
        var index = batch.startIndex
        while index < batch.endIndex {
            guard batch.distance(from: index, to: batch.endIndex) >= 5 else { return nil }
            var length: UInt32 = 0
            for offset in 0..<4 {
                length = (length << 8) | UInt32(batch[batch.index(index, offsetBy: offset)])
            }
            guard length >= 1 else { return nil }
            let familyIndex = batch.index(index, offsetBy: 4)
            let family = batch[familyIndex]
            let payloadLength = Int(length - 1)
            let payloadStart = batch.index(after: familyIndex)
            guard let payloadEnd = batch.index(payloadStart, offsetBy: payloadLength, limitedBy: batch.endIndex) else {
                return nil
            }
            let protocolNumber: Int32
            switch family {
            case 4: protocolNumber = AF_INET
            case 6: protocolNumber = AF_INET6
            default: return nil
            }
            output.append((Data(batch[payloadStart..<payloadEnd]), NSNumber(value: protocolNumber)))
            index = payloadEnd
        }
        return output
    }
}