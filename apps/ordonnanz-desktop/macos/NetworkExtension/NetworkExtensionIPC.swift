// NetworkExtensionIPC.swift — framed IPC shared by the Network Extension provider
// and its host lifecycle bridge. Protocol version 1: 8-byte header, 4096-byte maximum
// payload. Packet bytes and profile credentials are never logged.

import Foundation
import Network

enum PacketTunnelIPCKind: UInt8 {
    case start = 1, stop = 2, status = 3, packet = 4, ack = 5, error = 6
}

struct PacketTunnelIPC {
    static let version: UInt8 = 1
    static let headerLength = 8
    static let maxPayload = 4096

    static func encode(kind: PacketTunnelIPCKind, sequence: UInt32, payload: Data) throws -> Data {
        guard payload.count <= maxPayload else {
            throw NSError(domain: "org.ordonnanz.ipc", code: 1)
        }
        var frame = Data()
        frame.append(version)
        frame.append(kind.rawValue)
        var seq = sequence.bigEndian
        withUnsafeBytes(of: &seq) { frame.append(contentsOf: $0) }
        var length = UInt16(payload.count).bigEndian
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        return frame
    }

    static func payloadLength(_ data: Data) throws -> Int {
        let start = data.startIndex
        guard data.count >= headerLength, data[start] == version,
              PacketTunnelIPCKind(rawValue: data[start + 1]) != nil else {
            throw NSError(domain: "org.ordonnanz.ipc", code: 2)
        }
        let length = Int(data.subdata(in: (start + 6)..<(start + 8)).withUnsafeBytes {
            $0.loadUnaligned(as: UInt16.self).bigEndian
        })
        guard length <= maxPayload else {
            throw NSError(domain: "org.ordonnanz.ipc", code: 4)
        }
        return length
    }

    static func decode(_ data: Data) throws -> (kind: PacketTunnelIPCKind, sequence: UInt32, payload: Data) {
        let start = data.startIndex
        let length = try payloadLength(data)
        guard data.count == headerLength + length,
              let kind = PacketTunnelIPCKind(rawValue: data[start + 1]) else {
            throw NSError(domain: "org.ordonnanz.ipc", code: 4)
        }
        let sequence = data.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 2, as: UInt32.self).bigEndian }
        return (kind, sequence, Data(data.dropFirst(headerLength)))
    }
}

protocol PacketTunnelFrameTransport: AnyObject {
    func send(_ data: Data)
    func close()
}

final class PacketTunnelIPCClient: PacketTunnelFrameTransport {
    private let path: String
    private let queue = DispatchQueue(label: "org.ordonnanz.ipc")
    private var connection: NWConnection?
    private var buffer = Data()
    private var closed = true
    var onFrame: ((PacketTunnelIPCKind, UInt32, Data) -> Void)?
    var onFailure: ((String) -> Void)?

    init(path: String) {
        self.path = path
    }

    func connect() throws {
        guard !path.isEmpty, path.count <= 1024, path.hasPrefix("/") else {
            throw NSError(domain: "org.ordonnanz.ipc", code: 10)
        }
        closed = false
        buffer.removeAll(keepingCapacity: false)
        let endpoint = NWEndpoint.unix(path: path)
        let connection = NWConnection(to: endpoint, using: .tcp)
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let error):
                self?.fail("daemon IPC connection failed: \(error.localizedDescription)")
            case .waiting(let error):
                self?.fail("daemon IPC connection unavailable: \(error.localizedDescription)")
            default:
                break
            }
        }
        self.connection = connection
        connection.start(queue: queue)
        receiveNext()
    }

    func send(_ data: Data) {
        guard !closed, let connection = connection else { return }
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            if let error = error {
                self?.fail("daemon IPC send failed: \(error.localizedDescription)")
            }
        })
    }

    private func receiveNext() {
        guard !closed else { return }
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) {
            [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let data = data, !data.isEmpty {
                self.buffer.append(data)
                self.drainFrames()
                if self.closed {
                    return
                }
            }
            if let error = error {
                self.fail("daemon IPC receive failed: \(error.localizedDescription)")
                return
            }
            if isComplete {
                self.fail("daemon closed the IPC connection")
                return
            }
            self.receiveNext()
        }
    }

    private func drainFrames() {
        while buffer.count >= PacketTunnelIPC.headerLength {
            guard let lengthValue = try? PacketTunnelIPC.payloadLength(buffer) else {
                self.fail("daemon sent a malformed IPC frame header")
                return
            }
            let total = PacketTunnelIPC.headerLength + lengthValue
            guard buffer.count >= total else { return }
            let frame = buffer.prefix(total)
            buffer.removeFirst(total)
            guard let decoded = try? PacketTunnelIPC.decode(Data(frame)) else {
                self.fail("daemon sent a malformed IPC frame")
                return
            }
            onFrame?(decoded.kind, decoded.sequence, decoded.payload)
            if closed {
                return
            }
        }
    }

    private func fail(_ message: String) {
        guard !closed else { return }
        close()
        onFailure?(message)
    }

    func close() {
        closed = true
        connection?.cancel()
        connection = nil
        buffer.removeAll(keepingCapacity: false)
    }
}
