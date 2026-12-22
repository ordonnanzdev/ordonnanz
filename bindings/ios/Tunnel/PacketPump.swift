import Foundation
import NetworkExtension

/// Apple packet pump: one FFI `ingest` per batch, then one `drain` back to the packet flow.
final class PacketPump {
    private let provider: NEPacketTunnelProvider
    private let core: Core
    private let queue = DispatchQueue(label: "dev.ordonnanz.mobile.pump")
    private var running = false

    init(provider: NEPacketTunnelProvider, core: Core) {
        self.provider = provider
        self.core = core
    }

    func start() {
        queue.async { [weak self] in
            guard let self else { return }
            self.running = true
            self.readLoop()
        }
    }

    func stop() {
        queue.async { [weak self] in
            self?.running = false
        }
    }

    private func readLoop() {
        guard running else { return }
        provider.packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.queue.async {
                guard self.running else { return }
                if let batch = BatchCodec.encode(packets: packets, protocols: protocols) {
                    _ = try? self.core.ingest(batch: batch)
                }
                self.flushOutbound()
                self.readLoop()
            }
        }
    }

    private func flushOutbound() {
        let bytes = core.drain(maxBytes: 256 * 1024)
        guard !bytes.isEmpty, let frames = BatchCodec.decode(bytes), !frames.isEmpty else {
            return
        }
        provider.packetFlow.writePackets(
            frames.map { $0.0 },
            withProtocols: frames.map { $0.1 }
        )
    }
}