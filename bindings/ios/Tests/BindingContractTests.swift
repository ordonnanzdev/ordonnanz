import Foundation

final class Collector: CoreObserver, @unchecked Sendable {
    private let lock = NSLock()
    private var events: [CoreEvent] = []

    func onEvent(event: CoreEvent) {
        lock.lock()
        events.append(event)
        lock.unlock()
    }

    func snapshot() -> [CoreEvent] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }
}

@main
struct BindingContractChecks {
    static func main() async throws {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
        let link = "vless://\(uuid)@example.com:443?encryption=none&security=tls&type=tcp#test"
        let imported = try importProfile(shareLink: link)
        precondition(imported.tag == "test", "unexpected tag \(imported.tag)")

        let config = CoreConfig(
            profileJson: imported.profileJson,
            routes: [RouteRule(id: "default-v4", domainSuffix: nil, cidr: "0.0.0.0/0", outbound: imported.tag)],
            dns: DnsConfig(servers: ["1.1.1.1"], splitDomains: []),
            mtu: 1400,
            logLevel: .info
        )
        let observer = Collector()
        let core = try Core(config: config, observer: observer)
        try await core.start()
        precondition(core.state() == .connected)

        // [u32 big-endian len=3][u8 family=4][payload 0xAA 0xBB]
        let batch = Data([0, 0, 0, 3, 4, 0xAA, 0xBB])
        try core.ingest(batch: batch)
        let stats = core.snapshotStats()
        precondition(stats.rxPackets == 1 && stats.rxBytes == 2, "unexpected stats \(stats)")

        let leak = try await core.probeLeaks()
        precondition(leak.rows.count == 14 && leak.inconclusive == 14 && !leak.ready)
        precondition(core.drain(maxBytes: 1024).isEmpty)

        try await core.stop()
        precondition(core.state() == .disconnected)
        precondition(!observer.snapshot().isEmpty, "observer received no events")
        let packet = Data([0x45, 0x00, 0x00, 0x14])
        let encoded = BatchCodec.encode(packets: [packet], protocols: [NSNumber(value: AF_INET)])
        precondition(encoded == Data([0, 0, 0, 5, 4, 0x45, 0x00, 0x00, 0x14]))
        let decoded = BatchCodec.decode(encoded ?? Data())
        precondition(decoded?.count == 1 && decoded?.first?.0 == packet)
        precondition(decoded?.first?.1.int32Value == AF_INET)
        precondition(BatchCodec.decode(Data([0, 0, 0, 0, 4])) == nil)
        print("swift bindings contract: ok")
    }
}