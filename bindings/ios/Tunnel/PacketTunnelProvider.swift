import Foundation
import NetworkExtension

/// Network Extension packet-tunnel provider owning the Rust core for the tunnel lifetime.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let store = ProfileStore()
    private let logRing = LogRing()
    private var core: Core?
    private var pump: PacketPump?
    private var bridge: CoreEventBridge?

    override func startTunnel(
        options: [String: NSObject]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let providerConfig = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let profileJson = (providerConfig?["profileJson"] as? String) ?? store.profileJson
        let tag = (providerConfig?["profileTag"] as? String) ?? store.profileTag
        let config = makeConfig(profileJson: profileJson, tag: tag)
        do {
            let bridge = CoreEventBridge { [weak self] event in
                self?.handle(event: event)
            }
            let core = try Core(config: config, observer: bridge)
            self.bridge = bridge
            self.core = core
            applySettings { [weak self] error in
                guard let self else {
                    completionHandler(error)
                    return
                }
                if let error {
                    completionHandler(error)
                    return
                }
                let pump = PacketPump(provider: self, core: core)
                self.pump = pump
                pump.start()
                Task {
                    do {
                        try await core.start()
                        completionHandler(nil)
                    } catch {
                        pump.stop()
                        completionHandler(error)
                    }
                }
            }
        } catch {
            completionHandler(error)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        pump?.stop()
        let core = self.core
        Task {
            try? await core?.stop()
            core?.detachTun()
            completionHandler()
        }
    }

    private func makeConfig(profileJson: String, tag: String) -> CoreConfig {
        CoreConfig(
            profileJson: profileJson,
            routes: [
                RouteRule(id: "default-v4", domainSuffix: nil, cidr: "0.0.0.0/0", outbound: tag),
                RouteRule(id: "default-v6", domainSuffix: nil, cidr: "::/0", outbound: tag),
            ],
            dns: DnsConfig(servers: ["1.1.1.1", "2606:4700:4700::1111"], splitDomains: []),
            mtu: 1400,
            logLevel: .info
        )
    }

    private func applySettings(completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.10.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.10.0.2"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        let ipv6 = NEIPv6Settings(addresses: ["fd00::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = ipv6
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "2606:4700:4700::1111"])
        settings.mtu = 1400
        setTunnelNetworkSettings(settings, completionHandler: completionHandler)
    }

    private func handle(event: CoreEvent) {
        switch event {
        case .stateChanged:
            break
        case .stats:
            break
        case let .log(log):
            logRing.append(log)
        case .leakResult:
            break
        }
    }
}