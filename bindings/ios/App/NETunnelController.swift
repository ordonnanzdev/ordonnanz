import Foundation
import NetworkExtension
import Combine

/// App-side owner of NEVPNManager and the packet-tunnel provider preferences.
@MainActor
final class NETunnelController: ObservableObject {
    static let shared = NETunnelController()
    static let providerBundleIdentifier = "dev.ordonnanz.mobile.tunnel"

    @Published private(set) var state: TunnelUiState = TunnelUiState()
    private let store = ProfileStore()
    private var manager: NEVPNManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        Task { await load() }
    }

    func load() async {
        do {
            let manager = NEVPNManager.shared()
            try await manager.loadFromPreferences()
            self.manager = manager
            observe(manager)
            state.profileTag = store.profileTag
            await refreshStatus()
        } catch {
            state.error = ErrorMapper.map(error)
        }
    }

    func importProfile(link: String) {
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            state.error = UiError(code: "empty_link", message: "Paste a share link first.")
            return
        }
        do {
            let imported = try store.importShareLink(trimmed)
            state.profileTag = imported.tag
            state.error = nil
        } catch {
            state.error = ErrorMapper.map(error)
        }
    }

    func connect() async {
        do {
            guard let manager = manager else {
                await load()
                await connect()
                return
            }
            let protocolConfiguration = NETunnelProviderProtocol()
            protocolConfiguration.providerBundleIdentifier = Self.providerBundleIdentifier
            protocolConfiguration.serverAddress = "edge.example.com"
            protocolConfiguration.providerConfiguration = [
                "profileTag": store.profileTag,
                "profileJson": store.profileJson,
            ]
            manager.protocolConfiguration = protocolConfiguration
            manager.localizedDescription = "Ordonnanz"
            manager.isEnabled = true
            manager.onDemandRules = OnDemandRules.build()
            manager.isOnDemandEnabled = false
            try await manager.saveToPreferences()
            try manager.connection.startVPNTunnel()
            state.error = nil
            await refreshStatus()
        } catch {
            state.error = ErrorMapper.map(error)
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
        Task { await refreshStatus() }
    }

    private func observe(_ manager: NEVPNManager) {
        if let statusObserver {
            NotificationCenter.default.removeObserver(statusObserver)
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: manager.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in await self?.refreshStatus() }
        }
    }

    private func refreshStatus() async {
        guard let connection = manager?.connection else {
            state.state = .disconnected
            return
        }
        switch connection.status {
        case .connected:
            state.state = .connected
        case .connecting, .reasserting:
            state.state = .starting
        case .disconnecting:
            state.state = .stopping
        case .disconnected, .invalid:
            state.state = .disconnected
        @unknown default:
            state.state = .disconnected
        }
    }
}