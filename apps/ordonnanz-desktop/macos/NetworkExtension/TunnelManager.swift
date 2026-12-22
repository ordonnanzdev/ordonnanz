// TunnelManager.swift — native macOS Network Extension lifecycle manager.
// Runs in the containing desktop app process; manages one NETunnelProviderManager per
// ordonnanz profile, installs/removes native profiles and starts/stops the signed system
// extension. providerConfiguration contains only non-secret metadata; no profile secret
// is stored here.

import Foundation
import NetworkExtension

enum OrdonnanzTunnelError: LocalizedError {
    case invalidIPCConfiguration
    case sessionUnavailable
    case saveFailed(String)
    case startFailed(String)
    case timedOut
    case invalidProfile
    case duplicateProfile

    var errorDescription: String? {
        switch self {
        case .invalidIPCConfiguration:
            return "invalid Network Extension IPC configuration"
        case .sessionUnavailable:
            return "Network Extension session is unavailable"
        case .saveFailed(let detail):
            return "could not save Network Extension preferences: \(detail)"
        case .startFailed(let detail):
            return "could not start Network Extension tunnel: \(detail)"
        case .timedOut:
            return "Network Extension operation timed out"
        case .duplicateProfile:
            return "Multiple native VPN entries match this profile. Remove the duplicates before connecting."
        case .invalidProfile:
            return "invalid profile name for a native Network Extension configuration"
        }
    }
}

final class TunnelCompletionState {
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var failure: Error?
    private var finished = false

    func finish(_ error: Error?) {
        complete { error }
    }

    // Only the winner of the timeout race may commit a native start.
    func complete(_ operation: () -> Error?) {
        lock.lock()
        guard !finished else {
            lock.unlock()
            return
        }
        finished = true
        failure = operation()
        semaphore.signal()
        lock.unlock()
    }

    func wait(timeout: TimeInterval) -> Error? {
        if semaphore.wait(timeout: .now() + timeout) == .timedOut {
            finish(OrdonnanzTunnelError.timedOut)
        }
        lock.lock()
        defer { lock.unlock() }
        return failure
    }
}

@available(macOS 10.15, *)
final class OrdonnanzTunnelManager {
    static let providerBundleIdentifier = "org.ordonnanz.desktop.packet-tunnel"
    static let extensionBundleIdentifier = "org.ordonnanz.desktop.packet-tunnel"

    private var manager: NETunnelProviderManager?
    private var activeProfileName: String?

    func normalizedProfile(_ profileName: String?) throws -> String {
        guard let profile = profileName else { return "" }
        guard !profile.isEmpty, profile == profile.trimmingCharacters(in: .whitespacesAndNewlines),
              profile.utf8.count <= 128, !profile.contains("://"),
              !profile.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        else {
            throw OrdonnanzTunnelError.invalidProfile
        }
        return profile
    }

    private func validateSocket(_ ipcSocket: String) throws {
        if ipcSocket.isEmpty {
            return
        }
        guard ipcSocket.hasPrefix("/"), ipcSocket.count <= 1024,
              !ipcSocket.contains("\n"), !ipcSocket.contains("\r"),
              ipcSocket.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) })
        else {
            throw OrdonnanzTunnelError.invalidIPCConfiguration
        }
    }

    private func profileName(of manager: NETunnelProviderManager) -> String? {
        let protocolConfiguration = manager.protocolConfiguration as? NETunnelProviderProtocol
        guard protocolConfiguration?.providerBundleIdentifier == Self.providerBundleIdentifier else {
            return nil
        }
        return (protocolConfiguration?.providerConfiguration?["profile_name"] as? String) ?? ""
    }

    func matchingManager(
        in managers: [NETunnelProviderManager],
        profile: String
    ) throws -> NETunnelProviderManager? {
        let matches = managers.filter { profileName(of: $0) == profile }
        guard matches.count <= 1 else { throw OrdonnanzTunnelError.duplicateProfile }
        return matches.first
    }

    func configure(
        manager: NETunnelProviderManager,
        ipcSocket: String,
        profileName: String,
        mtu: UInt16,
        wifiOnDemand: Bool? = nil
    ) throws {
        try validateSocket(ipcSocket)
        if wifiOnDemand == true {
            guard !profileName.isEmpty else { throw OrdonnanzTunnelError.invalidProfile }
            guard ipcSocket.isEmpty else { throw OrdonnanzTunnelError.invalidIPCConfiguration }
        }
        let protocolConfiguration = NETunnelProviderProtocol()
        protocolConfiguration.providerBundleIdentifier = Self.providerBundleIdentifier
        protocolConfiguration.serverAddress = "127.0.0.1"
        var providerConfiguration: [String: Any] = [
            "schema_version": NSNumber(value: 2),
            "profile_name": profileName,
            "mtu": NSNumber(value: max(576, min(Int(mtu), PacketTunnelIPC.maxPayload))),
        ]
        if !ipcSocket.isEmpty {
            providerConfiguration["ipc_socket"] = ipcSocket
        }
        protocolConfiguration.providerConfiguration = providerConfiguration
        manager.protocolConfiguration = protocolConfiguration
        manager.localizedDescription = profileName.isEmpty ? "ordonnanz" : "ordonnanz - \(profileName)"
        manager.isEnabled = true
        // A manual reconnect must preserve the option saved at installation.
        if let wifiOnDemand = wifiOnDemand {
            if wifiOnDemand {
                let wifi = NEOnDemandRuleConnect()
                wifi.interfaceTypeMatch = .wiFi
                manager.onDemandRules = [wifi, NEOnDemandRuleIgnore()]
            } else {
                manager.onDemandRules = nil
            }
            manager.isOnDemandEnabled = wifiOnDemand
        }
    }

    func loadAll(completion: @escaping (Result<[NETunnelProviderManager], Error>) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            let matching = (managers ?? []).filter { candidate in
                (candidate.protocolConfiguration as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier == Self.providerBundleIdentifier
            }
            completion(.success(matching))
        }
    }

    func load(completion: @escaping (Result<NETunnelProviderManager, Error>) -> Void) {
        loadAll { [weak self] result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let managers):
                guard let self = self else {
                    completion(.failure(OrdonnanzTunnelError.sessionUnavailable))
                    return
                }
                do {
                    let selected = try self.activeProfileName.flatMap {
                        try self.matchingManager(in: managers, profile: $0)
                    }
                    let existing = selected ?? managers.first(where: { $0.isEnabled }) ?? NETunnelProviderManager()
                    self.manager = existing
                    completion(.success(existing))
                } catch {
                    completion(.failure(error))
                }
            }
        }
    }

    /// Save or update a native VPN profile configuration without starting the tunnel.
    func installProfileSynchronously(
        ipcSocket: String,
        profileName: String?,
        mtu: UInt16 = 1420,
        wifiOnDemand: Bool = false,
        timeout: TimeInterval = 20
    ) throws {
        let profile = try normalizedProfile(profileName)
        let state = TunnelCompletionState()
        loadAll { [weak self] result in
            guard let self = self else {
                state.finish(OrdonnanzTunnelError.sessionUnavailable)
                return
            }
            switch result {
            case .failure(let error):
                state.finish(error)
            case .success(let managers):
                do {
                    let target = try self.matchingManager(in: managers, profile: profile) ?? NETunnelProviderManager()
                    try self.configure(manager: target, ipcSocket: ipcSocket, profileName: profile, mtu: mtu, wifiOnDemand: wifiOnDemand)
                    target.saveToPreferences { error in
                        if let error = error {
                            state.finish(OrdonnanzTunnelError.saveFailed(error.localizedDescription))
                            return
                        }
                        target.loadFromPreferences { loadError in
                            if let loadError = loadError {
                                state.finish(OrdonnanzTunnelError.saveFailed(loadError.localizedDescription))
                                return
                            }
                            if self.activeProfileName == nil || self.activeProfileName == profile {
                                self.manager = target
                            }
                            state.finish(nil)
                        }
                    }
                } catch {
                    state.finish(error)
                }
            }
        }
        if let failure = state.wait(timeout: timeout) {
            throw failure
        }
    }

    /// Remove the native VPN configuration corresponding to one ordonnanz profile.
    func removeProfileSynchronously(
        profileName: String?,
        timeout: TimeInterval = 20
    ) throws {
        let profile = try normalizedProfile(profileName)
        let state = TunnelCompletionState()
        loadAll { [weak self] result in
            guard let self = self else {
                state.finish(OrdonnanzTunnelError.sessionUnavailable)
                return
            }
            switch result {
            case .failure(let error):
                state.finish(error)
            case .success(let managers):
                let targets = profile.isEmpty
                    ? managers
                    : managers.filter { self.profileName(of: $0) == profile }
                if targets.isEmpty {
                    if profile.isEmpty || self.activeProfileName == profile {
                        self.activeProfileName = nil
                        self.manager = nil
                    }
                    state.finish(nil)
                    return
                }
                var remaining = targets.count
                var firstError: Error?
                for target in targets {
                    target.connection.stopVPNTunnel()
                    target.removeFromPreferences { error in
                        if firstError == nil, let error = error {
                            firstError = OrdonnanzTunnelError.saveFailed(error.localizedDescription)
                        }
                        remaining -= 1
                        if remaining == 0 {
                            if profile.isEmpty || self.activeProfileName == profile {
                                self.activeProfileName = nil
                                self.manager = nil
                            }
                            state.finish(firstError)
                        }
                    }
                }
            }
        }
        if let failure = state.wait(timeout: timeout) {
            throw failure
        }
    }

    /// Blocking configure+start for the host C bridge; call only from a worker thread.
    func startSynchronously(
        ipcSocket: String,
        profileName: String?,
        mtu: UInt16 = 1420,
        timeout: TimeInterval = 20
    ) throws {
        let profile = try normalizedProfile(profileName)
        let state = TunnelCompletionState()
        loadAll { [weak self] result in
            guard let self = self else {
                state.finish(OrdonnanzTunnelError.sessionUnavailable)
                return
            }
            switch result {
            case .failure(let error):
                state.finish(error)
            case .success(let managers):
                do {
                    let target = try self.matchingManager(in: managers, profile: profile) ?? NETunnelProviderManager()
                    try self.configure(manager: target, ipcSocket: ipcSocket, profileName: profile, mtu: mtu)
                    self.start(target: target, profile: profile, state: state)
                } catch {
                    state.finish(error)
                }
            }
        }
        if let failure = state.wait(timeout: timeout) {
            throw failure
        }
    }

    private func start(
        target: NETunnelProviderManager,
        profile: String, state: TunnelCompletionState
    ) {
        target.saveToPreferences { error in
            if let error = error {
                state.finish(OrdonnanzTunnelError.saveFailed(error.localizedDescription))
                return
            }
            target.loadFromPreferences { error in
                if let error = error {
                    state.finish(OrdonnanzTunnelError.saveFailed(error.localizedDescription))
                    return
                }
                guard let session = target.connection as? NETunnelProviderSession else {
                    state.finish(OrdonnanzTunnelError.sessionUnavailable)
                    return
                }
                state.complete {
                    do {
                        try session.startVPNTunnel(options: [:])
                        self.manager = target
                        self.activeProfileName = profile
                        return nil
                    } catch {
                        return OrdonnanzTunnelError.startFailed(error.localizedDescription)
                    }
                }
            }
        }
    }

    // Called on the bridge queue after macOS starts an enabled profile itself.
    func adoptConnecting(_ candidate: NETunnelProviderManager) -> Bool {
        guard candidate.isEnabled, candidate.connection.status == .connecting,
              let name = profileName(of: candidate), !name.isEmpty,
              let config = (candidate.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration,
              config["ipc_socket"] == nil else { return false }
        if activeProfileName == name, manager?.connection.status == .connecting {
            return false
        }
        manager = candidate
        activeProfileName = name
        return true
    }

    func releaseDisconnected(_ candidate: NETunnelProviderManager) {
        if profileName(of: candidate) == activeProfileName,
           status() == .disconnected || status() == .invalid {
            activeProfileName = nil
        }
    }

    func stop() {
        let target = manager
        activeProfileName = nil
        target?.connection.stopVPNTunnel()
    }

    var tracksSession: Bool { activeProfileName != nil }

    func status() -> NEVPNStatus {
        manager?.connection.status ?? .invalid
    }
}
