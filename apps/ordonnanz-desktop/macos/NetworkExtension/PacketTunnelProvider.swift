// PacketTunnelProvider.swift — ordonnanz macOS Network Extension provider.
// Signed and embedded by the distribution pipeline as a system extension; it is the only
// process allowed to own the packet tunnel on macOS. Signed builds use the provider-hosted
// XPC endpoint named in Info.plist (NEMachServiceName); the framed Unix-socket transport is
// kept for explicit local dev/test configurations. Packet contents and profile credentials
// are never logged.

import Foundation
import Network
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var transport: PacketTunnelFrameTransport?
    private var generation: UInt64 = 0
    private var running = false
    private var settingsApplied = false
    private var configuredMTU = 1420
    private var startCompletion: ((Error?) -> Void)?
    private var pendingStartPayload: Data?
    private let queue = DispatchQueue(label: "org.ordonnanz.packet-tunnel")

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        queue.async {
            guard self.transport == nil, self.startCompletion == nil else {
                completionHandler(Self.error("A tunnel session is already starting or active"))
                return
            }
            self.generation &+= 1
            self.begin(completionHandler)
        }
    }

    private func begin(_ completionHandler: @escaping (Error?) -> Void) {
        let protocolConfiguration = self.protocolConfiguration as? NETunnelProviderProtocol
        guard let providerConfig = protocolConfiguration?.providerConfiguration else {
            completionHandler(Self.error("missing provider configuration"))
            return
        }
        let mtu = (providerConfig["mtu"] as? NSNumber)?.intValue ?? 1420
        let profile = ((providerConfig["profile_name"] as? String) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard profile.utf8.count <= 128,
              !profile.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
        else {
            completionHandler(Self.error("invalid profile_name provider configuration"))
            return
        }
        self.configuredMTU = max(576, min(mtu, PacketTunnelIPC.maxPayload))
        self.startCompletion = completionHandler
        self.running = false
        self.settingsApplied = false
        self.pendingStartPayload = Data(profile.utf8)

        let session = generation
        queue.asyncAfter(deadline: .now() + 15) { [weak self] in
            guard let self = self, session == self.generation, self.startCompletion != nil else { return }
            self.failSession("Tunnel startup timed out. Check that the core is running and reconnect.")
        }
        let ipcSocket = (providerConfig["ipc_socket"] as? String) ?? ""
        if !ipcSocket.isEmpty {
            startUnixTransport(socketPath: ipcSocket)
        } else {
            startXPCTransport()
        }
    }

    private func startUnixTransport(socketPath: String) {
        guard socketPath.hasPrefix("/"),
              socketPath.count <= 1024,
              !socketPath.contains("\n"),
              !socketPath.contains("\r"),
              socketPath.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) })
        else {
            failSession("missing or invalid ipc_socket provider configuration")
            return
        }
        let client = PacketTunnelIPCClient(path: socketPath)
        let session = generation
        client.onFrame = { [weak self] kind, sequence, payload in
            self?.queue.async {
                guard self?.generation == session else { return }
                self?.handleFrame(kind: kind, sequence: sequence, payload: payload)
            }
        }
        client.onFailure = { [weak self] message in
            self?.queue.async {
                guard self?.generation == session else { return }
                self?.failSession(message)
            }
        }
        self.transport = client
        do {
            try client.connect()
        } catch {
            failSession(error.localizedDescription)
            return
        }
        sendStartFrame()
    }

    private func startXPCTransport() {
        guard let info = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any],
              let serviceName = info["NEMachServiceName"] as? String,
              serviceName.hasPrefix("group."),
              serviceName.count <= 255
        else {
            failSession("missing or invalid NEMachServiceName provider configuration")
            return
        }
        let session = generation
        let server = PacketTunnelXPCServer(
            serviceName: serviceName,
            queue: queue,
            onPeerConnected: { [weak self] in
                guard self?.generation == session else { return }
                self?.sendStartFrame()
            },
            onFrame: { [weak self] kind, sequence, payload in
                guard self?.generation == session else { return }
                self?.handleFrame(kind: kind, sequence: sequence, payload: payload)
            },
            onFailure: { [weak self] message in
                guard self?.generation == session else { return }
                self?.failSession(message)
            }
        )
        self.transport = server
        do {
            try server.start()
        } catch {
            failSession(error.localizedDescription)
            return
        }
    }

    private func sendStartFrame() {
        guard let payload = pendingStartPayload,
              let start = try? PacketTunnelIPC.encode(kind: .start, sequence: 1, payload: payload)
        else {
            failSession("cannot encode Network Extension Start frame")
            return
        }
        transport?.send(start)
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        queue.async {
            self.generation &+= 1
            self.running = false
            self.settingsApplied = false
            let pending = self.startCompletion
            self.startCompletion = nil
            self.pendingStartPayload = nil
            if let stop = try? PacketTunnelIPC.encode(kind: .stop, sequence: 2, payload: Data()) {
                self.transport?.send(stop)
            }
            self.transport?.close()
            self.transport = nil
            pending?(Self.error("Tunnel startup was cancelled"))
            completionHandler()
        }
    }

    private func handleFrame(kind: PacketTunnelIPCKind, sequence: UInt32, payload: Data) {
        switch kind {
        case .ack:
            guard !settingsApplied, sequence == 1, startCompletion != nil else {
                failSession("Unexpected tunnel acknowledgement")
                return
            }
            settingsApplied = true
            let serverIP = (String(data: payload, encoding: .utf8) ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !serverIP.isEmpty,
                  IPv4Address(serverIP) != nil || IPv6Address(serverIP) != nil else {
                failSession("daemon returned an invalid outbound server address")
                return
            }
            applySettings(serverIP: serverIP)
        case .packet:
            guard running, payload.count >= 1, payload.count <= PacketTunnelIPC.maxPayload else { return }
            let version = payload[0] >> 4
            guard version == 4 || version == 6 else { return }
            let family: Int32 = version == 6 ? AF_INET6 : AF_INET
            packetFlow.writePackets([payload], withProtocols: [NSNumber(value: family)])
        case .error:
            let message = String(data: payload.prefix(256), encoding: .utf8) ?? "daemon error"
            failSession(message)
        case .start, .stop, .status:
            break
        }
    }

    static func networkSettings(serverIP: String, mtu: Int) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.0.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if IPv4Address(serverIP) != nil {
            ipv4.excludedRoutes = [NEIPv4Route(destinationAddress: serverIP,
                                               subnetMask: "255.255.255.255")]
        }
        settings.ipv4Settings = ipv4

        // Claim the IPv6 default route so traffic fails closed until the core terminates IPv6;
        // the outbound server is excluded so the daemon's transport never loops back in.
        let ipv6 = NEIPv6Settings(addresses: ["fd00::2"],
                                  networkPrefixLengths: [NSNumber(value: 64)])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        if IPv6Address(serverIP) != nil {
            ipv6.excludedRoutes = [NEIPv6Route(destinationAddress: serverIP,
                                               networkPrefixLength: NSNumber(value: 128))]
        }
        settings.ipv6Settings = ipv6
        let dns = NEDNSSettings(servers: ["10.0.0.1"])
        dns.matchDomains = [""]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: mtu)
        return settings
    }

    private func applySettings(serverIP: String) {
        let settings = Self.networkSettings(serverIP: serverIP, mtu: configuredMTU)
        let session = generation
        setTunnelNetworkSettings(settings) { [weak self] error in
            self?.queue.async {
                guard let self = self, self.generation == session else { return }
                if let error = error {
                    self.failSession("cannot apply tunnel network settings: \(error.localizedDescription)")
                    return
                }
                guard let completion = self.startCompletion else { return }
                self.startCompletion = nil
                self.running = true
                self.readPackets()
                completion(nil)
            }
        }
    }

    private func readPackets() {
        guard running else { return }
        let session = generation
        packetFlow.readPackets { [weak self] packets, _ in
            self?.queue.async {
                guard let self = self, self.generation == session, self.running else { return }
                for packet in packets {
                    guard let framed = try? PacketTunnelIPC.encode(kind: .packet, sequence: 0, payload: packet)
                    else { continue }
                    self.transport?.send(framed)
                }
                self.readPackets()
            }
        }
    }

    private func failSession(_ message: String) {
        guard self.transport != nil || self.startCompletion != nil else { return }
        generation &+= 1
        let error = Self.error(message)
        let completion = self.startCompletion
        self.startCompletion = nil
        self.running = false
        self.settingsApplied = false
        self.pendingStartPayload = nil
        self.transport?.close()
        self.transport = nil
        if let completion = completion {
            completion(error)
        } else {
            cancelTunnelWithError(error)
        }
    }

    private static func error(_ message: String) -> NSError {
        NSError(domain: "org.ordonnanz.network-extension", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }
}
