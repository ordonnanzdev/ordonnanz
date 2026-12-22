// PacketTunnelXPC.swift — provider-hosted named XPC endpoint (NEMachServiceName) used by
// ordonnanzd in signed builds. The daemon connects as an authenticated client; frames use
// the same bounded protocol as the legacy Unix-socket development transport.

import Foundation
import Security
import XPC

final class PacketTunnelXPCServer: PacketTunnelFrameTransport {
    private let serviceName: String
    private let queue: DispatchQueue
    private let onPeerConnected: () -> Void
    private let onFrame: (PacketTunnelIPCKind, UInt32, Data) -> Void
    private let onFailure: (String) -> Void
    private let lock = NSLock()
    private var listener: xpc_connection_t?
    private var peer: xpc_connection_t?
    private var closed = false

    init(
        serviceName: String,
        queue: DispatchQueue,
        onPeerConnected: @escaping () -> Void,
        onFrame: @escaping (PacketTunnelIPCKind, UInt32, Data) -> Void,
        onFailure: @escaping (String) -> Void
    ) {
        self.serviceName = serviceName
        self.queue = queue
        self.onPeerConnected = onPeerConnected
        self.onFrame = onFrame
        self.onFailure = onFailure
    }

    func start() throws {
        guard Self.ownTeamIdentifier() != nil else {
            throw NSError(
                domain: "org.ordonnanz.network-extension",
                code: 20,
                userInfo: [NSLocalizedDescriptionKey: "Network Extension is not signed by an Apple team"]
            )
        }
        let listener = xpc_connection_create_mach_service(
            serviceName,
            queue,
            UInt64(XPC_CONNECTION_MACH_SERVICE_LISTENER)
        )
        xpc_connection_set_event_handler(listener) { [weak self] event in
            self?.handleListenerEvent(event)
        }
        lock.lock()
        self.listener = listener
        lock.unlock()
        xpc_connection_resume(listener)
    }

    func send(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        let connection = peer
        let isClosed = closed
        lock.unlock()
        guard !isClosed, let connection = connection else { return }
        let message = xpc_dictionary_create(nil, nil, 0)
        let encoded = data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            xpc_dictionary_set_data(message, "frame", base, data.count)
            return true
        }
        if !encoded {
            return
        }
        xpc_connection_send_message(connection, message)
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let listener = self.listener
        let peer = self.peer
        self.listener = nil
        self.peer = nil
        lock.unlock()
        if let peer = peer {
            xpc_connection_cancel(peer)
        }
        if let listener = listener {
            xpc_connection_cancel(listener)
        }
    }

    private func handleListenerEvent(_ event: xpc_object_t) {
        let type = xpc_get_type(event)
        if type == XPC_TYPE_CONNECTION {
            let connection = event
            guard Self.validatePeer(connection) else {
                xpc_connection_cancel(connection)
                return
            }
            lock.lock()
            let isClosed = closed
            let alreadyConnected = peer != nil
            if !isClosed && !alreadyConnected {
                peer = connection
            }
            lock.unlock()
            if isClosed || alreadyConnected {
                xpc_connection_cancel(connection)
                return
            }
            xpc_connection_set_target_queue(connection, queue)
            xpc_connection_set_event_handler(connection) { [weak self] message in
                self?.handlePeerEvent(message)
            }
            xpc_connection_resume(connection)
            onPeerConnected()
            return
        }
        if type == XPC_TYPE_ERROR {
            lock.lock()
            let isClosed = closed
            lock.unlock()
            if !isClosed {
                onFailure("Network Extension XPC listener stopped")
            }
        }
    }

    private func handlePeerEvent(_ event: xpc_object_t) {
        let type = xpc_get_type(event)
        if type == XPC_TYPE_DICTIONARY {
            var length = 0
            guard let bytes = xpc_dictionary_get_data(event, "frame", &length),
                  length > 0,
                  length <= PacketTunnelIPC.headerLength + PacketTunnelIPC.maxPayload else {
                fail("daemon sent an invalid XPC frame")
                return
            }
            let data = Data(bytes: bytes, count: length)
            guard let decoded = try? PacketTunnelIPC.decode(data) else {
                fail("daemon sent a malformed XPC frame")
                return
            }
            onFrame(decoded.kind, decoded.sequence, decoded.payload)
            return
        }
        if type == XPC_TYPE_ERROR {
            lock.lock()
            let isClosed = closed
            lock.unlock()
            if !isClosed {
                fail("daemon XPC connection closed")
            }
        }
    }

    private func fail(_ message: String) {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        if !isClosed {
            onFailure(message)
        }
    }

    private static func ownTeamIdentifier() -> String? {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code = code else {
            return nil
        }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode = staticCode else {
            return nil
        }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(
            staticCode,
            SecCSFlags(rawValue: kSecCSSigningInformation),
            &info
        ) == errSecSuccess,
              let dictionary = info as? [String: Any],
              let team = dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
              !team.isEmpty else {
            return nil
        }
        return team
    }

    private static func validatePeer(_ connection: xpc_connection_t) -> Bool {
        let pid = xpc_connection_get_pid(connection)
        guard pid > 0 else { return false }
        var path = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &path, UInt32(path.count))
        guard length > 0 else { return false }
        let peerPath = String(cString: path)
        guard peerPath.hasSuffix("/Contents/MacOS/ordonnanzd") else { return false }
        guard let team = ownTeamIdentifier() else { return false }
        let attributes = [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
              let guest = guest else {
            return false
        }
        let requirementText = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(requirementText as CFString, [], &requirement) == errSecSuccess,
              let requirement = requirement else {
            return false
        }
        return SecCodeCheckValidity(guest, [], requirement) == errSecSuccess
    }
}
