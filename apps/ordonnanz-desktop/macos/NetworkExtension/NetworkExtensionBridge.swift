// NetworkExtensionBridge.swift — C ABI between the Tauri host and the native macOS
// Network Extension lifecycle manager. Calls are serialized on a private queue and block
// until the manager reports completion; errors are copied into a bounded caller buffer.

import AppKit
import Foundation
import NetworkExtension
import UniformTypeIdentifiers

private let bridgeQueue = DispatchQueue(label: "org.ordonnanz.ne-bridge")

private final class FilePickerResult {
    var path: String?
}
private let bridgeManager = OrdonnanzTunnelManager()
private let systemExtensionManager = OrdonnanzSystemExtensionManager()

private func writeError(
    _ message: String,
    _ buffer: UnsafeMutablePointer<CChar>?,
    _ capacity: Int
) {
    guard let buffer = buffer, capacity > 0 else { return }
    let bytes = Array(message.utf8.prefix(capacity - 1))
    for (index, byte) in bytes.enumerated() {
        buffer[index] = CChar(bitPattern: byte)
    }
    buffer[bytes.count] = 0
}

@_cdecl("ordonnanz_ne_start")
public func ordonnanz_ne_start(
    _ socketPath: UnsafePointer<CChar>?,
    _ profileName: UnsafePointer<CChar>?,
    _ mtu: UInt16,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    var failure: String?
    bridgeQueue.sync {
        let socket = socketPath.map { String(cString: $0) } ?? ""
        let profile = profileName.map { String(cString: $0) } ?? ""
        do {
            try bridgeManager.startSynchronously(
                ipcSocket: socket,
                profileName: profile.isEmpty ? nil : profile,
                mtu: mtu
            )
            failure = nil
        } catch {
            failure = error.localizedDescription
        }
    }
    if let failure = failure {
        writeError("Network Extension start failed: \(failure)", errorBuffer, errorBufferLength)
        return 1
    }
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

// Normalize the native state at the ABI so unknown future states fail closed.
func nativeSessionState(_ status: NEVPNStatus) -> Int32 {
    switch status {
    case .connected: return 1
    case .connecting, .reasserting: return 2
    case .disconnecting: return 3
    case .disconnected, .invalid: return 0
    @unknown default: return -1
    }
}

@_cdecl("ordonnanz_ne_session_state")
public func ordonnanz_ne_session_state(_ trackedOnly: Int32) -> Int32 {
    bridgeQueue.sync {
        if trackedOnly != 0 && !bridgeManager.tracksSession { return -2 }
        return nativeSessionState(bridgeManager.status())
    }
}

@_cdecl("ordonnanz_ne_stop")
public func ordonnanz_ne_stop(
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    bridgeQueue.sync {
        bridgeManager.stop()
    }
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

@_cdecl("ordonnanz_pick_provisioning_profile")
public func ordonnanz_pick_provisioning_profile(
    _ prompt: UnsafePointer<CChar>?,
    _ output: UnsafeMutablePointer<CChar>?,
    _ outputCapacity: Int,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorCapacity: Int
) -> Int32 {
    let message = prompt.map { String(cString: $0) } ?? "Choose a provisioning profile"
    let result = FilePickerResult()
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.main.async {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = message
        panel.prompt = "Choose"
        if panel.runModal() == .OK {
            result.path = panel.url?.path
        }
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 300) == .timedOut {
        writeError("file chooser timed out", errorBuffer, errorCapacity)
        return 1
    }
    guard let path = result.path, !path.isEmpty else {
        writeError("", errorBuffer, errorCapacity)
        return 2
    }
    guard let output = output, outputCapacity > 0 else {
        writeError("output buffer is unavailable", errorBuffer, errorCapacity)
        return 1
    }
    let bytes = Array(path.utf8.prefix(outputCapacity - 1))
    for (index, byte) in bytes.enumerated() {
        output[index] = CChar(bitPattern: byte)
    }
    output[bytes.count] = 0
    writeError("", errorBuffer, errorCapacity)
    return 0
}

@_cdecl("ordonnanz_pick_icon_image")
public func ordonnanz_pick_icon_image(
    _ prompt: UnsafePointer<CChar>?,
    _ output: UnsafeMutablePointer<CChar>?,
    _ outputCapacity: Int,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorCapacity: Int
) -> Int32 {
    let message = prompt.map { String(cString: $0) } ?? "Choose an image"
    let result = FilePickerResult()
    let semaphore = DispatchSemaphore(value: 0)
    DispatchQueue.main.async {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.image]
        panel.message = message
        panel.prompt = "Choose"
        if panel.runModal() == .OK {
            result.path = panel.url?.path
        }
        semaphore.signal()
    }
    if semaphore.wait(timeout: .now() + 300) == .timedOut {
        writeError("image chooser timed out", errorBuffer, errorCapacity)
        return 1
    }
    guard let path = result.path, !path.isEmpty else {
        writeError("", errorBuffer, errorCapacity)
        return 2
    }
    guard let output = output, outputCapacity > 0 else {
        writeError("output buffer is unavailable", errorBuffer, errorCapacity)
        return 1
    }
    let bytes = Array(path.utf8.prefix(outputCapacity - 1))
    for (index, byte) in bytes.enumerated() {
        output[index] = CChar(bitPattern: byte)
    }
    output[bytes.count] = 0
    writeError("", errorBuffer, errorCapacity)
    return 0
}

@_cdecl("ordonnanz_ne_open_system_settings")
public func ordonnanz_ne_open_system_settings(
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    let modern = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
    let legacy = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Security")
    DispatchQueue.main.async {
        if let modern = modern, NSWorkspace.shared.open(modern) {
            return
        }
        if let legacy = legacy {
            NSWorkspace.shared.open(legacy)
        }
    }
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

@_cdecl("ordonnanz_ne_activate_extension")
public func ordonnanz_ne_activate_extension(
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    systemExtensionManager.activate()
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

@_cdecl("ordonnanz_ne_deactivate_extension")
public func ordonnanz_ne_deactivate_extension(
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    systemExtensionManager.deactivate()
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

@_cdecl("ordonnanz_ne_extension_status")
public func ordonnanz_ne_extension_status(
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    systemExtensionManager.refresh()
    let (state, message) = systemExtensionManager.snapshot()
    writeError(message, errorBuffer, errorBufferLength)
    return state
}

@_cdecl("ordonnanz_ne_install_profile")
public func ordonnanz_ne_install_profile(
    _ socketPath: UnsafePointer<CChar>?,
    _ profileName: UnsafePointer<CChar>?,
    _ mtu: UInt16,
    _ wifiOnDemand: Int32,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    var failure: String?
    bridgeQueue.sync {
        let socket = socketPath.map { String(cString: $0) } ?? ""
        let profile = profileName.map { String(cString: $0) } ?? ""
        do {
            try bridgeManager.installProfileSynchronously(
                ipcSocket: socket,
                profileName: profile.isEmpty ? nil : profile,
                mtu: mtu,
                wifiOnDemand: wifiOnDemand == 1
            )
            failure = nil
        } catch {
            failure = error.localizedDescription
        }
    }
    if let failure = failure {
        writeError("Network Extension profile install failed: \(failure)", errorBuffer, errorBufferLength)
        return 1
    }
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

@_cdecl("ordonnanz_ne_remove_profile")
public func ordonnanz_ne_remove_profile(
    _ profileName: UnsafePointer<CChar>?,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorBufferLength: Int
) -> Int32 {
    var failure: String?
    bridgeQueue.sync {
        let profile = profileName.map { String(cString: $0) } ?? ""
        do {
            try bridgeManager.removeProfileSynchronously(profileName: profile.isEmpty ? nil : profile)
            failure = nil
        } catch {
            failure = error.localizedDescription
        }
    }
    if let failure = failure {
        writeError("Network Extension profile removal failed: \(failure)", errorBuffer, errorBufferLength)
        return 1
    }
    writeError("", errorBuffer, errorBufferLength)
    return 0
}

// Retain the enabled profile objects so the host receives status changes when
// System Settings or an on-demand rule starts the provider outside the app.
private final class NativeSessionObserver {
    private var profiles: [NETunnelProviderManager] = []
    private var revision = 0
    private let attach: @convention(c) () -> Void

    init(attach: @escaping @convention(c) () -> Void) {
        self.attach = attach
        NotificationCenter.default.addObserver(self, selector: #selector(reload),
            name: .NEVPNConfigurationChange, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(changed(_:)),
            name: .NEVPNStatusDidChange, object: nil)
        reload()
    }

    @objc private func reload() {
        bridgeQueue.async {
            self.revision += 1
            let revision = self.revision
            bridgeManager.loadAll { result in
                bridgeQueue.async {
                    guard revision == self.revision else { return }
                    self.profiles = (try? result.get())?.filter { $0.isEnabled } ?? []
                    for profile in self.profiles where bridgeManager.adoptConnecting(profile) {
                        self.attach()
                    }
                }
            }
        }
    }

    @objc private func changed(_ notification: Notification) {
        guard let connection = notification.object as? NEVPNConnection else { return }
        bridgeQueue.async {
            guard let profile = self.profiles.first(where: { $0.connection === connection }) else { return }
            if bridgeManager.adoptConnecting(profile) {
                self.attach()
            } else if connection.status == .disconnected || connection.status == .invalid {
                bridgeManager.releaseDisconnected(profile)
            }
        }
    }
}

private var sessionObserver: NativeSessionObserver?

@_cdecl("ordonnanz_ne_observe")
public func ordonnanz_ne_observe(_ attach: @escaping @convention(c) () -> Void) {
    guard OrdonnanzSystemExtensionManager.authorizationProblem() == nil else { return }
    bridgeQueue.async {
        if sessionObserver == nil { sessionObserver = NativeSessionObserver(attach: attach) }
    }
}
