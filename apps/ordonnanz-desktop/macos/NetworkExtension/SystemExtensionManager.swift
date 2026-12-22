// SystemExtensionManager.swift — OSSystemExtensionRequest activation, deactivation,
// approval tracking and installed-property lookup for the embedded ordonnanz
// packet-tunnel system extension. Status is read from the system rather than invented.

import Foundation
import Security
import SystemExtensions

final class OrdonnanzSystemExtensionManager: NSObject {
    static let extensionBundleIdentifier = "org.ordonnanz.desktop.packet-tunnel"

    fileprivate enum RequestKind {
        case activation
        case deactivation
        case properties
    }

    private final class RequestHandler: NSObject, OSSystemExtensionRequestDelegate {
        weak var manager: OrdonnanzSystemExtensionManager?
        let kind: RequestKind
        let generation: Int

        init(manager: OrdonnanzSystemExtensionManager, kind: RequestKind, generation: Int) {
            self.manager = manager
            self.kind = kind
            self.generation = generation
        }

        func request(
            _ request: OSSystemExtensionRequest,
            didFinishWithResult result: OSSystemExtensionRequest.Result
        ) {
            manager?.handleFinish(request, kind: kind, generation: generation, result: result)
        }

        func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
            manager?.handleFailure(request, generation: generation, error: error)
        }

        func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
            manager?.handleApprovalNeeded(request, generation: generation)
        }

        func request(
            _ request: OSSystemExtensionRequest,
            foundProperties properties: [OSSystemExtensionProperties]
        ) {
            manager?.handleProperties(request, generation: generation, properties: properties)
        }

        func request(
            _ request: OSSystemExtensionRequest,
            actionForReplacingExtension existing: OSSystemExtensionProperties,
            withExtension ext: OSSystemExtensionProperties
        ) -> OSSystemExtensionRequest.ReplacementAction {
            .replace
        }
    }

    private let preflight: () -> String?
    private let submitRequest: (OSSystemExtensionRequest) -> Void

    override convenience init() {
        self.init(preflight: OrdonnanzSystemExtensionManager.authorizationProblem,
                  submitRequest: { OSSystemExtensionManager.shared.submitRequest($0) })
    }

    init(preflight: @escaping () -> String?, submitRequest: @escaping (OSSystemExtensionRequest) -> Void) {
        self.preflight = preflight
        self.submitRequest = submitRequest
        super.init()
    }

    // Keep request registration and delegate transitions atomic across bridge workers.
    private let lock = NSRecursiveLock()
    private var awaitingRestart = false
    private var stateValue: Int32 = 0
    private var messageValue = "Network Extension setup has not been checked yet"
    private var generationValue = 0
    private var handlers: [ObjectIdentifier: RequestHandler] = [:]

    func snapshot() -> (Int32, String) {
        lock.lock()
        defer { lock.unlock() }
        return (stateValue, messageValue)
    }

    private func update(_ state: Int32, _ message: String) {
        stateValue = state
        messageValue = message
    }

    private func begin(_ kind: RequestKind) -> Int? {
        // Polling must never supersede an approval callback or another pending query.
        if awaitingRestart { return nil }
        if handlers.values.contains(where: {
            $0.generation == generationValue && (kind == .properties || $0.kind != .properties)
        }) { return nil }
        generationValue += 1
        return generationValue
    }

    private func register(_ request: OSSystemExtensionRequest, kind: RequestKind, generation: Int) {
        let handler = RequestHandler(manager: self, kind: kind, generation: generation)
        handlers[ObjectIdentifier(request)] = handler
        request.delegate = handler
    }

    private func isCurrent(_ generation: Int) -> Bool {
        return generation == generationValue
    }

    private func finishHandler(_ request: OSSystemExtensionRequest) {
        handlers.removeValue(forKey: ObjectIdentifier(request))
    }

    private func submit(_ request: OSSystemExtensionRequest, kind: RequestKind, generation: Int) {
        register(request, kind: kind, generation: generation)
        submitRequest(request)
    }

    /// Explain why this build cannot activate the system extension before asking macOS.
    static func authorizationProblem() -> String? {
        let url = Bundle.main.bundleURL.appendingPathComponent(
            "Contents/Library/SystemExtensions/\(extensionBundleIdentifier).systemextension"
        )
        guard let provider = Bundle(url: url), provider.bundleIdentifier == extensionBundleIdentifier,
              let executable = provider.executableURL,
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            return "The native VPN extension is missing or incomplete. Install the complete desktop app."
        }
        guard let task = SecTaskCreateFromSelf(nil) else {
            return "Cannot inspect this app's Network Extension authorization"
        }
        let value = SecTaskCopyValueForEntitlement(
            task,
            "com.apple.developer.networking.networkextension" as CFString,
            nil
        )
        let entitlements = value as? [String]
        guard entitlements?.contains("packet-tunnel-provider-systemextension") == true else {
            return "This local build is not signed with the Network Extension entitlement, so native VPN cannot be activated and will not appear in System Settings. Use system-proxy mode or install a signed build."
        }
        let installKey = "com.apple.developer.system-extension.install" as CFString
        let canInstall = SecTaskCopyValueForEntitlement(task, installKey, nil) as? Bool
        guard canInstall == true else {
            return "This local build is missing the System Extension install entitlement, so native VPN cannot be activated and will not appear in System Settings. Use system-proxy mode or install a signed build."
        }
        let profilePath = Bundle.main.bundleURL
            .appendingPathComponent("Contents/embedded.provisionprofile").path
        guard FileManager.default.fileExists(atPath: profilePath) else {
            return "This local build has no Network Extension provisioning profile, so native VPN cannot be activated and will not appear in System Settings. Use system-proxy mode or install a signed build."
        }
        return nil
    }

    /// Refresh activation state by querying installed system extension properties.
    func refresh() {
        lock.lock()
        defer { lock.unlock() }
        if let problem = preflight() {
            update(4, problem)
            return
        }
        guard let generation = begin(.properties) else { return }
        let request = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        submit(request, kind: .properties, generation: generation)
    }

    func activate() {
        lock.lock()
        defer { lock.unlock() }
        if let problem = preflight() {
            update(4, problem)
            return
        }
        guard let generation = begin(.activation) else { return }
        update(1, "Requesting Network Extension activation")
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        submit(request, kind: .activation, generation: generation)
    }

    func deactivate() {
        lock.lock()
        defer { lock.unlock() }
        if let problem = preflight() {
            update(4, problem)
            return
        }
        guard let generation = begin(.deactivation) else { return }
        update(5, "Requesting Network Extension deactivation")
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: Self.extensionBundleIdentifier,
            queue: .main
        )
        submit(request, kind: .deactivation, generation: generation)
    }

    fileprivate func handleFinish(
        _ request: OSSystemExtensionRequest,
        kind: RequestKind,
        generation: Int,
        result: OSSystemExtensionRequest.Result
    ) {
        lock.lock()
        defer { lock.unlock() }
        finishHandler(request)
        guard isCurrent(generation) else { return }
        switch kind {
        case .activation:
            switch result {
            case .completed:
                update(3, "Network Extension is approved and active")
            case .willCompleteAfterReboot:
                awaitingRestart = true
                update(2, "Restart this Mac to finish enabling the Network Extension")
            @unknown default:
                update(0, "Network Extension activation finished")
            }
        case .deactivation:
            switch result {
            case .completed:
                update(0, "Network Extension is not installed")
            case .willCompleteAfterReboot:
                awaitingRestart = true
                update(5, "Restart this Mac to finish removing the Network Extension")
            @unknown default:
                update(0, "Network Extension deactivation finished")
            }
        case .properties:
            break
        }
    }

    fileprivate func handleFailure(
        _ request: OSSystemExtensionRequest,
        generation: Int,
        error: Error
    ) {
        lock.lock()
        defer { lock.unlock() }
        finishHandler(request)
        guard isCurrent(generation) else { return }
        let message = error.localizedDescription
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
        update(4, String(message.prefix(200)))
    }

    fileprivate func handleApprovalNeeded(
        _ request: OSSystemExtensionRequest,
        generation: Int
    ) {
        lock.lock()
        defer { lock.unlock() }
        guard isCurrent(generation) else { return }
        update(
            2,
            "Approve ordonnanz in System Settings > General > Login Items & Extensions > Extensions > Network Extensions (on macOS 12-14: Privacy & Security > Security)"
        )
    }

    fileprivate func handleProperties(
        _ request: OSSystemExtensionRequest,
        generation: Int,
        properties: [OSSystemExtensionProperties]
    ) {
        lock.lock()
        defer { lock.unlock() }
        finishHandler(request)
        guard isCurrent(generation) else { return }
        guard let property = properties.first else {
            update(0, "Network Extension is not installed yet")
            return
        }
        if property.isUninstalling {
            update(5, "Network Extension is being removed")
        } else if property.isEnabled {
            update(3, "Network Extension is approved and active")
        } else if property.isAwaitingUserApproval {
            update(
                2,
                "Approve ordonnanz in System Settings > General > Login Items & Extensions > Extensions > Network Extensions (on macOS 12-14: Privacy & Security > Security)"
            )
        } else {
            update(
                2,
                "Network Extension is installed but disabled; enable ordonnanz in System Settings > General > Login Items & Extensions > Extensions > Network Extensions"
            )
        }
    }
}
