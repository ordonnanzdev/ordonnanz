// NativeSurfaceActions.swift — shared App Intents action layer for the macOS widget and
// Control Center/menu-bar control. Intents only enqueue one bounded command file for the
// active surfaces worker (desktop host or headless background agent) and report failure
// instead of claiming success when the surface snapshot is stale or actions are disabled.

import AppIntents
import Foundation
import WidgetKit

enum SurfaceActionError: LocalizedError {
    case unavailable

    var errorDescription: String? {
        NativeSurfaceCopy.actionUnavailable
    }
}

private func queueCommand(_ kind: SurfaceCommandKind, profile: String? = nil) throws {
    guard NativeSurfaceStore.enqueue(kind, profile: profile) else {
        throw SurfaceActionError.unavailable
    }
}

@available(macOS 26.0, *)
private func reloadControlSurfaces() {
    WidgetCenter.shared.reloadTimelines(ofKind: NativeSurfaceKind.widget)
    ControlCenter.shared.reloadAllControls()
    ControlCenter.shared.reloadControls(ofKind: NativeSurfaceKind.control)
}

struct ToggleConnectionIntent: AppIntent {
    static let title: LocalizedStringResource = "Toggle ordonnanz connection"
    static let description = IntentDescription("Connect or disconnect the active ordonnanz profile.")
    static let openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        try queueCommand(.toggle)
        return .result()
    }
}

struct ConnectConnectionIntent: AppIntent {
    static let title: LocalizedStringResource = "Connect ordonnanz"
    static let description = IntentDescription("Connect the active or last ordonnanz profile.")
    static let openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        try queueCommand(.connect)
        return .result()
    }
}

struct DisconnectConnectionIntent: AppIntent {
    static let title: LocalizedStringResource = "Disconnect ordonnanz"
    static let description = IntentDescription("Disconnect the active ordonnanz profile.")
    static let openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        try queueCommand(.disconnect)
        return .result()
    }
}

struct SelectProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Select ordonnanz profile"
    static let description = IntentDescription("Select an ordonnanz profile in the widget; Connect uses the selected profile.")
    static let openAppWhenRun: Bool = false

    @Parameter(title: "Profile")
    var profile: String

    init() {}

    init(profile: String) {
        self.profile = profile
    }

    func perform() async throws -> some IntentResult {
        try queueCommand(.selectProfile, profile: profile)
        return .result()
    }
}

@available(macOS 26.0, *)
struct SetConnectionIntent: SetValueIntent {
    static let title: LocalizedStringResource = "Set ordonnanz connection"
    static let description = IntentDescription("Connect or disconnect ordonnanz from its control.")

    @Parameter(title: "Connected")
    var value: Bool

    func perform() async throws -> some IntentResult {
        try queueCommand(value ? .connect : .disconnect)
        NativeSurfaceStore.recordPendingConnection(value)
        reloadControlSurfaces()
        return .result()
    }
}
