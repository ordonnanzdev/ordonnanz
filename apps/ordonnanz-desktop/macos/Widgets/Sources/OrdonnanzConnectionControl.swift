// OrdonnanzConnectionControl.swift — macOS 26+ WidgetKit control for Control Center and
// menu bar placement. It reads the shared snapshot and delegates the toggle to App Intents.

import SwiftUI
import WidgetKit

@available(macOS 26.0, *)
struct OrdonnanzConnectionControl: ControlWidget {
    static let kind = NativeSurfaceKind.control

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(
            kind: Self.kind,
            provider: ConnectionControlProvider()
        ) { isOn in
            ControlWidgetToggle(
                NativeSurfaceCopy.controlTitle,
                isOn: isOn,
                action: SetConnectionIntent(),
                valueLabel: { connected in
                    // Controls only accept SF Symbols; use the bird symbol matching the app logo.
                    Label(
                        connected ? NativeSurfaceCopy.connected : NativeSurfaceCopy.disconnected,
                        systemImage: "bird.fill"
                    )
                }
            )
            .tint(Color(red: 0.941, green: 0.69, blue: 0.0))
        }
        .displayName("ordonnanz")
        .description("Connect or disconnect ordonnanz.")
    }
}

@available(macOS 26.0, *)
struct ConnectionControlProvider: ControlValueProvider {
    var previewValue: Bool { false }

    func currentValue() async throws -> Bool {
        guard let connected = NativeSurfaceStore.effectiveConnected() else {
            throw SurfaceActionError.unavailable
        }
        return connected
    }
}
