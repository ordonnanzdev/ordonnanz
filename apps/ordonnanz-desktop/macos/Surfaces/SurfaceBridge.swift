// SurfaceBridge.swift — host-side C ABI for reloading WidgetKit timelines and controls.
// Compiled for the macOS 12 app baseline; macOS 26 ControlCenter APIs are availability-guarded.

import Foundation
import WidgetKit

@_cdecl("ordonnanz_surfaces_reload")
public func ordonnanz_surfaces_reload() {
    WidgetCenter.shared.reloadAllTimelines()
    if #available(macOS 26.0, *) {
        ControlCenter.shared.reloadAllControls()
        ControlCenter.shared.reloadControls(ofKind: "org.ordonnanz.desktop.control.connection")
    }
}

import UserNotifications

// Copy the borrowed C string before requesting asynchronous authorization.
@_cdecl("ordonnanz_notify")
public func ordonnanz_notify(_ pointer: UnsafePointer<CChar>) {
    guard Bundle.main.bundleIdentifier == "org.ordonnanz.desktop" else { return }
    let body = String(cString: pointer)
    let center = UNUserNotificationCenter.current()
    center.requestAuthorization(options: [.alert]) { granted, _ in
        guard granted else { return }
        let content = UNMutableNotificationContent()
        content.title = "Ordonnanz"
        content.body = body
        center.add(UNNotificationRequest(identifier: "ordonnanz.connection", content: content, trigger: nil))
    }
}
