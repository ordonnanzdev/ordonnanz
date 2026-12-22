// Standalone AppKit test. Compile together with DockVisibility.swift on macOS.
import AppKit

// Exercise the notification path even on hosts without Dock animation support.
private final class TestWindow: NSWindow {
    var simulatedMiniature = false
    override var isMiniaturized: Bool { simulatedMiniature || super.isMiniaturized }
}

@main
struct DockVisibilityTests {
    @MainActor static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        Task { @MainActor in
            await exercise(app)
            exit(0)
        }
        app.run()
    }

    @MainActor static func exercise(_ app: NSApplication) async {
        let window = TestWindow(contentRect: NSRect(x: 0, y: 0, width: 200, height: 100),
                              styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        let raw = Unmanaged.passUnretained(window).toOpaque()
        func check(_ expected: NSApplication.ActivationPolicy, _ step: String) async {
            try? await Task.sleep(nanoseconds: 900_000_000)
            if app.activationPolicy() != expected {
                print("Failed", step, "visible", window.isVisible, "minimized", window.isMiniaturized,
                      "hidden", app.isHidden, "policy", app.activationPolicy().rawValue)
                exit(1)
            }
        }
        ordonnanzDockUpdate(raw, 0)
        await check(.regular, "default")
        ordonnanzDockUpdate(raw, 1)
        await check(.accessory, "start hidden")
        window.makeKeyAndOrderFront(nil)
        ordonnanzDockUpdate(raw, -1)
        app.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
        await check(.regular, "reopen")
        window.simulatedMiniature = true
        NotificationCenter.default.post(name: NSWindow.didMiniaturizeNotification, object: window)
        await check(.accessory, "minimize")
        window.simulatedMiniature = false
        NotificationCenter.default.post(name: NSWindow.didDeminiaturizeNotification, object: window)
        await check(.regular, "restore")
        app.hide(nil)
        await check(.accessory, "hide app")
        app.unhide(nil)
        await check(.regular, "unhide app")
        window.orderOut(nil)
        ordonnanzDockUpdate(raw, -1)
        await check(.accessory, "close to tray")
        ordonnanzDockUpdate(raw, 2)
        window.makeKeyAndOrderFront(nil)
        ordonnanzDockUpdate(raw, -1)
        await check(.accessory, "never")
        precondition(window.isVisible)
        ordonnanzDockUpdate(raw, 0)
        await check(.regular, "reset")
        print("Dock lifecycle passed")
    }
}
