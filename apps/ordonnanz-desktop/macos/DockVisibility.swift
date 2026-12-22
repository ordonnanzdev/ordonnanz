// Only the main window controls the Dock icon. Losing focus is not hiding.
import AppKit

private final class DockController: NSObject {
    static let shared = DockController()
    weak var window: NSWindow?
    var mode: Int32 = 0

    override init() {
        super.init()
        for name in [
            NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
            NSWindow.didChangeOcclusionStateNotification, NSWindow.didBecomeKeyNotification,
            NSApplication.didHideNotification, NSApplication.didUnhideNotification
        ] {
            NotificationCenter.default.addObserver(self, selector: #selector(changed(_:)),
                                                   name: name, object: nil)
        }
    }

    @objc private func changed(_ note: Notification) {
        guard mode == 1 else { return }
        if let source = note.object as? NSWindow, source !== window { return }
        // Let AppKit finish ordering the window before querying its visibility.
        DispatchQueue.main.async { self.refresh() }
    }

    func refresh() {
        guard let window else { return }
        let visible = window.isVisible && !window.isMiniaturized && !NSApp.isHidden
        let show = mode == 0 || (mode == 1 && visible)
        let policy: NSApplication.ActivationPolicy = show ? .regular : .accessory
        if NSApp.activationPolicy() != policy {
            NSApp.setActivationPolicy(policy)
        }
    }
}

// A negative mode refreshes after a tray action without changing the saved choice.
@_cdecl("ordonnanz_dock_update")
public func ordonnanzDockUpdate(_ raw: UnsafeMutableRawPointer, _ mode: Int32) {
    precondition(Thread.isMainThread)
    let controller = DockController.shared
    controller.window = Unmanaged<NSWindow>.fromOpaque(raw).takeUnretainedValue()
    if mode >= 0 { controller.mode = mode }
    controller.refresh()
}
