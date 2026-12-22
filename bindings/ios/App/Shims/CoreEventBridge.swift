import Foundation

/// Actor-backed bridge so UniFFI callbacks never block the Rust core.
final class CoreEventBridge: CoreObserver, @unchecked Sendable {
    private let lock = NSLock()
    private var handler: ((CoreEvent) -> Void)?

    init(handler: @escaping (CoreEvent) -> Void) {
        self.handler = handler
    }

    func onEvent(event: CoreEvent) {
        lock.lock()
        let callback = handler
        lock.unlock()
        callback?(event)
    }

    func replaceHandler(_ handler: ((CoreEvent) -> Void)?) {
        lock.lock()
        self.handler = handler
        lock.unlock()
    }
}