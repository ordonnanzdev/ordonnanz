import Foundation

/// Thread-safe bounded log ring shared through the App Group container file.
final class LogRing {
    private let lock = NSLock()
    private var events: [LogEvent] = []
    private let capacity: Int

    init(capacity: Int = 512) {
        self.capacity = max(1, capacity)
    }

    func append(_ event: LogEvent) {
        lock.lock()
        events.append(event)
        if events.count > capacity {
            events.removeFirst(events.count - capacity)
        }
        lock.unlock()
    }

    func tail(after seq: UInt64) -> [LogEvent] {
        lock.lock()
        defer { lock.unlock() }
        return events.filter { $0.seq > seq }
    }
}