import Foundation

/// Read-only mapped rule-set cache; files are never parsed twice.
final class RuleSetCache {
    private let directory: URL
    private var cache: [String: Data] = [:]
    private let lock = NSLock()

    init(directory: URL) {
        self.directory = directory
    }

    func load(name: String) throws -> Data {
        lock.lock()
        if let existing = cache[name] {
            lock.unlock()
            return existing
        }
        lock.unlock()
        let url = directory.appendingPathComponent(name)
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        lock.lock()
        cache[name] = data
        lock.unlock()
        return data
    }
}