import Foundation
import os

/// Samples available provider headroom before allocating batch buffers.
enum MemoryGuard {
    static func headroomBytes() -> UInt64 {
        UInt64(os_proc_available_memory())
    }

    static func hasHeadroom(minimumBytes: UInt64) -> Bool {
        headroomBytes() >= minimumBytes
    }
}