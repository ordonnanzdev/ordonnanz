// NeXpc.swift — blocking XPC client shim used by ordonnanzd to talk to the macOS Network
// Extension provider's named Mach service. Rust owns the handle lifetime and calls the
// bounded C ABI below from a background reader thread and the async packet writer.

import Foundation
import XPC

private func writeCString(
    _ text: String,
    _ buffer: UnsafeMutablePointer<CChar>?,
    _ capacity: Int
) {
    guard let buffer = buffer, capacity > 0 else { return }
    let bytes = Array(text.utf8.prefix(capacity - 1))
    for (index, byte) in bytes.enumerated() {
        buffer[index] = CChar(bitPattern: byte)
    }
    buffer[bytes.count] = 0
}

private final class XpcSession {
    private let connection: xpc_connection_t
    private let condition = NSCondition()
    private var frames: [Data] = []
    private var closed = false
    private var errorMessage = ""
    private let maxQueuedFrames = 512

    init(serviceName: String) {
        let queue = DispatchQueue(label: "org.ordonnanz.ne-xpc-client")
        self.connection = xpc_connection_create_mach_service(
            serviceName,
            queue,
            UInt64(XPC_CONNECTION_MACH_SERVICE_PRIVILEGED)
        )
        xpc_connection_set_event_handler(self.connection) { [weak self] event in
            self?.handle(event)
        }
        xpc_connection_resume(self.connection)
    }

    deinit {
        xpc_connection_cancel(connection)
    }

    private func handle(_ event: xpc_object_t) {
        let type = xpc_get_type(event)
        if type == XPC_TYPE_DICTIONARY {
            var length = 0
            guard let bytes = xpc_dictionary_get_data(event, "frame", &length) else {
                markClosed("Network Extension sent an empty XPC message")
                return
            }
            guard length > 0, length <= 8 + 4096 else {
                markClosed("Network Extension sent an oversized XPC frame")
                return
            }
            let data = Data(bytes: bytes, count: length)
            condition.lock()
            if closed {
                condition.unlock()
                return
            }
            if frames.count >= maxQueuedFrames {
                closed = true
                errorMessage = "Network Extension XPC receive queue overflowed"
                condition.broadcast()
                condition.unlock()
                return
            }
            frames.append(data)
            condition.broadcast()
            condition.unlock()
            return
        }
        if type == XPC_TYPE_ERROR {
            markClosed("Network Extension XPC connection closed")
        }
    }

    private func markClosed(_ message: String) {
        condition.lock()
        if !closed {
            closed = true
            errorMessage = message
            condition.broadcast()
        }
        condition.unlock()
    }

    func send(_ frame: Data) -> String? {
        condition.lock()
        let isClosed = closed
        condition.unlock()
        if isClosed {
            return "Network Extension XPC connection is closed"
        }
        guard !frame.isEmpty else {
            return "cannot send an empty XPC frame"
        }
        let message = xpc_dictionary_create(nil, nil, 0)
        let encoded = frame.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            xpc_dictionary_set_data(message, "frame", base, frame.count)
            return true
        }
        if !encoded {
            return "cannot encode XPC frame"
        }
        xpc_connection_send_message(connection, message)
        return nil
    }

    func receive(
        into buffer: UnsafeMutablePointer<UInt8>?,
        capacity: Int,
        timeoutMilliseconds: Int32
    ) -> (Int32, String) {
        condition.lock()
        if frames.isEmpty && !closed {
            let deadline = Date().addingTimeInterval(Double(max(0, timeoutMilliseconds)) / 1000.0)
            while frames.isEmpty && !closed {
                if !condition.wait(until: deadline) {
                    break
                }
            }
        }
        if !frames.isEmpty {
            let frame = frames.removeFirst()
            condition.unlock()
            if frame.count > capacity {
                return (-3, "XPC frame exceeds receive buffer")
            }
            guard let buffer = buffer else {
                return (-1, "XPC receive buffer is unavailable")
            }
            frame.copyBytes(to: buffer, count: frame.count)
            return (Int32(frame.count), "")
        }
        let wasClosed = closed
        let message = errorMessage
        condition.unlock()
        if wasClosed {
            if message.isEmpty {
                return (0, "")
            }
            return (-1, message)
        }
        return (-2, "")
    }

    func close() {
        condition.lock()
        closed = true
        condition.broadcast()
        condition.unlock()
        xpc_connection_cancel(connection)
    }
}

@_cdecl("ordonnanz_xpc_open")
public func ordonnanz_xpc_open(
    _ service: UnsafePointer<CChar>?,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorCapacity: Int
) -> UnsafeMutableRawPointer? {
    guard let service = service else {
        writeCString("missing XPC service name", errorBuffer, errorCapacity)
        return nil
    }
    let name = String(cString: service).trimmingCharacters(in: .whitespacesAndNewlines)
    guard name.hasPrefix("group."), name.count <= 255 else {
        writeCString("invalid XPC service name", errorBuffer, errorCapacity)
        return nil
    }
    let session = XpcSession(serviceName: name)
    writeCString("", errorBuffer, errorCapacity)
    return Unmanaged.passRetained(session).toOpaque()
}

@_cdecl("ordonnanz_xpc_send")
public func ordonnanz_xpc_send(
    _ handle: UnsafeMutableRawPointer?,
    _ bytes: UnsafePointer<UInt8>?,
    _ length: Int,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorCapacity: Int
) -> Int32 {
    guard let handle = handle, let bytes = bytes, length > 0 else {
        writeCString("invalid XPC send arguments", errorBuffer, errorCapacity)
        return 1
    }
    let session = Unmanaged<XpcSession>.fromOpaque(handle).takeUnretainedValue()
    let frame = Data(bytes: bytes, count: length)
    if let failure = session.send(frame) {
        writeCString(failure, errorBuffer, errorCapacity)
        return 1
    }
    writeCString("", errorBuffer, errorCapacity)
    return 0
}

@_cdecl("ordonnanz_xpc_recv")
public func ordonnanz_xpc_recv(
    _ handle: UnsafeMutableRawPointer?,
    _ buffer: UnsafeMutablePointer<UInt8>?,
    _ capacity: Int,
    _ timeoutMilliseconds: Int32,
    _ errorBuffer: UnsafeMutablePointer<CChar>?,
    _ errorCapacity: Int
) -> Int32 {
    guard let handle = handle else {
        writeCString("invalid XPC receive handle", errorBuffer, errorCapacity)
        return -1
    }
    let session = Unmanaged<XpcSession>.fromOpaque(handle).takeUnretainedValue()
    let (status, message) = session.receive(
        into: buffer,
        capacity: capacity,
        timeoutMilliseconds: timeoutMilliseconds
    )
    if !message.isEmpty {
        writeCString(message, errorBuffer, errorCapacity)
    } else if errorBuffer != nil, errorCapacity > 0 {
        writeCString("", errorBuffer, errorCapacity)
    }
    return status
}

@_cdecl("ordonnanz_xpc_close")
public func ordonnanz_xpc_close(_ handle: UnsafeMutableRawPointer?) {
    guard let handle = handle else { return }
    let session = Unmanaged<XpcSession>.fromOpaque(handle).takeUnretainedValue()
    session.close()
    Unmanaged<XpcSession>.fromOpaque(handle).release()
}
