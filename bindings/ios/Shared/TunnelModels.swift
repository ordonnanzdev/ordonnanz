import Foundation

struct UiError: Equatable {
    let code: String
    let message: String
}

struct TunnelUiState {
    var state: TunnelState = .disconnected
    var profileTag: String = "proxy"
    var stats: Stats?
    var logs: [LogEvent] = []
    var leakReport: LeakReport?
    var error: UiError?
    var network: String?
    var busy: Bool = false
}

enum DefaultProfile {
    static let json = """
    {
      "config_version": 1,
      "log": { "level": "info", "timestamp": true },
      "inbounds": [
        { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
      ],
      "outbounds": [
        { "type": "vless", "tag": "proxy", "server": "edge.example.com", "server_port": 443 }
      ],
      "route": { "rules": [], "final": "proxy" }
    }
    """
}

enum ErrorMapper {
    static func map(_ error: Error) -> UiError {
        guard let coreError = error as? CoreError else {
            return UiError(code: "unknown", message: error.localizedDescription)
        }
        switch coreError {
        case .NotPrepared:
            return UiError(code: "not_prepared", message: "Core is not prepared to run the tunnel.")
        case .PermissionDenied:
            return UiError(code: "permission_denied", message: "VPN permission was not granted.")
        case let .Handshake(code):
            return UiError(code: "handshake:\(code)", message: "Handshake failed (\(code)).")
        case let .Dns(server):
            return UiError(code: "dns:\(server)", message: "DNS failed on \(server).")
        case let .Config(field, code):
            return UiError(code: "config:\(field):\(code)", message: "Invalid configuration at \(field) (ORD\(code)).")
        case let .Io(errno):
            return UiError(code: "io:\(errno)", message: "Operating-system I/O error (errno \(errno)).")
        case let .InvalidState(reason):
            return UiError(code: "invalid_state:\(reason)", message: "Invalid state: \(reason)")
        case let .InvalidBatch(reason):
            return UiError(code: "invalid_batch:\(reason)", message: "Invalid packet batch: \(reason)")
        case let .Import(reason):
            return UiError(code: "import:\(reason)", message: "Profile import failed: \(reason)")
        }
    }
}

enum TunnelStatusText {
    static func label(for state: TunnelState) -> String {
        switch state {
        case .disconnected: return "Disconnected"
        case .starting: return "Starting tunnel…"
        case .connected: return "Connected"
        case .stopping: return "Stopping tunnel…"
        }
    }
}