// The bridge must never report an interrupted or transitioning session as connected.
import NetworkExtension
precondition(nativeSessionState(.connected) == 1)
precondition(nativeSessionState(.connecting) == 2)
precondition(nativeSessionState(.reasserting) == 2)
precondition(nativeSessionState(.disconnecting) == 3)
precondition(nativeSessionState(.disconnected) == 0)
precondition(nativeSessionState(.invalid) == 0)
print("Session status checks passed")
let expired = TunnelCompletionState()
precondition(expired.wait(timeout: 0) != nil)
expired.complete { fatalError("A late callback must not start a VPN") }
let completed = TunnelCompletionState()
completed.complete { nil }
precondition(completed.wait(timeout: 0) == nil)
print("Late startup checks passed")
