package dev.ordonnanz.mobile.core

import dev.ordonnanz.mobile.model.UiError
import uniffi.ordonnanz_mobile.CoreException

/** Map structured FFI errors to stable machine codes; apps can localize around these codes. */
fun CoreException.toUiError(): UiError = when (this) {
    is CoreException.NotPrepared -> UiError("not_prepared", "Core is not prepared to run the tunnel.")
    is CoreException.PermissionDenied -> UiError("permission_denied", "Android denied the VPN permission.")
    is CoreException.Handshake -> UiError("handshake:${code}", "Handshake failed (${code}).")
    is CoreException.Dns -> UiError("dns:$server", "DNS failed on $server.")
    is CoreException.Config -> UiError(
        "config:$field:$code",
        "Invalid configuration at $field (ORD$code).",
    )
    is CoreException.Io -> UiError("io:$errno", "Operating-system I/O error (errno $errno).")
    is CoreException.InvalidState -> UiError("invalid_state:$reason", "Invalid state: $reason")
    is CoreException.InvalidBatch -> UiError("invalid_batch:$reason", "Invalid packet batch: $reason")
    is CoreException.Import -> UiError("import:$reason", "Profile import failed: $reason")
}