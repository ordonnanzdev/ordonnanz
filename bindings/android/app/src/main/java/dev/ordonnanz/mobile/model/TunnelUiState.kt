package dev.ordonnanz.mobile.model

import uniffi.ordonnanz_mobile.ImportLoss
import uniffi.ordonnanz_mobile.LeakReport
import uniffi.ordonnanz_mobile.LogEvent
import uniffi.ordonnanz_mobile.Stats
import uniffi.ordonnanz_mobile.TunnelState

/** Machine-readable error paired with a provisional English message for the shell. */
data class UiError(val code: String, val message: String)

/** UI state fed by one coalesced CoreObserver plus explicit polling. */
data class TunnelUiState(
    val state: TunnelState = TunnelState.DISCONNECTED,
    val profileJson: String = DefaultProfile.PROFILE_JSON,
    val profileTag: String = "proxy",
    val importLosses: List<ImportLoss> = emptyList(),
    val stats: Stats? = null,
    val logs: List<LogEvent> = emptyList(),
    val leakReport: LeakReport? = null,
    val error: UiError? = null,
    val network: String? = null,
    val busy: Boolean = false,
)

/** Minimal valid profile used until the operator imports a real share link. */
object DefaultProfile {
    const val PROFILE_JSON: String = """{
  "config_version": 1,
  "log": { "level": "info", "timestamp": true },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
  ],
  "outbounds": [
    { "type": "vless", "tag": "proxy", "server": "edge.example.com", "server_port": 443 }
  ],
  "route": { "rules": [], "final": "proxy" }
}"""
}