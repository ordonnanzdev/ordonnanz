package dev.ordonnanz.mobile.service

/** Process-wide single owner of the tunnel controller; UI and VpnService share it. */
object TunnelRuntime {
    val controller: TunnelController by lazy { TunnelController() }
}