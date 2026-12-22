package dev.ordonnanz.mobile.model

/** One route installed on the Android TUN interface. */
data class VpnRoute(val address: String, val prefixLength: Int)

/** VPN interface parameters derived once and applied through VpnService.Builder. */
data class VpnPlan(
    val address: String,
    val prefixLength: Int,
    val routes: List<VpnRoute>,
    val dnsServers: List<String>,
    val mtu: Int,
    val sessionName: String,
    val blocking: Boolean,
)

/** Default fail-closed IPv4+IPv6 full-tunnel plan. */
object VpnPlanFactory {
    fun default(): VpnPlan = VpnPlan(
        address = "10.10.0.2",
        prefixLength = 32,
        routes = listOf(VpnRoute("0.0.0.0", 0), VpnRoute("::", 0)),
        dnsServers = listOf("1.1.1.1", "2606:4700:4700::1111"),
        mtu = 1400,
        sessionName = "Ordonnanz",
        blocking = true,
    )
}