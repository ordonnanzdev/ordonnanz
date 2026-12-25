package dev.ordonnanz.mobile.model

import java.math.BigInteger
import java.net.InetAddress

/** One route installed on the Android TUN interface or excluded from it. */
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
    val excludedRoutes: List<VpnRoute> = emptyList(),
)

/** Default fail-closed full-tunnel plan with private/local networks excluded when enabled. */
object VpnPlanFactory {
    private const val EXCLUDE_ROUTE_API = 33
    private val fullTunnelRoutes = listOf(VpnRoute("0.0.0.0", 0), VpnRoute("::", 0))

    /**
     * Non-loopback entries from `ordonnanz_platform::PRIVATE_NETWORK_CIDRS`.
     *
     * Loopback stays on the local interface and does not need to be excluded from VPN routes.
     */
    internal val privateNetworkRoutes = listOf(
        VpnRoute("10.0.0.0", 8),
        VpnRoute("172.16.0.0", 12),
        VpnRoute("192.168.0.0", 16),
        VpnRoute("169.254.0.0", 16),
        VpnRoute("100.64.0.0", 10),
        VpnRoute("fc00::", 7),
        VpnRoute("fe80::", 10),
    )

    /**
     * Build the Android VPN plan for the running API level.
     *
     * Android 13+ can subtract the private ranges from the full tunnel with `excludeRoute`.
     * Older supported releases receive the equivalent public CIDR complement as VPN routes,
     * preserving fail-closed public capture while keeping private and on-link LAN direct.
     */
    fun default(apiLevel: Int, privateDirect: Boolean = true): VpnPlan {
        val excluded = if (privateDirect) privateNetworkRoutes else emptyList()
        return when {
            excluded.isEmpty() -> basePlan(fullTunnelRoutes, emptyList())
            apiLevel >= EXCLUDE_ROUTE_API -> basePlan(fullTunnelRoutes, excluded)
            else -> basePlan(complementRoutes(excluded), emptyList())
        }
    }

    private fun basePlan(routes: List<VpnRoute>, excluded: List<VpnRoute>) = VpnPlan(
        address = "10.10.0.2",
        prefixLength = 32,
        routes = routes,
        dnsServers = listOf("1.1.1.1", "2606:4700:4700::1111"),
        mtu = 1400,
        sessionName = "Ordonnanz",
        blocking = true,
        excludedRoutes = excluded,
    )

    private data class CidrRange(val start: BigInteger, val end: BigInteger, val bits: Int)

    private fun cidrRange(route: VpnRoute): CidrRange {
        val address = InetAddress.getByName(route.address).address
        val bits = address.size * 8
        require(route.prefixLength in 0..bits) {
            "invalid prefix ${route.address}/${route.prefixLength}"
        }
        val shift = bits - route.prefixLength
        val start = BigInteger(1, address).shiftRight(shift).shiftLeft(shift)
        val size = BigInteger.ONE.shiftLeft(shift)
        return CidrRange(start, start + size - BigInteger.ONE, bits)
    }

    private fun complementRoutes(excluded: List<VpnRoute>): List<VpnRoute> {
        val ranges = excluded.map(::cidrRange)
        return complementFamily(32, ranges) + complementFamily(128, ranges)
    }

    private fun complementFamily(bits: Int, ranges: List<CidrRange>): List<VpnRoute> {
        val family = ranges.filter { it.bits == bits }
        val pending = ArrayDeque<Pair<BigInteger, Int>>()
        pending.addLast(BigInteger.ZERO to 0)
        val routes = mutableListOf<VpnRoute>()
        while (pending.isNotEmpty()) {
            val (start, prefix) = pending.removeLast()
            val size = BigInteger.ONE.shiftLeft(bits - prefix)
            val end = start + size - BigInteger.ONE
            if (family.any { it.start <= start && it.end >= end }) continue
            if (family.none { it.start >= start && it.end <= end }) {
                routes.add(vpnRoute(start, prefix, bits))
                continue
            }
            if (prefix >= bits) continue
            val half = size.shiftRight(1)
            pending.addLast((start + half) to (prefix + 1))
            pending.addLast(start to (prefix + 1))
        }
        return routes
    }

    private fun vpnRoute(start: BigInteger, prefixLength: Int, bits: Int): VpnRoute {
        val raw = start.toByteArray()
        val bytes = ByteArray(bits / 8)
        val length = minOf(raw.size, bytes.size)
        val offset = bytes.size - length
        System.arraycopy(raw, raw.size - length, bytes, offset, length)
        val address = InetAddress.getByAddress(bytes).hostAddress
            ?: error("cannot format route address")
        return VpnRoute(address, prefixLength)
    }
}
