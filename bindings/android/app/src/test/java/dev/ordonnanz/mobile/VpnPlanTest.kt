package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.model.VpnPlanFactory
import dev.ordonnanz.mobile.model.VpnRoute
import java.math.BigInteger
import java.net.InetAddress
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnPlanTest {
    private fun matches(routes: List<VpnRoute>, address: String): Boolean {
        val target = InetAddress.getByName(address).address
        val bits = target.size * 8
        val value = BigInteger(1, target)
        return routes.any { route ->
            val network = InetAddress.getByName(route.address).address
            if (network.size != target.size) {
                return@any false
            }
            val shift = bits - route.prefixLength
            val start = BigInteger(1, network).shiftRight(shift).shiftLeft(shift)
            val end = start + BigInteger.ONE.shiftLeft(shift) - BigInteger.ONE
            value >= start && value <= end
        }
    }

    private val privateAddresses = listOf(
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.0.1",
        "192.168.255.254",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
    )

    private val publicAddresses = listOf(
        "1.1.1.1",
        "8.8.8.8",
        "172.15.255.254",
        "172.32.0.1",
        "192.167.255.254",
        "192.169.0.1",
        "169.255.0.1",
        "100.128.0.1",
        "2606:4700:4700::1111",
        "2001:db8::1",
    )

    @Test
    fun defaultPlanIsFailClosedFullTunnelAndExcludesPrivateRangesOnAndroid13() {
        val plan = VpnPlanFactory.default(apiLevel = 33)
        assertEquals("10.10.0.2", plan.address)
        assertEquals(32, plan.prefixLength)
        assertEquals(
            listOf("0.0.0.0" to 0, "::" to 0),
            plan.routes.map { it.address to it.prefixLength },
        )
        assertEquals(
            listOf(
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "100.64.0.0/10",
                "fc00::/7",
                "fe80::/10",
            ),
            plan.excludedRoutes.map { "${it.address}/${it.prefixLength}" },
        )
        assertEquals(listOf("1.1.1.1", "2606:4700:4700::1111"), plan.dnsServers)
        assertEquals(1400, plan.mtu)
        assertTrue(plan.blocking)
        privateAddresses.forEach { address ->
            assertTrue("private $address must be excluded", matches(plan.excludedRoutes, address))
        }
        publicAddresses.forEach { address ->
            assertFalse("public $address must stay in tunnel", matches(plan.excludedRoutes, address))
        }
    }

    @Test
    fun legacyPlanRoutesCarryOnlyPublicComplementDirectly() {
        val plan = VpnPlanFactory.default(apiLevel = 32)
        assertTrue(plan.excludedRoutes.isEmpty())
        assertTrue(
            "legacy complement must stay bounded, got ${plan.routes.size} routes",
            plan.routes.size <= 64,
        )
        privateAddresses.forEach { address ->
            assertFalse("private $address must bypass VPN", matches(plan.routes, address))
        }
        publicAddresses.forEach { address ->
            assertTrue("public $address must be captured by VPN", matches(plan.routes, address))
        }
    }

    @Test
    fun disablingPrivateDirectKeepsFullTunnelOnEveryApiLevel() {
        for (apiLevel in listOf(26, 32, 33, 35)) {
            val plan = VpnPlanFactory.default(apiLevel = apiLevel, privateDirect = false)
            assertEquals(
                listOf("0.0.0.0" to 0, "::" to 0),
                plan.routes.map { it.address to it.prefixLength },
            )
            assertTrue(plan.excludedRoutes.isEmpty())
            privateAddresses.forEach { address ->
                assertTrue("private $address must stay in tunnel", matches(plan.routes, address))
            }
        }
    }
}
