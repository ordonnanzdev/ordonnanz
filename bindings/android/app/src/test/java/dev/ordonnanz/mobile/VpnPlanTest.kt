package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.model.VpnPlanFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnPlanTest {
    @Test
    fun defaultPlanIsFailClosedFullTunnel() {
        val plan = VpnPlanFactory.default()
        assertEquals("10.10.0.2", plan.address)
        assertEquals(32, plan.prefixLength)
        assertEquals(listOf("0.0.0.0" to 0, "::" to 0), plan.routes.map { it.address to it.prefixLength })
        assertEquals(listOf("1.1.1.1", "2606:4700:4700::1111"), plan.dnsServers)
        assertEquals(1400, plan.mtu)
        assertTrue(plan.blocking)
    }
}