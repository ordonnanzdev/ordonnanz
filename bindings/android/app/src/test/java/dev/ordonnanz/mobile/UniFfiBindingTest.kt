package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.model.DefaultProfile
import java.nio.ByteBuffer
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.ordonnanz_mobile.Core
import uniffi.ordonnanz_mobile.CoreConfig
import uniffi.ordonnanz_mobile.CoreEvent
import uniffi.ordonnanz_mobile.CoreObserver
import uniffi.ordonnanz_mobile.DnsConfig
import uniffi.ordonnanz_mobile.LogLevel
import uniffi.ordonnanz_mobile.RouteRule
import uniffi.ordonnanz_mobile.TunnelState
import uniffi.ordonnanz_mobile.importProfile

/** Contract test calling the generated Kotlin bindings against the host Rust library. */
class UniFfiBindingTest {
    @Test
    fun generatedKotlinBindingsDriveTheRustCore() = runBlocking {
        val uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
        val link = "vless://$uuid@example.com:443?encryption=none&security=tls&type=tcp#test"
        val imported = importProfile(link)
        assertEquals("test", imported.tag)

        val events = mutableListOf<CoreEvent>()
        val observer = object : CoreObserver {
            override fun onEvent(event: CoreEvent) {
                events.add(event)
            }
        }
        val config = CoreConfig(
            profileJson = imported.profileJson,
            routes = listOf(RouteRule("default-v4", null, "0.0.0.0/0", imported.tag)),
            dns = DnsConfig(listOf("1.1.1.1"), emptyList()),
            mtu = 1400u.toUShort(),
            logLevel = LogLevel.INFO,
        )
        val core = Core(config, observer)
        core.start()
        assertEquals(TunnelState.CONNECTED, core.state())
        val batch = byteArrayOf(0, 0, 0, 3, 4, 0xAA.toByte(), 0xBB.toByte())
        val direct = ByteBuffer.allocateDirect(batch.size)
        direct.put(batch)
        direct.flip()
        core.ingest(direct)
        val stats = core.snapshotStats()
        assertEquals(1uL, stats.rxPackets)
        assertEquals(2uL, stats.rxBytes)
        val leak = core.probeLeaks()
        assertEquals(14, leak.rows.size)
        assertEquals(14u, leak.inconclusive)
        assertFalse(leak.ready)
        assertTrue(core.drain(1024u).isEmpty())
        core.stop()
        assertEquals(TunnelState.DISCONNECTED, core.state())
        assertTrue(events.isNotEmpty())
        assertTrue(DefaultProfile.PROFILE_JSON.contains("\"config_version\""))
        core.close()
    }
}