package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.core.CoreFacade
import dev.ordonnanz.mobile.service.TunnelController
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.ordonnanz_mobile.CoreConfig
import uniffi.ordonnanz_mobile.CoreEvent
import uniffi.ordonnanz_mobile.CoreObserver
import uniffi.ordonnanz_mobile.LeakReport
import uniffi.ordonnanz_mobile.LeakRow
import uniffi.ordonnanz_mobile.LogEvent
import uniffi.ordonnanz_mobile.LogField
import uniffi.ordonnanz_mobile.LogLevel
import uniffi.ordonnanz_mobile.Stats
import uniffi.ordonnanz_mobile.TunnelState

class TunnelControllerTest {
    private class FakeCore : CoreFacade {
        var started = false
        var stopped = false
        var closed = false
        var detached = false
        var attachedFd: Int? = null

        override suspend fun start() {
            started = true
        }

        override suspend fun stop() {
            stopped = true
        }

        override suspend fun probeLeaks(): LeakReport = LeakReport(
            rows = listOf(LeakRow("LI-1", "inconclusive", "no snapshot")),
            passed = 0u,
            failed = 0u,
            inconclusive = 1u,
            ready = false,
        )

        override fun attachTunFd(fd: Int) {
            attachedFd = fd
        }

        override fun detachTun() {
            detached = true
        }

        override fun applyConfig(config: CoreConfig) = Unit

        override fun snapshotStats(): Stats = Stats(
            rxBytes = 10uL,
            txBytes = 20uL,
            rxPackets = 1uL,
            txPackets = 2uL,
            drops = 0uL,
            rttMs = 0u,
        )

        override fun tailLogs(afterSeq: ULong): List<LogEvent> = emptyList()

        override fun close() {
            closed = true
        }
    }

    @Test
    fun configCarriesBothFamiliesAndMtu() {
        val controller = TunnelController()
        val config = controller.buildConfig("{}", "proxy")
        assertEquals("proxy", config.routes.first().outbound)
        assertEquals(listOf("0.0.0.0/0", "::/0"), config.routes.map { it.cidr })
        assertEquals(1400, config.mtu.toInt())
        controller.close()
    }

    @Test
    fun connectDisconnectAndEventsDriveState() = runBlocking {
        val fake = FakeCore()
        val controller = TunnelController { config, observer ->
            assertNotNull(config.profileJson)
            assertNotNull(observer)
            fake
        }
        assertTrue(controller.connect())
        assertTrue(fake.started)
        controller.handleEvent(CoreEvent.StateChanged(TunnelState.CONNECTED, 0u.toUShort()))
        assertEquals(TunnelState.CONNECTED, controller.state.value.state)
        controller.attachTunFd(42)
        assertEquals(42, fake.attachedFd)
        controller.detachTun()
        assertTrue(fake.detached)
        val stats = fake.snapshotStats()
        controller.handleEvent(CoreEvent.Stats(stats))
        assertEquals(10uL, controller.state.value.stats?.rxBytes)
        controller.handleEvent(
            CoreEvent.Log(
                LogEvent(1uL, 1L, LogLevel.INFO, "tunnel", "TUNNEL_STARTED", listOf(LogField("mtu", "1400"))),
            ),
        )
        assertEquals(1, controller.state.value.logs.size)
        controller.disconnect()
        assertTrue(fake.stopped)
        assertEquals(TunnelState.DISCONNECTED, controller.state.value.state)
        controller.close()
        assertTrue(fake.closed)
    }

    @Test
    fun emptyProfileImportReportsMachineErrorWithoutCore() = runBlocking {
        val controller = TunnelController()
        controller.importProfile("   ")
        assertEquals("empty_link", controller.state.value.error?.code)
        assertFalse(controller.state.value.busy)
    }

    @Test
    fun logsAreBoundedInMemory() {
        val controller = TunnelController()
        repeat(250) { index ->
            controller.handleEvent(
                CoreEvent.Log(
                    LogEvent(
                        index.toULong(),
                        0L,
                        LogLevel.INFO,
                        "test",
                        "EVENT",
                        emptyList(),
                    ),
                ),
            )
        }
        assertEquals(200, controller.state.value.logs.size)
        assertEquals(50uL, controller.state.value.logs.first().seq)
    }
}