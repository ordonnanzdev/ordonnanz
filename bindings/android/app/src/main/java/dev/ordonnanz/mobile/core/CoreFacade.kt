package dev.ordonnanz.mobile.core

import uniffi.ordonnanz_mobile.Core
import uniffi.ordonnanz_mobile.CoreConfig
import uniffi.ordonnanz_mobile.CoreObserver
import uniffi.ordonnanz_mobile.ImportedProfile
import uniffi.ordonnanz_mobile.LeakReport
import uniffi.ordonnanz_mobile.LogEvent
import uniffi.ordonnanz_mobile.Stats
import uniffi.ordonnanz_mobile.importProfile

/** Mockable seam over the UniFFI-generated Core class. */
interface CoreFacade : AutoCloseable {
    suspend fun start()
    suspend fun stop()
    suspend fun probeLeaks(): LeakReport
    fun attachTunFd(fd: Int)
    fun detachTun()
    fun applyConfig(config: CoreConfig)
    fun snapshotStats(): Stats
    fun tailLogs(afterSeq: ULong): List<LogEvent>
}

/** Production facade; keeps generated final classes behind one testable boundary. */
class UniFfiCoreFacade(private val core: Core) : CoreFacade {
    override suspend fun start() = core.start()
    override suspend fun stop() = core.stop()
    override suspend fun probeLeaks(): LeakReport = core.probeLeaks()
    override fun attachTunFd(fd: Int) = core.attachTunFd(fd)
    override fun detachTun() = core.detachTun()
    override fun applyConfig(config: CoreConfig) = core.applyConfig(config)
    override fun snapshotStats(): Stats = core.snapshotStats()
    override fun tailLogs(afterSeq: ULong): List<LogEvent> = core.tailLogs(afterSeq)
    override fun close() = core.close()
}

/** Factory so unit tests can inject a fake CoreFacade without loading native code. */
fun interface CoreFactory {
    fun create(config: CoreConfig, observer: CoreObserver): CoreFacade
}

/** Production UniFFI core factory. */
object UniFfiCoreFactory : CoreFactory {
    override fun create(config: CoreConfig, observer: CoreObserver): CoreFacade =
        UniFfiCoreFacade(Core(config, observer))
}

/** Parse a share link through the Rust importer. */
fun importProfileLink(link: String): ImportedProfile = importProfile(link)