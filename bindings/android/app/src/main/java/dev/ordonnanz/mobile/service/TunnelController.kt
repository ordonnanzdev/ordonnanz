package dev.ordonnanz.mobile.service

import dev.ordonnanz.mobile.core.CoreFacade
import dev.ordonnanz.mobile.core.CoreFactory
import dev.ordonnanz.mobile.core.UniFfiCoreFactory
import dev.ordonnanz.mobile.core.importProfileLink
import dev.ordonnanz.mobile.core.toUiError
import dev.ordonnanz.mobile.model.DefaultProfile
import dev.ordonnanz.mobile.model.TunnelUiState
import dev.ordonnanz.mobile.model.UiError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import uniffi.ordonnanz_mobile.CoreConfig
import uniffi.ordonnanz_mobile.CoreEvent
import uniffi.ordonnanz_mobile.CoreException
import uniffi.ordonnanz_mobile.CoreObserver
import uniffi.ordonnanz_mobile.DnsConfig
import uniffi.ordonnanz_mobile.LogLevel
import uniffi.ordonnanz_mobile.RouteRule
import uniffi.ordonnanz_mobile.TunnelState

/** Single owner of the Core instance, profile import, tunnel lifecycle and UI state. */
class TunnelController(
    private val factory: CoreFactory = UniFfiCoreFactory,
) {
    private val _state = MutableStateFlow(TunnelUiState())
    val state: StateFlow<TunnelUiState> = _state.asStateFlow()
    private var core: CoreFacade? = null
    private val observer = object : CoreObserver {
        override fun onEvent(event: CoreEvent) {
            handleEvent(event)
        }
    }

    @Synchronized
    private fun ensureCore(): CoreFacade {
        core?.let { return it }
        val current = _state.value
        val created = factory.create(buildConfig(current.profileJson, current.profileTag), observer)
        core = created
        return created
    }

    fun buildConfig(profileJson: String, tag: String): CoreConfig = CoreConfig(
        profileJson = profileJson,
        routes = listOf(
            RouteRule("default-v4", null, "0.0.0.0/0", tag),
            RouteRule("default-v6", null, "::/0", tag),
        ),
        dns = DnsConfig(listOf("1.1.1.1", "2606:4700:4700::1111"), emptyList()),
        mtu = 1400u.toUShort(),
        logLevel = LogLevel.INFO,
    )

    suspend fun importProfile(link: String) {
        val trimmed = link.trim()
        if (trimmed.isEmpty()) {
            reportError(UiError("empty_link", "Paste a share link first."))
            return
        }
        _state.update { it.copy(busy = true, error = null) }
        try {
            val imported = withContext(Dispatchers.IO) { importProfileLink(trimmed) }
            val config = buildConfig(imported.profileJson, imported.tag)
            val active = core
            if (active != null) {
                withContext(Dispatchers.IO) { active.applyConfig(config) }
            }
            _state.update {
                it.copy(
                    profileJson = imported.profileJson,
                    profileTag = imported.tag,
                    importLosses = imported.losses,
                    busy = false,
                    error = null,
                )
            }
        } catch (error: CoreException) {
            _state.update { it.copy(busy = false, error = error.toUiError()) }
        }
    }

    suspend fun connect(): Boolean {
        _state.update { it.copy(busy = true, error = null) }
        return try {
            withContext(Dispatchers.IO) { ensureCore().start() }
            _state.update { it.copy(busy = false) }
            true
        } catch (error: CoreException) {
            _state.update { it.copy(busy = false, error = error.toUiError()) }
            false
        }
    }

    suspend fun disconnect() {
        try {
            withContext(Dispatchers.IO) { core?.stop() }
        } catch (error: CoreException) {
            _state.update { it.copy(error = error.toUiError()) }
        } finally {
            _state.update { it.copy(state = TunnelState.DISCONNECTED) }
        }
    }

    suspend fun probeLeaks() {
        try {
            withContext(Dispatchers.IO) { ensureCore().probeLeaks() }
        } catch (error: CoreException) {
            _state.update { it.copy(error = error.toUiError()) }
        }
    }

    fun attachTunFd(fd: Int) {
        ensureCore().attachTunFd(fd)
    }

    fun detachTun() {
        core?.detachTun()
    }

    fun reportError(error: UiError) {
        _state.update { it.copy(error = error) }
    }

    fun onNetworkChanged(interfaceName: String?) {
        _state.update { it.copy(network = interfaceName) }
    }

    fun handleEvent(event: CoreEvent) {
        when (event) {
            is CoreEvent.StateChanged -> _state.update { it.copy(state = event.state) }
            is CoreEvent.Stats -> _state.update { it.copy(stats = event.v1) }
            is CoreEvent.Log -> _state.update {
                it.copy(logs = (it.logs + event.v1).takeLast(200))
            }
            is CoreEvent.LeakResult -> _state.update { it.copy(leakReport = event.v1) }
        }
    }

    fun snapshotStats() {
        core?.let { active ->
            _state.update { it.copy(stats = active.snapshotStats()) }
        }
    }

    fun close() {
        core?.close()
        core = null
        _state.value = TunnelUiState(profileJson = DefaultProfile.PROFILE_JSON)
    }
}