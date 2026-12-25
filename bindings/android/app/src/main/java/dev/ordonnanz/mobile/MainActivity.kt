package dev.ordonnanz.mobile

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import dev.ordonnanz.mobile.model.UiError
import dev.ordonnanz.mobile.service.OrdonnanzVpnService
import dev.ordonnanz.mobile.service.TunnelRuntime
import dev.ordonnanz.mobile.ui.HomeScreen
import dev.ordonnanz.mobile.ui.OrdonnanzTheme
import dev.ordonnanz.mobile.update.ApkUpdateHelper
import kotlinx.coroutines.launch
import uniffi.ordonnanz_mobile.TunnelState

/** The only Activity: permission flow plus the Compose shell over the shared controller. */
class MainActivity : ComponentActivity() {
    private val apkPicker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            lifecycleScope.launch { ApkUpdateHelper.prepare(this@MainActivity, uri, ::vpnDisconnected) }
        }
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            OrdonnanzVpnService.start(this)
        } else {
            TunnelRuntime.controller.reportError(
                UiError("permission_denied", "VPN permission was not granted."),
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val state by TunnelRuntime.controller.state.collectAsStateWithLifecycle()
            val apkUpdate by ApkUpdateHelper.status.collectAsStateWithLifecycle()
            OrdonnanzTheme {
                HomeScreen(
                    state = state,
                    onConnect = { requestVpnPermissionOrStart() },
                    onDisconnect = { OrdonnanzVpnService.stop(this) },
                    onImport = { link ->
                        lifecycleScope.launch { TunnelRuntime.controller.importProfile(link) }
                    },
                    onProbeLeaks = {
                        lifecycleScope.launch { TunnelRuntime.controller.probeLeaks() }
                    },
                    apkUpdate = apkUpdate,
                    onDownload = apkUpdate.available?.let { ApkUpdateHelper.approval(it) }?.let { signature ->
                        { lifecycleScope.launch { ApkUpdateHelper.fetchUpdate(this@MainActivity, signature) }; Unit }
                    },
                    onInstall = { lifecycleScope.launch { ApkUpdateHelper.prepare(this@MainActivity, null, ::vpnDisconnected) } },
                    onSelectApk = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) },
                    onConfirmApk = { ApkUpdateHelper.confirm(this, vpnDisconnected()) },
                    onCancelApk = { ApkUpdateHelper.cancel(this) },
                )
            }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                while (true) {
                    ApkUpdateHelper.check()
                    kotlinx.coroutines.delay(30 * 60 * 1000L)
                }
            }
        }
    }

    private fun vpnDisconnected(): Boolean {
        val state = TunnelRuntime.controller.state.value
        return !state.busy && state.state == TunnelState.DISCONNECTED
    }

    private fun requestVpnPermissionOrStart() {
        val intent: Intent? = VpnService.prepare(this)
        if (intent != null) {
            permissionLauncher.launch(intent)
        } else {
            OrdonnanzVpnService.start(this)
        }
    }
}
