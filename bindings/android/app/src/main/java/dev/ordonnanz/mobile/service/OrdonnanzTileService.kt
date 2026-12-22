package dev.ordonnanz.mobile.service

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.ordonnanz.mobile.MainActivity
import uniffi.ordonnanz_mobile.TunnelState

/** Quick Settings tile; reads shared state and never owns the tunnel itself. */
class OrdonnanzTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val active = TunnelRuntime.controller.state.value.state == TunnelState.CONNECTED
        qsTile?.apply {
            state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        if (TunnelRuntime.controller.state.value.state == TunnelState.CONNECTED) {
            OrdonnanzVpnService.stop(this)
            return
        }
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                2,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}