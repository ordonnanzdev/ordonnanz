package dev.ordonnanz.mobile.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import dev.ordonnanz.mobile.MainActivity
import dev.ordonnanz.mobile.R
import dev.ordonnanz.mobile.core.toUiError
import dev.ordonnanz.mobile.model.UiError
import dev.ordonnanz.mobile.model.VpnPlanFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.InetAddress
import uniffi.ordonnanz_mobile.CoreException

/** Android VpnService shell: establishes the TUN interface, hands its fd to Rust once. */
class OrdonnanzVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "dev.ordonnanz.mobile.action.CONNECT"
        const val ACTION_DISCONNECT = "dev.ordonnanz.mobile.action.DISCONNECT"
        private const val CHANNEL_ID = "ordonnanz.tunnel"
        private const val NOTIFICATION_ID = 1001

        fun start(context: Context) {
            val intent = Intent(context, OrdonnanzVpnService::class.java).setAction(ACTION_CONNECT)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, OrdonnanzVpnService::class.java).setAction(ACTION_DISCONNECT)
            context.startService(intent)
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var connectivity: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
        registerNetworkMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            disconnectAndStop()
            return START_NOT_STICKY
        }
        startForegroundNotification()
        connectTunnel()
        return START_STICKY
    }

    override fun onRevoke() {
        disconnectAndStop()
    }

    override fun onDestroy() {
        networkCallback?.let { callback ->
            try {
                connectivity?.unregisterNetworkCallback(callback)
            } catch (_: IllegalArgumentException) {
                // Already unregistered.
            }
        }
        networkCallback = null
        scope.cancel()
        super.onDestroy()
    }

    private fun connectTunnel() {
        scope.launch {
            val connected = withContext(Dispatchers.IO) {
                val plan = VpnPlanFactory.default(Build.VERSION.SDK_INT)
                val builder = Builder()
                    .setSession(plan.sessionName)
                    .setMtu(plan.mtu)
                    .addAddress(plan.address, plan.prefixLength)
                plan.routes.forEach { route -> builder.addRoute(route.address, route.prefixLength) }
                if (
                    plan.excludedRoutes.isNotEmpty() &&
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                ) {
                    plan.excludedRoutes.forEach { route ->
                        builder.excludeRoute(
                            IpPrefix(InetAddress.getByName(route.address), route.prefixLength),
                        )
                    }
                }
                plan.dnsServers.forEach { server -> builder.addDnsServer(server) }
                if (plan.blocking) {
                    builder.setBlocking(true)
                }
                val descriptor: ParcelFileDescriptor? = try {
                    builder.establish()
                } catch (error: RuntimeException) {
                    TunnelRuntime.controller.reportError(
                        UiError("vpn_establish_failed", error.message ?: "Cannot establish TUN"),
                    )
                    null
                }
                if (descriptor == null) {
                    return@withContext false
                }
                val fd = descriptor.detachFd()
                try {
                    TunnelRuntime.controller.attachTunFd(fd)
                    if (!TunnelRuntime.controller.connect()) {
                        TunnelRuntime.controller.detachTun()
                        false
                    } else {
                        true
                    }
                } catch (error: CoreException) {
                    TunnelRuntime.controller.reportError(error.toUiError())
                    TunnelRuntime.controller.detachTun()
                    false
                }
            }
            if (!connected) stopSelf()
        }
    }

    private fun disconnectAndStop() {
        scope.launch {
            withContext(Dispatchers.IO) {
                TunnelRuntime.controller.disconnect()
                TunnelRuntime.controller.detachTun()
            }
            ServiceCompat.stopForeground(this@OrdonnanzVpnService, ServiceCompat.STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun startForegroundNotification() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= 34) {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
            )
        } else {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, 0)
        }
    }

    private fun buildNotification(): Notification {
        val openApp = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val disconnect = PendingIntent.getService(
            this,
            1,
            Intent(this, OrdonnanzVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(getString(R.string.app_name))
            .setContentText("Tunnel active; tap to open diagnostics")
            .setContentIntent(openApp)
            .setOngoing(true)
            .addAction(0, "Disconnect", disconnect)
            .build()
    }

    private fun createChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "Tunnel",
            NotificationManager.IMPORTANCE_LOW,
        ).apply { description = "VPN session status" }
        manager.createNotificationChannel(channel)
    }

    private fun registerNetworkMonitor() {
        val manager = getSystemService(ConnectivityManager::class.java) ?: return
        connectivity = manager
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val name = try {
                    manager.getLinkProperties(network)?.interfaceName
                } catch (_: SecurityException) {
                    null
                }
                TunnelRuntime.controller.onNetworkChanged(name ?: network.toString())
            }

            override fun onLost(network: Network) {
                TunnelRuntime.controller.onNetworkChanged(null)
            }
        }
        try {
            manager.registerDefaultNetworkCallback(callback)
            networkCallback = callback
        } catch (_: RuntimeException) {
            networkCallback = null
        }
    }
}