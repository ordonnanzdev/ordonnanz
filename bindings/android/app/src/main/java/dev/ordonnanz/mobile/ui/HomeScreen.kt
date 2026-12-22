package dev.ordonnanz.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.ordonnanz.mobile.model.TunnelUiState
import dev.ordonnanz.mobile.update.ApkUpdateStatus
import uniffi.ordonnanz_mobile.TunnelState

/** Single-screen app shell: status, permission/connect, profile import, leaks and logs. */
@Composable
fun HomeScreen(
    state: TunnelUiState,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onImport: (String) -> Unit,
    onProbeLeaks: () -> Unit,
    apkUpdate: ApkUpdateStatus = ApkUpdateStatus(),
    onDownload: (() -> Unit)? = null,
    onInstall: () -> Unit = {},
    onSelectApk: (() -> Unit)? = null,
    onConfirmApk: () -> Unit = {},
    onCancelApk: () -> Unit = {},
) {
    var link by rememberSaveable { mutableStateOf("") }
    val connected = state.state == TunnelState.CONNECTED
    val busy = state.busy || state.state == TunnelState.STARTING || state.state == TunnelState.STOPPING

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Ordonnanz", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text(
                    text = statusLabel(state.state),
                    style = MaterialTheme.typography.bodyLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Box(
                            modifier = Modifier
                                .size(12.dp)
                                .background(
                                    color = if (connected) Color(0xFF2E7D32) else Color(0xFF8A8F98),
                                    shape = MaterialTheme.shapes.small,
                                ),
                        )
                        Text(
                            text = if (connected) "Tunnel connected" else "Tunnel disconnected",
                            style = MaterialTheme.typography.titleMedium,
                        )
                    }
                    Text(
                        text = if (connected) "Game/traffic rules and DNS stay inside the tunnel." else "Connect after importing a profile. VPN permission is requested first.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    state.network?.let { network ->
                        Text("Network: $network", style = MaterialTheme.typography.bodySmall)
                    }
                    Button(
                        onClick = { if (connected) onDisconnect() else onConnect() },
                        enabled = !busy && (connected || !apkUpdate.busy),
                        modifier = Modifier.fillMaxWidth().height(52.dp),
                    ) {
                        Text(if (connected) "Disconnect" else "Connect")
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Profile", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("Active tag: ${state.profileTag}", style = MaterialTheme.typography.bodyMedium)
                    OutlinedTextField(
                        value = link,
                        onValueChange = { link = it },
                        label = { Text("VLESS / share link") },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 2,
                        enabled = !busy,
                    )
                    Button(
                        onClick = {
                            onImport(link)
                            link = ""
                        },
                        enabled = !busy && link.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Import profile")
                    }
                    state.importLosses.forEach { loss ->
                        Text(
                            "${loss.severity} ${loss.pointer}: ${loss.reason}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }
        }

        if (onSelectApk != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (onDownload != null) {
                        OutlinedButton(onClick = onDownload, enabled = !apkUpdate.busy) {
                            Text("Download Ordonnanz ${apkUpdate.available} APK")
                        }
                    }
                    if (apkUpdate.ready) {
                        OutlinedButton(onClick = onInstall, enabled = !busy && state.state == TunnelState.DISCONNECTED) {
                            Text("Install verified APK")
                        }
                    } else if (apkUpdate.awaitingConsent) {
                        OutlinedButton(
                            onClick = onConfirmApk,
                            enabled = !busy && state.state == TunnelState.DISCONNECTED,
                        ) {
                            Text("Continue with Android installer")
                        }
                        OutlinedButton(onClick = onCancelApk) { Text("Cancel update") }
                    } else {
                        OutlinedButton(
                            onClick = onSelectApk,
                            enabled = !busy && !apkUpdate.busy && state.state == TunnelState.DISCONNECTED,
                        ) {
                            Text("Choose Ordonnanz update APK")
                        }
                    }
                    if (state.state != TunnelState.DISCONNECTED) {
                        Text("Disconnect the VPN before installing an APK.", style = MaterialTheme.typography.bodySmall)
                    }
                    apkUpdate.message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Traffic", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    val stats = state.stats
                    Text("Received: ${formatBytes(stats?.rxBytes ?: 0uL)} (${stats?.rxPackets ?: 0uL} packets)")
                    Text("Sent: ${formatBytes(stats?.txBytes ?: 0uL)} (${stats?.txPackets ?: 0uL} packets)")
                    Text("Dropped: ${stats?.drops ?: 0uL}  ·  RTT: ${stats?.rttMs ?: 0u} ms")
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Leak checks", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text(
                        "No probe row passes without platform evidence; inconclusive is reported honestly.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedButton(onClick = onProbeLeaks, modifier = Modifier.fillMaxWidth()) {
                        Text("Run leak probe")
                    }
                    val report = state.leakReport
                    if (report != null) {
                        Text("Passed ${report.passed} · Failed ${report.failed} · Inconclusive ${report.inconclusive}")
                        report.rows.forEach { row ->
                            Text("${row.invariant}: ${row.outcome} — ${row.detail}", style = MaterialTheme.typography.bodySmall)
                        }
                    } else if (state.profileJson.isNotBlank()) {
                        Text("No leak report yet.", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        state.error?.let { error ->
            item {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text("Error ${error.code}", style = MaterialTheme.typography.titleSmall)
                        Text(error.message, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Recent logs", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    if (state.logs.isEmpty()) {
                        Text("No logs yet.", style = MaterialTheme.typography.bodySmall)
                    }
                    state.logs.takeLast(20).forEach { log ->
                        Text(
                            "${log.level} ${log.target} ${log.code} ${log.fields.joinToString(" ") { "${it.key}=${it.value}" }}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

private fun statusLabel(state: TunnelState): String = when (state) {
    TunnelState.DISCONNECTED -> "Disconnected"
    TunnelState.STARTING -> "Starting tunnel…"
    TunnelState.CONNECTED -> "Connected"
    TunnelState.STOPPING -> "Stopping tunnel…"
}

private fun formatBytes(value: ULong): String {
    val kib = 1024uL
    val mib = kib * 1024uL
    return when {
        value >= mib -> "%.2f MiB".format(value.toDouble() / mib.toDouble())
        value >= kib -> "%.1f KiB".format(value.toDouble() / kib.toDouble())
        else -> "$value B"
    }
}
