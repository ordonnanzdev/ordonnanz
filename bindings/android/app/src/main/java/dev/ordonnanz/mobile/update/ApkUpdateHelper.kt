package dev.ordonnanz.mobile.update

import dev.ordonnanz.mobile.BuildConfig
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

private const val UPDATE_RESULT = "dev.ordonnanz.mobile.APK_UPDATE_RESULT"
private const val SESSION_ID = "dev.ordonnanz.mobile.APK_UPDATE_SESSION"
internal const val MAX_APK_BYTES = 512L * 1024 * 1024

/** Progress shown while Android prepares or confirms a selected APK. */
data class ApkUpdateStatus(
    val available: String? = null,
    val ready: Boolean = false,
    val busy: Boolean = false,
    val awaitingConsent: Boolean = false,
    val message: String? = null,
)

/** Copies a selected APK privately and delegates the final confirmation to Android. */
internal object ApkUpdateHelper {
    private val current = MutableStateFlow(ApkUpdateStatus())
    val status = current.asStateFlow()
    private var pendingSession: Int? = null
    private var confirmation: Intent? = null

    private var offer: ApkOffer? = null
    private var staged: File? = null
    private var checking = false

    private fun latest(): ApkOffer? {
        val feed = BuildConfig.ORDONNANZ_UPDATE_FEED
        val key = BuildConfig.ORDONNANZ_UPDATE_PUBLIC_KEY
        val abi = when (Build.SUPPORTED_ABIS.firstOrNull()) {
            "arm64-v8a" -> "android-aarch64"
            "x86_64" -> "android-x86_64"
            else -> null
        }
        return try {
            discover(feed, key, BuildConfig.VERSION_NAME, "android-universal")
        } catch (missing: java.io.FileNotFoundException) {
            discover(feed, key, BuildConfig.VERSION_NAME, abi ?: throw missing)
        }
    }

    suspend fun check() {
        if (checking || current.value.busy || staged != null || BuildConfig.ORDONNANZ_UPDATE_FEED.isBlank() ||
            BuildConfig.ORDONNANZ_UPDATE_PUBLIC_KEY.isBlank()) return
        checking = true
        try {
            val result = withContext(Dispatchers.IO) { latest() }
            if (!current.value.busy && staged == null) {
                offer = result
                current.value = current.value.copy(available = result?.version)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            // A failed background poll must leave manual selection available.
        } finally {
            checking = false
        }
    }

    suspend fun fetchUpdate(activity: Activity, approved: String) {
        val selected = offer ?: return
        if (current.value.busy || selected.signature != approved || staged != null) return
        current.value = ApkUpdateStatus(busy = true, message = "Downloading and verifying the APK…")
        var file: File? = null
        try {
            withContext(Dispatchers.IO) {
                require(latest() == selected)
                val apk = File.createTempFile("ordonnanz-feed-", ".apk", activity.cacheDir)
                file = apk
                download(selected, apk)
                verifyApk(activity.packageManager, activity.packageName, apk, selected.version)
            }
            staged = file
            current.value = ApkUpdateStatus(ready = true, message = "Verified Ordonnanz ${selected.version}.")
        } catch (cancelled: CancellationException) {
            current.value = ApkUpdateStatus(available = selected.version)
            throw cancelled
        } catch (_: Exception) {
            current.value = ApkUpdateStatus(available = selected.version, message = "Download or verification failed. Retry later.")
        } finally {
            if (staged == null) file?.delete()
        }
    }

    fun approval(version: String): String? = offer?.takeIf { it.version == version }?.signature

    suspend fun prepare(activity: Activity, uri: Uri?, disconnected: () -> Boolean) {
        if (current.value.busy || pendingSession != null) return
        val source = if (uri == null) staged ?: return else null
        if (!disconnected()) {
            current.value = current.value.copy(message = "Disconnect the VPN before installing an update.")
            return
        }
        val manager = activity.packageManager
        if (!manager.canRequestPackageInstalls()) {
            current.value = current.value.copy(message =
                "Allow Ordonnanz to install unknown apps in Android Settings, then choose the APK again.")
            return
        }
        current.value = ApkUpdateStatus(busy = true, message = "Verifying the selected APK…")
        val installer = manager.packageInstaller
        var sessionId: Int? = null
        var committed = false
        try {
            val id = withContext(Dispatchers.IO) {
                val apk = File.createTempFile("ordonnanz-update-", ".apk", activity.cacheDir)
                try {
                    if (uri != null) copySelectedApk(activity, uri, apk)
                    else requireNotNull(source).inputStream().use {
                        copyVerified(it, apk, requireNotNull(offer).digest)
                    }
                    verifyApk(manager, activity.packageName, apk)
                    val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                    params.setAppPackageName(activity.packageName)
                    params.setSize(apk.length())
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                        params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED)
                    }
                    val created = installer.createSession(params)
                    sessionId = created
                    installer.openSession(created).use { session ->
                        session.openWrite("ordonnanz.apk", 0, apk.length()).use { output ->
                            apk.inputStream().use { input -> input.copyTo(output) }
                            session.fsync(output)
                        }
                    }
                    created
                } finally {
                    apk.delete()
                }
            }
            if (!disconnected()) throw ApkRefusal("Disconnect the VPN before installing an update.")
            val callback = Intent(activity, ApkInstallResultReceiver::class.java)
                .setAction(UPDATE_RESULT)
                .putExtra(SESSION_ID, id)
            val mutability = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or mutability
            val pending = PendingIntent.getBroadcast(activity, id, callback, flags)
            pendingSession = id
            installer.openSession(id).use { it.commit(pending.intentSender) }
            committed = true
            current.value = ApkUpdateStatus(busy = true, message = "Waiting for the Android installer…")
        } catch (cancelled: CancellationException) {
            current.value = ApkUpdateStatus()
            throw cancelled
        } catch (refusal: ApkRefusal) {
            current.value = ApkUpdateStatus(message = refusal.message)
        } catch (_: Exception) {
            current.value = ApkUpdateStatus(message = "Android could not prepare the selected APK.")
        } finally {
            source?.delete()
            staged = null
            if (!committed) {
                pendingSession = null
                sessionId?.let { runCatching { installer.abandonSession(it) } }
            }
        }
    }

    fun confirm(activity: Activity, disconnected: Boolean) {
        if (!disconnected) {
            current.value = current.value.copy(message = "Disconnect the VPN before continuing.")
            return
        }
        val prompt = confirmation ?: return
        try {
            activity.startActivity(prompt)
            confirmation = null
            current.value = ApkUpdateStatus(busy = true, message = "Finish in the Android installer.")
        } catch (_: Exception) {
            cancel(activity)
            current.value = ApkUpdateStatus(message = "The Android installer could not open.")
        }
    }

    fun cancel(context: Context) {
        pendingSession?.let { runCatching { context.packageManager.packageInstaller.abandonSession(it) } }
        pendingSession = null
        confirmation = null
        current.value = ApkUpdateStatus()
    }

    @Suppress("DEPRECATION")
    fun receive(context: Context, result: Intent) {
        if (result.action != UPDATE_RESULT) return
        val id = result.getIntExtra(SESSION_ID, -1)
        if (id < 0) return
        val outcome = result.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        if (id != pendingSession) {
            if (outcome == PackageInstaller.STATUS_PENDING_USER_ACTION) {
                runCatching { context.packageManager.packageInstaller.abandonSession(id) }
            }
            return
        }
        if (outcome == PackageInstaller.STATUS_PENDING_USER_ACTION) {
            confirmation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                result.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
            } else {
                result.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
            }
            if (confirmation != null) {
                current.value = ApkUpdateStatus(busy = true, awaitingConsent = true)
                return
            }
            cancel(context)
        }
        pendingSession = null
        confirmation = null
        current.value = ApkUpdateStatus(message = when (outcome) {
            PackageInstaller.STATUS_SUCCESS -> "Android installed the update."
            PackageInstaller.STATUS_FAILURE_ABORTED -> "Installation was canceled."
            else -> "Android could not install this APK."
        })
    }
}

private class ApkRefusal(message: String) : IOException(message)

private fun copySelectedApk(context: Context, uri: Uri, apk: File) {
    val source = context.contentResolver.openInputStream(uri)
        ?: throw ApkRefusal("The selected APK could not be opened.")
    source.use { input ->
        apk.outputStream().use { output ->
            val buffer = ByteArray(64 * 1024)
            var size = 0L
            while (true) {
                val count = input.read(buffer)
                if (count == -1) break
                size += count
                if (size > MAX_APK_BYTES) throw ApkRefusal("The selected APK is too large.")
                output.write(buffer, 0, count)
            }
        }
    }
}

@Suppress("DEPRECATION")
private fun verifyApk(manager: PackageManager, packageId: String, apk: File, expectedVersion: String? = null) {
    val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        PackageManager.GET_SIGNING_CERTIFICATES
    } else {
        PackageManager.GET_SIGNATURES
    }
    val installed = manager.getPackageInfo(packageId, flags)
    val candidate = manager.getPackageArchiveInfo(apk.absolutePath, flags)
        ?: throw ApkRefusal("The selected file is not a valid APK.")
    require(expectedVersion == null || candidate.versionName == expectedVersion)
    rejection(identity(installed), identity(candidate))?.let { throw ApkRefusal(it) }
}

@Suppress("DEPRECATION")
private fun identity(info: PackageInfo): ApkUpdateIdentity {
    val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        info.signingInfo?.apkContentsSigners.orEmpty()
    } else {
        info.signatures.orEmpty()
    }
    val version = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) info.longVersionCode else info.versionCode.toLong()
    val digest = MessageDigest.getInstance("SHA-256")
    val signers = signatures.map { digest.digest(it.toByteArray()).joinToString("") { byte -> "%02x".format(byte) } }.toSet()
    return ApkUpdateIdentity(info.packageName, version, signers)
}

/** Receives only explicit callbacks from the platform installer. */
class ApkInstallResultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = ApkUpdateHelper.receive(context, intent)
}
