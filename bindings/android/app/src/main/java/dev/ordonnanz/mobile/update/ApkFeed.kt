package dev.ordonnanz.mobile.update

import java.io.File
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONObject

/** Only a verified manifest can select the package URL. */
internal data class ApkOffer(val version: String, val url: String, val digest: String, val signature: String)

private fun String.hexBytes(size: Int): ByteArray {
    require(length == size * 2 && matches(Regex("[a-fA-F0-9]+")))
    return ByteArray(size) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}

private fun https(value: String): URI = URI(value).also {
    require(value.length <= 512 && it.scheme == "https" && !it.host.isNullOrEmpty())
    require(it.userInfo == null && it.query == null && it.fragment == null)
}

private fun versionParts(value: String): List<Long> {
    require(value.matches(Regex("(0|[1-9][0-9]*)([.](0|[1-9][0-9]*)){2}")))
    return value.split('.').map { it.toLong() }
}

internal fun readOffer(json: String, key: String, installed: String, target: String): ApkOffer? {
    val data = JSONObject(json)
    require(data.get("schema_version") == 2 && data.getString("channel") == "stable")
    require(data.getString("target") == target && target in setOf("android-universal", "android-aarch64", "android-x86_64"))
    val version = data.getString("version")
    val url = data.getString("url")
    require(https(url).path.endsWith(".apk"))
    val digest = data.getString("sha256")
    digest.hexBytes(32)
    val signature = data.getString("signature")
    val notes = data.optString("notes", "")
    val bytes = "schema=2\nversion=$version\nchannel=stable\ntarget=$target\nurl=$url\nsha256=$digest\nnotes=$notes".toByteArray()
    val verifier = Ed25519Signer()
    verifier.init(false, Ed25519PublicKeyParameters(key.hexBytes(32), 0))
    verifier.update(bytes, 0, bytes.size)
    require(verifier.verifySignature(signature.hexBytes(64)))
    val difference = versionParts(version).zip(versionParts(installed)).firstOrNull { it.first != it.second }
    return if (difference != null && difference.first > difference.second) ApkOffer(version, url, digest, signature) else null
}

internal fun httpsRedirect(from: URI, location: String?): URI? {
    if (location.isNullOrBlank()) return null
    val next = runCatching { from.resolve(location) }.getOrNull() ?: return null
    if (next.scheme != "https" || next.host.isNullOrEmpty() || next.port != -1 ||
        from.port != -1 || next.userInfo != null || next.fragment != null) {
        return null
    }
    val fromPath = from.path.orEmpty()
    val nextPath = next.path.orEmpty()
    val githubRelease = from.host == "github.com" &&
        (fromPath.startsWith("/ordonnanzdev/ordonnanz/releases/latest/download/") ||
            fromPath.startsWith("/ordonnanzdev/ordonnanz/releases/download/"))
    if (!githubRelease) return null
    if (fromPath.startsWith("/ordonnanzdev/ordonnanz/releases/latest/download/") &&
        next.host == "github.com" && next.query == null &&
        nextPath.startsWith("/ordonnanzdev/ordonnanz/releases/download/") &&
        nextPath.substringAfterLast('/') == fromPath.substringAfterLast('/')) {
        return next
    }
    if ((next.host == "release-assets.githubusercontent.com" ||
            next.host == "objects.githubusercontent.com") &&
        nextPath.startsWith("/github-production-release-asset")) {
        return next
    }
    return null
}

private fun <T> fetch(
    url: String,
    limit: Long,
    allowRedirects: Boolean,
    consume: (InputStream) -> T,
): T {
    var current = https(url)
    var redirects = 0
    while (true) {
        val connection = current.toURL().openConnection() as HttpsURLConnection
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 15000
            connection.readTimeout = 30000
            connection.setRequestProperty("Accept", "application/octet-stream")
            val code = connection.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                if (!allowRedirects || redirects >= 3) {
                    throw java.io.IOException("Update redirect refused")
                }
                val next = httpsRedirect(current, connection.getHeaderField("Location"))
                    ?: throw java.io.IOException("Unsafe update redirect")
                require(next != current)
                current = next
                redirects += 1
                continue
            }
            if (code == 404) throw java.io.FileNotFoundException()
            require(code == 200 && connection.contentLengthLong <= limit)
            return connection.inputStream.use(consume)
        } finally {
            connection.disconnect()
        }
    }
}

internal fun discover(feed: String, key: String, installed: String, target: String): ApkOffer? =
    fetch("${feed.trimEnd('/')}/stable/$target.json", 32768, allowRedirects = false) { input ->
        val buffer = ByteArray(32769)
        var size = 0
        while (size < buffer.size) {
            val n = input.read(buffer, size, buffer.size - size)
            if (n < 0) break
            size += n
        }
        require(size < buffer.size)
        readOffer(String(buffer, 0, size, Charsets.UTF_8), key, installed, target)
    }

internal fun download(offer: ApkOffer, file: File) = fetch(offer.url, MAX_APK_BYTES, allowRedirects = true) {
    copyVerified(it, file, offer.digest)
}

internal fun copyVerified(input: InputStream, file: File, expected: String) {
    val digest = MessageDigest.getInstance("SHA-256")
    var size = 0L
    file.outputStream().use { output ->
        val buffer = ByteArray(65536)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) break
            size += n
            require(size <= MAX_APK_BYTES)
            digest.update(buffer, 0, n)
            output.write(buffer, 0, n)
        }
    }
    require(size > 0 && digest.digest().contentEquals(expected.hexBytes(32)))
}
