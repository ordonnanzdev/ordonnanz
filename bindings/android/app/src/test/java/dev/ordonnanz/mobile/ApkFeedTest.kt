package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.update.copyVerified
import dev.ordonnanz.mobile.update.readOffer
import dev.ordonnanz.mobile.update.httpsRedirect
import java.net.URI
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.nio.file.Files
import org.junit.Assert.*
import org.junit.Test

class ApkFeedTest {
    private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

    @Test fun redirectsOnlyTrustedGitHubReleaseAssets() {
        val latest = URI("https://github.com/ordonnanzdev/ordonnanz/releases/latest/download/ordonnanz.apk")
        val direct = URI("https://github.com/ordonnanzdev/ordonnanz/releases/download/v0.10.0/ordonnanz.apk")
        val cdn = URI("https://release-assets.githubusercontent.com/github-production-release-asset/example?token=synthetic")
        assertEquals(direct, httpsRedirect(latest, direct.toString()))
        assertEquals(cdn, httpsRedirect(direct, cdn.toString()))
        assertNull(httpsRedirect(direct, "https://example.org/ordonnanz.apk"))
        assertNull(httpsRedirect(direct, "http://release-assets.githubusercontent.com/github-production-release-asset/example"))
        assertNull(httpsRedirect(latest, "https://github.com/ordonnanzdev/ordonnanz/releases/download/v0.10.0/other.apk"))
        assertNull(httpsRedirect(direct, "https://github.com/other/repo/releases/download/v0.10.0/ordonnanz.apk"))
        assertNull(httpsRedirect(direct, "https://github.com:8443/ordonnanzdev/ordonnanz/releases/download/v0.10.0/ordonnanz.apk"))
    }

    @Test fun signedSnapshotAndExactPackage() {
        val pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val key = pair.public.encoded.takeLast(32).toByteArray().hex()
        val payload = "test APK".toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(payload).hex()
        val target = "android-universal"
        val url = "https://updates.invalid/ordonnanz.apk"
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(pair.private)
        signer.update("schema=2\nversion=0.10.0\nchannel=stable\ntarget=$target\nurl=$url\nsha256=$digest\nnotes=".toByteArray())
        val json = """{"schema_version":2,"version":"0.10.0","channel":"stable","target":"$target","url":"$url","sha256":"$digest","signature":"${signer.sign().hex()}"}"""
        val offer = requireNotNull(readOffer(json, key, "0.9.9", target))
        assertEquals(url, offer.url)
        assertNull(readOffer(json, key, "0.10.0", target))
        for (invalid in listOf(json.replace("https:", "http:"), json.replace("0.10", "0.11"), json.replace(target, "android-x86_64"))) {
            assertThrows(IllegalArgumentException::class.java) { readOffer(invalid, key, "0.1.0", target) }
        }
        val file = Files.createTempFile("update", ".apk").toFile()
        try {
            copyVerified(payload.inputStream(), file, offer.digest)
            assertArrayEquals(payload, file.readBytes())
            assertThrows(IllegalArgumentException::class.java) { copyVerified("partial".byteInputStream(), file, offer.digest) }
        } finally {
            file.delete()
        }
    }
}
