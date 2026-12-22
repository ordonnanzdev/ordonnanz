package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.update.ApkUpdateIdentity
import dev.ordonnanz.mobile.update.rejection
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ApkUpdateIdentityTest {
    @Test
    fun acceptsOnlyANewerApkWithTheSamePackageAndSignerSet() {
        val installed = ApkUpdateIdentity("dev.ordonnanz.mobile", 10, setOf("synthetic-release-signer"))
        val next = installed.copy(version = 11)
        assertNull(rejection(installed, next))
        assertNotNull(rejection(installed, next.copy(packageId = "dev.ordonnanz.synthetic")))
        assertNotNull(rejection(installed, next.copy(version = 10)))
        assertNotNull(rejection(installed, next.copy(version = 9)))
        assertNotNull(rejection(installed, next.copy(signers = emptySet())))
        assertNotNull(rejection(installed, next.copy(signers = setOf("other-signer"))))
        assertNotNull(rejection(installed, next.copy(signers = installed.signers + "extra-signer")))
    }
}
