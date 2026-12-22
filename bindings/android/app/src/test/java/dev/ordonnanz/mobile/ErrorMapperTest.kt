package dev.ordonnanz.mobile

import dev.ordonnanz.mobile.core.toUiError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import uniffi.ordonnanz_mobile.CoreException

class ErrorMapperTest {
    @Test
    fun structuredErrorsMapToStableCodes() {
        assertEquals("config:mtu:2007", CoreException.Config("mtu", 2007u.toUShort()).toUiError().code)
        assertEquals("handshake:42", CoreException.Handshake(42u.toUShort()).toUiError().code)
        assertEquals("dns:1.1.1.1", CoreException.Dns("1.1.1.1").toUiError().code)
        assertEquals("io:16", CoreException.Io(16).toUiError().code)
        assertEquals("not_prepared", CoreException.NotPrepared().toUiError().code)
        assertEquals("permission_denied", CoreException.PermissionDenied().toUiError().code)
        assertEquals("invalid_state:busy", CoreException.InvalidState("busy").toUiError().code)
        assertEquals("invalid_batch:short", CoreException.InvalidBatch("short").toUiError().code)
        assertTrue(CoreException.Import("unsupported").toUiError().code.startsWith("import:"))
    }
}