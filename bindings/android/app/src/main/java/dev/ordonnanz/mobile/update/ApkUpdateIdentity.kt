package dev.ordonnanz.mobile.update

/** Package identity obtained from Android's installed or archive metadata. */
internal data class ApkUpdateIdentity(val packageId: String, val version: Long, val signers: Set<String>)

internal fun rejection(installed: ApkUpdateIdentity, candidate: ApkUpdateIdentity): String? = when {
    candidate.packageId != installed.packageId -> "Choose an Ordonnanz APK for this application."
    candidate.version <= installed.version -> "Choose an APK newer than the installed version."
    candidate.signers.isEmpty() || candidate.signers != installed.signers ->
        "The APK must use the installed Ordonnanz release signature."
    else -> null
}
