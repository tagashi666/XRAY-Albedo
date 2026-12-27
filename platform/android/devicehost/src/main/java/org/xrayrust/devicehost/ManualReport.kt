package org.xrayrust.devicehost

import org.xrayrust.mobile.XrayTunBackend

internal const val MANUAL_PACKAGE = "org.xrayrust.devicehost.manual"

// Keep only the most recent counters in this process. Never export the
// profile, exception messages, destinations, device IDs or logcat.
internal data class ManualSample(
    val backend: XrayTunBackend,
    val inbound: Long = 0,
    val outbound: Long = 0,
    val dropped: Long = 0,
) {
    companion object {
        @Volatile var latest: ManualSample? = null
    }
}

internal fun manualReport(
    api: Int,
    state: String,
    launches: Long,
    fatalErrors: Long,
    rebinds: Long,
    networkErrors: Long,
    sample: ManualSample?,
): String = buildString {
    val safeState = when (state) {
        "running", "starting", "stopped", "failed", "fatal", "revoked" -> state
        else -> "unknown"
    }
    appendLine("XRAY Albedo · Android API $api")
    appendLine("state=$safeState starts=$launches fatalTunErrors=$fatalErrors")
    appendLine("rebinds=$rebinds networkErrors=$networkErrors")
    if (sample != null) {
        appendLine("backend=${DeviceGateOptions.backendName(sample.backend)}")
        append("tunIn=${sample.inbound} tunOut=${sample.outbound} dropped=${sample.dropped}")
    } else {
        append("sample=unavailable")
    }
}
