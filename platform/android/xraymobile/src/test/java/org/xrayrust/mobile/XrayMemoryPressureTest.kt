package org.xrayrust.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class XrayMemoryPressureTest {
    @Test
    fun featureRequiresBothTheNewAbiAndItsOwnBit() {
        val bit = XrayFfiCapability.MemoryPressure.mask
        assertEquals(1L shl 33, bit)
        assertFalse(XrayFfiInfo(XrayFfiVersion(1, 20), bit).supportsMemoryPressure())
        assertFalse(XrayFfiInfo(XrayFfiVersion(1, 21), XrayFfiCapability.NetworkChange.mask).supportsMemoryPressure())
        assertTrue(XrayFfiInfo(XrayFfiVersion(1, 21), bit).supportsMemoryPressure())
    }

    @Test
    fun hidingTheUiAloneDoesNotSignalPressure() {
        for (level in listOf(5, 20, 40)) assertFalse(isXrayMemoryWarning(level))
        for (level in listOf(10, 15, 60, 80)) assertTrue(isXrayMemoryWarning(level))
    }

    @Test
    fun warningAndRecoveryUseTheSameLiveJniHandle() {
        assumeTrue(java.lang.Boolean.getBoolean("xray.test.nativeImport"))
        assertTrue(XrayCore.ffiInfo().supportsMemoryPressure())
        val core = XrayCore.create(
            """{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}""",
            tunRuntimeProfile = XrayTunRuntimeProfile.LowMemory,
        )
        core.use {
            core.start()
            for (active in listOf(true, true, false, false)) core.setMemoryPressure(active)
            core.stop()
        }
        assertThrows(IllegalStateException::class.java) { core.setMemoryPressure(false) }
    }
}
