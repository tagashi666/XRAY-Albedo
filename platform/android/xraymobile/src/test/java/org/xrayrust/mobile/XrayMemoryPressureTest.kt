package org.xrayrust.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.util.concurrent.FutureTask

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

    private class MonitorTest {
        var generation: Long? = 1L
        var low: Boolean? = false
        var succeeds = true
        val reports = mutableListOf<Pair<Long, Boolean>>()
        val timers = mutableListOf<Pair<Long, FutureTask<Unit>>>()
        val monitor = XrayMemoryPressureMonitor(
            currentGeneration = { generation },
            lowMemory = { low },
            report = { id, active ->
                reports.add(id to active)
                succeeds
            },
            schedule = { delay, action ->
                FutureTask(action, Unit).also { timers.add(delay to it) }
            },
        )

        fun tick(seconds: Long) {
            val (delay, task) = timers.filter { !it.second.isDone }.single()
            assertEquals(seconds, delay)
            task.run()
            task.get()
        }
    }

    @Test
    fun checksOnPublicationVisibilityAndTimerWithoutRequiringLegacyWarnings() {
        val test = MonitorTest()
        test.monitor.refresh()
        assertEquals(listOf(1L to false), test.reports)
        repeat(5) { test.monitor.refresh() }
        assertEquals(1, test.timers.size)
        test.low = true
        test.monitor.refresh()
        assertTrue(test.timers.first().second.isCancelled)
        assertEquals(1L to true, test.reports.last())
        test.low = null
        test.tick(30)
        assertEquals(2, test.reports.size)
        test.low = false
        test.tick(30)
        assertEquals(1L to false, test.reports.last())
        test.low = true
        test.tick(120)
        assertEquals(1L to true, test.reports.last())
        test.generation = null
        test.monitor.refresh()
        assertTrue(test.timers.all { it.second.isDone })
    }

    @Test
    fun warningSurvivesPublicationAndReplacementWithoutReportingToRetiredCores() {
        val test = MonitorTest()
        test.generation = null
        test.monitor.refresh(warning = true)
        assertTrue(test.timers.isEmpty())
        test.generation = 1L
        test.monitor.refresh()
        test.monitor.refresh(warning = true)
        test.monitor.refresh()
        assertEquals(listOf(1L to true), test.reports)
        test.generation = 2L
        test.low = null
        test.monitor.refresh()
        assertEquals(2L to true, test.reports.last())
        test.low = false
        test.succeeds = false
        test.tick(30)
        test.succeeds = true
        test.monitor.refresh()
        assertEquals(listOf(1L to true, 2L to true, 2L to false, 2L to false), test.reports)
    }

    @Test
    fun mobileCounterLayoutIsSeparateFromLegacyStats() {
        val counters = mobileCountersFromNative(LongArray(37) { it.toLong() })
        assertEquals(37, counters.size)
        assertEquals(0L, counters.getValue("tcp_listeners"))
        assertEquals(17L, counters.getValue("mobile_budget_used_bytes"))
        assertEquals(20L, counters.getValue("mobile_budget_pressure"))
        assertEquals(32L, counters.getValue("grpc_budget_bytes"))
        assertEquals(36L, counters.getValue("udp_budget_drops"))
        assertThrows(IllegalStateException::class.java) {
            mobileCountersFromNative(LongArray(NATIVE_TUN_STATS_VALUE_COUNT))
        }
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
            for (active in listOf(true, true, false, false)) {
                core.setMemoryPressure(active)
                val counters = core.mobileCounters()
                assertEquals(16L * 1024 * 1024, counters.getValue("mobile_budget_limit_bytes"))
                assertEquals(if (active) 1L else 0L, counters.getValue("mobile_budget_pressure"))
                assertEquals(37, counters.size)
            }
            core.stop()
        }
        assertThrows(IllegalStateException::class.java) { core.setMemoryPressure(false) }
        assertThrows(IllegalStateException::class.java) { core.mobileCounters() }
    }
}
