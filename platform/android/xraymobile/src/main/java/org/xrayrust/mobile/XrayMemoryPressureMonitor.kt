package org.xrayrust.mobile

import java.util.concurrent.Future

/**
 * Confined to the serial VPN control worker. A single delayed check covers both
 * missing platform warnings and recovery. No scheduled task owns a session.
 */
internal class XrayMemoryPressureMonitor(
    private val currentGeneration: () -> Long?,
    private val lowMemory: () -> Boolean?,
    private val report: (Long, Boolean) -> Boolean,
    private val schedule: (Long, Runnable) -> Future<*>?,
) {
    private var active = false
    private var reportedGeneration: Long? = null
    private var reportedActive = false
    private var pending: Future<*>? = null

    fun refresh(warning: Boolean = false) = checkMemory(warning, recoveryDue = false)

    private fun checkMemory(warning: Boolean, recoveryDue: Boolean) {
        val previous = active
        if (warning) active = true
        val generation = currentGeneration()
        if (generation == null) {
            pending?.cancel(false)
            pending = null
            reportedGeneration = null
            return
        }

        if (!warning) {
            when (lowMemory()) {
                true -> active = true
                // Give an explicit warning its full recovery interval, even
                // if the UI changes visibility or a new core is published.
                false -> if (recoveryDue) active = false
                null -> Unit
            }
        }
        if (reportedGeneration != generation || reportedActive != active) {
            if (report(generation, active)) {
                reportedGeneration = generation
                reportedActive = active
            }
        }

        if (pending == null || warning || previous != active) {
            pending?.cancel(false)
            pending = schedule(if (active) 30L else 120L, Runnable {
                pending = null
                checkMemory(warning = false, recoveryDue = true)
            })
        }
    }
}
