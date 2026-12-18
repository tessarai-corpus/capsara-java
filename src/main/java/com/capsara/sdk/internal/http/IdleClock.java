package com.capsara.sdk.internal.http;

import java.util.concurrent.atomic.AtomicLong;

/**
 * The clock of an idle timeout: how long nothing has moved, checked a few times per window.
 *
 * <p>Time in which this process could not run does not count as idle. After a pause of the whole process (a
 * garbage collection, a starved thread pool, a suspended machine) the check and the transport wake together, and
 * the check could otherwise run first and fail a transfer whose next bytes were already waiting. A check that runs
 * late measures the pause by its own lateness and moves the last activity forward by that much. As the checks
 * come a quarter of the window apart, any pause long enough to matter makes one of them late.
 */
final class IdleClock {

    /** What {@link #check} returns when the idle time has passed. */
    static final long IDLE = -1;

    private final long idleNanos;
    private final long stepNanos;
    private final AtomicLong lastActivity;

    /**
     * @param idleNanos the idle timeout
     * @param now       the time the watch starts, which counts as activity
     */
    IdleClock(long idleNanos, long now) {
        this.idleNanos = idleNanos;
        this.stepNanos = Math.max(1, idleNanos / 4);
        this.lastActivity = new AtomicLong(now);
    }

    /** Records that bytes moved at {@code now}. */
    void touch(long now) {
        lastActivity.accumulateAndGet(now, Math::max);
    }

    /** The delay to the first check. */
    long firstDelay() {
        return Math.min(stepNanos, idleNanos);
    }

    /**
     * Runs one check.
     *
     * @param due when the check was meant to run
     * @param now when it runs
     * @return {@link #IDLE} when nothing has moved for the idle time, otherwise the delay to the next check
     */
    long check(long due, long now) {
        long late = now - due;
        if (late > 0) {
            lastActivity.updateAndGet(last -> Math.min(now, last + late));
        }
        long quiet = now - lastActivity.get();
        if (quiet >= idleNanos) {
            return IDLE;
        }
        return Math.max(1, Math.min(stepNanos, idleNanos - quiet));
    }
}
