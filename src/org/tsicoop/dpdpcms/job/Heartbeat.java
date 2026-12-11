package org.tsicoop.dpdpcms.job;

import java.time.Duration;
import java.time.Instant;

/** When this instance's job scheduler last started a cycle. Read by /healthz. */
public final class Heartbeat {
    private Heartbeat() {}

    /** A cycle starts every 2 minutes; a long job can hold one up, so allow several. */
    public static final Duration SCHEDULER_STALE_AFTER = Duration.ofMinutes(15);

    private static volatile Instant started = Instant.now();
    private static volatile Instant lastCycle = null;

    public static void beat() { lastCycle = Instant.now(); }
    public static Instant lastCycle() { return lastCycle; }

    /** True if the scheduler has run recently, or the app started too recently to tell. */
    public static boolean schedulerOk(Instant now) {
        Instant last = lastCycle != null ? lastCycle : started;
        return Duration.between(last, now).compareTo(SCHEDULER_STALE_AFTER) <= 0;
    }

    static void setForTest(Instant start, Instant last) { started = start; lastCycle = last; }
}
