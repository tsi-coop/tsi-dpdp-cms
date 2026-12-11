package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** The rules behind /healthz and the failed-login alert, without a database. */
class MonitoringRulesTest {

    @Test
    void theThresholdDefaultsTo20AndRejectsNonsense() {
        assertEquals(20, SecurityAlerts.threshold(null));
        assertEquals(20, SecurityAlerts.threshold(" "));
        assertEquals(20, SecurityAlerts.threshold("abc"));
        assertEquals(20, SecurityAlerts.threshold("0"));
        assertEquals(20, SecurityAlerts.threshold("-5"));
        assertEquals(20, SecurityAlerts.threshold("100001"));
        assertEquals(5, SecurityAlerts.threshold(" 5 "));
    }

    @Test
    void theSchedulerIsStaleAfter15MinutesWithoutACycle() throws Exception {
        Class<?> hb = Class.forName("org.tsicoop.dpdpcms.job.Heartbeat");
        Method set = hb.getDeclaredMethod("setForTest", Instant.class, Instant.class);
        set.setAccessible(true);
        Method ok = hb.getMethod("schedulerOk", Instant.class);
        Instant now = Instant.now();
        try {
            set.invoke(null, now.minus(1, ChronoUnit.MINUTES), null);
            assertTrue((boolean) ok.invoke(null, now), "just started, no cycle yet: not judged");
            set.invoke(null, now.minus(30, ChronoUnit.MINUTES), null);
            assertFalse((boolean) ok.invoke(null, now), "up for 30 minutes and never ran a cycle");
            set.invoke(null, now.minus(2, ChronoUnit.HOURS), now.minus(3, ChronoUnit.MINUTES));
            assertTrue((boolean) ok.invoke(null, now));
            set.invoke(null, now.minus(2, ChronoUnit.HOURS), now.minus(16, ChronoUnit.MINUTES));
            assertFalse((boolean) ok.invoke(null, now));
        } finally {
            set.invoke(null, now, now);
        }
    }

    @Test
    void aDailyJobMoreThanTwoDaysBehindIsStale() throws Exception {
        Class<?> hs = Class.forName("org.tsicoop.dpdpcms.framework.HealthServlet");
        Method daily = hs.getDeclaredMethod("dailyJobs", Map.class, LocalDate.class);
        daily.setAccessible(true);
        LocalDate today = LocalDate.of(2026, 12, 11);
        assertEquals("ok", daily.invoke(null, Map.of(), today), "a fresh install has no rows yet");
        assertEquals("ok", daily.invoke(null, Map.of("AUDIT_CHAIN_VERIFY", today.minusDays(2)), today));
        assertEquals("stale", daily.invoke(null, Map.of("AUDIT_CHAIN_VERIFY", today.minusDays(3)), today));
        assertEquals("ok", daily.invoke(null, Map.of("PURGE_SLA_SWEEP", today.minusDays(30)), today), "optional jobs are not watched");
    }
}
