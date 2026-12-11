package org.tsicoop.dpdpcms.framework;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.tsicoop.dpdpcms.job.Heartbeat;

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.time.LocalDate;

/**
 * GET /healthz: 200 when the database answers, the job scheduler has run recently and the daily jobs are current;
 * 503 otherwise. No login, and nothing in the reply but ok, failed or stale for each check. The result is reused
 * for a few seconds, so calling it often does not load the database.
 */
public class HealthServlet extends HttpServlet {
    /** Daily jobs that run on every install. A last run older than this many days means they have stopped. */
    static final String[] DAILY_JOBS = {"CES_NIGHTLY_FULL", "AUDIT_CHAIN_VERIFY", "NOMINATION_SWEEP", "VISITOR_RETENTION_SWEEP"};
    static final int DAILY_STALE_DAYS = 2;
    private static final long CACHE_MS = 5_000;

    private static volatile long cachedAt = 0;
    private static volatile int cachedStatus = 0;
    private static volatile String cachedBody = null;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
        long now = System.currentTimeMillis();
        if (cachedBody == null || now - cachedAt > CACHE_MS) {
            String db = "ok", daily = "ok";
            try {
                PoolDB pool = new PoolDB();
                Connection conn = pool.getConnection();
                try (PreparedStatement ps = conn.prepareStatement("SELECT job_name, last_run_date FROM job_schedule_state")) {
                    ps.setQueryTimeout(3);
                    java.util.Map<String, LocalDate> lastRuns = new java.util.HashMap<>();
                    try (ResultSet rs = ps.executeQuery()) { while (rs.next()) lastRuns.put(rs.getString(1), rs.getObject(2, LocalDate.class)); }
                    daily = dailyJobs(lastRuns, LocalDate.now());
                } finally {
                    pool.cleanup(null, null, conn);
                }
            } catch (Exception e) {
                db = "failed"; daily = "unknown";
            }
            String scheduler = Heartbeat.schedulerOk(Instant.now()) ? "ok" : "stale";
            boolean ok = db.equals("ok") && scheduler.equals("ok") && daily.equals("ok");
            cachedBody = "{\"status\":\"" + (ok ? "ok" : "failed") + "\",\"database\":\"" + db + "\",\"scheduler\":\"" + scheduler
                    + "\",\"daily_jobs\":\"" + daily + "\"}";
            cachedStatus = ok ? 200 : 503;
            cachedAt = now;
        }
        res.setStatus(cachedStatus);
        res.setContentType("application/json");
        res.setHeader("Cache-Control", "no-store");
        res.getWriter().write(cachedBody);
    }

    /** "stale" if any always-on daily job last ran more than DAILY_STALE_DAYS ago. A job with no row yet is not judged. */
    static String dailyJobs(java.util.Map<String, LocalDate> lastRuns, LocalDate today) {
        for (String job : DAILY_JOBS) {
            LocalDate last = lastRuns.get(job);
            if (last != null && last.plusDays(DAILY_STALE_DAYS).isBefore(today)) return "stale";
        }
        return "ok";
    }

    static void clearCacheForTest() { cachedBody = null; }
}
