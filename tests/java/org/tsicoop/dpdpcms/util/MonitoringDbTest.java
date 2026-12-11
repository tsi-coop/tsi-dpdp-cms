package org.tsicoop.dpdpcms.util;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.HealthServlet;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.framework.SystemConfig;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * /healthz against a real database, and the failed-login alert. The alert test counts from a session-only copy of
 * audit_logs (it shadows the real table on that connection), so other tests' logins do not matter. The alert itself
 * is written to the real ledger, through the normal audit path.
 */
class MonitoringDbTest {

    @BeforeAll
    static void env() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
    }

    @Test
    void healthzSaysOkWhenTheDatabaseAnswers() throws Exception {
        java.lang.reflect.Method clear = HealthServlet.class.getDeclaredMethod("clearCacheForTest");
        clear.setAccessible(true);
        clear.invoke(null);
        int[] status = {0};
        StringWriter body = new StringWriter();
        HttpServletResponse res = (HttpServletResponse) Proxy.newProxyInstance(getClass().getClassLoader(), new Class[]{HttpServletResponse.class},
                (p, m, a) -> {
                    switch (m.getName()) {
                        case "setStatus": status[0] = (int) a[0]; return null;
                        case "getWriter": return new PrintWriter(body, true);
                        default: return null;
                    }
                });
        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(), new Class[]{HttpServletRequest.class},
                (p, m, a) -> m.getName().equals("getMethod") ? "GET" : null);
        HttpServlet servlet = new HealthServlet();
        java.lang.reflect.Method doGet = HealthServlet.class.getDeclaredMethod("doGet", HttpServletRequest.class, HttpServletResponse.class);
        doGet.setAccessible(true);
        doGet.invoke(servlet, req, res);
        assertEquals(200, status[0], body.toString());
        assertEquals("{\"status\":\"ok\",\"database\":\"ok\",\"scheduler\":\"ok\",\"daily_jobs\":\"ok\"}", body.toString());
    }

    @Test
    void failedLoginsPastTheThresholdRaiseOneAlert() throws Exception {
        PoolDB pool = new PoolDB();
        Connection c = pool.getConnection();
        try {
            try (Statement s = c.createStatement()) {
                s.execute("CREATE TEMP TABLE audit_logs AS SELECT * FROM public.audit_logs WHERE false");
            }
            LocalDateTime now = LocalDateTime.now();
            insert(c, "LOGIN_FAILURE", now.minusMinutes(20), 10);   // outside the window
            insert(c, "LOGIN_FAILURE", now.minusMinutes(5), 4);
            insert(c, "MFA_FAILED", now.minusMinutes(1), 1);
            insert(c, "LOGIN_SUCCESS", now.minusMinutes(1), 3);
            assertEquals(-1, SecurityAlerts.checkFailedLogins(c, 6, now), "5 failures in the window, threshold 6");

            insert(c, "LOGIN_FAILURE", now.minusMinutes(1), 1);
            int before = realAlerts();
            assertEquals(6, SecurityAlerts.checkFailedLogins(c, 6, now), "6 failures reach the threshold");
            assertEquals(before + 1, realAlerts(), "the alert is in the real audit log");

            // The alert now in the window stops a second one.
            insert(c, Constants.ACTION_SECURITY_ALERT, now.minusMinutes(1), 1);
            insert(c, "LOGIN_FAILURE", now.minusMinutes(1), 10);
            assertEquals(-1, SecurityAlerts.checkFailedLogins(c, 6, now));
            assertTrue(c.getAutoCommit(), "the connection is handed back as it came");
        } finally {
            try (Statement s = c.createStatement()) { s.execute("DROP TABLE IF EXISTS pg_temp.audit_logs"); }
            pool.cleanup(null, null, c);
        }
    }

    private static void insert(Connection c, String action, LocalDateTime at, int n) throws Exception {
        try (PreparedStatement ps = c.prepareStatement(
                "INSERT INTO pg_temp.audit_logs (id, fiduciary_id, \"timestamp\", user_id, service_type, audit_action) VALUES (gen_random_uuid(), NULL, ?, 'x', 'APP', ?)")) {
            for (int i = 0; i < n; i++) { ps.setTimestamp(1, Timestamp.valueOf(at)); ps.setString(2, action); ps.executeUpdate(); }
        }
    }

    private static int realAlerts() throws Exception {
        PoolDB pool = new PoolDB();
        Connection c = pool.getConnection();
        try (PreparedStatement ps = c.prepareStatement("SELECT COUNT(*) FROM public.audit_logs WHERE audit_action = ?")) {
            ps.setString(1, Constants.ACTION_SECURITY_ALERT);
            try (ResultSet rs = ps.executeQuery()) { rs.next(); return rs.getInt(1); }
        } finally {
            pool.cleanup(null, null, c);
        }
    }
}
