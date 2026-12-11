package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Raises an alert when failed logins (wrong password, or a wrong second-factor code) across the whole system pass a
 * threshold within 15 minutes. The alert is an audit entry SECURITY_ALERT, a log line starting "[SECURITY_ALERT]",
 * and a banner on the admin dashboard. It is raised at most once per window.
 */
public final class SecurityAlerts {
    private SecurityAlerts() {}

    public static final int WINDOW_MINUTES = 15;
    public static final int DEFAULT_THRESHOLD = 20;
    public static final String KIND_FAILED_LOGINS = "FAILED_LOGINS";
    private static final UUID SYSTEM_FID = UUID.fromString("00000000-0000-0000-0000-000000000000");

    /** FAILED_LOGIN_ALERT_THRESHOLD: a whole number from 1 to 100000; anything else means the default. */
    public static int threshold(String raw) {
        if (raw == null || raw.isBlank()) return DEFAULT_THRESHOLD;
        try {
            int n = Integer.parseInt(raw.trim());
            return n >= 1 && n <= 100_000 ? n : DEFAULT_THRESHOLD;
        } catch (NumberFormatException e) {
            return DEFAULT_THRESHOLD;
        }
    }

    /** Checks the last window. Returns the number of failed logins if an alert was raised now, else -1. */
    public static int checkFailedLogins(Connection conn, int threshold, LocalDateTime now) throws SQLException {
        Timestamp since = Timestamp.valueOf(now.minusMinutes(WINDOW_MINUTES));
        boolean auto = conn.getAutoCommit();
        conn.setAutoCommit(false);
        try {
            // One instance at a time, so two app instances do not raise the same alert.
            try (PreparedStatement ps = conn.prepareStatement("SELECT pg_advisory_xact_lock(hashtext('SECURITY_ALERT_FAILED_LOGINS'))")) { ps.execute(); }
            int failures;
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT COUNT(*) FROM audit_logs WHERE audit_action IN ('LOGIN_FAILURE','MFA_FAILED') AND \"timestamp\" > ?")) {
                ps.setTimestamp(1, since);
                try (ResultSet rs = ps.executeQuery()) { rs.next(); failures = rs.getInt(1); }
            }
            if (failures < threshold) { conn.commit(); return -1; }
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT 1 FROM audit_logs WHERE audit_action = ? AND \"timestamp\" > ? LIMIT 1")) {
                ps.setString(1, Constants.ACTION_SECURITY_ALERT);
                ps.setTimestamp(2, since);
                try (ResultSet rs = ps.executeQuery()) { if (rs.next()) { conn.commit(); return -1; } }
            }
            JSONObject ctx = new JSONObject();
            ctx.put("kind", KIND_FAILED_LOGINS);
            ctx.put("count", failures);
            ctx.put("window_minutes", WINDOW_MINUTES);
            ctx.put("threshold", threshold);
            new Audit().logEventSync("SYSTEM", SYSTEM_FID, Constants.SERVICE_TYPE_SYSTEM, null, Constants.ACTION_SECURITY_ALERT, ctx.toJSONString());
            conn.commit();
            System.err.println("[SECURITY_ALERT] " + failures + " failed logins in the last " + WINDOW_MINUTES
                    + " minutes (threshold " + threshold + "). Check the audit log for LOGIN_FAILURE and MFA_FAILED.");
            return failures;
        } catch (SQLException e) {
            try { conn.rollback(); } catch (SQLException ignored) { }
            throw e;
        } finally {
            conn.setAutoCommit(auto);
        }
    }
}
