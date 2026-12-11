package org.tsicoop.dpdpcms.service.v1;

import org.tsicoop.dpdpcms.framework.Action;
import org.tsicoop.dpdpcms.framework.InputProcessor;
import org.tsicoop.dpdpcms.framework.OutputProcessor;
import org.tsicoop.dpdpcms.framework.PoolDB;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.tsicoop.dpdpcms.util.BreachDeadline;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.ConsentPurposes;

import java.sql.*;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * AdminDash handles compliance metrics with time-filtering capabilities.
 * Updated to use standard pool.cleanup pattern in finally blocks.
 */
public class AdminDash implements Action {

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        try {
            JSONObject input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, 400, "Bad Request", "Missing _func", req.getRequestURI());
                return;
            }

            boolean isAdmin = "ADMIN".equalsIgnoreCase(InputProcessor.getVerifiedRole(req));

            switch (func.toLowerCase()) {
                case "get_admin_metrics":
                    if (!isAdmin) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only ADMIN users may view system-wide metrics.", req.getRequestURI());
                        return;
                    }
                    OutputProcessor.send(res, 200, getAdminMetrics());
                    break;
                case "get_dpo_metrics":
                    if (rejectIfNotOwnFiduciary(input, isAdmin, req, res)) return;
                    OutputProcessor.send(res, 200, getDpoMetrics(input));
                    break;
                case "list_breach_deadlines":
                    if (rejectIfNotOwnFiduciary(input, isAdmin, req, res)) return;
                    OutputProcessor.send(res, 200, listBreachDeadlines(input));
                    break;
                case "list_pending_grievances":
                    if (rejectIfNotOwnFiduciary(input, isAdmin, req, res)) return;
                    OutputProcessor.send(res, 200, listPendingGrievances(input));
                    break;
                case "list_access_logs":
                    if (!isAdmin) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only ADMIN users may view the system-wide access log.", req.getRequestURI());
                        return;
                    }
                    OutputProcessor.send(res, 200, listAuditLogsFromDb());
                    break;
                default:
                    OutputProcessor.errorResponse(res, 400, "Bad Request", "Unknown function", req.getRequestURI());
            }
        } catch (Exception e) {
            OutputProcessor.errorResponse(res, 500, "Internal Error", e.getMessage(), req.getRequestURI());
        }
    }

    /**
     * Blocks a non-ADMIN DPO/Operator from viewing dashboard data for a fiduciary
     * other than the one named in the request body's 'fiduciary_id'.
     * Returns true (and sends a 403) if blocked; caller must return immediately.
     */
    private boolean rejectIfNotOwnFiduciary(JSONObject input, boolean isAdmin, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        if (isAdmin) return false;
        String fidStr = (String) input.get("fiduciary_id");
        UUID targetFiduciaryId = (fidStr != null && !fidStr.isEmpty()) ? UUID.fromString(fidStr) : null;
        UUID loginUserId = InputProcessor.getAuthenticatedUserId(req);
        UUID callerFid = loginUserId != null ? getCallerFiduciaryId(loginUserId) : null;
        if (callerFid == null || targetFiduciaryId == null || !callerFid.equals(targetFiduciaryId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only view dashboard data for your own fiduciary.", req.getRequestURI());
            return true;
        }
        return false;
    }

    /** Looks up the fiduciary_id an operator account is bound to (null for ADMIN accounts). */
    private UUID getCallerFiduciaryId(UUID operatorId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT fiduciary_id FROM operators WHERE id = ?");
            pstmt.setObject(1, operatorId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                return (UUID) rs.getObject("fiduciary_id");
            }
            return null;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    protected JSONArray listAuditLogsFromDb() throws SQLException {
        JSONArray logs = new JSONArray();
        StringBuilder sql = new StringBuilder("SELECT * FROM audit_logs where service_type='"+ Constants.SERVICE_TYPE_ADMIN_CONSOLE+"' ORDER BY timestamp DESC LIMIT 5");
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql.toString());
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject log = new JSONObject();
                log.put("id", rs.getObject("id").toString());
                log.put("timestamp", rs.getTimestamp("timestamp").toInstant().toString());
                log.put("user_id", rs.getString("user_id"));
                log.put("service_type", rs.getString("service_type"));
                log.put("service_id", rs.getString("service_id"));
                log.put("audit_action", rs.getString("audit_action"));

                // Parse details if they look like JSON, otherwise return as string
                String details = rs.getString("context_details");
                log.put("context_details", details);
                logs.add(log);
            }
        }catch (Exception e){}
        finally{
            pool.cleanup(rs,pstmt,conn);
        }
        return logs;
    }

    /**
     * Retrieves global system-wide metrics for high-level administration.
     */
    private JSONObject getAdminMetrics() throws SQLException {
        JSONObject metrics = new JSONObject();
        PoolDB pool = new PoolDB();
        Connection conn = null;

        try {
            conn = pool.getConnection();
            metrics.put("active_fiduciaries", getSimpleCount(conn, pool, "SELECT COUNT(*) FROM fiduciaries WHERE status IN ('ACTIVE', 'PENDING')"));
            metrics.put("active_processors", getSimpleCount(conn, pool, "SELECT COUNT(*) FROM apps WHERE status = 'ACTIVE'"));
            metrics.put("failed_purges", getSimpleCount(conn, pool, "SELECT COUNT(*) FROM purge_requests WHERE status = 'PURGE_FAILED'"));
            // Security alerts in the last 24 hours, newest first (shown as a banner).
            org.json.simple.JSONArray alerts = new org.json.simple.JSONArray();
            try (java.sql.PreparedStatement ps = conn.prepareStatement(
                    "SELECT \"timestamp\", context_details FROM audit_logs WHERE audit_action = ? AND \"timestamp\" > ? ORDER BY seq DESC LIMIT 5")) {
                ps.setString(1, org.tsicoop.dpdpcms.util.Constants.ACTION_SECURITY_ALERT);
                ps.setTimestamp(2, java.sql.Timestamp.valueOf(java.time.LocalDateTime.now().minusHours(24)));
                try (java.sql.ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        JSONObject al = new JSONObject();
                        al.put("time", rs.getTimestamp(1).toLocalDateTime().toString());
                        al.put("details", rs.getString(2));
                        alerts.add(al);
                    }
                }
            }
            metrics.put("security_alerts", alerts);
        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }
        return new JSONObject() {{ put("success", true); put("metrics", metrics); }};
    }

    private int getSimpleCount(Connection conn, PoolDB pool, String sql) throws SQLException {
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pstmt = conn.prepareStatement(sql);
            rs = pstmt.executeQuery();
            return rs.next() ? rs.getInt(1) : 0;
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, null);
        }
    }

    /**
     * Retrieves counts for Active Policies, Consents, Principals, Purge Requests,
     * and Grievances, filtered by fiduciary and a specific date range.
     */
    private JSONObject getDpoMetrics(JSONObject input) throws SQLException {
        JSONObject metrics = new JSONObject();
        String start = (String) input.get("start_date");
        String end = (String) input.get("end_date");
        UUID fiduciaryId = UUID.fromString((String) input.get("fiduciary_id"));

        PoolDB pool = new PoolDB();
        Connection conn = null;

        try {
            conn = pool.getConnection();

            // 1. # Active Policy (a snapshot of what is live now, so not filtered by the date range)
            metrics.put("active_policies", getFiduciaryCount(conn, pool, "SELECT COUNT(*) FROM consent_policies WHERE fiduciary_id = ? AND status = 'ACTIVE'", fiduciaryId));

            // 2. # Consent Purposes (distinct purposes declared across the fiduciary's active policies, not consent events)
            metrics.put("consent_purposes", getActivePurposeCount(conn, pool, fiduciaryId));

            // 3. # Data Principals, and separately the website visitors the CMS named itself, who are not known people
            metrics.put("data_principals", getCount(conn, pool, "SELECT COUNT(*) FROM data_principal WHERE fiduciary_id = ? AND principal_type <> 'ANONYMOUS' AND created_at >= ?::timestamp AND created_at <= ?::timestamp", fiduciaryId, start, end));
            metrics.put("anonymous_visitors", getCount(conn, pool, "SELECT COUNT(*) FROM data_principal WHERE fiduciary_id = ? AND principal_type = 'ANONYMOUS' AND created_at >= ?::timestamp AND created_at <= ?::timestamp", fiduciaryId, start, end));

            // 4. Purge Requests (Total and Pending)
            metrics.put("purge_total", getCount(conn, pool, "SELECT COUNT(*) FROM purge_requests WHERE fiduciary_id = ? AND initiated_at >= ?::timestamp AND initiated_at <= ?::timestamp", fiduciaryId, start, end));
            metrics.put("purge_pending", getCount(conn, pool, "SELECT COUNT(*) FROM purge_requests WHERE fiduciary_id = ? AND status NOT IN ('PURGE_COMPLETED','LEGAL_HOLD_APPLIED','PURGE_CANCELLED') AND initiated_at >= ?::timestamp AND initiated_at <= ?::timestamp", fiduciaryId, start, end));

            // 5. Grievances (Total and Pending)
            metrics.put("grievances_total", getCount(conn, pool, "SELECT COUNT(*) FROM grievances WHERE fiduciary_id = ? AND submission_timestamp >= ?::timestamp AND submission_timestamp <= ?::timestamp", fiduciaryId, start, end));
            metrics.put("grievances_pending", getCount(conn, pool, "SELECT COUNT(*) FROM grievances WHERE fiduciary_id = ? AND status NOT IN ('RESOLVED') AND submission_timestamp >= ?::timestamp AND submission_timestamp <= ?::timestamp", fiduciaryId, start, end));

            // 6. ROPA entries by status
            metrics.put("ropa_active", getCount(conn, pool, "SELECT COUNT(*) FROM ropa_entries WHERE fiduciary_id = ? AND status = 'active' AND created_at >= ?::timestamp AND created_at <= ?::timestamp", fiduciaryId, start, end));
            metrics.put("ropa_draft",  getCount(conn, pool, "SELECT COUNT(*) FROM ropa_entries WHERE fiduciary_id = ? AND status = 'draft'  AND created_at >= ?::timestamp AND created_at <= ?::timestamp", fiduciaryId, start, end));

        } finally {
            if (pool != null && conn != null) pool.cleanup(null, null, conn);
        }

        return new JSONObject() {{ put("success", true); put("metrics", metrics); }};
    }

    private int getFiduciaryCount(Connection conn, PoolDB pool, String sql, UUID fiduciaryId) throws SQLException {
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            return rs.next() ? rs.getInt(1) : 0;
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, null);
        }
    }

    /**
     * Helper to execute a count query with a fiduciary filter and date range.
     * SQL must have params in order: fiduciary_id (?1), start (?2), end (?3).
     */
    private int getCount(Connection conn, PoolDB pool, String sql, UUID fiduciaryId, String start, String end) throws SQLException {
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, start + " 00:00:00");
            pstmt.setString(3, end + " 23:59:59");
            rs = pstmt.executeQuery();
            return rs.next() ? rs.getInt(1) : 0;
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, null);
        }
    }

    /**
     * Counts distinct purpose IDs declared across the fiduciary's currently ACTIVE policies.
     * This is a snapshot of what's live right now, not a period activity count, so it is
     * deliberately NOT filtered by the dashboard's date range: a policy activated before the
     * selected period is still in effect today, and its purposes must still be counted.
     * Purpose IDs are unique per fiduciary across active policies (collisions are rejected at
     * publish time, see Policy.checkPurposeCollisions), so a plain union cannot double-count.
     */
    private int getActivePurposeCount(Connection conn, PoolDB pool, UUID fiduciaryId) throws SQLException {
        Set<String> purposeIds = new HashSet<>();
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pstmt = conn.prepareStatement("SELECT policy_content FROM consent_policies WHERE fiduciary_id = ? AND status = 'ACTIVE'");
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                try {
                    JSONObject content = (JSONObject) new JSONParser().parse(rs.getString("policy_content"));
                    Set<String> declared = ConsentPurposes.declaredPurposes(content, null);
                    if (declared != null) purposeIds.addAll(declared);
                } catch (ParseException e) { /* unparseable policy_content: skip */ }
            }
            return purposeIds.size();
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, null);
        }
    }

    /**
     * OPEN breach incidents with a running notification clock, most urgent first, for the
     * dashboard countdown. seconds_remaining is negative once a deadline has passed.
     */
    @SuppressWarnings("unchecked")
    private JSONArray listBreachDeadlines(JSONObject input) throws SQLException {
        JSONArray arr = new JSONArray();
        int limit = (input.get("limit") instanceof Long) ? ((Long) input.get("limit")).intValue() : 10;
        UUID fiduciaryId = UUID.fromString((String) input.get("fiduciary_id"));
        String sql = "SELECT id, title, severity, status, detected_at, notification_deadline, responded_at, board_notification_deadline, board_notified_at, board_reference FROM breach_incidents " +
                "WHERE fiduciary_id = ? AND ((status = 'OPEN' AND notification_deadline IS NOT NULL) OR (board_notified_at IS NULL AND board_notification_deadline IS NOT NULL)) " +
                "ORDER BY LEAST(COALESCE(notification_deadline, 'infinity'::timestamptz), COALESCE(board_notification_deadline, 'infinity'::timestamptz)) ASC LIMIT ?";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setInt(2, limit);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("id", rs.getString("id"));
                row.put("title", rs.getString("title"));
                row.put("severity", rs.getString("severity"));
                row.put("detected_at", rs.getTimestamp("detected_at").toInstant().toString());
                BreachDeadline.describe(row, rs.getString("status"), rs.getTimestamp("notification_deadline"), rs.getTimestamp("responded_at"));
                org.tsicoop.dpdpcms.util.BoardIntimation.describe(row, rs.getTimestamp("board_notification_deadline"), rs.getTimestamp("board_notified_at"), rs.getString("board_reference"), java.time.Instant.now());
                arr.add(row);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return arr;
    }

    /**
     * Retrieves list of pending grievances for the dashboard table, scoped to a fiduciary.
     */
    private JSONArray listPendingGrievances(JSONObject input) throws SQLException {
        JSONArray arr = new JSONArray();
        int limit = (input.get("limit") instanceof Long) ? ((Long) input.get("limit")).intValue() : 10;
        UUID fiduciaryId = UUID.fromString((String) input.get("fiduciary_id"));

        String sql = "SELECT id, type, submission_timestamp, due_date, status FROM grievances " +
                "WHERE fiduciary_id = ? AND status NOT IN ('RESOLVED', 'CLOSED', 'COMPLETED') " +
                "ORDER BY due_date ASC LIMIT ?";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setInt(2, limit);
            rs = pstmt.executeQuery();

            ZonedDateTime now = ZonedDateTime.now();
            while (rs.next()) {
                JSONObject g = new JSONObject();
                Timestamp dueDate = rs.getTimestamp("due_date");
                long daysLeft = ChronoUnit.DAYS.between(now.toLocalDate(), dueDate.toInstant().atZone(now.getZone()).toLocalDate());

                g.put("grievance_id", rs.getString("id"));
                g.put("type", rs.getString("type"));
                g.put("submission_timestamp", rs.getTimestamp("submission_timestamp").toInstant().toString());
                g.put("status", rs.getString("status"));
                g.put("days_left", daysLeft);
                arr.add(g);
            }
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, conn);
        }
        return arr;
    }

    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        return "POST".equalsIgnoreCase(method);
    }
}