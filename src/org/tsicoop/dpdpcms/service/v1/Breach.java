package org.tsicoop.dpdpcms.service.v1;

import org.tsicoop.dpdpcms.util.AppVersion;
import org.tsicoop.dpdpcms.util.BoardIntimation;
import org.tsicoop.dpdpcms.util.BreachDeadline;
import org.tsicoop.dpdpcms.util.BreachMessage;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.ces.CESService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.ParseException;

import com.lowagie.text.Document;
import com.lowagie.text.Element;
import com.lowagie.text.Font;
import com.lowagie.text.FontFactory;
import com.lowagie.text.PageSize;
import com.lowagie.text.Paragraph;
import com.lowagie.text.pdf.PdfWriter;

import java.io.ByteArrayOutputStream;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Breach Notification service (DPDP Act Section 8(6)).
 * Lets a DPO report a personal data breach, notifies every affected Data
 * Principal via the existing notifications table -- either the generic
 * BREACH_NOTIFICATION type or a DPO-defined category (e.g.
 * BREACH_NOTIFICATION_PHISHING) configured via the Settings console screen --
 * tracks the incident's status, and produces a downloadable PDF report
 * suitable for management/Data Protection Board review.
 *
 * NOTE ON DATABASE SCHEMA (db/06_breach.sql, db/07_notification_message_templates.sql, db/13_breach_policy_scope.sql):
 * - Table 'breach_incidents': id (UUID PK), fiduciary_id (UUID), title, description,
 *   detected_at, reported_at, affected_purpose_id, affected_policy_id, affected_data_categories (JSONB),
 *   actionable_steps, severity, status, resolution_notes, affected_principal_count,
 *   notification_type, created_by_user_id, created_at, last_updated_at.
 * - Table 'breach_affected_principals': breach_id (UUID), user_id, notified_at.
 */
public class Breach implements Action {

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        JSONObject input = null;
        JSONArray outputArray = null;
        UUID appId = null;
        UUID loginUserId = null;

        try {
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");
            String apiKey = req.getHeader("X-API-Key");
            String apiSecret = req.getHeader("X-API-Secret");
            loginUserId = InputProcessor.getAuthenticatedUserId(req);
            appId = new ApiKey().getAppId(apiKey, apiSecret);

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", req.getRequestURI());
                return;
            }

            UUID fiduciaryId = null;
            String fiduciaryIdStr = input.get("fiduciary_id") != null ? (String) input.get("fiduciary_id")
                    : (apiKey != null ? new Fiduciary().getFiduciaryId(UUID.fromString(apiKey), apiSecret) : null);
            if (fiduciaryIdStr != null && !fiduciaryIdStr.isEmpty()) {
                try {
                    fiduciaryId = UUID.fromString(fiduciaryIdStr);
                } catch (IllegalArgumentException e) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'fiduciary_id' format.", req.getRequestURI());
                    return;
                }
            }

            switch (func.toLowerCase()) {
                case "report_breach": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String title = (String) input.get("title");
                    String description = (String) input.get("description");
                    String detectedAtStr = (String) input.get("detected_at");
                    String actionableSteps = (String) input.get("actionable_steps");
                    String severity = input.get("severity") != null ? (String) input.get("severity") : "MEDIUM";
                    String affectedPurposeId = (String) input.get("affected_purpose_id");
                    String affectedPolicyId = (String) input.get("affected_policy_id");
                    JSONArray affectedDataCategories = (JSONArray) input.get("affected_data_categories");
                    JSONArray explicitUserIds = (JSONArray) input.get("affected_user_ids");
                    String affectedUserIdsCsv = (String) input.get("affected_user_ids_csv");
                    String breachCategory = (String) input.get("breach_category");
                    String location = (String) input.get("location");
                    String consequences = (String) input.get("consequences");
                    String riskMeasures = (String) input.get("risk_measures");

                    if (fiduciaryId == null || title == null || title.isEmpty() || description == null || description.isEmpty()
                            || detectedAtStr == null || detectedAtStr.isEmpty() || actionableSteps == null || actionableSteps.isEmpty()
                            || isBlank(location) || isBlank(consequences) || isBlank(riskMeasures)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "'fiduciary_id', 'title', 'description', 'detected_at', 'location', 'consequences', 'risk_measures' and 'actionable_steps' are required for 'report_breach'.", req.getRequestURI());
                        return;
                    }

                    Timestamp detectedAt;
                    try {
                        detectedAt = Timestamp.from(Instant.parse(detectedAtStr));
                    } catch (Exception e) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'detected_at' timestamp format.", req.getRequestURI());
                        return;
                    }

                    // DPO-defined breach category (e.g. "phishing") -> BREACH_NOTIFICATION_PHISHING, so a
                    // DPO-configured message for that exact type surfaces via the existing list_notifications
                    // JOIN. Falls back to the generic BREACH_NOTIFICATION type when no category is given.
                    String notificationType = (breachCategory != null && !breachCategory.trim().isEmpty())
                            ? Constants.NOTIF_BREACH + "_" + breachCategory.trim().toUpperCase().replaceAll("[^A-Z0-9_]", "_")
                            : Constants.NOTIF_BREACH;

                    // What each person would be sent, for the DPO to read first. Nothing is recorded or sent.
                    if (Boolean.TRUE.equals(input.get("dry_run"))) {
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, previewMessage(fiduciaryId, notificationType,
                                new BreachMessage.Facts(description, detectedAt.toInstant(), consequences, riskMeasures, actionableSteps)));
                        return;
                    }

                    JSONObject output = reportBreach(fiduciaryId, title, description, detectedAt, severity, actionableSteps,
                            location, consequences, riskMeasures, affectedPurposeId, affectedPolicyId, affectedDataCategories, explicitUserIds, affectedUserIdsCsv, notificationType, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_CREATED, output);
                    break;
                }

                case "list_breaches": {
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'list_breaches'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    String statusFilter = (String) input.get("status");
                    int page = (input.get("page") instanceof Long) ? ((Long) input.get("page")).intValue() : 1;
                    int limit = (input.get("limit") instanceof Long) ? ((Long) input.get("limit")).intValue() : 20;

                    outputArray = listBreachesFromDb(fiduciaryId, statusFilter, page, limit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;
                }

                case "get_breach": {
                    String id = (String) input.get("id");
                    if (id == null || id.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'id' is required for 'get_breach'.", req.getRequestURI());
                        return;
                    }
                    JSONObject breach = getBreachFromDb(UUID.fromString(id));
                    if (breach == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Breach incident not found.", req.getRequestURI());
                        return;
                    }
                    if (breach.get("fiduciary_id") != null
                            && rejectIfNotOwnFiduciary(UUID.fromString((String) breach.get("fiduciary_id")), loginUserId, req, res)) return;
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, breach);
                    break;
                }

                case "update_breach_status": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String id = (String) input.get("id");
                    String status = (String) input.get("status");
                    String resolutionNotes = (String) input.get("resolution_notes");
                    if (id == null || id.isEmpty() || status == null || status.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'id' and 'status' are required for 'update_breach_status'.", req.getRequestURI());
                        return;
                    }
                    JSONObject targetBreach = getBreachFromDb(UUID.fromString(id));
                    if (targetBreach == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Breach incident not found.", req.getRequestURI());
                        return;
                    }
                    if (targetBreach.get("fiduciary_id") != null
                            && rejectIfNotOwnFiduciary(UUID.fromString((String) targetBreach.get("fiduciary_id")), loginUserId, req, res)) return;
                    updateBreachStatus(UUID.fromString(id), status, resolutionNotes, loginUserId, appId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Breach status updated."); }});
                    break;
                }

                case "update_breach_details": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String id = (String) input.get("id");
                    JSONObject target = id == null || id.isEmpty() ? null : getBreachFromDb(UUID.fromString(id));
                    if (target == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Breach incident not found.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(UUID.fromString((String) target.get("fiduciary_id")), loginUserId, req, res)) return;
                    updateBreachDetails(target, input, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); }});
                    break;
                }

                case "get_breach_settings": {
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'get_breach_settings'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    int hours = getDeadlineHours(fiduciaryId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{
                        put("deadline_hours", hours);
                        put("min_hours", BreachDeadline.MIN_HOURS);
                        put("max_hours", BreachDeadline.MAX_HOURS);
                    }});
                    break;
                }

                case "set_breach_settings": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    Object hoursObj = input.get("deadline_hours");
                    if (fiduciaryId == null || !(hoursObj instanceof Long) || !BreachDeadline.isValidHours(((Long) hoursObj).intValue())) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "'fiduciary_id' and a whole-number 'deadline_hours' between " + BreachDeadline.MIN_HOURS + " and " + BreachDeadline.MAX_HOURS + " are required for 'set_breach_settings'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    int newHours = ((Long) hoursObj).intValue();
                    setDeadlineHours(fiduciaryId, newHours);
                    new Audit().logEventAsync(loginUserId != null ? getOperatorEmail(loginUserId) : "SYSTEM", fiduciaryId,
                            Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "BREACH_DEADLINE_CONFIGURED",
                            new JSONObject() {{ put("deadline_hours", newHours); }}.toJSONString());
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("deadline_hours", newHours); }});
                    break;
                }

                case "record_board_intimation": {
                    if (InputProcessor.rejectIfOperator(req, res)) return; // DPO / ADMIN
                    String bid = (String) input.get("id");
                    if (bid == null || bid.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'id' is required for 'record_board_intimation'.", req.getRequestURI());
                        return;
                    }
                    JSONObject target = getBreachFromDb(UUID.fromString(bid));
                    if (target == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Breach incident not found.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(UUID.fromString((String) target.get("fiduciary_id")), loginUserId, req, res)) return;
                    recordBoardIntimation(input, target, loginUserId, res, req);
                    break;
                }

                case "download_breach_report": {
                    String id = (String) input.get("id");
                    if (id == null || id.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'id' is required for 'download_breach_report'.", req.getRequestURI());
                        return;
                    }
                    // INFORMATION (default): what happened. ACTION: what was done about it.
                    String reportType = input.get("report_type") == null ? "INFORMATION" : String.valueOf(input.get("report_type")).trim().toUpperCase();
                    if (!"INFORMATION".equals(reportType) && !"ACTION".equals(reportType)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'report_type' must be INFORMATION or ACTION.", req.getRequestURI());
                        return;
                    }
                    streamBreachReportPdf(UUID.fromString(id), "ACTION".equals(reportType), res, req);
                    break;
                }

                default:
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Unknown or unsupported '_func' value: " + func, req.getRequestURI());
                    break;
            }
        } catch (SQLException e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Database Error", "A database error occurred: " + e.getMessage(), req.getRequestURI());
        } catch (ParseException e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid JSON input: " + e.getMessage(), req.getRequestURI());
        } catch (IllegalArgumentException e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid UUID or date format in input: " + e.getMessage(), req.getRequestURI());
        } catch (Exception e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", "An unexpected error occurred: " + e.getMessage(), req.getRequestURI());
        }
    }

    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        if (!"POST".equalsIgnoreCase(method)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST method is supported for Breach Notification operations.", req.getRequestURI());
            return false;
        }
        return InputProcessor.validate(req, res);
    }

    // --- Helper Methods ---

    /**
     * Resolves the affected principal set, inserts the incident + affected-principal
     * rows, and notifies each affected principal via the existing notification
     * mechanism (CESService.insertNotification, unmodified) using notificationType --
     * either the generic BREACH_NOTIFICATION or a DPO-defined category such as
     * BREACH_NOTIFICATION_PHISHING. Any DPO-configured message for that exact type
     * surfaces automatically via Notification.java's existing list_notifications JOIN.
     */
    private JSONObject reportBreach(UUID fiduciaryId, String title, String description, Timestamp detectedAt,
                                     String severity, String actionableSteps, String location, String consequences, String riskMeasures,
                                     String affectedPurposeId, String affectedPolicyId,
                                     JSONArray affectedDataCategories, JSONArray explicitUserIds, String affectedUserIdsCsv,
                                     String notificationType, UUID loginUserId) throws SQLException {
        Set<String> affectedUserIds = new LinkedHashSet<>();
        if (explicitUserIds != null) {
            for (Object o : explicitUserIds) {
                if (o != null) affectedUserIds.add(o.toString());
            }
        }
        if (affectedPurposeId != null && !affectedPurposeId.isEmpty()) {
            affectedUserIds.addAll(resolveAffectedPrincipalsByPurpose(fiduciaryId, affectedPolicyId, affectedPurposeId));
        }

        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        UUID breachId = null;

        String sqlInsert = "INSERT INTO breach_incidents (fiduciary_id, title, description, detected_at, affected_purpose_id, affected_policy_id, " +
                "affected_data_categories, actionable_steps, severity, affected_principal_count, created_by_user_id, notification_type, notification_deadline, board_notification_deadline, " +
                "location, consequences, risk_measures) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id";
        Timestamp notificationDeadline = BreachDeadline.deadlineFor(detectedAt, getDeadlineHours(fiduciaryId));

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlInsert);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, title);
            pstmt.setString(3, description);
            pstmt.setTimestamp(4, detectedAt);
            pstmt.setString(5, affectedPurposeId);
            pstmt.setString(6, affectedPolicyId);
            pstmt.setString(7, affectedDataCategories != null ? affectedDataCategories.toJSONString() : "[]");
            pstmt.setString(8, actionableSteps);
            pstmt.setString(9, severity);
            pstmt.setInt(10, affectedUserIds.size());
            pstmt.setObject(11, loginUserId);
            pstmt.setString(12, notificationType);
            pstmt.setTimestamp(13, notificationDeadline);
            pstmt.setTimestamp(14, notificationDeadline); // the Board has its own record, tracked from the moment of the report
            pstmt.setString(15, location.trim());
            pstmt.setString(16, consequences.trim());
            pstmt.setString(17, riskMeasures.trim());

            rs = pstmt.executeQuery();
            if (rs.next()) {
                breachId = (UUID) rs.getObject("id");
            } else {
                throw new SQLException("Reporting breach failed, no ID obtained.");
            }

            if (!affectedUserIds.isEmpty()) {
                String sqlAffected = "INSERT INTO breach_affected_principals (breach_id, user_id) VALUES (?, ?)";
                pstmt.close();
                pstmt = conn.prepareStatement(sqlAffected);
                for (String userId : affectedUserIds) {
                    pstmt.setObject(1, breachId);
                    pstmt.setString(2, userId);
                    pstmt.addBatch();
                }
                pstmt.executeBatch();
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }

        final UUID finalBreachId = breachId;
        new Audit().logEventAsync(loginUserId != null ? getOperatorEmail(loginUserId) : "SYSTEM", fiduciaryId,
                Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "BREACH_REPORTED",
                new JSONObject() {{ put("breach_id", finalBreachId.toString()); put("title", title); put("affected_count", affectedUserIds.size()); }}.toJSONString());

        // Notify every affected principal via the existing notification mechanism.
        // Fire-and-forget per principal -- one failed notification must not fail the report.
        for (String userId : affectedUserIds) {
            try {
                new CESService().insertNotification("PRINCIPAL", userId, fiduciaryId.toString(), notificationType, finalBreachId);
            } catch (SQLException e) {
                e.printStackTrace();
            }
        }

        // A CSV upload can contain far more principals than the textarea path -- defer
        // parsing + notification fan-out to JobManager's background poller instead of
        // doing it on this request thread, the same way CES/EXPORT jobs are handled.
        boolean csvJobQueued = false;
        if (affectedUserIdsCsv != null && !affectedUserIdsCsv.trim().isEmpty()) {
            enqueueBreachNotifyJob(fiduciaryId, breachId, affectedUserIdsCsv);
            csvJobQueued = true;
        }

        JSONObject output = new JSONObject();
        output.put("success", true);
        output.put("id", breachId.toString());
        output.put("notification_deadline", notificationDeadline.toInstant().toString());
        output.put("board_notification_deadline", notificationDeadline.toInstant().toString());
        output.put("affected_principal_count", affectedUserIds.size());
        output.put("csv_job_queued", csvJobQueued);
        return output;
    }

    /**
     * Queues a BREACH_NOTIFY background job so JobManager can parse the uploaded CSV
     * and notify each affected principal without blocking the report_breach request.
     */
    private void enqueueBreachNotifyJob(UUID fiduciaryId, UUID breachId, String csvPayload) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(
                    "INSERT INTO jobs (id, fiduciary_id, job_type, subtype, status, input_payload, created_at) " +
                            "VALUES (uuid_generate_v4(), ?, 'BREACH_NOTIFY', ?, 'PENDING', ?, NOW())");
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, breachId.toString());
            pstmt.setString(3, csvPayload);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /**
     * Read-only lookup of principals with an active, granted consent for the given
     * purpose under this fiduciary -- mirrors the resolution style already used in
     * CESService.getAppIdsByPurpose, but scoped to consent_records/principals.
     *
     * When policyId is supplied (the normal case -- the DPO picks the purpose from a
     * specific policy in the console), matching is additionally scoped to that policy_id
     * so a purpose_id reused across two different active policies can't cross-match
     * consent records that belong to the wrong policy. Left unscoped only for callers
     * (e.g. older API integrations) that pass affected_purpose_id without a policy_id.
     */
    private List<String> resolveAffectedPrincipalsByPurpose(UUID fiduciaryId, String policyId, String purposeId) throws SQLException {
        List<String> userIds = new ArrayList<>();
        boolean scopeToPolicy = policyId != null && !policyId.isEmpty();
        String sql = "SELECT DISTINCT user_id FROM consent_records cr " +
                "WHERE cr.fiduciary_id = ? AND cr.is_active_consent = TRUE " +
                (scopeToPolicy ? "AND cr.policy_id = ? " : "") +
                "AND EXISTS (SELECT 1 FROM jsonb_array_elements(cr.data_point_consents) elem " +
                "WHERE elem->>'data_point_id' = ? AND (elem->>'consent_granted')::boolean = TRUE)";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            int i = 1;
            pstmt.setObject(i++, fiduciaryId);
            if (scopeToPolicy) pstmt.setString(i++, policyId);
            pstmt.setString(i, purposeId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                userIds.add(rs.getString("user_id"));
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return userIds;
    }

    /** The fiduciary's configured breach notification window in hours (default 72). */
    private int getDeadlineHours(UUID fiduciaryId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT breach_deadline_hours FROM fiduciaries WHERE id = ?");
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                int hours = rs.getInt(1);
                if (BreachDeadline.isValidHours(hours)) return hours;
            }
            return BreachDeadline.DEFAULT_HOURS;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    private void setDeadlineHours(UUID fiduciaryId, int hours) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("UPDATE fiduciaries SET breach_deadline_hours = ?, last_updated_at = NOW() WHERE id = ?");
            pstmt.setInt(1, hours);
            pstmt.setObject(2, fiduciaryId);
            if (pstmt.executeUpdate() == 0) {
                throw new SQLException("Fiduciary not found.");
            }
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /** The DPO records that the Data Protection Board has been informed. Once only: it is a statement of fact, not a draft. */
    private void recordBoardIntimation(JSONObject input, JSONObject breach, UUID loginUserId, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        if (breach.get("board_notified_at") != null) {
            OutputProcessor.errorResponse(res, 409, "Conflict", "The Board intimation for this breach has already been recorded.", req.getRequestURI());
            return;
        }
        java.time.Instant now = java.time.Instant.now();
        java.time.Instant when = now;
        Object raw = input.get("notified_at");
        if (raw != null && !raw.toString().isBlank()) {
            when = org.tsicoop.dpdpcms.util.ExpiryDates.parse(raw.toString());
            if (when == null) { OutputProcessor.errorResponse(res, 400, "Bad Request", "'notified_at' must be an ISO-8601 date or date-time.", req.getRequestURI()); return; }
            // a date alone means the START of that day here (ExpiryDates reads it as the end of the day)
            if (raw.toString().trim().length() == 10) when = when.minus(java.time.Duration.ofDays(1));
        }
        String reference = input.get("board_reference") == null ? null : input.get("board_reference").toString().trim();
        if (reference != null && reference.isEmpty()) reference = null;
        java.time.Instant detected = java.time.Instant.parse((String) breach.get("detected_at"));
        String problem = BoardIntimation.problem(when, detected, now, reference);
        if (problem != null) { OutputProcessor.errorResponse(res, 400, "Bad Request", "Invalid intimation: " + problem + ".", req.getRequestURI()); return; }

        PoolDB pool = new PoolDB(); Connection conn = null; int updated;
        try {
            conn = pool.getConnection();
            try (PreparedStatement u = conn.prepareStatement("UPDATE breach_incidents SET board_notified_at = ?, board_reference = ?, last_updated_at = NOW() WHERE id = ? AND board_notified_at IS NULL")) {
                u.setTimestamp(1, Timestamp.from(when)); u.setString(2, reference); u.setObject(3, UUID.fromString((String) breach.get("id")));
                updated = u.executeUpdate();
            }
        } finally { pool.cleanup(null, null, conn); }
        if (updated == 0) { OutputProcessor.errorResponse(res, 409, "Conflict", "The Board intimation for this breach has already been recorded.", req.getRequestURI()); return; }

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("board_notified_at", when.toString());
        Object deadline = breach.get("board_notification_deadline");
        if (deadline != null) out.put("on_time", !when.isAfter(java.time.Instant.parse((String) deadline)));
        OutputProcessor.send(res, 200, out);
        new Audit().logEventAsync(loginUserId != null ? getOperatorEmail(loginUserId) : "SYSTEM", UUID.fromString((String) breach.get("fiduciary_id")),
                Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "BREACH_BOARD_NOTIFIED",
                "breach=" + breach.get("id") + " at=" + when + (reference != null ? " reference=" + reference : ""));
    }

    /**
     * Raises the Board-deadline alerts: once when a breach's deadline is within 12 hours, and once when it has passed, if
     * the Board has not been recorded as informed. Each alert is an audit event plus a notice to the fiduciary's DPO.
     * Returns {due soon, missed}.
     */
    public static int[] sweepBoardDeadlines() throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null;
        List<String[]> due = new ArrayList<>(), missed = new ArrayList<>();
        try {
            conn = pool.getConnection();
            try (PreparedStatement u = conn.prepareStatement(
                    "UPDATE breach_incidents SET board_due_alert_at = NOW() WHERE board_notified_at IS NULL AND board_notification_deadline IS NOT NULL AND board_due_alert_at IS NULL " +
                    "AND board_notification_deadline > NOW() AND board_notification_deadline <= NOW() + interval '12 hours' RETURNING id, fiduciary_id, title")) {
                try (ResultSet r = u.executeQuery()) { while (r.next()) due.add(new String[]{r.getString(1), r.getString(2), r.getString(3)}); }
            }
            try (PreparedStatement u = conn.prepareStatement(
                    "UPDATE breach_incidents SET board_missed_alert_at = NOW() WHERE board_notified_at IS NULL AND board_notification_deadline IS NOT NULL AND board_missed_alert_at IS NULL " +
                    "AND board_notification_deadline <= NOW() RETURNING id, fiduciary_id, title")) {
                try (ResultSet r = u.executeQuery()) { while (r.next()) missed.add(new String[]{r.getString(1), r.getString(2), r.getString(3)}); }
            }
            for (String[] b : due) alertDpo(conn, b, "BREACH_BOARD_DEADLINE_DUE");
            for (String[] b : missed) alertDpo(conn, b, "BREACH_BOARD_DEADLINE_MISSED");
        } finally { pool.cleanup(null, null, conn); }
        return new int[]{due.size(), missed.size()};
    }

    private static void alertDpo(Connection conn, String[] breach, String action) throws SQLException {
        new Audit().logEventAsync("SYSTEM", UUID.fromString(breach[1]), "SYSTEM", null, action, "breach=" + breach[0] + " title=" + breach[2]);
        try (PreparedStatement d = conn.prepareStatement("SELECT id FROM operators WHERE fiduciary_id = ? AND role = 'DPO' AND status = 'ACTIVE' ORDER BY created_at, id LIMIT 1")) {
            d.setObject(1, UUID.fromString(breach[1]));
            try (ResultSet dr = d.executeQuery()) {
                if (dr.next()) new org.tsicoop.dpdpcms.ces.CESService().insertNotification("OPERATOR", dr.getString(1), breach[1], Constants.NOTIF_BREACH_BOARD);
            }
        }
    }

    private JSONArray listBreachesFromDb(UUID fiduciaryId, String statusFilter, int page, int limit) throws SQLException {
        JSONArray result = new JSONArray();
        StringBuilder sqlBuilder = new StringBuilder(
                "SELECT id, title, severity, status, affected_principal_count, detected_at, reported_at, notification_type, notification_deadline, responded_at, board_notification_deadline, board_notified_at, board_reference FROM breach_incidents WHERE fiduciary_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(fiduciaryId);

        if (statusFilter != null && !statusFilter.isEmpty()) {
            sqlBuilder.append(" AND status = ?");
            params.add(statusFilter);
        }
        sqlBuilder.append(" ORDER BY reported_at DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add((page - 1) * limit);

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("id", rs.getString("id"));
                row.put("title", rs.getString("title"));
                row.put("severity", rs.getString("severity"));
                row.put("status", rs.getString("status"));
                row.put("affected_principal_count", rs.getInt("affected_principal_count"));
                row.put("detected_at", rs.getTimestamp("detected_at").toInstant().toString());
                row.put("reported_at", rs.getTimestamp("reported_at").toInstant().toString());
                row.put("notification_type", rs.getString("notification_type"));
                BreachDeadline.describe(row, rs.getString("status"), rs.getTimestamp("notification_deadline"), rs.getTimestamp("responded_at"));
                BoardIntimation.describe(row, rs.getTimestamp("board_notification_deadline"), rs.getTimestamp("board_notified_at"), rs.getString("board_reference"), java.time.Instant.now());
                result.add(row);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /** Fields the DPO may fill in or correct as the investigation goes; also the column names. */
    private static final String[] DETAILS = {"description", "location", "consequences", "risk_measures", "cause", "responsible_findings", "prevention"};

    private static boolean isBlank(String s) { return s == null || s.trim().isEmpty(); }

    private JSONObject previewMessage(UUID fiduciaryId, String notificationType, BreachMessage.Facts facts) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            JSONObject templates = null;
            try (PreparedStatement p = conn.prepareStatement("SELECT messages::text FROM notification_message_templates WHERE fiduciary_id = ? AND notification_type = ?")) {
                p.setObject(1, fiduciaryId); p.setString(2, notificationType);
                try (ResultSet r = p.executeQuery()) {
                    if (r.next() && r.getString(1) != null) templates = (JSONObject) new org.json.simple.parser.JSONParser().parse(r.getString(1));
                }
            } catch (org.json.simple.parser.ParseException e) {
                throw new SQLException("Could not read the breach message template: " + e.getMessage(), e);
            }
            JSONObject out = new JSONObject();
            out.put("dry_run", true);
            out.put("messages", BreachMessage.compose(conn, fiduciaryId, null, templates, facts));
            return out;
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** Changes what is given; messages already sent stay as they were. */
    @SuppressWarnings("unchecked")
    private void updateBreachDetails(JSONObject breach, JSONObject input, UUID loginUserId) throws SQLException {
        UUID id = UUID.fromString((String) breach.get("id")), fiduciaryId = UUID.fromString((String) breach.get("fiduciary_id"));
        JSONObject changed = new JSONObject();
        for (String field : DETAILS) {
            if (!(input.get(field) instanceof String)) continue;
            String value = ((String) input.get(field)).trim();
            if (value.isEmpty() && "description".equals(field)) continue; // a breach always has one
            if (!value.equals(breach.get(field) == null ? "" : breach.get(field))) changed.put(field, value);
        }
        if (changed.isEmpty()) return;
        List<String> sets = new ArrayList<>();
        for (Object field : changed.keySet()) sets.add(field + " = ?"); // names come from DETAILS only
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("UPDATE breach_incidents SET " + String.join(", ", sets) + ", last_updated_at = NOW() WHERE id = ?")) {
                int i = 1;
                for (Object field : changed.keySet()) p.setString(i++, (String) changed.get(field));
                p.setObject(i, id);
                p.executeUpdate();
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        changed.put("breach_id", id.toString());
        new Audit().logEventAsync(loginUserId != null ? getOperatorEmail(loginUserId) : "SYSTEM", fiduciaryId,
                Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "BREACH_DETAILS_UPDATED", changed.toJSONString());
    }

    private JSONObject getBreachFromDb(UUID id) throws SQLException {
        JSONObject breach = null;
        String sql = "SELECT id, fiduciary_id, title, description, detected_at, reported_at, affected_purpose_id, affected_policy_id, " +
                "affected_data_categories, actionable_steps, severity, status, resolution_notes, affected_principal_count, notification_type, " +
                "notification_deadline, responded_at, board_notification_deadline, board_notified_at, board_reference, " +
                "location, consequences, risk_measures, cause, responsible_findings, prevention " +
                "FROM breach_incidents WHERE id = ?";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, id);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                breach = mapBreachRow(rs);
                for (String field : DETAILS) breach.put(field, rs.getString(field));
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }

        if (breach != null) {
            breach.put("affected_principals", listAffectedPrincipals(id));
            breach.put("notification_messages", getSentNotificationMessages(id));
        }
        return breach;
    }

    private JSONObject mapBreachRow(ResultSet rs) throws SQLException {
        JSONObject breach = new JSONObject();
        breach.put("id", rs.getString("id"));
        breach.put("fiduciary_id", rs.getString("fiduciary_id"));
        breach.put("title", rs.getString("title"));
        breach.put("description", rs.getString("description"));
        breach.put("detected_at", rs.getTimestamp("detected_at").toInstant().toString());
        breach.put("reported_at", rs.getTimestamp("reported_at").toInstant().toString());
        breach.put("affected_purpose_id", rs.getString("affected_purpose_id"));
        breach.put("affected_policy_id", rs.getString("affected_policy_id"));
        breach.put("actionable_steps", rs.getString("actionable_steps"));
        breach.put("severity", rs.getString("severity"));
        breach.put("status", rs.getString("status"));
        breach.put("resolution_notes", rs.getString("resolution_notes"));
        breach.put("affected_principal_count", rs.getInt("affected_principal_count"));
        breach.put("notification_type", rs.getString("notification_type"));
        BreachDeadline.describe(breach, rs.getString("status"), rs.getTimestamp("notification_deadline"), rs.getTimestamp("responded_at"));
        BoardIntimation.describe(breach, rs.getTimestamp("board_notification_deadline"), rs.getTimestamp("board_notified_at"), rs.getString("board_reference"), java.time.Instant.now());
        return breach;
    }

    private JSONArray listAffectedPrincipals(UUID breachId) throws SQLException {
        JSONArray result = new JSONArray();
        // read_at / notification_id come from the notification row linked to this breach; they are
        // NULL for breaches reported before db/17_notification_log.sql, which have no linked row.
        String sql = "SELECT bap.user_id, bap.notified_at, n.id AS notification_id, n.read_at " +
                "FROM breach_affected_principals bap " +
                "LEFT JOIN notifications n ON n.breach_id = bap.breach_id AND n.recipient_type = 'PRINCIPAL' AND n.recipient_id = bap.user_id " +
                "WHERE bap.breach_id = ? ORDER BY bap.notified_at ASC";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, breachId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("user_id", rs.getString("user_id"));
                row.put("notified_at", rs.getTimestamp("notified_at").toInstant().toString());
                row.put("notification_logged", rs.getObject("notification_id") != null);
                row.put("read_at", rs.getTimestamp("read_at") != null ? rs.getTimestamp("read_at").toInstant().toString() : null);
                result.add(row);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /**
     * The message bundle that was actually sent for this breach (saved on the notification row when it
     * was created), or null for breaches reported before db/17_notification_log.sql.
     */
    private Object getSentNotificationMessages(UUID breachId) throws SQLException {
        String sql = "SELECT message_snapshot FROM notifications WHERE breach_id = ? AND message_snapshot IS NOT NULL LIMIT 1";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, breachId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                return new org.json.simple.parser.JSONParser().parse(rs.getString("message_snapshot"));
            }
        } catch (org.json.simple.parser.ParseException e) {
            throw new SQLException("Could not parse saved notification message: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return null;
    }

    private void updateBreachStatus(UUID id, String status, String resolutionNotes, UUID loginUserId, UUID appId) throws SQLException {
        // The notification clock stops the first time an incident leaves OPEN
        String sql = "UPDATE breach_incidents SET status = ?, resolution_notes = ?, last_updated_at = NOW(), " +
                "responded_at = CASE WHEN ? <> 'OPEN' THEN COALESCE(responded_at, NOW()) ELSE responded_at END WHERE id = ?";
        String sqlFetchFiduciary = "SELECT fiduciary_id FROM breach_incidents WHERE id = ?";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        UUID fiduciaryId = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, status);
            pstmt.setString(2, resolutionNotes);
            pstmt.setString(3, status);
            pstmt.setObject(4, id);
            int affected = pstmt.executeUpdate();
            if (affected == 0) {
                throw new SQLException("Updating breach status failed, breach incident not found.");
            }

            pstmt.close();
            pstmt = conn.prepareStatement(sqlFetchFiduciary);
            pstmt.setObject(1, id);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                fiduciaryId = (UUID) rs.getObject("fiduciary_id");
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }

        String serviceType = appId != null ? Constants.SERVICE_TYPE_APP : Constants.SERVICE_TYPE_DPO_CONSOLE;
        new Audit().logEventAsync(loginUserId != null ? getOperatorEmail(loginUserId) : "SYSTEM", fiduciaryId,
                serviceType, loginUserId, "BREACH_STATUS_UPDATED",
                new JSONObject() {{ put("breach_id", id.toString()); put("status", status); put("resolution_notes", resolutionNotes); }}.toJSONString());
    }

    /**
     * Builds a PDF for one breach incident and streams it as the HTTP response body -- a single
     * incident's report is small/instant, so this is synchronous rather than routed through
     * Job.java's async CSV-export pipeline. Two reports exist for an incident:
     *   Information report: what happened (timeline, description, affected purpose, extent).
     *   Action report: what was done (notifying principals, steps given to them, Board intimation, resolution).
     */
    private void streamBreachReportPdf(UUID id, boolean actionReport, HttpServletResponse res, HttpServletRequest req) throws Exception {
        JSONObject breach = getBreachFromDb(id);
        if (breach == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Breach incident not found.", req.getRequestURI());
            return;
        }
        if (breach.get("fiduciary_id") != null
                && rejectIfNotOwnFiduciary(UUID.fromString((String) breach.get("fiduciary_id")), InputProcessor.getAuthenticatedUserId(req), req, res)) return;
        String status = (String) breach.get("status");
        String fiduciaryName = getFiduciaryName(UUID.fromString((String) breach.get("fiduciary_id")));

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        Document document = new Document(PageSize.A4, 50, 50, 50, 50);
        PdfWriter.getInstance(document, baos);
        document.open();

        Font titleFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18);
        Font headingFont = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12);
        Font bodyFont = FontFactory.getFont(FontFactory.HELVETICA, 11);
        Font footerFont = FontFactory.getFont(FontFactory.HELVETICA_OBLIQUE, 9);

        document.add(new Paragraph(actionReport ? "Personal Data Breach Action Report" : "Personal Data Breach Information Report", titleFont));
        document.add(new Paragraph(" "));
        document.add(new Paragraph("Data Fiduciary: " + fiduciaryName, bodyFont));
        document.add(new Paragraph("Incident ID: " + breach.get("id"), bodyFont));
        document.add(new Paragraph("Severity: " + breach.get("severity"), bodyFont));
        document.add(new Paragraph("Status: " + breach.get("status"), bodyFont));
        if (!"CONTAINED".equals(status) && !"RESOLVED".equals(status)) {
            // The Board's detailed report is due within 72 hours, while the incident may still be open.
            document.add(new Paragraph("INTERIM REPORT: the incident is still " + status + "; the details below may change.", bodyFont));
        }

        java.util.function.BiConsumer<String, String> section = (heading, field) -> {
            String value = (String) breach.get(field);
            document.add(new Paragraph(heading, headingFont));
            document.add(new Paragraph(value == null || value.isBlank() ? "Not yet recorded." : value, bodyFont));
            document.add(new Paragraph(" "));
        };

        if (!actionReport) {
            document.add(new Paragraph("Detected At: " + breach.get("detected_at"), bodyFont));
            document.add(new Paragraph("Reported At: " + breach.get("reported_at"), bodyFont));
            document.add(new Paragraph(" "));

            document.add(new Paragraph("Description", headingFont));
            document.add(new Paragraph(String.valueOf(breach.get("description")), bodyFont));
            document.add(new Paragraph(" "));

            if (breach.get("affected_purpose_id") != null) {
                document.add(new Paragraph("Affected Purpose", headingFont));
                if (breach.get("affected_policy_id") != null) {
                    document.add(new Paragraph("Policy: " + breach.get("affected_policy_id"), bodyFont));
                }
                document.add(new Paragraph(String.valueOf(breach.get("affected_purpose_id")), bodyFont));
                document.add(new Paragraph(" "));
            }

            document.add(new Paragraph("Extent", headingFont));
            document.add(new Paragraph("Data Principals affected: " + breach.get("affected_principal_count"), bodyFont));
            document.add(new Paragraph(" "));

            section.accept("Location", "location");
            section.accept("Likely Impact", "consequences");
            section.accept("Events, Circumstances and Reasons", "cause");
            section.accept("Findings on Who Caused It", "responsible_findings");
        } else {
            if (breach.get("notification_deadline") != null) {
                document.add(new Paragraph("Principal Notification Deadline: " + breach.get("notification_deadline") + " (" + breach.get("deadline_state") + ")", bodyFont));
            }
            if (breach.get("board_notification_deadline") != null) {
                document.add(new Paragraph("Data Protection Board intimation: deadline " + breach.get("board_notification_deadline") + " (" + breach.get("board_state") + ")"
                        + (breach.get("board_notified_at") != null ? "; informed on " + breach.get("board_notified_at") + (breach.get("board_reference") != null ? ", reference " + breach.get("board_reference") : "") : "; not yet recorded"), bodyFont));
            }
            document.add(new Paragraph(" "));

            document.add(new Paragraph("Affected Data Principals Notified", headingFont));
            document.add(new Paragraph("Count notified: " + breach.get("affected_principal_count"), bodyFont));
            document.add(new Paragraph(" "));

            section.accept("Measures to Reduce the Risk", "risk_measures");
            section.accept("Measures to Prevent Recurrence", "prevention");

            document.add(new Paragraph("Actionable Steps Communicated to Affected Principals", headingFont));
            document.add(new Paragraph(String.valueOf(breach.get("actionable_steps")), bodyFont));
            document.add(new Paragraph(" "));

            if (breach.get("resolution_notes") != null) {
                document.add(new Paragraph("Resolution Notes", headingFont));
                document.add(new Paragraph(String.valueOf(breach.get("resolution_notes")), bodyFont));
                document.add(new Paragraph(" "));
            }
        }

        Paragraph footer = new Paragraph("Generated " + Instant.now() + " by " + AppVersion.display() + " -- Prepared for management / Data Protection Board review.", footerFont);
        footer.setAlignment(Element.ALIGN_LEFT);
        document.add(footer);

        document.close();

        byte[] pdfBytes = baos.toByteArray();
        res.setContentType("application/pdf");
        res.setHeader("Content-Disposition", "attachment; filename=\"breach-" + (actionReport ? "action" : "information") + "-report-" + id + ".pdf\"");
        res.setContentLength(pdfBytes.length);
        res.getOutputStream().write(pdfBytes);
        res.getOutputStream().flush();
    }

    /**
     * Blocks a non-ADMIN DPO/Operator from accessing breach data for a fiduciary other
     * than their own. No-op for ADMIN or callers not authenticated as an operator at
     * all (client/API-key calls have their own separate scoping).
     * Returns true (and sends a 403) if blocked; caller must return immediately.
     */
    private boolean rejectIfNotOwnFiduciary(UUID targetFiduciaryId, UUID loginUserId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        String callerRole = InputProcessor.getVerifiedRole(req);
        if (callerRole == null || "ADMIN".equalsIgnoreCase(callerRole)) {
            return false;
        }
        UUID callerFid = loginUserId != null ? getCallerFiduciaryId(loginUserId) : null;
        if (callerFid == null || !callerFid.equals(targetFiduciaryId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only access breach data for your own fiduciary.", req.getRequestURI());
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

    /**
     * Resolves an operator's email for audit logging, so the Audit Explorer shows a
     * human-readable actor instead of the raw operator UUID. Falls back to the UUID
     * string if the operator record can't be found (e.g. account since deleted).
     */
    private String getOperatorEmail(UUID operatorId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT " + DbEncryption.decryptCol("email_enc") + " AS email FROM operators WHERE id = ?");
            int idx = DbEncryption.bindKey(pstmt, 1);
            pstmt.setObject(idx, operatorId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                String email = rs.getString("email");
                if (email != null && !email.isEmpty()) return email;
            }
            return operatorId.toString();
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    private String getFiduciaryName(UUID fiduciaryId) throws SQLException {
        String sql = "SELECT name FROM fiduciaries WHERE id = ?";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                return rs.getString("name");
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return fiduciaryId.toString();
    }
}
