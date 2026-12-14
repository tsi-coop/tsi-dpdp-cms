package org.tsicoop.dpdpcms.service.v1;

import org.tsicoop.dpdpcms.framework.*; // Assuming these framework classes are available
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.Env;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement; // For Statement.RETURN_GENERATED_KEYS
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.Optional;

// Assuming external Email and SMS gateway clients exist
// import org.tsicoop.dpdpcms.external.EmailGatewayClient; // Placeholder
// import org.tsicoop.dpdpcms.external.SmsGatewayClient;   // Placeholder

/**
 * NotificationService class for generating, delivering, and managing notifications.
 * All operations are exposed via the POST method, using a '_func' attribute
 * in the JSON request body to specify the desired operation.
 *
 * This class serves as the backend service for the Notification System module
 * of the DPDP Consent Management System.
 *
 * NOTE ON DATABASE SCHEMA ASSUMPTIONS:
 * - Table is named 'notification_templates'.
 * - Columns: id (UUID PK), name (VARCHAR), category (VARCHAR), severity (VARCHAR),
 * channels_enabled (JSONB), content_template (JSONB), action_link_template (TEXT),
 * created_at (TIMESTAMPZ), created_by_user_id (UUID), last_updated_at (TIMESTAMPZ), last_updated_by_user_id (UUID).
 * - Table is named 'notification_instances'.
 * - Columns: id (UUID PK), template_id (UUID), recipient_type (VARCHAR), recipient_id (VARCHAR/UUID),
 * fiduciary_id (UUID), status (VARCHAR), channel_used (VARCHAR), sent_at (TIMESTAMPZ),
 * payload_data (JSONB), error_details (TEXT), read_at (TIMESTAMPZ).
 * - Assumes 'users' and 'fiduciaries' tables exist for FK references and recipient lookups.
 * - Assumes external EmailGatewayClient and SmsGatewayClient are available.
 */
public class Notification implements Action {

    /**
     * Handles all Notification System operations via a single POST endpoint.
     * The specific operation is determined by the '_func' attribute in the JSON request body.
     *
     * @param req The HttpServletRequest containing the JSON input.
     * @param res The HttpServletResponse for sending the JSON output.
     */
    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        JSONObject input = null;
        JSONObject output = null;
        JSONArray outputArray = null;
        UUID appId = null;
        UUID loginUserId = null;

        try {
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");
            // For client APIs
            String apiKey = req.getHeader("X-API-Key");
            String apiSecret = req.getHeader("X-API-Secret");
            // For Admin APIs
            loginUserId = InputProcessor.getAuthenticatedUserId(req);
            // For apps
            appId = new ApiKey().getAppId(apiKey,apiSecret);

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", req.getRequestURI());
                return;
            }

            UUID fiduciaryId = null;
            String fiduciaryIdStr = input.get("fiduciary_id") != null?(String) input.get("fiduciary_id"):new Fiduciary().getFiduciaryId(UUID.fromString(apiKey),apiSecret);
            if (fiduciaryIdStr != null && !fiduciaryIdStr.isEmpty()) {
                try {
                    fiduciaryId = UUID.fromString(fiduciaryIdStr);
                } catch (IllegalArgumentException e) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'fiduciary_id' format.", req.getRequestURI());
                    return;
                }
            }

            switch (func.toLowerCase()) {
                case "list_notifications":

                    String recipientType = (String) input.get("recipient_type");
                    String recipientId = (String) input.get("recipient_id");

                    if(recipientType != null && recipientType.equalsIgnoreCase("APP") && recipientId == null){
                        recipientId = appId.toString();
                    }

                    int page = (input.get("page") instanceof Long) ? ((Long)input.get("page")).intValue() : 1;
                    int limit = (input.get("limit") instanceof Long) ? ((Long)input.get("limit")).intValue() : 10;
                    boolean unreadOnly = Boolean.TRUE.equals(input.get("unread_only"));

                    outputArray = listNotificationsFromDb(recipientType, recipientId, fiduciaryId, unreadOnly, page, limit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "set_notification_message": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String msgNotificationType = (String) input.get("notification_type");
                    JSONObject messages = (JSONObject) input.get("messages");
                    if (fiduciaryId == null || msgNotificationType == null || msgNotificationType.isEmpty() || messages == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id', 'notification_type', and 'messages' are required for 'set_notification_message'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    setNotificationMessageInDb(fiduciaryId, msgNotificationType, messages, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Notification message saved."); }});
                    break;
                }

                case "get_notification_messages":
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'get_notification_messages'.", req.getRequestURI());
                        return;
                    }
                    outputArray = getNotificationMessagesFromDb(fiduciaryId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "set_webhook_config": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String category = (String) input.get("category");
                    String webhookUrl = (String) input.get("webhook_url");
                    String secret = (String) input.get("secret");
                    if (fiduciaryId == null || category == null
                            || !(category.equals("NOTIFICATION") || category.equals("PURGE") || category.equals("OTP"))
                            || webhookUrl == null || webhookUrl.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "'fiduciary_id', 'webhook_url', and 'category' (NOTIFICATION, PURGE, or OTP) are required for 'set_webhook_config'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    String urlProblem = WebhookDispatcher.webhookUrlProblem(webhookUrl);
                    if (urlProblem != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                urlProblem + " A webhook URL must be HTTPS, on a public internet address, and on WEBHOOK_ALLOWED_HOSTS if that is set.", req.getRequestURI());
                        return;
                    }
                    boolean enabled = !Boolean.FALSE.equals(input.get("enabled"));
                    setWebhookConfigInDb(fiduciaryId, category, webhookUrl, secret, enabled, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Webhook configuration saved."); }});
                    break;
                }

                case "list_webhook_configs":
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'list_webhook_configs'.", req.getRequestURI());
                        return;
                    }
                    outputArray = listWebhookConfigsFromDb(fiduciaryId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "list_webhook_deliveries": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String deliveryStatus = (String) input.get("status");
                    String deliveryCategory = (String) input.get("category");
                    if (fiduciaryId == null
                            || (deliveryStatus != null && !deliveryStatus.isEmpty() && !(deliveryStatus.equals("PENDING") || deliveryStatus.equals("DELIVERED") || deliveryStatus.equals("FAILED")))
                            || (deliveryCategory != null && !deliveryCategory.isEmpty() && !(deliveryCategory.equals("NOTIFICATION") || deliveryCategory.equals("PURGE")))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "'fiduciary_id' is required for 'list_webhook_deliveries'; 'status' may be PENDING, DELIVERED or FAILED and 'category' NOTIFICATION or PURGE.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    int deliveryPage = (input.get("page") instanceof Long) ? Math.max(1, ((Long) input.get("page")).intValue()) : 1;
                    int deliveryLimit = (input.get("limit") instanceof Long) ? Math.min(100, Math.max(1, ((Long) input.get("limit")).intValue())) : 20;
                    OutputProcessor.send(res, HttpServletResponse.SC_OK,
                            listWebhookDeliveriesFromDb(fiduciaryId, deliveryStatus, deliveryCategory, deliveryPage, deliveryLimit));
                    break;
                }

                case "get_webhook_delivery": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String deliveryIdStr = (String) input.get("id");
                    if (fiduciaryId == null || deliveryIdStr == null || deliveryIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' and 'id' are required for 'get_webhook_delivery'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    JSONObject delivery = getWebhookDeliveryFromDb(fiduciaryId, UUID.fromString(deliveryIdStr));
                    if (delivery == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Webhook delivery not found.", req.getRequestURI());
                        return;
                    }
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, delivery);
                    break;
                }

                case "retry_webhook_delivery": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String retryIdStr = (String) input.get("id");
                    if (fiduciaryId == null || retryIdStr == null || retryIdStr.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' and 'id' are required for 'retry_webhook_delivery'.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    if (!requeueFailedWebhookDelivery(fiduciaryId, UUID.fromString(retryIdStr))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "No FAILED webhook delivery with that id.", req.getRequestURI());
                        return;
                    }
                    new Audit().logEventAsync(loginUserId != null ? loginUserId.toString() : "SYSTEM", fiduciaryId,
                            Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "WEBHOOK_DELIVERY_RETRY_REQUESTED",
                            new JSONObject() {{ put("delivery_id", retryIdStr); }}.toJSONString());
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Delivery queued for retry."); }});
                    break;
                }

                case "set_rights_app_config": {
                    if (InputProcessor.rejectIfOperator(req, res)) return;
                    String otpMode = (String) input.get("otp_mode");
                    String otpMessageTemplate = (String) input.get("otp_message_template");
                    boolean pcaQrEnabled = !Boolean.FALSE.equals(input.get("pca_qr_enabled"));
                    if (fiduciaryId == null || otpMode == null
                            || !(otpMode.equals("DUMMY_OTP") || otpMode.equals("EMAIL_OTP") || otpMode.equals("MOBILE_OTP"))) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "'fiduciary_id' and 'otp_mode' (DUMMY_OTP, EMAIL_OTP, or MOBILE_OTP) are required for 'set_rights_app_config'.", req.getRequestURI());
                        return;
                    }
                    if (Env.isProduction() && otpMode.equals("DUMMY_OTP")) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                                "DUMMY_OTP is a demo mode and is disabled in production (" + Env.VAR + "=production). Choose EMAIL_OTP or MOBILE_OTP.", req.getRequestURI());
                        return;
                    }
                    if (rejectIfNotOwnFiduciary(fiduciaryId, loginUserId, req, res)) return;
                    setRightsAppConfigInDb(fiduciaryId, otpMode, otpMessageTemplate, pcaQrEnabled, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Rights Management App settings saved."); }});
                    break;
                }

                case "get_rights_app_config":
                    if (fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'fiduciary_id' is required for 'get_rights_app_config'.", req.getRequestURI());
                        return;
                    }
                    output = getRightsAppConfigFromDb(fiduciaryId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "mark_notification_read":
                    UUID notifId = null;
                    String id = (String) input.get("id");
                    if (id != null && !id.isEmpty()) {
                        try { notifId = UUID.fromString(id); } catch (IllegalArgumentException e) { /* handled below */ }
                    }
                    if (notifId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'instance_id' is required for 'mark_notification_read'.", req.getRequestURI());
                        return;
                    }
                    if (!markNotificationReadInDb(notifId, req)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "Notification not found.", req.getRequestURI());
                        return;
                    }
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, new JSONObject() {{ put("success", true); put("message", "Notification marked as read."); }});
                    break;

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
        } catch (Exception e) { // Catch broader exceptions like UnknownHostException from InetAddress
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", "An unexpected error occurred: " + e.getMessage(), req.getRequestURI());
        }
    }

    /**
     * Validates the HTTP method and request content type.
     * @param method The HTTP method of the request.
     * @param req The HttpServletRequest.
     * @param res The HttpServletResponse.
     * @return true if validation passes, false otherwise.
     */
    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        if (!"POST".equalsIgnoreCase(method)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST method is supported for Notification Management operations.", req.getRequestURI());
            return false;
        }
        return InputProcessor.validate(req, res); // This validates content-type and basic body parsing
    }

    /**
     * Blocks a non-ADMIN caller from writing notification/webhook/OTP config for a
     * fiduciary other than their own - otherwise any DPO could redirect another
     * tenant's purge/notification/OTP webhook payloads to an attacker-controlled URL.
     * Returns true (and sends a 403) if blocked; caller must return immediately.
     */
    private boolean rejectIfNotOwnFiduciary(UUID fiduciaryId, UUID loginUserId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        if ("ADMIN".equalsIgnoreCase(InputProcessor.getVerifiedRole(req))) {
            return false;
        }
        UUID callerFid = getCallerFiduciaryId(loginUserId);
        if (callerFid == null || !callerFid.equals(fiduciaryId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only configure settings for your own fiduciary.", req.getRequestURI());
            return true;
        }
        return false;
    }

    /** Looks up the fiduciary_id an operator account is bound to (null for ADMIN accounts). */
    private UUID getCallerFiduciaryId(UUID operatorId) throws SQLException {
        if (operatorId == null) return null;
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

    // --- Helper Methods for Notification Management ---


    /**
     * Retrieves a list of notification instances from the database with optional filtering and pagination.
     */
    private JSONArray listNotificationsFromDb(String recipientType, String recipientId, UUID fiduciaryId, boolean unreadOnly, int page, int limit) throws SQLException {
        JSONArray instancesArray = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        StringBuilder sqlBuilder = new StringBuilder("SELECT n.id, n.recipient_type, n.recipient_id, n.fiduciary_id, n.notification_type, n.created_at, n.read_at, " +
                // A breach notice carries that incident's details, saved with it; other types take the current template.
                "CASE WHEN n.breach_id IS NOT NULL THEN COALESCE(n.message_snapshot, t.messages) ELSE t.messages END AS messages " +
                "FROM notifications n LEFT JOIN notification_message_templates t ON t.fiduciary_id = n.fiduciary_id AND t.notification_type = n.notification_type WHERE 1=1");
        List<Object> params = new ArrayList<>();

        if (recipientType != null && !recipientType.isEmpty()) {
            sqlBuilder.append(" AND n.recipient_type = ?");
            params.add(recipientType);
        }
        if (recipientId != null && !recipientId.isEmpty()) {
            sqlBuilder.append(" AND n.recipient_id = ?");
            params.add(recipientId);
        }
        if (fiduciaryId != null) {
            sqlBuilder.append(" AND n.fiduciary_id = ?");
            params.add(fiduciaryId);
        }
        if (unreadOnly) {
            sqlBuilder.append(" AND n.read_at IS NULL");
        }
        sqlBuilder.append(" ORDER BY n.created_at DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add((page - 1) * limit);

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }
            rs = pstmt.executeQuery();

            while (rs.next()) {
                JSONObject instance = new JSONObject();
                instance.put("id", rs.getString("id"));
                instance.put("recipient_type", rs.getString("recipient_type"));
                instance.put("recipient_id", rs.getString("recipient_id"));
                instance.put("fiduciary_id", rs.getString("fiduciary_id"));
                instance.put("notification_type", rs.getString("notification_type"));
                instance.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                instance.put("read_at", rs.getTimestamp("read_at") != null ? rs.getTimestamp("read_at").toInstant().toString() : null);
                String messagesJson = rs.getString("messages");
                instance.put("messages", messagesJson != null ? new JSONParser().parse(messagesJson) : null);
                instancesArray.add(instance);
            }
        } catch (Exception e) {
            throw new SQLException("Failed to parse JSONB content from DB for notification instance list: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return instancesArray;
    }

    /**
     * Upserts the DPO-configured, multi-language message bundle for one
     * (fiduciary, notification_type) pair.
     */
    private void setNotificationMessageInDb(UUID fiduciaryId, String notificationType, JSONObject messages, UUID loginUserId) throws SQLException {
        String sql = "INSERT INTO notification_message_templates (fiduciary_id, notification_type, messages, last_updated_by_user_id) " +
                "VALUES (?, ?, ?::jsonb, ?) " +
                "ON CONFLICT (fiduciary_id, notification_type) DO UPDATE SET messages = EXCLUDED.messages, " +
                "last_updated_at = NOW(), last_updated_by_user_id = EXCLUDED.last_updated_by_user_id";
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, notificationType);
            pstmt.setString(3, messages.toJSONString());
            pstmt.setObject(4, loginUserId);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /**
     * Returns every configured notification message bundle for a fiduciary,
     * so the Settings screen can prefill its form in one call.
     */
    private JSONArray getNotificationMessagesFromDb(UUID fiduciaryId) throws SQLException {
        JSONArray result = new JSONArray();
        String sql = "SELECT notification_type, messages FROM notification_message_templates WHERE fiduciary_id = ?";
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("notification_type", rs.getString("notification_type"));
                row.put("messages", new JSONParser().parse(rs.getString("messages")));
                result.add(row);
            }
        } catch (ParseException e) {
            throw new SQLException("Failed to parse JSONB content from DB for notification messages: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /**
     * Upserts the webhook config for (fiduciaryId, category). If secret is blank/omitted
     * on an update, the existing encrypted secret is left untouched -- re-saving the URL
     * or enabled flag doesn't force re-entering it. A secret is required the first time
     * a category is configured (there's nothing to "leave untouched" yet).
     */
    private void setWebhookConfigInDb(UUID fiduciaryId, String category, String webhookUrl, String secret, boolean enabled, UUID loginUserId) throws SQLException {
        boolean hasSecret = secret != null && !secret.trim().isEmpty();
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            if (hasSecret) {
                String sql = "INSERT INTO webhook_configs (fiduciary_id, category, webhook_url, secret_enc, enabled, last_updated_by_user_id) " +
                        "VALUES (?, ?, ?, " + DbEncryption.ENCRYPT + ", ?, ?) " +
                        "ON CONFLICT (fiduciary_id, category) DO UPDATE SET webhook_url = EXCLUDED.webhook_url, " +
                        "secret_enc = EXCLUDED.secret_enc, enabled = EXCLUDED.enabled, last_updated_at = NOW(), last_updated_by_user_id = EXCLUDED.last_updated_by_user_id";
                pstmt = conn.prepareStatement(sql);
                pstmt.setObject(1, fiduciaryId);
                pstmt.setString(2, category);
                pstmt.setString(3, webhookUrl);
                int idx = DbEncryption.bindEncrypt(pstmt, 4, secret);
                pstmt.setBoolean(idx++, enabled);
                pstmt.setObject(idx, loginUserId);
                pstmt.executeUpdate();
            } else {
                String sql = "UPDATE webhook_configs SET webhook_url = ?, enabled = ?, last_updated_at = NOW(), last_updated_by_user_id = ? " +
                        "WHERE fiduciary_id = ? AND category = ?";
                pstmt = conn.prepareStatement(sql);
                pstmt.setString(1, webhookUrl);
                pstmt.setBoolean(2, enabled);
                pstmt.setObject(3, loginUserId);
                pstmt.setObject(4, fiduciaryId);
                pstmt.setString(5, category);
                int affected = pstmt.executeUpdate();
                if (affected == 0) {
                    throw new SQLException("No existing webhook configured for this category -- 'secret' is required when configuring it for the first time.");
                }
            }
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /**
     * Delivery history for the DPO console: per-status counts for the fiduciary plus one page
     * of deliveries (newest first), optionally filtered by status and category. The body is
     * left out of the list -- get_webhook_delivery returns it.
     */
    @SuppressWarnings("unchecked")
    private JSONObject listWebhookDeliveriesFromDb(UUID fiduciaryId, String status, String category, int page, int limit) throws SQLException {
        JSONObject out = new JSONObject();
        JSONObject counts = new JSONObject();
        counts.put("PENDING", 0); counts.put("DELIVERED", 0); counts.put("FAILED", 0);
        JSONArray deliveries = new JSONArray();

        StringBuilder sql = new StringBuilder(
                "SELECT id, category, event_type, status, attempts, last_http_status, last_error, created_at, last_attempt_at, next_attempt_at, delivered_at " +
                "FROM webhook_deliveries WHERE fiduciary_id = ?");
        List<Object> params = new ArrayList<>();
        params.add(fiduciaryId);
        if (status != null && !status.isEmpty()) { sql.append(" AND status = ?"); params.add(status); }
        if (category != null && !category.isEmpty()) { sql.append(" AND category = ?"); params.add(category); }
        sql.append(" ORDER BY created_at DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add((page - 1) * limit);

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement("SELECT status, COUNT(*) FROM webhook_deliveries WHERE fiduciary_id = ? GROUP BY status");
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) counts.put(rs.getString(1), rs.getInt(2));
            pool.cleanup(rs, pstmt, null);

            pstmt = conn.prepareStatement(sql.toString());
            for (int i = 0; i < params.size(); i++) pstmt.setObject(i + 1, params.get(i));
            rs = pstmt.executeQuery();
            while (rs.next()) {
                deliveries.add(mapWebhookDeliveryRow(rs, false));
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        out.put("counts", counts);
        out.put("deliveries", deliveries);
        out.put("page", page);
        out.put("limit", limit);
        return out;
    }

    private JSONObject getWebhookDeliveryFromDb(UUID fiduciaryId, UUID id) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(
                    "SELECT id, category, event_type, status, attempts, last_http_status, last_error, created_at, last_attempt_at, next_attempt_at, delivered_at, body " +
                    "FROM webhook_deliveries WHERE id = ? AND fiduciary_id = ?");
            pstmt.setObject(1, id);
            pstmt.setObject(2, fiduciaryId);
            rs = pstmt.executeQuery();
            return rs.next() ? mapWebhookDeliveryRow(rs, true) : null;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    @SuppressWarnings("unchecked")
    private JSONObject mapWebhookDeliveryRow(ResultSet rs, boolean withBody) throws SQLException {
        JSONObject row = new JSONObject();
        row.put("id", rs.getString("id"));
        row.put("category", rs.getString("category"));
        row.put("event_type", rs.getString("event_type"));
        row.put("status", rs.getString("status"));
        row.put("attempts", rs.getInt("attempts"));
        row.put("last_http_status", rs.getObject("last_http_status"));
        row.put("last_error", rs.getString("last_error"));
        row.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
        row.put("last_attempt_at", rs.getTimestamp("last_attempt_at") != null ? rs.getTimestamp("last_attempt_at").toInstant().toString() : null);
        row.put("next_attempt_at", rs.getTimestamp("next_attempt_at") != null ? rs.getTimestamp("next_attempt_at").toInstant().toString() : null);
        row.put("delivered_at", rs.getTimestamp("delivered_at") != null ? rs.getTimestamp("delivered_at").toInstant().toString() : null);
        if (withBody) {
            String body = rs.getString("body");
            try {
                row.put("body", new JSONParser().parse(body));
            } catch (ParseException e) {
                row.put("body", body);
            }
        }
        return row;
    }

    /** Puts a FAILED delivery back in the queue for a fresh round of attempts; false if it isn't FAILED. */
    private boolean requeueFailedWebhookDelivery(UUID fiduciaryId, UUID id) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(
                    "UPDATE webhook_deliveries SET status = 'PENDING', attempts = 0, next_attempt_at = NOW() " +
                    "WHERE id = ? AND fiduciary_id = ? AND status = 'FAILED'");
            pstmt.setObject(1, id);
            pstmt.setObject(2, fiduciaryId);
            return pstmt.executeUpdate() > 0;
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /**
     * Returns every configured webhook (NOTIFICATION/PURGE) for a fiduciary, for the
     * Settings screen to prefill -- never the decrypted secret itself, just whether one
     * is configured.
     */
    private JSONArray listWebhookConfigsFromDb(UUID fiduciaryId) throws SQLException {
        JSONArray result = new JSONArray();
        String sql = "SELECT category, webhook_url, enabled FROM webhook_configs WHERE fiduciary_id = ?";
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject row = new JSONObject();
                row.put("category", rs.getString("category"));
                row.put("webhook_url", rs.getString("webhook_url"));
                row.put("enabled", rs.getBoolean("enabled"));
                row.put("secret_configured", true); // a row only exists once a secret has been set
                result.add(row);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /**
     * Upserts the Rights Dashboard's OTP mode / message template / PCA QR toggle for a
     * fiduciary. The OTP delivery webhook URL/secret itself lives in webhook_configs
     * under category='OTP' (set via 'set_webhook_config'), not duplicated here.
     */
    private void setRightsAppConfigInDb(UUID fiduciaryId, String otpMode, String otpMessageTemplate, boolean pcaQrEnabled, UUID loginUserId) throws SQLException {
        String sql = "INSERT INTO rights_app_config (fiduciary_id, otp_mode, otp_message_template, pca_qr_enabled, last_updated_by_user_id) " +
                "VALUES (?, ?, ?, ?, ?) " +
                "ON CONFLICT (fiduciary_id) DO UPDATE SET otp_mode = EXCLUDED.otp_mode, " +
                "otp_message_template = EXCLUDED.otp_message_template, pca_qr_enabled = EXCLUDED.pca_qr_enabled, " +
                "last_updated_at = NOW(), last_updated_by_user_id = EXCLUDED.last_updated_by_user_id";
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setString(2, otpMode);
            pstmt.setString(3, otpMessageTemplate);
            pstmt.setBoolean(4, pcaQrEnabled);
            pstmt.setObject(5, loginUserId);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    /**
     * Returns the Rights Dashboard config for a fiduciary, defaulting to DUMMY_OTP /
     * PCA enabled when no row has been configured yet.
     */
    private JSONObject getRightsAppConfigFromDb(UUID fiduciaryId) throws SQLException {
        JSONObject result = new JSONObject();
        result.put("otp_mode", "DUMMY_OTP");
        result.put("otp_message_template", null);
        result.put("pca_qr_enabled", true);

        String sql = "SELECT otp_mode, otp_message_template, pca_qr_enabled FROM rights_app_config WHERE fiduciary_id = ?";
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                result.put("otp_mode", rs.getString("otp_mode"));
                result.put("otp_message_template", rs.getString("otp_message_template"));
                result.put("pca_qr_enabled", rs.getBoolean("pca_qr_enabled"));
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    /**
     * Marks a notification as read, but only one that belongs to the caller: an operator or API key may
     * touch their own fiduciary's notifications, a data principal only their own (breach read-receipts
     * are compliance evidence, so another tenant must not be able to set them). ADMIN may touch any.
     * @return false if no such notification is visible to the caller.
     */
    private boolean markNotificationReadInDb(UUID instanceId, HttpServletRequest req) throws SQLException {
        StringBuilder sql = new StringBuilder("UPDATE notifications SET read_at = NOW() WHERE id = ?");
        List<Object> params = new ArrayList<>();
        params.add(instanceId);
        if (!InputProcessor.isAdminCaller(req)) {
            UUID callerFid = InputProcessor.getCallerFiduciaryId(req);
            if (callerFid == null) return false;
            sql.append(" AND fiduciary_id = ?");
            params.add(callerFid);
            String principal = InputProcessor.getPrincipalSubject(req);
            if (principal != null) {
                sql.append(" AND recipient_type = 'PRINCIPAL' AND recipient_id = ?");
                params.add(principal);
            }
        }
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql.toString());
            for (int i = 0; i < params.size(); i++) pstmt.setObject(i + 1, params.get(i));
            return pstmt.executeUpdate() > 0;
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }
}