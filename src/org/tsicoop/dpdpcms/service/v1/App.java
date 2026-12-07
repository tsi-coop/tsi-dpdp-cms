package org.tsicoop.dpdpcms.service.v1;

import org.tsicoop.dpdpcms.framework.*; // Assuming these framework classes are available
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.ParseException;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.OriginRules;
import org.tsicoop.dpdpcms.util.Env;
import org.tsicoop.dpdpcms.util.AppActivation;
import org.tsicoop.dpdpcms.util.AppPurposes;
import org.tsicoop.dpdpcms.util.AppLinkStore;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement; // For Statement.RETURN_GENERATED_KEYS
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.Optional;
import java.util.regex.Pattern; // For domain validation, if needed

/**
 * App class for managing Apps (processors and other integrations) that interface with the CMS.
 * All operations are exposed via the POST method, using a '_func' attribute
 * in the JSON request body to specify the desired operation.
 *
 * This class serves as the backend service for the App Management module
 * of the DPDP Consent Management System.
 *
 * NOTE ON DATABASE SCHEMA ASSUMPTIONS:
 * - Table is named 'apps'.
 * - Columns: id (UUID PK), fiduciary_id (UUID), name (VARCHAR), contact_person (VARCHAR),
 * email (VARCHAR), phone (VARCHAR), address (TEXT), jurisdiction (VARCHAR),
 * dpa_reference (VARCHAR), dpa_effective_date (DATE), dpa_expiry_date (DATE),
 * processing_purposes (JSONB), data_categories_processed (JSONB),
 * security_measures_description (TEXT), status (VARCHAR), created_at (TIMESTAMPZ),
 * created_by_user_id (UUID), last_updated_at (TIMESTAMPZ), last_updated_by_user_id (UUID),
 * deleted_at (TIMESTAMPZ), deleted_by_user_id (UUID).
 * - Assumes 'fiduciaries' and 'users' tables exist for FK references.
 */
public class App implements Action {

    // Regex for basic domain validation (simplified, if app has a domain to validate)
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("^[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,6}$");

    private static final UUID ADMIN_FID_UUID = UUID.fromString("00000000-0000-0000-0000-000000000000");


    /**
     * Handles all App Management operations via a single POST endpoint.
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
        String processingPurposes = null;

        try {
            input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required '_func' attribute in input JSON.", req.getRequestURI());
                return;
            }

            // Get the ID of the Admin performing the action
            UUID loginUserId = InputProcessor.getAuthenticatedUserId(req);
            boolean isAdmin = "ADMIN".equalsIgnoreCase(InputProcessor.getVerifiedRole(req));

            // Extract common parameters
            UUID appId = null;
            String appIdStr = (String) input.get("app_id");
            if (appIdStr != null && !appIdStr.isEmpty()) {
                try {
                    appId = UUID.fromString(appIdStr);
                } catch (IllegalArgumentException e) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'app_id' format.", req.getRequestURI());
                    return;
                }
            }

            UUID fiduciaryId = null;
            String fiduciaryIdStr = (String) input.get("fiduciary_id"); // Required for create and often for list/get
            if (fiduciaryIdStr != null && !fiduciaryIdStr.isEmpty()) {
                try {
                    fiduciaryId = UUID.fromString(fiduciaryIdStr);
                } catch (IllegalArgumentException e) {
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Invalid 'fiduciary_id' format.", req.getRequestURI());
                    return;
                }
            }

            switch (func.toLowerCase()) {
                case "list_apps":
                    String statusFilter = (String) input.get("status");
                    String search = (String) input.get("search");

                    int page = (input.get("page") instanceof Long) ? ((Long)input.get("page")).intValue() : 1;
                    int limit = (input.get("limit") instanceof Long) ? ((Long)input.get("limit")).intValue() : 10;

                    // Non-ADMIN callers (DPO/Operator) only ever see their own fiduciary's apps -
                    // otherwise any authenticated operator could enumerate every tenant's apps.
                    if (!isAdmin) {
                        fiduciaryId = getCallerFiduciaryId(loginUserId);
                        if (fiduciaryId == null) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Caller is not bound to a fiduciary.", req.getRequestURI());
                            return;
                        }
                    }

                    outputArray = listAppsFromDb(fiduciaryId, statusFilter, search, page, limit);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, outputArray);
                    break;

                case "get_app":
                    if (appId == null || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'app_id' and 'fiduciary_id' are required for 'get_app'.", req.getRequestURI());
                        return;
                    }
                    if (!isAdmin) {
                        UUID callerFid = getCallerFiduciaryId(loginUserId);
                        if (callerFid == null || !callerFid.equals(fiduciaryId)) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only access apps for your own fiduciary.", req.getRequestURI());
                            return;
                        }
                    }
                    Optional<JSONObject> appOptional = getAppFromDb(appId, fiduciaryId);
                    if (appOptional.isPresent()) {
                        output = appOptional.get();
                        OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    } else {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "App with ID '" + appId + "' not found for Fiduciary ID '" + fiduciaryId + "'.", req.getRequestURI());
                    }
                    break;

                case "create_app":
                    if (!isAdmin) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only ADMIN users may create an App.", req.getRequestURI());
                        return;
                    }
                    String name = (String) input.get("name");
                    String email = (String) input.get("email");
                    String phone = (String) input.get("phone");
                    String dpaReference = (String) input.get("dpa_reference");
                    processingPurposes = (String) input.get("processing_purposes");

                    if (fiduciaryId == null || name == null || name.isEmpty() || processingPurposes == null || processingPurposes.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing required fields (fiduciary_id, name, processing_purposes, data_categories_processed) for 'create_app'.", req.getRequestURI());
                        return;
                    }
                    if (!fiduciaryExists(fiduciaryId)) { // Helper to check if fiduciary exists
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Fiduciary with ID '" + fiduciaryId + "' not found.", req.getRequestURI());
                        return;
                    }
                    if (appExistsByNameForFiduciary(fiduciaryId, name)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "App with name '" + name + "' already exists for this Fiduciary.", req.getRequestURI());
                        return;
                    }
                    AppSetup created = AppSetup.read(input, "other", null);
                    if (created.problem != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", created.problem, req.getRequestURI());
                        return;
                    }

                    output = saveAppToDb(fiduciaryId, name, email, phone, dpaReference, processingPurposes, loginUserId);
                    saveSetup(UUID.fromString((String) ((JSONObject) output.get("data")).get("app_id")), created, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_CREATED, output);
                    break;

                case "update_app":
                    if (!isAdmin) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only ADMIN users may update an App.", req.getRequestURI());
                        return;
                    }
                    if (appId == null || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'app_id' and 'fiduciary_id' are required for 'update_app'.", req.getRequestURI());
                        return;
                    }
                    Optional<JSONObject> current = getAppFromDb(appId, fiduciaryId);
                    if (current.isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "App with ID '" + appId + "' not found for Fiduciary ID '" + fiduciaryId + "'.", req.getRequestURI());
                        return;
                    }

                    name = (String) input.get("name");
                    email = (String) input.get("email");
                    phone = (String) input.get("phone");
                    dpaReference = (String) input.get("dpa_reference");
                    processingPurposes = (String) input.get("processing_purposes");

                    if (name == null && email == null && phone == null && dpaReference == null &&
                            processingPurposes == null && input.get("app_type") == null && input.get("web_addresses") == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "No fields provided for update for 'update_app'.", req.getRequestURI());
                        return;
                    }

                   /* if (name != null && !name.isEmpty() && appExistsByNameForFiduciary(fiduciaryId, name)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Updated App name '" + name + "' conflicts with an existing app for this Fiduciary.", req.getRequestURI());
                        return;
                    }*/

                    String currentType = (String) current.get().get("app_type");
                    AppSetup updated = AppSetup.read(input, currentType, (JSONArray) current.get().get("web_addresses"));
                    if (updated.problem != null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", updated.problem, req.getRequestURI());
                        return;
                    }
                    output = updateAppInDb(appId, fiduciaryId, name, email, phone, dpaReference, processingPurposes, loginUserId);
                    if (input.get("app_type") != null || input.get("web_addresses") != null) saveSetup(appId, updated, loginUserId);
                    // Websites and walk-in desks take no purpose link; the new type already needs a new go-ahead from the DPO.
                    if (!currentType.equals(updated.type) && (updated.type.equals("website") || updated.type.equals("walkin_desk")))
                        AppLinkStore.remove(appId, fiduciaryId, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
                    break;

                case "delete_app": // Soft delete
                    if (!isAdmin) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Only ADMIN users may delete an App.", req.getRequestURI());
                        return;
                    }
                    if (appId == null || fiduciaryId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'app_id' and 'fiduciary_id' are required for 'delete_app'.", req.getRequestURI());
                        return;
                    }
                    if (getAppFromDb(appId, fiduciaryId).isEmpty()) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "App with ID '" + appId + "' not found for Fiduciary ID '" + fiduciaryId + "'.", req.getRequestURI());
                        return;
                    }
                    deleteAppFromDb(appId, loginUserId);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, null);
                    break;

                case "get_app_link":
                case "set_app_link":
                case "remove_app_link":
                case "activate_app":
                case "deactivate_app": {
                    if (appId == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "'app_id' is required for '" + func + "'.", req.getRequestURI());
                        return;
                    }
                    // Linking and activating are the DPO's decisions (the Admin holds every permission); operators may only look.
                    if (!func.equalsIgnoreCase("get_app_link") && InputProcessor.rejectIfOperator(req, res)) return;
                    AppRow app = findApp(appId);
                    if (app == null) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "App not found.", req.getRequestURI());
                        return;
                    }
                    if (!InputProcessor.callerOwns(req, app.fiduciaryId)) {
                        OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only access apps for your own fiduciary.", req.getRequestURI());
                        return;
                    }
                    if (func.equalsIgnoreCase("set_app_link")) {
                        String problem = AppLinkStore.save(appId, app.fiduciaryId, app.type, input.get("links"), InputProcessor.getEmail(req), loginUserId);
                        if (problem != null) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", problem, req.getRequestURI());
                            return;
                        }
                    } else if (func.equalsIgnoreCase("remove_app_link")) {
                        boolean linked = !AppPurposes.links(appId).isEmpty();
                        AppLinkStore.remove(appId, app.fiduciaryId, loginUserId);
                        // Without its link the App could use everything, which nobody approved.
                        JSONObject state = new JSONObject();
                        AppActivation.describe(state, appId, app.fiduciaryId, app.type);
                        if (linked && AppActivation.ACTIVE.equals(state.get("activation"))) setActivation(appId, app, AppActivation.DEACTIVATED, req, loginUserId);
                    } else if (func.equalsIgnoreCase("activate_app")) {
                        if ("website".equals(app.type)) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "A website is activated from its widget setup.", req.getRequestURI());
                            return;
                        }
                        List<String> problems = AppActivation.problems(appId, app.fiduciaryId, app.type);
                        if (!problems.isEmpty()) {
                            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "The App cannot be activated: " + String.join(" ", problems), req.getRequestURI());
                            return;
                        }
                        setActivation(appId, app, AppActivation.ACTIVE, req, loginUserId);
                    } else if (func.equalsIgnoreCase("deactivate_app")) {
                        setActivation(appId, app, AppActivation.DEACTIVATED, req, loginUserId);
                    }
                    output = AppLinkStore.describe(appId, app.fiduciaryId);
                    output.put("app_id", appId.toString());
                    output.put("name", app.name);
                    output.put("app_type", app.type);
                    AppActivation.describe(output, appId, app.fiduciaryId, app.type);
                    OutputProcessor.send(res, HttpServletResponse.SC_OK, output);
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

    private void setActivation(UUID appId, AppRow app, String state, HttpServletRequest req, UUID loginUserId) throws SQLException {
        AppActivation.set(appId, state, InputProcessor.getEmail(req));
        new Audit().logEventAsync("APP", app.fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId,
                AppActivation.ACTIVE.equals(state) ? "APP_ACTIVATED" : "APP_DEACTIVATED", "app=" + appId);
    }

    private static final String SETUP_COLUMNS = "app_type, dpo_activation, (dpo_reviewed_at IS NOT NULL) AS dpo_reviewed, " +
            "(SELECT string_agg(origin, ' ' ORDER BY origin) FROM app_origins o WHERE o.app_id = apps.id) AS origins, " +
            "(SELECT COUNT(*) FROM app_policy_links l WHERE l.app_id = apps.id) AS link_count, " +
            "(SELECT string_agg(l.policy_id, ' ' ORDER BY l.audience DESC) FROM app_policy_links l WHERE l.app_id = apps.id) AS linked_policies";

    private static void putSetup(JSONObject app, ResultSet rs) throws SQLException {
        app.put("app_type", rs.getString("app_type"));
        app.put("activation", rs.getString("dpo_activation"));
        app.put("reviewed", rs.getBoolean("dpo_reviewed"));
        app.put("web_addresses", words(rs.getString("origins")));
        app.put("linked", rs.getInt("link_count") > 0);
        app.put("linked_policies", words(rs.getString("linked_policies")));
    }

    private static JSONArray words(String joined) {
        JSONArray out = new JSONArray();
        if (joined != null) for (String w : joined.split(" ")) out.add(w);
        return out;
    }

    /** The type and web addresses asked for, checked; what is not named in the request stays as it is. */
    private static final class AppSetup {
        String type, problem;
        final java.util.TreeSet<String> addresses = new java.util.TreeSet<>();

        static AppSetup read(JSONObject input, String currentType, JSONArray currentAddresses) {
            AppSetup s = new AppSetup();
            Object type = input.get("app_type");
            s.type = type == null ? currentType : type.toString().trim().toLowerCase(java.util.Locale.ROOT);
            if (!java.util.Set.of("website", "walkin_desk", "mobile", "other").contains(s.type)) { s.problem = "'app_type' must be website, walkin_desk, mobile or other."; return s; }
            Object given = input.get("web_addresses");
            if (given == null) {
                if (s.type.equals("website") && currentAddresses != null) for (Object a : currentAddresses) s.addresses.add(a.toString());
                return s;
            }
            if (!(given instanceof JSONArray) || ((JSONArray) given).size() > OriginRules.MAX_ADDRESSES) {
                s.problem = "'web_addresses' must be a list of at most " + OriginRules.MAX_ADDRESSES + " addresses."; return s;
            }
            if (!s.type.equals("website") && !((JSONArray) given).isEmpty()) { s.problem = "Only a website App has web addresses."; return s; }
            for (Object a : (JSONArray) given) {
                String origin = OriginRules.normalize(a == null ? null : a.toString(), Env.isProduction());
                if (origin == null) { s.problem = "Not a web address the CMS accepts: '" + a + "'. Use https://host or https://host:port, without a path or wildcard."; return s; }
                s.addresses.add(origin);
            }
            return s;
        }
    }

    private void saveSetup(UUID appId, AppSetup setup, UUID loginUserId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; UUID fid = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            boolean typeChanged;
            try (PreparedStatement q = conn.prepareStatement("SELECT app_type FROM apps WHERE id = ?")) {
                q.setObject(1, appId);
                try (ResultSet r = q.executeQuery()) { typeChanged = r.next() && !setup.type.equals(r.getString(1)); }
            }
            if (typeChanged) AppActivation.reset(conn, appId);
            try (PreparedStatement u = conn.prepareStatement("UPDATE apps SET app_type = ?, last_updated_at = NOW() WHERE id = ? RETURNING fiduciary_id")) {
                u.setString(1, setup.type); u.setObject(2, appId);
                try (ResultSet r = u.executeQuery()) { if (r.next()) fid = (UUID) r.getObject(1); }
            }
            try (PreparedStatement d = conn.prepareStatement("DELETE FROM app_origins WHERE app_id = ?")) {
                d.setObject(1, appId); d.executeUpdate();
            }
            for (String origin : setup.addresses) {
                try (PreparedStatement i = conn.prepareStatement("INSERT INTO app_origins (app_id, origin) VALUES (?, ?)")) {
                    i.setObject(1, appId); i.setString(2, origin); i.executeUpdate();
                }
            }
            conn.commit();
        } catch (SQLException e) {
            if (conn != null) conn.rollback();
            throw e;
        } finally {
            pool.cleanup(null, null, conn);
        }
        new Audit().logEventAsync("ADMIN", fid, Constants.SERVICE_TYPE_ADMIN_CONSOLE, loginUserId, "APP_TYPE_AND_ADDRESSES_SET",
                "ID:" + appId + " type=" + setup.type + " addresses=" + String.join(" ", setup.addresses));
    }

    private static final class AppRow {
        UUID fiduciaryId; String name, type;
    }

    private AppRow findApp(UUID appId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT fiduciary_id, name, app_type FROM apps WHERE id = ?");
            p.setObject(1, appId);
            r = p.executeQuery();
            if (!r.next()) return null;
            AppRow a = new AppRow();
            a.fiduciaryId = (UUID) r.getObject(1); a.name = r.getString(2); a.type = r.getString(3);
            return a;
        } finally {
            pool.cleanup(r, p, conn);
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
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Method Not Allowed", "Only POST method is supported for App Management operations.", req.getRequestURI());
            return false;
        }
        return InputProcessor.validate(req, res); // This validates content-type and basic body parsing
    }

    // --- Helper Methods for App Management ---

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

    /**
     * Checks if a fiduciary exists. (Ideally, this would be an API call to FiduciaryService in a microservices 5)
     */
    private boolean fiduciaryExists(UUID fiduciaryId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT COUNT(*) FROM fiduciaries WHERE id = ? AND status = 'ACTIVE'";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            return rs.next() && rs.getInt(1) > 0;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    /**
     * Checks if a app with the given name already exists for a specific fiduciary.
     * @param fiduciaryId The ID of the fiduciary.
     * @param appName The name of the app to check.
     * @return true if a conflict is found, false otherwise.
     * @throws SQLException if a database access error occurs.
     */
    private boolean appExistsByNameForFiduciary(UUID fiduciaryId, String appName) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        StringBuilder sqlBuilder = new StringBuilder("SELECT COUNT(*) FROM apps WHERE fiduciary_id = ? AND name = ?");
        List<Object> params = new ArrayList<>();
        params.add(fiduciaryId);
        params.add(appName);

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }
            rs = pstmt.executeQuery();
            return rs.next() && rs.getInt(1) > 0;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    /**
     * Retrieves a list of apps from the database with optional filtering and pagination.
     * @return JSONArray of app JSONObjects.
     * @throws SQLException if a database access error occurs.
     */
    private JSONArray listAppsFromDb(UUID fiduciaryId, String statusFilter, String search, int page, int limit) throws SQLException {
        JSONArray appsArray = new JSONArray();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();

        StringBuilder sqlBuilder = new StringBuilder(
                "SELECT id, fiduciary_id, name, " +
                DbEncryption.decryptCol("email_enc") + " AS email, " +
                DbEncryption.decryptCol("phone_enc") + " AS phone, " +
                "dpa_reference, processing_purposes, status, created_at, last_updated_at, " + SETUP_COLUMNS + " FROM apps WHERE status IS NOT NULL");
        List<Object> params = new ArrayList<>();
        params.add(DbEncryption.key()); // param 1: decrypt key for email_enc
        params.add(DbEncryption.key()); // param 2: decrypt key for phone_enc

        if (fiduciaryId != null && !fiduciaryId.toString().isEmpty()) {
            sqlBuilder.append(" AND fiduciary_id = ?");
            params.add(fiduciaryId);
        }
        if (statusFilter != null && !statusFilter.isEmpty()) {
            sqlBuilder.append(" AND status = ?");
            params.add(statusFilter);
        }
        if (search != null && !search.isEmpty()) {
            sqlBuilder.append(" AND (name LIKE ? OR dpa_reference LIKE ?)");
            params.add("%" + search + "%");
            params.add("%" + search + "%");
        }

        sqlBuilder.append(" ORDER BY created_at DESC LIMIT ? OFFSET ?");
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
                JSONObject app = new JSONObject();
                app.put("app_id", rs.getString("id"));
                app.put("fiduciary_id", rs.getString("fiduciary_id"));
                app.put("name", rs.getString("name"));
                app.put("email", rs.getString("email"));
                app.put("phone", rs.getString("phone"));
                app.put("dpa_reference", rs.getString("dpa_reference"));
                app.put("processing_purposes", rs.getString("processing_purposes"));
                app.put("status", rs.getString("status"));
                putSetup(app, rs);
                app.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                app.put("last_updated_at", rs.getTimestamp("last_updated_at").toInstant().toString());
                appsArray.add(app);
            }
        } catch (Exception e) {
            throw new SQLException("Failed to retrieve content from DB for app list: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return appsArray;
    }

    /**
     * Retrieves a single app by ID and fiduciary ID from the database.
     * @return An Optional containing the app JSONObject if found, otherwise empty.
     * @throws SQLException if a database access error occurs.
     */
    private Optional<JSONObject> getAppFromDb(UUID appId, UUID fiduciaryId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT id, fiduciary_id, name, " +
                DbEncryption.decryptCol("email_enc") + " AS email, " +
                DbEncryption.decryptCol("phone_enc") + " AS phone, " +
                "dpa_reference, processing_purposes, status, created_at, last_updated_at, " + SETUP_COLUMNS + " FROM apps WHERE id = ? AND fiduciary_id = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            int pi = DbEncryption.bindKey(pstmt, 1);  // param 1: decrypt key for email_enc
            pi = DbEncryption.bindKey(pstmt, pi);     // param 2: decrypt key for phone_enc
            pstmt.setObject(pi++, appId);              // param 3: appId
            pstmt.setObject(pi, fiduciaryId);          // param 4: fiduciaryId
            rs = pstmt.executeQuery();
            if (rs.next()) {
                JSONObject app = new JSONObject();
                app.put("app_id", rs.getString("id"));
                app.put("fiduciary_id", rs.getString("fiduciary_id"));
                app.put("name", rs.getString("name"));
                app.put("email", rs.getString("email"));
                app.put("phone", rs.getString("phone"));
                app.put("dpa_reference", rs.getString("dpa_reference"));
                app.put("processing_purposes", rs.getString("processing_purposes"));
                app.put("status", rs.getString("status"));
                putSetup(app, rs);
                app.put("created_at", rs.getTimestamp("created_at").toInstant().toString());
                app.put("last_updated_at", rs.getTimestamp("last_updated_at").toInstant().toString());
                return Optional.of(app);
            }
        } catch (Exception e) {
            throw new SQLException("Failed to retrieve content from DB for app: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return Optional.empty();
    }

    /**
     * Retrieves a single app by ID and fiduciary ID from the database.
     * @return An Optional containing the app JSONObject if found, otherwise empty.
     * @throws SQLException if a database access error occurs.
     */
    public String getAppName(UUID appId, UUID fiduciaryId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        String sql = "SELECT name FROM apps WHERE id = ? AND fiduciary_id = ?";
        String name = "";

        // To do: Cache Check
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, appId);
            pstmt.setObject(2, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                name =  rs.getString("name");
            }
        } catch (Exception e) {
            throw new SQLException("Failed to retrieve content from DB for app: " + e.getMessage(), e);
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return name;
    }


    /**
     * Saves a new app to the database.
     * @return JSONObject containing the new app's details.
     * @throws SQLException if a database access error occurs.
     */
    private JSONObject saveAppToDb(UUID fiduciaryId, String name, String email, String phone, String dpaReference,
                                         String processingPurposes, UUID loginUserId) throws SQLException {
        JSONObject output = new JSONObject();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        PoolDB pool = new PoolDB();
        boolean success = false;
        String appId = null;
        String sql = "INSERT INTO apps (id, fiduciary_id, name, email_plaintext, email_enc, phone_plaintext, phone_enc, dpa_reference, processing_purposes, status, created_at, last_updated_at) " +
                "VALUES (uuid_generate_v4(), ?, ?, ?, " + DbEncryption.ENCRYPT + ", ?, " + DbEncryption.ENCRYPT + ", ?, ?, ?, NOW(), NOW()) RETURNING id";

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS);
            int ai = 1;
            pstmt.setObject(ai++, fiduciaryId);
            pstmt.setString(ai++, name);
            // email (nullable)
            if (email != null && !email.isEmpty()) {
                pstmt.setString(ai++, email);                           // email_plaintext
                ai = DbEncryption.bindEncrypt(pstmt, ai, email);       // email_enc
            } else {
                pstmt.setNull(ai++, java.sql.Types.VARCHAR);            // email_plaintext = NULL
                pstmt.setNull(ai++, java.sql.Types.VARCHAR);            // ENCRYPT value = NULL
                pstmt.setString(ai++, DbEncryption.key());              // ENCRYPT key
            }
            // phone (nullable)
            if (phone != null && !phone.isEmpty()) {
                pstmt.setString(ai++, phone);                           // phone_plaintext
                ai = DbEncryption.bindEncrypt(pstmt, ai, phone);       // phone_enc
            } else {
                pstmt.setNull(ai++, java.sql.Types.VARCHAR);            // phone_plaintext = NULL
                pstmt.setNull(ai++, java.sql.Types.VARCHAR);            // ENCRYPT value = NULL
                pstmt.setString(ai++, DbEncryption.key());              // ENCRYPT key
            }
            pstmt.setString(ai++, dpaReference);
            pstmt.setString(ai++, processingPurposes);
            pstmt.setString(ai++, "ACTIVE");

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Creating app failed, no rows affected.");
            }

            rs = pstmt.getGeneratedKeys();
            if (rs.next()) {
                appId = rs.getString(1);
                output.put("app_id", appId);
                output.put("name", name);
                output.put("fiduciary_id", fiduciaryId.toString());
                output.put("message", "App created successfully.");
            } else {
                throw new SQLException("Creating app failed, no ID obtained.");
            }
            success = true;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        if (success) {
            new  Audit().logEventAsync("ADMIN", ADMIN_FID_UUID, Constants.SERVICE_TYPE_ADMIN_CONSOLE, loginUserId, "CREATE_APP", "ID:"+appId+" Name:"+name);
        }
        return new JSONObject() {{ put("success", true); put("data", output); }};
    }

    /**
     * Updates an existing app in the database.
     * @return JSONObject indicating success.
     * @throws SQLException if a database access error occurs.
     */
    private JSONObject updateAppInDb(UUID appId, UUID fiduciaryId, String name, String email, String phone,String dpaReference, String processingPurposes, UUID loginUserId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        boolean success = false;

        StringBuilder sqlBuilder = new StringBuilder("UPDATE apps SET last_updated_at = NOW()");
        List<Object> params = new ArrayList<>();

        if (name != null && !name.isEmpty()) { sqlBuilder.append(", name = ?"); params.add(name); }
        if (email != null && !email.isEmpty()) {
            sqlBuilder.append(", email_plaintext = ?, email_enc = " + DbEncryption.ENCRYPT);
            params.add(email);               // email_plaintext
            params.add(email);               // ENCRYPT value
            params.add(DbEncryption.key());  // ENCRYPT key
        }
        if (phone != null) {
            if (phone.isEmpty()) {
                sqlBuilder.append(", phone_plaintext = NULL, phone_enc = NULL");
            } else {
                sqlBuilder.append(", phone_plaintext = ?, phone_enc = " + DbEncryption.ENCRYPT);
                params.add(phone);               // phone_plaintext
                params.add(phone);               // ENCRYPT value
                params.add(DbEncryption.key());  // ENCRYPT key
            }
        }
        if (dpaReference != null) { sqlBuilder.append(", dpa_reference = ?"); params.add(dpaReference); }
        if (processingPurposes != null) { sqlBuilder.append(", processing_purposes = ?"); params.add(processingPurposes); }
        sqlBuilder.append(" WHERE id = ? AND fiduciary_id = ?");
        params.add(appId);
        params.add(fiduciaryId);

        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sqlBuilder.toString());
            for (int i = 0; i < params.size(); i++) {
                pstmt.setObject(i + 1, params.get(i));
            }

            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Updating app failed, app not found or no changes made.");
            }
            success = true;
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
        if (success) {
            new  Audit().logEventAsync("ADMIN", ADMIN_FID_UUID, Constants.SERVICE_TYPE_ADMIN_CONSOLE, loginUserId, "UPDATE_APP", "ID:"+appId+" Name:"+name);
        }
        return new JSONObject() {{ put("success", true); put("message", "App updated successfully."); }};
    }

    /**
     * Deletes an app from the database (soft delete).
     * @throws SQLException if a database access error occurs.
     */
    private void deleteAppFromDb(UUID appId, UUID loginUserId) throws SQLException {
        Connection conn = null;
        PreparedStatement pstmt = null;
        PoolDB pool = new PoolDB();
        boolean success = false;
        String sql = "UPDATE apps SET status = 'INACTIVE' WHERE id = ?";
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, appId);
            int affectedRows = pstmt.executeUpdate();
            if (affectedRows == 0) {
                throw new SQLException("Deleting app failed, app not found or already deleted.");
            }
            success = true;
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
        if (success) {
            new  Audit().logEventAsync("ADMIN", ADMIN_FID_UUID, Constants.SERVICE_TYPE_ADMIN_CONSOLE, loginUserId, "DELETE_APP", "ID:"+appId);
        }
    }
}