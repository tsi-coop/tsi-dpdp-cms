package org.tsicoop.dpdpcms.service.v1;

import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.AppVersion;
import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.PolicyCache;
import org.tsicoop.dpdpcms.util.PolicyVersion;
import org.tsicoop.dpdpcms.util.RopaDeriver;
import org.tsicoop.dpdpcms.util.RopaValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import java.io.StringWriter;
import java.sql.*;
import java.util.*;

public class Ropa implements Action {

    @Override
    public void post(HttpServletRequest req, HttpServletResponse res) {
        try {
            req.setCharacterEncoding("UTF-8");
            JSONObject input = InputProcessor.getInput(req);
            String func = (String) input.get("_func");

            if (func == null || func.trim().isEmpty()) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Missing '_func'.", req.getRequestURI());
                return;
            }

            switch (func.toLowerCase()) {
                case "create_entry":            if (InputProcessor.rejectIfOperator(req, res)) return; handleCreateEntry(input, res, req);           break;
                case "update_entry":            if (InputProcessor.rejectIfOperator(req, res)) return; handleUpdateEntry(input, res, req);           break;
                case "publish_entry":           if (InputProcessor.rejectIfOperator(req, res)) return; handlePublishEntry(input, res, req);          break;
                case "retire_entry":            if (InputProcessor.rejectIfOperator(req, res)) return; handleRetireEntry(input, res, req);           break;
                case "list_entries":            handleListEntries(input, res, req);           break;
                case "get_entry":               handleGetEntry(input, res, req);              break;
                case "validate_completeness":   handleValidateCompleteness(input, res, req);  break;
                case "export_ropa":             handleExportRopa(input, res, req);            break;
                case "derive_from_policy":      if (InputProcessor.rejectIfOperator(req, res)) return; handleDeriveFromPolicy(input, res, req);      break;
                default:
                    OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "Unknown '_func': " + func, req.getRequestURI());
            }
        } catch (SQLException e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Database Error", e.getMessage(), req.getRequestURI());
        } catch (Exception e) {
            e.printStackTrace();
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Internal Server Error", e.getMessage(), req.getRequestURI());
        }
    }

    // --- Handlers ---

    private void handleCreateEntry(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID fiduciaryId = requireUUID(input, "fiduciary_id", res, req);
        if (fiduciaryId == null) return;
        if (rejectIfNotOwnFiduciary(fiduciaryId, req, res)) return;

        String activityName = (String) input.get("activity_name");
        String purpose      = (String) input.get("purpose");
        String legalBasis   = (String) input.get("legal_basis");

        if (activityName == null || purpose == null || legalBasis == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                    "activity_name, purpose, and legal_basis are required.", req.getRequestURI());
            return;
        }

        UUID entryId = insertEntry(
                fiduciaryId,
                parseOptionalUUID(input, "app_id"),
                activityName, purpose, legalBasis,
                jsonStr(input, "data_categories", "[]"),
                jsonStr(input, "data_subject_categories", "[]"),
                parseOptionalInt(input, "retention_period_days"),
                (String) input.get("retention_start_event"),
                jsonStr(input, "processors", "[]"),
                jsonStr(input, "cross_border_transfers", "[]"),
                (String) input.get("security_measures"),
                parseOptionalUUID(input, "dpo_id"),
                jsonStr(input, "linked_policy_ids", "[]"),
                "draft", 1);

        snapshotToHistory(entryId, 1, null, null);

        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                "ROPA_ENTRY_CREATED", "id:" + entryId);

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("id", entryId.toString());
        out.put("status", "draft");
        OutputProcessor.send(res, HttpServletResponse.SC_CREATED, out);
    }

    private void handleUpdateEntry(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws Exception {
        UUID entryId = requireUUID(input, "id", res, req);
        if (entryId == null) return;

        JSONObject existing = getEntryById(entryId);
        if (existing == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "ROPA entry not found.", req.getRequestURI());
            return;
        }

        if (rejectIfNotOwnFiduciary(UUID.fromString((String) existing.get("fiduciary_id")), req, res)) return;

        String status = (String) existing.get("status");
        if ("active".equals(status) || "retired".equals(status)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden",
                    "Cannot edit an entry with status '" + status + "'.", req.getRequestURI());
            return;
        }

        int currentVersion = ((Long) existing.get("version")).intValue();
        UUID changedBy = InputProcessor.getAuthenticatedUserId(req);
        snapshotToHistory(entryId, currentVersion, existing, changedBy);

        int newVersion = currentVersion + 1;
        applyUpdate(entryId, input, newVersion);

        UUID fiduciaryId = UUID.fromString((String) existing.get("fiduciary_id"));
        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                "ROPA_ENTRY_UPDATED", "id:" + entryId + " v:" + newVersion);

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("version", (long) newVersion);
        OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
    }

    private void handlePublishEntry(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID entryId = requireUUID(input, "id", res, req);
        if (entryId == null) return;

        JSONObject existing = getEntryById(entryId);
        if (existing == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "ROPA entry not found.", req.getRequestURI());
            return;
        }

        if (rejectIfNotOwnFiduciary(UUID.fromString((String) existing.get("fiduciary_id")), req, res)) return;

        String status = (String) existing.get("status");
        if ("active".equals(status)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Entry is already active.", req.getRequestURI());
            return;
        }
        if ("retired".equals(status)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "Cannot publish a retired entry.", req.getRequestURI());
            return;
        }

        // Auto-record publishing DPO from session - sets dpo_id so validator sees it as complete
        UUID dpoFromSession = InputProcessor.getAuthenticatedUserId(req);
        if (dpoFromSession != null) {
            existing.put("dpo_id", dpoFromSession.toString());
            setDpoId(entryId, dpoFromSession);
        }

        JSONArray missingFields = RopaValidator.validate(existing);
        if (!missingFields.isEmpty()) {
            JSONObject err = new JSONObject();
            err.put("success", false);
            err.put("message", "Complete all required fields before publishing.");
            err.put("missing_fields", missingFields);
            OutputProcessor.send(res, HttpServletResponse.SC_BAD_REQUEST, err);
            return;
        }

        transitionStatus(entryId, "active");
        UUID fiduciaryId = UUID.fromString((String) existing.get("fiduciary_id"));
        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                "ROPA_ENTRY_PUBLISHED", "id:" + entryId);

        // Activate each linked policy if all its non-retired ROPA entries are now active
        JSONArray notActivated = new JSONArray();
        for (String policyId : parseLinkedPolicyIds(existing.get("linked_policy_ids"))) {
            String refusal = activatePolicyIfComplete(policyId, fiduciaryId);
            if (refusal != null) notActivated.add("Policy '" + policyId + "' was not made live. " + refusal);
        }

        JSONObject out = new JSONObject();
        if (!notActivated.isEmpty()) out.put("warnings", notActivated);
        out.put("success", true);
        out.put("message", "ROPA entry published.");
        OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
    }

    private void handleRetireEntry(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID entryId = requireUUID(input, "id", res, req);
        if (entryId == null) return;

        JSONObject existing = getEntryById(entryId);
        if (existing == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "ROPA entry not found.", req.getRequestURI());
            return;
        }
        if (rejectIfNotOwnFiduciary(UUID.fromString((String) existing.get("fiduciary_id")), req, res)) return;
        if ("retired".equals(existing.get("status"))) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_CONFLICT, "Conflict", "Entry is already retired.", req.getRequestURI());
            return;
        }

        transitionStatus(entryId, "retired");
        UUID fiduciaryId = UUID.fromString((String) existing.get("fiduciary_id"));
        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                "ROPA_ENTRY_RETIRED", "id:" + entryId);

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("message", "ROPA entry retired.");
        OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
    }

    private void handleListEntries(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID fiduciaryId = requireUUID(input, "fiduciary_id", res, req);
        if (fiduciaryId == null) return;
        if (rejectIfNotOwnFiduciary(fiduciaryId, req, res)) return;

        String statusFilter    = (String) input.get("status");
        String legalBasisFilter = (String) input.get("legal_basis");
        String appIdStr        = (String) input.get("app_id");
        boolean childOnly      = Boolean.TRUE.equals(input.get("child_restricted"));
        int page  = (input.get("page")  instanceof Long) ? ((Long) input.get("page")).intValue()  : 1;
        int limit = (input.get("limit") instanceof Long) ? ((Long) input.get("limit")).intValue() : 20;

        JSONArray entries = listEntries(fiduciaryId, statusFilter, legalBasisFilter, appIdStr, childOnly, page, limit);
        OutputProcessor.send(res, HttpServletResponse.SC_OK, entries);
    }

    private void handleGetEntry(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID entryId = requireUUID(input, "id", res, req);
        if (entryId == null) return;

        JSONObject entry = getEntryById(entryId);
        if (entry == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "ROPA entry not found.", req.getRequestURI());
            return;
        }
        if (rejectIfNotOwnFiduciary(UUID.fromString((String) entry.get("fiduciary_id")), req, res)) return;
        entry.put("consent_count", getConsentCountForEntry(entryId, true));
        entry.put("inactive_consent_count", getConsentCountForEntry(entryId, false));
        entry.put("history", getHistoryForEntry(entryId));
        OutputProcessor.send(res, HttpServletResponse.SC_OK, entry);
    }

    private void handleValidateCompleteness(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws SQLException {
        UUID entryId = requireUUID(input, "id", res, req);
        if (entryId == null) return;

        JSONObject entry = getEntryById(entryId);
        if (entry == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_NOT_FOUND, "Not Found", "ROPA entry not found.", req.getRequestURI());
            return;
        }
        if (rejectIfNotOwnFiduciary(UUID.fromString((String) entry.get("fiduciary_id")), req, res)) return;

        JSONArray missing = RopaValidator.validate(entry);
        JSONObject out = new JSONObject();
        out.put("complete", missing.isEmpty());
        out.put("missing_fields", missing);
        OutputProcessor.send(res, HttpServletResponse.SC_OK, out);
    }

    private void handleExportRopa(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws Exception {
        UUID fiduciaryId = requireUUID(input, "fiduciary_id", res, req);
        if (fiduciaryId == null) return;
        if (rejectIfNotOwnFiduciary(fiduciaryId, req, res)) return;

        JSONArray entries = listEntriesWithConsentCount(fiduciaryId);
        // The same legal-basis filter as the list: "not_consent" exports the legitimate-use register.
        String basis = (String) input.get("legal_basis");
        if (basis != null && !basis.isEmpty()) {
            entries.removeIf(o -> "not_consent".equals(basis)
                    ? "consent".equals(((JSONObject) o).get("legal_basis"))
                    : !basis.equals(((JSONObject) o).get("legal_basis")));
        }
        if (Boolean.TRUE.equals(input.get("child_restricted"))) entries.removeIf(o -> !Boolean.TRUE.equals(((JSONObject) o).get("child_restricted")));

        res.setContentType("text/csv; charset=UTF-8");
        res.setHeader("Content-Disposition", "attachment; filename=\"ropa_export.csv\"");
        res.setHeader("X-TSI-Generated-By", AppVersion.display());

        StringWriter sw = new StringWriter();
        CsvWriter csv = new CsvWriter(sw, ',');
        csv.writeRecord(new String[]{
            "ID", "Activity Name", "Purpose", "Legal Basis", "S.7 Clause", "Basis Justification", "Restricted For Children", "Data Categories",
            "Data Subject Categories", "Retention Period Days", "Retention Start Event",
            "Processors", "Cross Border Transfers", "Security Measures",
            "Status", "Version", "Created At", "Active Consent Count", "Withdrawn Consent Count"
        });

        for (Object obj : entries) {
            JSONObject e = (JSONObject) obj;
            csv.writeRecord(new String[]{
                s(e, "id"), s(e, "activity_name"), s(e, "purpose"), s(e, "legal_basis"),
                s(e, "s7_clause"), s(e, "basis_justification"),
                Boolean.TRUE.equals(e.get("child_restricted")) ? "yes" : "no",
                s(e, "data_categories"), s(e, "data_subject_categories"),
                e.get("retention_period_days") != null ? e.get("retention_period_days").toString() : "",
                s(e, "retention_start_event"), s(e, "processors"), s(e, "cross_border_transfers"),
                s(e, "security_measures"), s(e, "status"),
                e.get("version") != null ? e.get("version").toString() : "",
                s(e, "created_at"),
                e.get("consent_count") != null ? e.get("consent_count").toString() : "0",
                e.get("inactive_consent_count") != null ? e.get("inactive_consent_count").toString() : "0"
            });
        }
        csv.flush();
        csv.close();
        res.getWriter().write(sw.toString());
    }

    private void handleDeriveFromPolicy(JSONObject input, HttpServletResponse res, HttpServletRequest req) throws Exception {
        UUID fiduciaryId = requireUUID(input, "fiduciary_id", res, req);
        if (fiduciaryId == null) return;
        if (rejectIfNotOwnFiduciary(fiduciaryId, req, res)) return;

        String policyId = (String) input.get("policy_id");
        if (policyId == null || policyId.isEmpty()) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request", "policy_id is required.", req.getRequestURI());
            return;
        }
        String version = input.get("version") != null ? ((String) input.get("version")).trim() : "";
        if (version.isEmpty()) {
            version = PolicyVersion.soleOpenVersion(policyId);
            if (version == null) {
                OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                        "'version' is required: policy '" + policyId + "' does not have exactly one open version.", req.getRequestURI());
                return;
            }
        }

        UUID entryId = RopaDeriver.deriveFromPolicy(policyId, version, fiduciaryId);
        if (entryId == null) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                    "Policy not found or not yet active. Only active policies can be derived.", req.getRequestURI());
            return;
        }

        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, fiduciaryId,
                "ROPA_ENTRY_DERIVED", "policy:" + policyId + " -> entry:" + entryId);

        JSONObject out = new JSONObject();
        out.put("success", true);
        out.put("id", entryId.toString());
        out.put("status", "draft");
        out.put("message", "Draft ROPA entry created from policy. Review and complete remaining fields.");
        OutputProcessor.send(res, HttpServletResponse.SC_CREATED, out);
    }

    // --- DB operations ---

    private UUID insertEntry(UUID fiduciaryId, UUID appId, String activityName, String purpose,
                              String legalBasis, String dataCategories, String dataSubjectCategories,
                              Integer retentionDays, String retentionStartEvent, String processors,
                              String crossBorderTransfers, String securityMeasures, UUID dpoId,
                              String linkedPolicyIds, String status, int version) throws SQLException {
        String sql = "INSERT INTO ropa_entries " +
                "(fiduciary_id, app_id, activity_name, purpose, legal_basis, data_categories, " +
                "data_subject_categories, retention_period_days, retention_start_event, processors, " +
                "cross_border_transfers, security_measures, dpo_id, linked_policy_ids, status, version) " +
                "VALUES (?,?,?,?,?,?::jsonb,?::jsonb,?,?,?::jsonb,?::jsonb,?,?,?::jsonb,?,?) RETURNING id";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            pstmt.setObject(2, appId);
            pstmt.setString(3, activityName);
            pstmt.setString(4, purpose);
            pstmt.setString(5, legalBasis);
            pstmt.setString(6, dataCategories);
            pstmt.setString(7, dataSubjectCategories);
            if (retentionDays != null) pstmt.setInt(8, retentionDays);
            else pstmt.setNull(8, Types.INTEGER);
            pstmt.setString(9, retentionStartEvent);
            pstmt.setString(10, processors);
            pstmt.setString(11, crossBorderTransfers);
            pstmt.setString(12, securityMeasures);
            pstmt.setObject(13, dpoId);
            pstmt.setString(14, linkedPolicyIds);
            pstmt.setString(15, status);
            pstmt.setInt(16, version);
            rs = pstmt.executeQuery();
            return rs.next() ? (UUID) rs.getObject(1) : null;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    private void applyUpdate(UUID entryId, JSONObject input, int newVersion) throws SQLException {
        StringBuilder sql = new StringBuilder("UPDATE ropa_entries SET version = ?, updated_at = NOW()");
        List<Object> params = new ArrayList<>();
        params.add(newVersion);

        appendIfPresent(sql, params, input, "activity_name",           false);
        appendIfPresent(sql, params, input, "purpose",                  false);
        appendIfPresent(sql, params, input, "legal_basis",              false);
        appendIfPresent(sql, params, input, "s7_clause",                false);
        appendIfPresent(sql, params, input, "basis_justification",      false);
        appendIfPresent(sql, params, input, "data_categories",          true);
        appendIfPresent(sql, params, input, "data_subject_categories",  true);
        appendIfPresent(sql, params, input, "processors",               true);
        appendIfPresent(sql, params, input, "cross_border_transfers",   true);
        appendIfPresent(sql, params, input, "linked_policy_ids",        true);
        appendIfPresent(sql, params, input, "security_measures",        false);
        appendIfPresent(sql, params, input, "retention_start_event",    false);

        if (input.containsKey("retention_period_days")) {
            sql.append(", retention_period_days = ?");
            params.add(parseOptionalInt(input, "retention_period_days"));
        }
        if (input.containsKey("dpo_id")) {
            sql.append(", dpo_id = ?");
            params.add(parseOptionalUUID(input, "dpo_id"));
        }
        if (input.containsKey("app_id")) {
            sql.append(", app_id = ?");
            params.add(parseOptionalUUID(input, "app_id"));
        }

        sql.append(" WHERE id = ?");
        params.add(entryId);

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql.toString());
            for (int i = 0; i < params.size(); i++) pstmt.setObject(i + 1, params.get(i));
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    private void appendIfPresent(StringBuilder sql, List<Object> params, JSONObject input, String field, boolean isJsonb) {
        if (!input.containsKey(field)) return;
        sql.append(", ").append(field).append(" = ?").append(isJsonb ? "::jsonb" : "");
        Object val = input.get(field);
        params.add(val != null ? val.toString() : null);
    }

    private void transitionStatus(UUID entryId, String newStatus) throws SQLException {
        String sql = "UPDATE ropa_entries SET status = ?, updated_at = NOW() WHERE id = ?";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setString(1, newStatus);
            pstmt.setObject(2, entryId);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    private void setDpoId(UUID entryId, UUID dpoId) throws SQLException {
        String sql = "UPDATE ropa_entries SET dpo_id = ?, updated_at = NOW() WHERE id = ?";
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, dpoId);
            pstmt.setObject(2, entryId);
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    public void snapshotToHistory(UUID entryId, int version, JSONObject snapshot, UUID changedBy) throws SQLException {
        // If snapshot is null (initial creation), read from DB via to_jsonb
        String sql = snapshot != null
                ? "INSERT INTO ropa_history (ropa_entry_id, version, snapshot, changed_by) VALUES (?,?,?::jsonb,?)"
                : "INSERT INTO ropa_history (ropa_entry_id, version, snapshot, changed_by) SELECT id, version, to_jsonb(ropa_entries), ? FROM ropa_entries WHERE id = ?";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            if (snapshot != null) {
                pstmt.setObject(1, entryId);
                pstmt.setInt(2, version);
                pstmt.setString(3, snapshot.toJSONString());
                pstmt.setObject(4, changedBy);
            } else {
                pstmt.setObject(1, changedBy);
                pstmt.setObject(2, entryId);
            }
            pstmt.executeUpdate();
        } finally {
            pool.cleanup(null, pstmt, conn);
        }
    }

    protected JSONObject getEntryById(UUID entryId) throws SQLException {
        String sql = "SELECT id, fiduciary_id, app_id, activity_name, purpose, legal_basis, " +
                "data_categories, data_subject_categories, retention_period_days, retention_start_event, " +
                "processors, cross_border_transfers, security_measures, dpo_id, linked_policy_ids, " +
                "source_purpose_id, status, version, created_at, updated_at, s7_clause, basis_justification, child_restricted FROM ropa_entries WHERE id = ?";

        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, entryId);
            rs = pstmt.executeQuery();
            return rs.next() ? mapEntry(rs) : null;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    private JSONArray listEntries(UUID fiduciaryId, String statusFilter, String legalBasisFilter,
                                   String appIdStr, boolean childOnly, int page, int limit) throws SQLException {
        StringBuilder sql = new StringBuilder(
                "SELECT r.id, r.fiduciary_id, r.app_id, r.activity_name, r.purpose, r.legal_basis, " +
                "r.data_categories, r.data_subject_categories, r.retention_period_days, r.retention_start_event, " +
                "r.processors, r.cross_border_transfers, r.security_measures, r.dpo_id, r.linked_policy_ids, " +
                "r.source_purpose_id, r.status, r.version, r.created_at, r.updated_at, r.s7_clause, r.basis_justification, r.child_restricted, " +
                "COUNT(*) FILTER (WHERE c.consent_granted = TRUE) AS consent_count, " +
                "COUNT(*) FILTER (WHERE c.consent_granted = FALSE) AS inactive_consent_count " +
                "FROM ropa_entries r " +
                "LEFT JOIN LATERAL (" +
                "  SELECT DISTINCT ON (cr.user_id) cr.user_id, (dp->>'consent_granted')::boolean AS consent_granted " +
                "  FROM consent_records cr, jsonb_array_elements(cr.data_point_consents) AS dp " +
                "  WHERE cr.fiduciary_id = r.fiduciary_id AND dp->>'data_point_id' = r.source_purpose_id " +
                "  ORDER BY cr.user_id, cr.created_at DESC" +
                ") c ON TRUE " +
                "WHERE r.fiduciary_id = ?");

        List<Object> params = new ArrayList<>();
        params.add(fiduciaryId);

        if (statusFilter != null && !statusFilter.isEmpty()) {
            sql.append(" AND r.status = ?");
            params.add(statusFilter);
        }
        if ("not_consent".equals(legalBasisFilter)) {
            sql.append(" AND r.legal_basis <> 'consent'"); // the legitimate-use register
        } else if (legalBasisFilter != null && !legalBasisFilter.isEmpty()) {
            sql.append(" AND r.legal_basis = ?");
            params.add(legalBasisFilter);
        }
        if (childOnly) sql.append(" AND r.child_restricted"); // purposes a child may not be given (DPDP s.9(3))
        if (appIdStr != null && !appIdStr.isEmpty()) {
            sql.append(" AND r.app_id = ?");
            try { params.add(UUID.fromString(appIdStr)); } catch (Exception ignored) {}
        }
        sql.append(" GROUP BY r.id ORDER BY r.created_at DESC LIMIT ? OFFSET ?");
        params.add(limit);
        params.add((page - 1) * limit);

        JSONArray result = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql.toString());
            for (int i = 0; i < params.size(); i++) pstmt.setObject(i + 1, params.get(i));
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject e = mapEntry(rs);
                e.put("consent_count", rs.getLong("consent_count"));
                e.put("inactive_consent_count", rs.getLong("inactive_consent_count"));
                result.add(e);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    private JSONArray getHistoryForEntry(UUID entryId) throws SQLException {
        String sql = "SELECT id, ropa_entry_id, version, snapshot, changed_by, changed_at " +
                "FROM ropa_history WHERE ropa_entry_id = ? ORDER BY version DESC";
        JSONArray history = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, entryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject h = new JSONObject();
                h.put("id", rs.getObject("id").toString());
                h.put("version", rs.getLong("version"));
                h.put("changed_by", rs.getObject("changed_by") != null ? rs.getObject("changed_by").toString() : null);
                h.put("changed_at", rs.getTimestamp("changed_at").toInstant().toString());
                String snap = rs.getString("snapshot");
                try { h.put("snapshot", new JSONParser().parse(snap)); }
                catch (Exception e) { h.put("snapshot", snap); }
                history.add(h);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return history;
    }

    private JSONObject mapEntry(ResultSet rs) throws SQLException {
        JSONObject e = new JSONObject();
        e.put("id",                     rs.getObject("id").toString());
        e.put("fiduciary_id",           rs.getObject("fiduciary_id").toString());
        e.put("app_id",                 rs.getObject("app_id") != null ? rs.getObject("app_id").toString() : null);
        e.put("activity_name",          rs.getString("activity_name"));
        e.put("purpose",                rs.getString("purpose"));
        e.put("legal_basis",            rs.getString("legal_basis"));
        e.put("data_categories",        rs.getString("data_categories"));
        e.put("data_subject_categories",rs.getString("data_subject_categories"));
        e.put("retention_period_days",  rs.getObject("retention_period_days") != null ? (long) rs.getInt("retention_period_days") : null);
        e.put("retention_start_event",  rs.getString("retention_start_event"));
        e.put("processors",             rs.getString("processors"));
        e.put("cross_border_transfers", rs.getString("cross_border_transfers"));
        e.put("security_measures",      rs.getString("security_measures"));
        e.put("dpo_id",                 rs.getObject("dpo_id") != null ? rs.getObject("dpo_id").toString() : null);
        e.put("linked_policy_ids",      rs.getString("linked_policy_ids"));
        e.put("source_purpose_id",      rs.getString("source_purpose_id"));
        e.put("status",                 rs.getString("status"));
        e.put("version",                rs.getLong("version"));
        e.put("created_at",             rs.getTimestamp("created_at").toInstant().toString());
        e.put("updated_at",             rs.getTimestamp("updated_at").toInstant().toString());
        e.put("s7_clause",              rs.getString("s7_clause"));
        e.put("basis_justification",    rs.getString("basis_justification"));
        e.put("child_restricted",       rs.getBoolean("child_restricted"));
        return e;
    }

    private long getConsentCountForEntry(UUID entryId, boolean active) throws SQLException {
        String sql = "SELECT COUNT(*) FROM ropa_entries r " +
                "JOIN LATERAL (" +
                "  SELECT DISTINCT ON (cr.user_id) cr.user_id, (dp->>'consent_granted')::boolean AS consent_granted " +
                "  FROM consent_records cr, jsonb_array_elements(cr.data_point_consents) AS dp " +
                "  WHERE cr.fiduciary_id = r.fiduciary_id AND dp->>'data_point_id' = r.source_purpose_id " +
                "  ORDER BY cr.user_id, cr.created_at DESC" +
                ") latest ON TRUE " +
                "WHERE r.id = ? AND latest.consent_granted = " + (active ? "TRUE" : "FALSE");
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, entryId);
            rs = pstmt.executeQuery();
            return rs.next() ? rs.getLong(1) : 0L;
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
    }

    private JSONArray listEntriesWithConsentCount(UUID fiduciaryId) throws SQLException {
        String sql = "SELECT r.id, r.fiduciary_id, r.app_id, r.activity_name, r.purpose, r.legal_basis, " +
                "r.data_categories, r.data_subject_categories, r.retention_period_days, r.retention_start_event, " +
                "r.processors, r.cross_border_transfers, r.security_measures, r.dpo_id, r.linked_policy_ids, " +
                "r.source_purpose_id, r.status, r.version, r.created_at, r.updated_at, r.s7_clause, r.basis_justification, r.child_restricted, " +
                "COUNT(*) FILTER (WHERE c.consent_granted = TRUE) AS consent_count, " +
                "COUNT(*) FILTER (WHERE c.consent_granted = FALSE) AS inactive_consent_count " +
                "FROM ropa_entries r " +
                "LEFT JOIN LATERAL (" +
                "  SELECT DISTINCT ON (cr.user_id) cr.user_id, (dp->>'consent_granted')::boolean AS consent_granted " +
                "  FROM consent_records cr, jsonb_array_elements(cr.data_point_consents) AS dp " +
                "  WHERE cr.fiduciary_id = r.fiduciary_id AND dp->>'data_point_id' = r.source_purpose_id " +
                "  ORDER BY cr.user_id, cr.created_at DESC" +
                ") c ON TRUE " +
                "WHERE r.fiduciary_id = ? AND r.status = 'active' " +
                "GROUP BY r.id " +
                "ORDER BY r.created_at DESC";
        JSONArray result = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, fiduciaryId);
            rs = pstmt.executeQuery();
            while (rs.next()) {
                JSONObject e = mapEntry(rs);
                e.put("consent_count", rs.getLong("consent_count"));
                e.put("inactive_consent_count", rs.getLong("inactive_consent_count"));
                result.add(e);
            }
        } finally {
            pool.cleanup(rs, pstmt, conn);
        }
        return result;
    }

    // --- Utility helpers ---

    /**
     * Blocks a non-ADMIN DPO/Operator from accessing ROPA entries for a fiduciary
     * other than their own. No-op for ADMIN or callers not authenticated as an
     * operator at all. Returns true (and sends a 403) if blocked; caller must
     * return immediately.
     */
    private boolean rejectIfNotOwnFiduciary(UUID targetFiduciaryId, HttpServletRequest req, HttpServletResponse res) throws SQLException {
        String callerRole = InputProcessor.getVerifiedRole(req);
        if (callerRole == null || "ADMIN".equalsIgnoreCase(callerRole)) {
            return false;
        }
        UUID loginUserId = InputProcessor.getAuthenticatedUserId(req);
        UUID callerFid = loginUserId != null ? getCallerFiduciaryId(loginUserId) : null;
        if (callerFid == null || !callerFid.equals(targetFiduciaryId)) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_FORBIDDEN, "Forbidden", "You may only access ROPA entries for your own fiduciary.", req.getRequestURI());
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

    private UUID requireUUID(JSONObject input, String field, HttpServletResponse res, HttpServletRequest req) {
        String val = (String) input.get(field);
        if (val == null || val.isEmpty()) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                    "'" + field + "' is required.", req.getRequestURI());
            return null;
        }
        try { return UUID.fromString(val); }
        catch (IllegalArgumentException e) {
            OutputProcessor.errorResponse(res, HttpServletResponse.SC_BAD_REQUEST, "Bad Request",
                    "Invalid UUID format for '" + field + "'.", req.getRequestURI());
            return null;
        }
    }

    private UUID parseOptionalUUID(JSONObject input, String field) {
        String val = (String) input.get(field);
        if (val == null || val.isEmpty()) return null;
        try { return UUID.fromString(val); } catch (Exception e) { return null; }
    }

    private Integer parseOptionalInt(JSONObject input, String field) {
        Object val = input.get(field);
        if (val == null) return null;
        if (val instanceof Long) return ((Long) val).intValue();
        try { return Integer.parseInt(val.toString()); } catch (Exception e) { return null; }
    }

    private String jsonStr(JSONObject input, String field, String defaultVal) {
        Object val = input.get(field);
        return val != null ? val.toString() : defaultVal;
    }

    private String s(JSONObject obj, String key) {
        Object val = obj.get(key);
        return val != null ? val.toString() : "";
    }

    @Override
    public boolean validate(String method, HttpServletRequest req, HttpServletResponse res) {
        return "POST".equalsIgnoreCase(method) && InputProcessor.validate(req, res);
    }

    // --- Policy activation on ROPA approval ---

    @SuppressWarnings("unchecked")
    private List<String> parseLinkedPolicyIds(Object val) {
        List<String> ids = new ArrayList<>();
        if (val == null) return ids;
        try {
            JSONArray arr = val instanceof JSONArray
                    ? (JSONArray) val
                    : (JSONArray) new JSONParser().parse(val.toString());
            for (Object o : arr) if (o != null) ids.add(o.toString());
        } catch (Exception ignored) {}
        return ids;
    }

    /** The purposes whose legal basis changes when {@code newest} replaces the live version; empty when nothing is live yet. */
    private static List<String> basisChanges(Connection conn, String policyId, UUID fiduciaryId, String newest) {
        Savepoint sp = null; // a failed read must not abort the activation's transaction
        try { sp = conn.setSavepoint(); } catch (SQLException ignored) {}
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT status, policy_content FROM consent_policies WHERE id = ? AND fiduciary_id = ? " +
                "AND ((status = 'ACTIVE') OR (status = 'UNDER_REVIEW' AND version = ?)) ORDER BY created_at DESC")) {
            ps.setString(1, policyId); ps.setObject(2, fiduciaryId); ps.setString(3, newest);
            JSONObject live = null, next = null;
            try (ResultSet r = ps.executeQuery()) {
                while (r.next()) {
                    JSONObject content = (JSONObject) new JSONParser().parse(r.getString("policy_content"));
                    if ("ACTIVE".equals(r.getString("status"))) { if (live == null) live = content; }
                    else next = content;
                }
            }
            List<String> out = new ArrayList<>();
            if (live != null && next != null) for (String c : LegalBasis.changes(live, next)) out.add("version " + newest + ", " + c);
            return out;
        } catch (Exception e) {
            if (sp != null) try { conn.rollback(sp); } catch (SQLException ignored) {}
            System.err.println("Legal basis changes not read for " + policyId + ": " + e.getMessage());
            return new ArrayList<>();
        }
    }

    /** @return why a complete policy was not made live, or null */
    String activatePolicyIfComplete(String policyId, UUID fiduciaryId) {
        String countSql = "SELECT COUNT(*) FROM ropa_entries " +
                "WHERE linked_policy_ids @> ?::jsonb AND fiduciary_id = ? " +
                "AND status NOT IN ('active', 'retired')";
        String activateSql = "UPDATE consent_policies SET status = 'ACTIVE', last_updated_at = NOW() " +
                "WHERE id = ? AND status = 'UNDER_REVIEW'";
        PoolDB pool = null;
        Connection conn = null; PreparedStatement pstmt = null; ResultSet rs = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(countSql);
            pstmt.setString(1, "[\"" + policyId + "\"]");
            pstmt.setObject(2, fiduciaryId);
            rs = pstmt.executeQuery();
            if (rs.next() && rs.getLong(1) == 0) {
                pool.cleanup(rs, pstmt, null);
                rs = null; pstmt = null;
                // A new version supersedes the one that is live: archive it as the new one goes live, together.
                conn.setAutoCommit(false);
                int archived, activated;
                List<String> basisChanges = new ArrayList<>();
                try {
                    // Only the newest version under review goes live; the live one and any older version still under review are superseded.
                    String newest = null;
                    try (PreparedStatement nv = conn.prepareStatement(
                            "SELECT version FROM consent_policies WHERE id = ? AND fiduciary_id = ? AND status = 'UNDER_REVIEW' ORDER BY created_at DESC, effective_date DESC LIMIT 1")) {
                        nv.setString(1, policyId); nv.setObject(2, fiduciaryId);
                        try (ResultSet nr = nv.executeQuery()) { if (nr.next()) newest = nr.getString(1); }
                    }
                    org.tsicoop.dpdpcms.util.PersonaStore.Refusal refusal = newest == null ? null
                            : org.tsicoop.dpdpcms.util.PersonaStore.checkActivation(conn, fiduciaryId, policyId, newest);
                    if (refusal != null) {
                        conn.rollback();
                        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE,
                                fiduciaryId, "POLICY_ACTIVATION_REFUSED", "policy:" + policyId + ", " + refusal.message);
                        return refusal.message;
                    }
                    if (newest != null) basisChanges = basisChanges(conn, policyId, fiduciaryId, newest);
                    if (newest == null) { archived = 0; activated = 0; }
                    else {
                        // "Ask everyone again" chosen for a version that this one overtakes before it went live still applies.
                        try (PreparedStatement ak = conn.prepareStatement(
                                "UPDATE consent_policies n SET ask_everyone_again = TRUE, ask_again_reason = o.ask_again_reason FROM " +
                                "(SELECT ask_again_reason FROM consent_policies WHERE id = ? AND fiduciary_id = ? AND status = 'UNDER_REVIEW' AND version <> ? AND ask_everyone_again ORDER BY created_at DESC LIMIT 1) o " +
                                "WHERE n.id = ? AND n.fiduciary_id = ? AND n.version = ? AND NOT n.ask_everyone_again")) {
                            ak.setString(1, policyId); ak.setObject(2, fiduciaryId); ak.setString(3, newest);
                            ak.setString(4, policyId); ak.setObject(5, fiduciaryId); ak.setString(6, newest);
                            ak.executeUpdate();
                        }
                        try (PreparedStatement ar = conn.prepareStatement(
                                "UPDATE consent_policies SET status = 'ARCHIVED', last_updated_at = NOW() WHERE id = ? AND fiduciary_id = ? AND status IN ('ACTIVE', 'UNDER_REVIEW') AND version <> ?")) {
                            ar.setString(1, policyId); ar.setObject(2, fiduciaryId); ar.setString(3, newest);
                            archived = ar.executeUpdate();
                        }
                        pstmt = conn.prepareStatement("UPDATE consent_policies SET status = 'ACTIVE', went_live_at = clock_timestamp(), last_updated_at = NOW() WHERE id = ? AND fiduciary_id = ? AND version = ? AND status = 'UNDER_REVIEW'");
                        pstmt.setString(1, policyId); pstmt.setObject(2, fiduciaryId); pstmt.setString(3, newest);
                        activated = pstmt.executeUpdate();
                    }
                    if (activated > 0) {
                        // Activities for purposes the DPO has closed leave the register with the old version.
                        try (PreparedStatement rt = conn.prepareStatement(
                                "UPDATE ropa_entries SET status = 'retired', updated_at = NOW() WHERE fiduciary_id = ? AND status <> 'retired' AND linked_policy_ids @> ?::jsonb " +
                                "AND source_purpose_id IN (SELECT purpose_id FROM purpose_states WHERE fiduciary_id = ? AND state = 'CLOSED') " +
                                "AND NOT EXISTS (SELECT 1 FROM consent_policies cp, jsonb_each(cp.policy_content) l(lang, block), jsonb_array_elements(CASE WHEN jsonb_typeof(l.block -> 'data_processing_purposes') = 'array' THEN l.block -> 'data_processing_purposes' ELSE '[]'::jsonb END) pu " +
                                "WHERE cp.id = ? AND cp.fiduciary_id = ? AND cp.status = 'ACTIVE' AND pu ->> 'id' = ropa_entries.source_purpose_id)")) {
                            rt.setObject(1, fiduciaryId); rt.setString(2, "[\"" + policyId + "\"]"); rt.setObject(3, fiduciaryId); rt.setString(4, policyId); rt.setObject(5, fiduciaryId);
                            rt.executeUpdate();
                        }
                    }
                    conn.commit();
                } catch (SQLException ex) { conn.rollback(); throw ex; }
                finally { conn.setAutoCommit(true); }
                PolicyCache.removeAll(policyId); // status changed by id only: evict every version
                if (archived > 0) {
                    new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE,
                            fiduciaryId, "POLICY_SUPERSEDED", "policy:" + policyId + ", versions archived: " + archived);
                }
                if (activated > 0) {
                    new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE,
                            fiduciaryId, "POLICY_ACTIVATED_BY_DPO", "policy:" + policyId);
                    // One event for each purpose whose legal basis (type or s.7 clause) differs from the version it replaces.
                    for (String change : basisChanges) {
                        new Audit().logEventAsync("DPO", fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE,
                                fiduciaryId, "LEGAL_BASIS_CHANGED", "policy:" + policyId + ", " + change);
                    }
                    // One signed event to the fiduciary when the new version asks anyone to answer again; the fiduciary's own
                    // systems decide how to reach its principals (the CMS holds no contact details for them).
                    try {
                        JSONObject again = org.tsicoop.dpdpcms.util.ReconsentStore.onActivation(fiduciaryId, policyId);
                        if (again != null) org.tsicoop.dpdpcms.framework.WebhookDispatcher.dispatch(fiduciaryId.toString(), "NOTIFICATION", "policy_reconsent_required", again);
                    } catch (Exception ex) {
                        System.err.println("Re-consent event not sent for " + policyId + ": " + ex.getMessage());
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Policy activation check failed for " + policyId + ": " + e.getMessage());
        } finally {
            if (pool != null) try { pool.cleanup(rs, pstmt, conn); } catch (Exception ignored) {}
        }
        return null;
    }
}
