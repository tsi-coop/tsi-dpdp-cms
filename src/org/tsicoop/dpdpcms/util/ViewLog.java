package org.tsicoop.dpdpcms.util;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.framework.InputProcessor;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Who looked at personal data (DPDP r.6(1)(c)). The request filter calls this after every read below that succeeded, so no
 * service has to do it itself. The entry holds who, what was opened and the customer number, never the data shown. A list
 * is one entry. People reading their own data are not logged, and nor is the yes/no consent check.
 */
public final class ViewLog {
    private ViewLog() {}

    public static final String ACTION = "PERSONAL_DATA_VIEWED";
    /** Stands in the user column when what was opened is not about one person. */
    public static final String SEVERAL = "(list)";

    /** Reads by console users. */
    private static final Set<String> READS = Set.of(
            "consent.get_active_consent", "consent.get_consent_record_details", "consent.list_consent_history",
            "consent.list_principals", "consent.minor_guardian_audit",
            "grievance.get_grievance", "grievance.get_grievance_attachment", "grievance.list_grievances", "grievance.list_user_grievances",
            "rights.get_rights_request", "rights.list_rights_requests", "rights.list_user_rights_requests", "rights.list_nominations",
            "compliance.get_purge_request", "compliance.list_purge_requests", "compliance.list_legal_holds", "compliance.list_retention_reviews",
            "breach.get_breach", "breach.download_breach_report", "job.download_file");

    /** Of those, the ones a connected system can use to read a person's records. */
    private static final Set<String> SYSTEM_READS = Set.of(
            "consent.get_active_consent", "consent.get_consent_record_details", "consent.list_consent_history",
            "grievance.get_grievance", "grievance.get_grievance_attachment", "grievance.list_user_grievances",
            "rights.get_rights_request", "rights.list_user_rights_requests", "rights.list_nominations");

    /** Where to find whose record it is, when the request names only the record. */
    private static final Map<String, String[]> OWNER = Map.of(
            "consent.get_consent_record_details", new String[]{"record_id", "SELECT user_id, fiduciary_id FROM consent_records WHERE id = ?"},
            "grievance.get_grievance", new String[]{"grievance_id", "SELECT user_id, fiduciary_id FROM grievances WHERE id = ?"},
            "grievance.get_grievance_attachment", new String[]{"attachment_id",
                    "SELECT g.user_id, g.fiduciary_id FROM grievance_attachments a JOIN grievances g ON g.id = a.grievance_id WHERE a.id = ?"},
            "rights.get_rights_request", new String[]{"request_id", "SELECT user_id, fiduciary_id FROM rights_requests WHERE id = ?"},
            "compliance.get_purge_request", new String[]{"id", "SELECT user_id, fiduciary_id FROM purge_requests WHERE id = ?"});

    /** Records the view. Never throws and never changes the answer already given. */
    @SuppressWarnings("unchecked")
    public static void record(HttpServletRequest req, HttpServletResponse res, String service, String func) {
        try {
            if (res.getStatus() >= 300 || func == null) return;
            String read = service + "." + func.toLowerCase();
            if (!READS.contains(read)) return;
            if (InputProcessor.getPrincipalSubject(req) != null) return;          // the person's own data
            boolean staff = InputProcessor.getVerifiedRole(req) != null;
            if (!staff && !SYSTEM_READS.contains(read)) return;

            JSONObject input = "job.download_file".equals(read) ? new JSONObject() : InputProcessor.getInput(req);
            UUID fiduciary = staff && InputProcessor.isAdminCaller(req) ? uuid(input.get("fiduciary_id")) : InputProcessor.getCallerFiduciaryId(req);
            String user = input.get("user_id") instanceof String ? (String) input.get("user_id") : null;
            JSONObject context = new JSONObject();
            context.put("viewed", read);
            for (String key : new String[]{"record_id", "grievance_id", "attachment_id", "request_id", "id"}) {
                if (input.get(key) instanceof String) context.put(key, input.get(key));
            }

            UUID by = staff ? InputProcessor.getAuthenticatedUserId(req) : null;
            PoolDB pool = new PoolDB();
            Connection conn = pool.getConnection();
            try {
                String[] owner = OWNER.get(read);
                if (owner != null && uuid(input.get(owner[0])) != null) {
                    String[] found = row(conn, owner[1], uuid(input.get(owner[0])));
                    if (found != null) { user = found[0]; if (fiduciary == null) fiduciary = uuid(found[1]); }
                }
                if ("job.download_file".equals(read)) {
                    UUID job = uuid(req.getParameter("job_id"));
                    String[] found = job == null ? null : row(conn, "SELECT subtype, fiduciary_id FROM jobs WHERE id = ?", job);
                    context.put("job_id", String.valueOf(job));
                    if (found != null) { context.put("report", found[0]); fiduciary = uuid(found[1]); }
                }
                if (!staff) {
                    String[] app = row(conn, "SELECT app_id, app_id FROM api_keys WHERE id = ?", uuid(req.getHeader("X-API-Key")));
                    by = app == null ? null : uuid(app[0]);
                }
            } finally {
                pool.cleanup(null, null, conn);
            }
            new Audit().logEventAsync(user == null || user.isBlank() ? SEVERAL : user, fiduciary,
                    staff ? Constants.SERVICE_TYPE_DPO_CONSOLE : Constants.SERVICE_TYPE_APP, by, ACTION, context.toJSONString());
        } catch (Exception e) {
            System.err.println("[ERROR] ViewLog: " + e.getMessage());
        }
    }

    private static String[] row(Connection conn, String sql, UUID id) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement(sql)) {
            p.setObject(1, id);
            try (ResultSet r = p.executeQuery()) { return r.next() ? new String[]{r.getString(1), r.getString(2)} : null; }
        }
    }

    private static UUID uuid(Object value) {
        try { return value == null ? null : UUID.fromString(value.toString()); }
        catch (IllegalArgumentException e) { return null; }
    }
}
