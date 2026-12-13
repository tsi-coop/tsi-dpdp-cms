package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/**
 * A parent or lawful guardian acting for a person on something other than consent. The application may name the
 * verification it acted under ({@code verification_log_id}); it is optional.
 */
public final class GuardianActions {
    private GuardianActions() {}

    public static final String FIELD = "verification_log_id";

    public static final String WITHDRAWAL = "WITHDRAWAL";
    public static final String ERASURE = "ERASURE";
    public static final String GRIEVANCE = "GRIEVANCE";
    public static final String RIGHTS_REQUEST = "RIGHTS_REQUEST";

    /**
     * May this verification be named for an action on this person? It has to be theirs: a parent's for a child, or the
     * current lawful guardian's.
     *
     * @param ownSignIn the caller is the principal, not the application or staff
     * @return the problem, or null (also when none is named)
     */
    public static String problem(Connection conn, boolean ownSignIn, UUID fiduciaryId, String userId, String logId) throws SQLException {
        if (logId == null || logId.isEmpty()) return null;
        if (ownSignIn) return "'verification_log_id' is for the application acting for a parent or guardian, not for your own sign-in";
        UUID id;
        try { id = UUID.fromString(logId); } catch (IllegalArgumentException e) { return "'verification_log_id' is not a valid id"; }
        String relationship;
        try (PreparedStatement p = conn.prepareStatement("SELECT relationship FROM parental_verification_logs " +
                "WHERE id = ? AND child_principal_id = ? AND fiduciary_id = ? AND verified_at IS NOT NULL")) {
            p.setObject(1, id);
            p.setString(2, userId);
            p.setObject(3, fiduciaryId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return "'verification_log_id' is not a verification of a parent or guardian of this person";
                relationship = r.getString(1);
            }
        }
        if (Guardianship.LAWFUL_GUARDIAN.equals(relationship)) {
            GuardianshipStore.State state = GuardianshipStore.load(conn, fiduciaryId, userId);
            return GuardianshipStore.whose(conn, state, fiduciaryId, userId, logId)[0] ? null
                    : "that guardian verification no longer applies: the guardianship has ended or another guardian is on record";
        }
        return GuardianshipStore.isChild(conn, fiduciaryId, userId) ? null : "that verification is a parent's, and this person is not recorded as a child";
    }

    /** Notes the verification an action was taken under. Nothing is written when none was named. */
    public static void record(Connection conn, String action, Object subjectId, String logId) throws SQLException {
        if (logId == null || logId.isEmpty() || subjectId == null) return;
        try (PreparedStatement p = conn.prepareStatement("INSERT INTO guardian_actions (subject_id, action, verification_log_id) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")) {
            p.setObject(1, UUID.fromString(subjectId.toString()));
            p.setString(2, action);
            p.setObject(3, UUID.fromString(logId));
            p.executeUpdate();
        }
    }

    /** The parent or guardian who acted on this grievance, request or record; null when none was named. */
    @SuppressWarnings("unchecked")
    public static JSONObject actedBy(Connection conn, UUID subjectId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT l.guardian_principal_id, l.relationship, l.id " +
                "FROM guardian_actions a JOIN parental_verification_logs l ON l.id = a.verification_log_id WHERE a.subject_id = ?")) {
            p.setObject(1, subjectId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return null;
                JSONObject out = new JSONObject();
                out.put("guardian_principal_id", r.getString(1));
                out.put("relationship", r.getString(2));
                out.put(FIELD, r.getString(3));
                return out;
            }
        }
    }

    /**
     * The GUARDIAN_ACTIONS export: every withdrawal, erasure, grievance and rights request of a child or a person with
     * a lawful guardian, and any other that names a verification. Parameters: fiduciary id, from, to.
     */
    public static final String REPORT_SQL =
            "WITH acted AS (" +
            "  SELECT id, fiduciary_id, user_id, CASE consent_mechanism WHEN '" + Constants.ACTION_ERASURE_REQUEST + "' THEN '" + ERASURE + "' ELSE '" + WITHDRAWAL + "' END AS action, " +
            "         capture_mechanism AS channel, NULL::text AS reference, timestamp AS acted_at FROM consent_records " +
            "   WHERE consent_mechanism IN ('" + Constants.ACTION_CONSENT_WITHDRAWN + "', '" + Constants.ACTION_ERASURE_REQUEST + "') " +
            "  UNION ALL SELECT id, fiduciary_id, user_id, '" + GRIEVANCE + "', channel, reference_number, submission_timestamp FROM grievances " +
            "  UNION ALL SELECT id, fiduciary_id, user_id, '" + RIGHTS_REQUEST + "', channel, reference_number, submission_timestamp FROM rights_requests" +
            ") SELECT x.acted_at, x.action, x.user_id AS principal, x.channel, x.reference, " +
            "  l.guardian_principal_id AS guardian, l.relationship, a.verification_log_id, " +
            "  CASE WHEN a.subject_id IS NULL THEN 'NO_GUARDIAN_NAMED' ELSE 'GUARDIAN_NAMED' END AS finding " +
            "FROM acted x " +
            "LEFT JOIN guardian_actions a ON a.subject_id = x.id " +
            "LEFT JOIN parental_verification_logs l ON l.id = a.verification_log_id " +
            "LEFT JOIN data_principal d ON d.fiduciary_id = x.fiduciary_id AND d.user_id = x.user_id " +
            "WHERE x.fiduciary_id = ? AND x.acted_at BETWEEN ? AND ? " +
            "  AND (a.subject_id IS NOT NULL OR d.age_category = '" + Constants.AGE_MINOR + "' OR d.guardianship_status IS NOT NULL) " +
            "ORDER BY x.acted_at DESC";
}
