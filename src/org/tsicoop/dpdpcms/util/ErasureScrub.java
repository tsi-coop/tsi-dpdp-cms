package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/**
 * What the CMS clears from its own records when a person's data is erased.
 *
 * The decision (v0.7): the CMS keeps the person's opaque ID on consent records, purge requests and audit entries, as proof
 * of notice, consent and erasure (DPDP s.6(10)). It does not pseudonymise them. What it clears is free text and files that
 * can hold the person's details: grievance subjects, descriptions, attachments and feedback comments; rights request
 * descriptions and the summaries given on access requests; nominee details; guardian proof. The rows stay, with the ID, reference, dates and status, so the record
 * still shows the request existed and how it was handled.
 *
 * Open grievances and rights requests are left alone until they close, so the DPO can still handle them; closing one
 * runs this again. Nothing is cleared while the person is under an active legal hold; releasing the hold runs this again.
 * Every run is safe to repeat.
 */
public final class ErasureScrub {
    private ErasureScrub() {}

    public static final String ERASED_TEXT = "[Erased at the person's request]";

    /** What one run cleared. */
    public static final class Result {
        public boolean held;
        public int grievances, attachments, rightsRequests, nominations, guardianProofs;
        public int total() { return grievances + attachments + rightsRequests + nominations + guardianProofs; }
    }

    /** True if the person's latest consent record at this fiduciary is an erasure. */
    public static boolean erasureStands(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement(
                "SELECT consent_mechanism FROM consent_records WHERE user_id = ? AND fiduciary_id = ? ORDER BY timestamp DESC LIMIT 1")) {
            p.setString(1, userId); p.setObject(2, fiduciaryId);
            try (ResultSet r = p.executeQuery()) { return r.next() && "ERASURE_REQUEST".equals(r.getString(1)); }
        }
    }

    static boolean underLegalHold(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement(
                "SELECT 1 FROM legal_holds WHERE user_id = ? AND fiduciary_id = ? AND released_at IS NULL AND valid_until > NOW()")) {
            p.setString(1, userId); p.setObject(2, fiduciaryId);
            try (ResultSet r = p.executeQuery()) { return r.next(); }
        }
    }

    /** Clears the person's content, in one transaction. Does not check that an erasure stands: callers do. */
    public static Result scrub(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        Result out = new Result();
        if (underLegalHold(conn, fiduciaryId, userId)) { out.held = true; return out; }
        boolean auto = conn.getAutoCommit();
        conn.setAutoCommit(false);
        try {
            String closedGrievances = "SELECT id FROM grievances WHERE user_id = ? AND fiduciary_id = ? AND status IN ('RESOLVED', 'CLOSED')";
            out.attachments = update(conn, "DELETE FROM grievance_attachments WHERE grievance_id IN (" + closedGrievances + ")", userId, fiduciaryId);
            out.grievances = update(conn,
                    "UPDATE grievances SET subject = ?, description = ?, feedback_comment = NULL, attachments = '[]'::jsonb, last_updated_at = NOW() " +
                    "WHERE user_id = ? AND fiduciary_id = ? AND status IN ('RESOLVED', 'CLOSED') " +
                    "AND (description IS DISTINCT FROM ? OR feedback_comment IS NOT NULL OR COALESCE(attachments::text, '[]') <> '[]')",
                    ERASED_TEXT, ERASED_TEXT, userId, fiduciaryId, ERASED_TEXT);
            out.rightsRequests = update(conn,
                    "UPDATE rights_requests SET description = ?, outcome_note = CASE WHEN type = 'ACCESS' AND outcome_note IS NOT NULL THEN ? ELSE outcome_note END, last_updated_at = NOW() " +
                    "WHERE user_id = ? AND fiduciary_id = ? AND status IN ('FULFILLED', 'REJECTED') " +
                    "AND (description IS DISTINCT FROM ? OR (type = 'ACCESS' AND outcome_note IS NOT NULL AND outcome_note IS DISTINCT FROM ?))",
                    ERASED_TEXT, ERASED_TEXT, userId, fiduciaryId, ERASED_TEXT, ERASED_TEXT);
            out.nominations = update(conn, "DELETE FROM nominations WHERE user_id = ? AND fiduciary_id = ?", userId, fiduciaryId);
            out.guardianProofs = update(conn,
                    "UPDATE parental_verification_logs SET proof_metadata = '{}'::jsonb " +
                    "WHERE (child_principal_id = ? OR guardian_principal_id = ?) AND fiduciary_id = ? AND proof_metadata IS NOT NULL AND proof_metadata::text <> '{}'",
                    userId, userId, fiduciaryId);
            conn.commit();
        } catch (SQLException e) {
            conn.rollback();
            throw e;
        } finally {
            conn.setAutoCommit(auto);
        }
        return out;
    }

    /**
     * Runs the scrub if the person's erasure stands, and audits what was cleared (counts only). Never throws: a failure is
     * logged and the next trigger (a closure or a hold release) tries again.
     */
    public static Result runIfErased(UUID fiduciaryId, String userId) {
        if (fiduciaryId == null || userId == null) return null;
        PoolDB pool;
        Connection conn = null;
        Result r = null;
        try {
            pool = new PoolDB();
        } catch (Exception e) {
            System.err.println("[ERROR] ErasureScrub: " + e.getMessage());
            return null;
        }
        try {
            conn = pool.getConnection();
            if (!erasureStands(conn, fiduciaryId, userId)) return null;
            r = scrub(conn, fiduciaryId, userId);
        } catch (Exception e) {
            System.err.println("[ERROR] ErasureScrub: " + e.getMessage());
            return null;
        } finally {
            pool.cleanup(null, null, conn);
        }
        if (r.held || r.total() > 0) {
            JSONObject ctx = new JSONObject();
            ctx.put("held_by_legal_hold", r.held);
            ctx.put("grievances", (long) r.grievances);
            ctx.put("grievance_attachments", (long) r.attachments);
            ctx.put("rights_requests", (long) r.rightsRequests);
            ctx.put("nominations", (long) r.nominations);
            ctx.put("guardian_proofs", (long) r.guardianProofs);
            new Audit().logEventAsync(userId, fiduciaryId, Constants.SERVICE_TYPE_SYSTEM, null, Constants.ACTION_PERSONAL_CONTENT_ERASED, ctx.toJSONString());
        }
        return r;
    }

    private static int update(Connection conn, String sql, Object... params) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) p.setObject(i + 1, params[i]);
            return p.executeUpdate();
        }
    }
}
