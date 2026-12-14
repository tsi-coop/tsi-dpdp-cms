package org.tsicoop.dpdpcms.service.v1;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.util.*;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Loads consents people gave before the Act, so that processing may continue until they withdraw and they can be
 * sent the notice s.5(2) asks for. A loaded record is marked EARLIER_CONSENT and keeps the original date; it never
 * replaces anything the CMS already holds for the person, so loading the same file again is safe.
 */
final class EarlierConsents {

    private enum Status { READY, LOADED, SKIPPED, FAILED }

    private final UUID fiduciaryId, actorId;
    private final String policyId, policyVersion, loadId, fileName;
    private final JSONObject policy;
    private final Set<String> closed;
    private final boolean dryRun;
    private final Consent consent = new Consent();

    EarlierConsents(UUID fiduciaryId, UUID actorId, String policyId, String policyVersion, JSONObject policy,
                    String loadId, String fileName, boolean dryRun) throws SQLException {
        this.fiduciaryId = fiduciaryId;
        this.actorId = actorId;
        this.policyId = policyId;
        this.policyVersion = policyVersion;
        this.policy = policy;
        this.loadId = loadId;
        this.fileName = fileName;
        this.dryRun = dryRun;
        this.closed = consent.getClosedPurposes(fiduciaryId);
    }

    /** One result per person, in the order sent. One person's problem does not stop the others. */
    @SuppressWarnings("unchecked")
    JSONArray process(JSONArray people) {
        JSONArray results = new JSONArray();
        for (Object o : people) {
            JSONObject person = o instanceof JSONObject ? (JSONObject) o : new JSONObject();
            JSONObject result = new JSONObject();
            result.put("customer_id", person.get("customer_id"));
            try {
                one(person, result);
            } catch (Exception e) {
                e.printStackTrace();
                set(result, Status.FAILED, "could not be loaded; see the server log");
            }
            results.add(result);
        }
        return results;
    }

    @SuppressWarnings("unchecked")
    private void one(JSONObject person, JSONObject result) throws Exception {
        String problem = EarlierConsentRules.problem(person, policy, closed, LocalDate.now());
        if (problem != null) { set(result, Status.FAILED, problem); return; }
        String userId = ((String) person.get("customer_id")).trim();
        String language = EarlierConsentRules.language(person);
        JSONArray entries = new JSONArray();
        for (Object o : (JSONArray) person.get("purposes")) {
            JSONObject p = (JSONObject) o;
            JSONObject e = new JSONObject();
            e.put("data_point_id", p.get("purpose_id"));
            e.put("purpose_agreed_to", p.get("purpose_id"));
            e.put("consent_granted", true);
            e.put("original_consent_date", ((String) p.get("consent_date")).trim());
            entries.add(e);
        }

        boolean written = false, held = false, loadedEarlier = false;
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            if (!dryRun) PrincipalLock.acquire(conn, fiduciaryId, userId);

            String firstMechanism = null;
            try (PreparedStatement q = conn.prepareStatement("SELECT capture_mechanism FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at LIMIT 1")) {
                q.setObject(1, fiduciaryId);
                q.setString(2, userId);
                try (ResultSet r = q.executeQuery()) {
                    if (r.next()) { held = true; firstMechanism = r.getString(1); }
                }
            }
            if (held) {
                loadedEarlier = CaptureMechanism.EARLIER_CONSENT.equals(firstMechanism);
                conn.rollback();
            } else {
                GuardianshipStore.State guardianship = GuardianshipStore.load(conn, fiduciaryId, userId);
                if (Guardianship.PENDING.equals(guardianship.status) || Guardianship.VERIFIED.equals(guardianship.status)) {
                    set(result, Status.FAILED, "has a lawful guardian, so the guardian's consent is needed");
                    conn.rollback();
                    return;
                }
                boolean declaredChild = Boolean.TRUE.equals(person.get("is_child"));
                if (declaredChild || isMinor(conn, userId)) {
                    List<String> restricted = ChildRestriction.grantedAmong(ChildRestriction.restricted(policy), entries);
                    if (!restricted.isEmpty()) {
                        set(result, Status.FAILED, "is a child, and these purposes may not be done to a child: " + String.join(", ", restricted));
                        conn.rollback();
                        return;
                    }
                }
                if (dryRun) {
                    set(result, Status.READY, null);
                    conn.rollback();
                    return;
                }
                write(conn, userId, language, entries, declaredChild);
                conn.commit();
                written = true;
            }
        } catch (Exception e) {
            if (conn != null) conn.rollback();
            throw e;
        } finally {
            pool.cleanup(null, null, conn);
        }

        if (written) {
            set(result, Status.LOADED, null);
            if (!sendNotice(userId)) result.put("reason", "loaded, but the notice was not sent; load the file again to send it");
        } else if (held) {
            // A load that stopped between saving the record and sending the notice is finished by loading the file again.
            if (!dryRun && loadedEarlier && !noticeSent(userId) && sendNotice(userId)) set(result, Status.SKIPPED, "already loaded; the missing notice has now been sent");
            else set(result, Status.SKIPPED, "the CMS already has a consent record for this person");
        }
    }

    @SuppressWarnings("unchecked")
    private void write(Connection conn, String userId, String language, JSONArray entries, boolean declaredChild) throws Exception {
        JSONObject metadata = new JSONObject();
        metadata.put("load_id", loadId);
        metadata.put("file_name", fileName);
        metadata.put("loaded_by", actorId == null ? null : actorId.toString());
        Consent.Written written = consent.recordOn(conn, userId, fiduciaryId, policyId, policyVersion, policy, "IN", language,
                Constants.ACTION_CONSENT_GIVEN, Constants.ACTION_CONSENT_GIVEN, "0.0.0.0", "CMS earlier consent load", entries,
                null, null, CaptureMechanism.EARLIER_CONSENT, metadata.toJSONString(), null);

        if (declaredChild) {
            try (PreparedStatement p = conn.prepareStatement("UPDATE data_principal SET age_category = 'MINOR', verification_status = 'PENDING' WHERE fiduciary_id = ? AND user_id = ? AND age_category IS DISTINCT FROM 'MINOR'")) {
                p.setObject(1, fiduciaryId);
                p.setString(2, userId);
                p.executeUpdate();
            }
        }

        // Saved with the record: both or neither.
        JSONObject audit = new JSONObject();
        audit.put("policy_id", policyId);
        audit.put("policy_version", policyVersion);
        audit.put("consent_record_id", written.id.toString());
        audit.put("data_point_consents", written.entries);
        audit.put("capture_mechanism", CaptureMechanism.EARLIER_CONSENT);
        audit.put("load_id", loadId);
        if (declaredChild) audit.put("declared_child", true);
        new Audit().logWithin(conn, userId, fiduciaryId, Constants.SERVICE_TYPE_DPO_CONSOLE, actorId, Constants.ACTION_CONSENT_GIVEN, audit.toJSONString());
    }

    private boolean isMinor(Connection conn, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT 1 FROM data_principal WHERE fiduciary_id = ? AND user_id = ? AND age_category = 'MINOR'")) {
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) { return r.next(); }
        }
    }

    private boolean sendNotice(String userId) {
        try {
            new CESService().insertNotification("PRINCIPAL", userId, fiduciaryId.toString(), Constants.NOTIF_EARLIER_CONSENT);
            return true;
        } catch (SQLException e) {
            e.printStackTrace();
            return false;
        }
    }

    private boolean noticeSent(String userId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("SELECT 1 FROM notifications WHERE fiduciary_id = ? AND recipient_id = ? AND notification_type = ?")) {
                p.setObject(1, fiduciaryId);
                p.setString(2, userId);
                p.setString(3, Constants.NOTIF_EARLIER_CONSENT);
                try (ResultSet r = p.executeQuery()) { return r.next(); }
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
    }

    /** What has been loaded, newest first. A record changed since (a withdrawal) still counts: it was loaded. */
    @SuppressWarnings("unchecked")
    static JSONArray loads(UUID fiduciaryId) throws SQLException {
        JSONArray out = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("SELECT client_metadata->>'load_id' AS load_id, MAX(client_metadata->>'file_name') AS file_name, " +
                    "MIN(created_at) AS loaded_at, COUNT(*) AS loaded FROM consent_records WHERE fiduciary_id = ? AND capture_mechanism = ? " +
                    "GROUP BY 1 ORDER BY 3 DESC LIMIT 20")) {
                p.setObject(1, fiduciaryId);
                p.setString(2, CaptureMechanism.EARLIER_CONSENT);
                try (ResultSet r = p.executeQuery()) {
                    while (r.next()) {
                        JSONObject load = new JSONObject();
                        load.put("load_id", r.getString("load_id"));
                        load.put("file_name", r.getString("file_name"));
                        load.put("loaded_at", r.getTimestamp("loaded_at").toInstant().toString());
                        load.put("loaded", r.getLong("loaded"));
                        out.add(load);
                    }
                }
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static void set(JSONObject result, Status status, String reason) {
        result.put("status", status.name());
        if (reason != null) result.put("reason", reason);
    }
}
