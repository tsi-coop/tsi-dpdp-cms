package org.tsicoop.dpdpcms.ces;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.framework.WebhookDispatcher;
import org.tsicoop.dpdpcms.service.v1.App;
import org.tsicoop.dpdpcms.service.v1.Audit;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.ExpiryDates;
import org.tsicoop.dpdpcms.util.LegalBasis;
import org.tsicoop.dpdpcms.util.PrincipalLock;
import org.tsicoop.dpdpcms.util.PolicyBlock;
import org.tsicoop.dpdpcms.util.RetentionDue;

import java.sql.*;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.UUID;

/**
 * CESService implements the compliance business logic.
 */
public class CESService {

    public CESService(){
    }

    /**
     * Fetches a fixed number of active principal IDs using limit and offset.
     */
    public List<JSONObject> getPrincipalsBatch( UUID fiduciaryId,
                                                String target,
                                                int limit,
                                                int offset) throws SQLException {
        List<JSONObject> principals = new ArrayList<JSONObject>();
        String sql = null;
        boolean targetFiltered = target != null && !target.equalsIgnoreCase("FULL");
        if (targetFiltered) {
            sql = "SELECT fiduciary_id,user_id,last_consent_mechanism,last_ces_run FROM data_principal WHERE fiduciary_id=? AND user_id=? LIMIT ? OFFSET ?";
        } else {
            sql = "SELECT fiduciary_id,user_id,last_consent_mechanism,last_ces_run FROM data_principal WHERE fiduciary_id=? ORDER BY user_id LIMIT ? OFFSET ?";
        }
        PreparedStatement stmt = null;
        ResultSet rs = null;
        JSONObject principal = null;
        PoolDB pool = null;
        Connection conn = null;

        try{
            pool = new PoolDB();
            conn = pool.getConnection();
            stmt = conn.prepareStatement(sql);
            stmt.setObject(1, fiduciaryId);
            if (targetFiltered) {
                stmt.setString(2, target);
                stmt.setInt(3, limit);
                stmt.setInt(4, offset);
            } else {
                stmt.setInt(2, limit);
                stmt.setInt(3, offset);
            }
            rs = stmt.executeQuery();
            while (rs.next()) {
                principal = new JSONObject();
                System.out.println("Processing:"+rs.getString("user_id"));
                principal.put("user_id", rs.getString("user_id"));
                principal.put("fiduciary_id", rs.getString("fiduciary_id"));
                principal.put("last_consent_mechanism", rs.getString("last_consent_mechanism"));
                principal.put("last_ces_run", rs.getTimestamp("last_ces_run")!=null?rs.getTimestamp("last_ces_run"):Timestamp.from(Instant.EPOCH));
                principals.add(principal);
            }
        }catch(Exception e){
            e.printStackTrace();
        }
        finally {
            pool.cleanup(rs,stmt,conn);
        }
        return principals;
    }

    /**
     * Logic to identify records where consent was withdrawn and retention period has passed.
     */
    public void processPrincipal(String fiduciaryId, String principalId, Timestamp lastCESRun, String lastConsentMechanism) throws Exception {
        //System.out.println("Processing "+principalId);
        String mechanism = null;

        /**
         * Steps:
         * 1. For each data principal, check the recent consent mechanism (CONSENT_GIVEN or CONSENT_WITHDRAWN or ERASURE REQUEST).
         * 2. Retrieve that the recent consent for the data principal.
         * 3. If consent mechanism is CONSENT_GIVEN or CONSENT_WITHDRAWN, evaluate the consent_expiry based on retention policies.
         * 4. If the consent_expiry is X days away, initiate a notification to the data principal. The frontend system can request for renewal.
         * 5. If the consent_expiry is passed, identify the consent validators and issue a purge request. Notify the data principal about the purge.
         * 6. If the consent mechanism is ERASURE_REQUEST, identify the consent validators and issue a purge request. Notify the data principal about the purge.
         * 7. Update the data principal with the latest consent mechanism and the ces run timestamp
         */

        auditBackfill(UUID.fromString(fiduciaryId));
        Timestamp newCESRun = Timestamp.from(Instant.now());
        JSONObject recent = getRecentConsent(principalId, fiduciaryId);
        if(recent == null) {
            System.out.println("[CES DEBUG] processPrincipal: no recent consent record found for principal=" + principalId + " -- skipping");
            return;
        }
        Timestamp createdAt = (Timestamp) recent.get("created_at");
        //System.out.println("Processing:"+principalId);
        mechanism = (String) recent.get("mechanism");
        System.out.println("[CES DEBUG] processPrincipal: principal=" + principalId
                + " mechanism=" + mechanism
                + " recordCreatedAt=" + createdAt
                + " lastCESRun=" + lastCESRun
                + " createdAtAfterLastCESRun=" + createdAt.after(lastCESRun));
        if (mechanism.equalsIgnoreCase(Constants.ACTION_ERASURE_REQUEST)) {
            if(createdAt.after(lastCESRun)){
                System.out.println("[CES DEBUG] processPrincipal: dispatching to handleErasure for principal=" + principalId);
                handleErasure(recent, principalId, fiduciaryId, newCESRun);
                supersedeReviews(UUID.fromString(fiduciaryId), principalId, new ArrayList<>());
                updatePrincipalComplianceMetadata(fiduciaryId, principalId, mechanism, newCESRun);
            } else {
                System.out.println("[CES DEBUG] processPrincipal: ERASURE_REQUEST found but record createdAt=" + createdAt
                        + " is NOT after lastCESRun=" + lastCESRun + " -- handleErasure will NOT run for principal=" + principalId);
            }
        } else {
            handleRetentionNotification(recent, principalId, fiduciaryId, lastCESRun, newCESRun);
            handleRetentionPurge(recent, principalId, fiduciaryId, newCESRun);
            updatePrincipalComplianceMetadata(fiduciaryId, principalId, mechanism, newCESRun);
        }
    }

    private JSONObject getRecentConsent(String principalId, String fiduciaryId) throws Exception{
        //System.out.println("Inside getRecentConsent:"+principalId);
        JSONObject recent = null;
        PreparedStatement stmt = null;
        ResultSet rs = null;
        String mechanism = null;
        Timestamp createdAt = null;
        JSONArray consents = null;
        PoolDB pool = null;
        Connection conn = null;

        String checkSql = "SELECT id, consent_mechanism, data_point_consents, created_at, policy_id, policy_version FROM consent_records WHERE user_id = ? AND fiduciary_id = ? ORDER BY created_at DESC LIMIT 1";
        try{
            pool = new PoolDB();
            conn = pool.getConnection();
            stmt = conn.prepareStatement(checkSql);
            stmt.setString(1, principalId);
            stmt.setObject(2, UUID.fromString(fiduciaryId));
            rs = stmt.executeQuery();
            if (rs.next()) {
                String recordId = rs.getString("id");
                mechanism = (String)  rs.getString("consent_mechanism");
                createdAt = (Timestamp)  rs.getTimestamp("created_at");
                consents = (JSONArray) new JSONParser().parse((String) rs.getString("data_point_consents"));
                recent = new JSONObject();
                recent.put("id",recordId);
                recent.put("mechanism",mechanism);
                recent.put("created_at",createdAt);
                recent.put("consents",consents);
                recent.put("policy_id", rs.getString("policy_id"));
                recent.put("policy_version", rs.getString("policy_version"));
                System.out.println("[CES DEBUG] getRecentConsent: principal=" + principalId
                        + " recordId=" + recordId + " mechanism=" + mechanism
                        + " createdAt=" + createdAt + " consents=" + consents.toJSONString());
            } else {
                System.out.println("[CES DEBUG] getRecentConsent: NO consent_records row found for principal=" + principalId);
            }
        }catch(Exception e){
            e.printStackTrace();
            System.out.println(e.getMessage());
        }finally{
            pool.cleanup(rs,stmt,conn);
        }
        return recent;
    }



    private void handleErasure(JSONObject recent, String principalId, String fiduciaryId, Timestamp newCESRun) throws Exception{
        String purposeId = null;
        JSONArray consents = (JSONArray) recent.get("consents");
        System.out.println("[CES DEBUG] handleErasure: principal=" + principalId + " fiduciary=" + fiduciaryId
                + " consentCount=" + consents.size() + " consents=" + consents.toJSONString());
        // The purposes the principal consented to, and those resting on data they gave voluntarily (s.7(a)): DPDP s.12(1)
        // gives the right to erasure for both. Such a purpose is never in the record, as it takes no choice. A purge
        // request is only a request: data still needed for the purpose or kept by law is confirmed or held, not deleted.
        List<String> purposeIds = new ArrayList<>();
        for (Object o : consents) purposeIds.add((String) ((JSONObject) o).get("data_point_id"));
        for (String id : voluntarilyProvided(recent, UUID.fromString(fiduciaryId))) if (!purposeIds.contains(id)) purposeIds.add(id);
        Iterator<String> purposeIt = purposeIds.iterator();
        while(purposeIt.hasNext()){
            purposeId = purposeIt.next();
            // An explicit erasure request must be enforced immediately for every purpose the
            // principal had consented to -- it must not wait for consent_expiry/retention to
            // lapse (that gating belongs to handleRetentionPurge).
            List<JSONObject> appids = getAppIdsByPurpose(principalId, fiduciaryId, purposeId);
            System.out.println("[CES DEBUG] handleErasure: principal=" + principalId + " purpose=" + purposeId
                    + " resolvedAppCount=" + appids.size() + " apps=" + appids);
            if (appids.isEmpty()) {
                System.out.println("[CES DEBUG] handleErasure: NO apps found in consent_validations for principal=" + principalId
                        + " fiduciary=" + fiduciaryId + " purpose=" + purposeId + " -- recording orphan compliance event so DPO is not blind to this");
                recordOrphanComplianceEvent(principalId, fiduciaryId, purposeId, Constants.PURGE_TRIGGER_ERASURE,
                        "Erasure request received but no linked data processor found for this purpose - manual review/erasure confirmation required.");
            }
            // Notify the Data Principal that purge has been initiated for this purpose,
            // once per purpose, regardless of whether a linked App was found.
            insertNotification("PRINCIPAL", principalId, fiduciaryId,
                    isHeld(fiduciaryId, principalId, purposeId) ? Constants.NOTIF_LEGAL_ONHOLD : Constants.NOTIF_PURGE_INIT);
            Iterator<JSONObject> appidIt = appids.iterator();
            while(appidIt.hasNext()){
                JSONObject appidJSON = (JSONObject) appidIt.next();
                String appid = (String) appidJSON.get("app_id");
                System.out.println("Enforcing Purge for Principal: " + principalId + " | App: "+ appid+" | Purpose: " + purposeId);
                // Create Purge Request
                JSONObject purgeResult = insertPurgeRequest( principalId,
                                    fiduciaryId,
                                    purposeId,
                                    appid,
                                    Constants.PURGE_TRIGGER_ERASURE,
                                    Constants.EVENT_PURGE_INITIATED);
                System.out.println("[CES DEBUG] handleErasure: insertPurgeRequest result=" + purgeResult
                        + " principal=" + principalId + " app=" + appid + " purpose=" + purposeId);
                // Send purge notification to data processor (not while a legal hold defers the purge)
                if (!Boolean.TRUE.equals(purgeResult.get("held"))) insertNotification( "APP",
                                    appid,
                                    fiduciaryId,
                                    Constants.NOTIF_PURGE_INIT);
                // log audit event
                JSONObject auditContext = new JSONObject();
                auditContext.put("principal", principalId);
                auditContext.put("trigger", Constants.PURGE_TRIGGER_ERASURE);
                auditContext.put("app", new App().getAppName(UUID.fromString(appid), UUID.fromString(fiduciaryId)));
                auditContext.put("purpose",purposeId);

                new Audit().logEventAsync(principalId, UUID.fromString(fiduciaryId), "SYSTEM", null , "PURGE_INITIATION", auditContext.toJSONString());
            }
        }
    }

    /** The purposes of the record's policy version that rest on s.7(a), data the principal gave voluntarily. */
    private List<String> voluntarilyProvided(JSONObject recent, UUID fiduciaryId) throws SQLException {
        List<String> out = new ArrayList<>();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("SELECT policy_content::text FROM consent_policies WHERE id = ? AND version = ? AND fiduciary_id = ?")) {
                p.setString(1, (String) recent.get("policy_id"));
                p.setString(2, (String) recent.get("policy_version"));
                p.setObject(3, fiduciaryId);
                try (ResultSet r = p.executeQuery()) {
                    if (!r.next()) return out;
                    JSONObject block = PolicyBlock.of((JSONObject) new JSONParser().parse(r.getString(1)), null);
                    for (String id : PolicyBlock.purposeIds(block)) {
                        if (LegalBasis.VOLUNTARILY_PROVIDED.equals(LegalBasis.clause(PolicyBlock.purpose(block, id)))) out.add(id);
                    }
                } catch (ParseException e) {
                    System.err.println("[CES] unreadable content of policy " + recent.get("policy_id") + ": " + e);
                }
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        return out;
    }

    private List<JSONObject> getAppIdsByPurpose(String userId, String fiduciaryId, String purposeId) throws SQLException {
        //System.out.println("userId:"+userId+" fiduciaryId:"+fiduciaryId+" purposeId:"+purposeId);
        List<JSONObject> appIds = new ArrayList<JSONObject>();
        // Apps that checked this principal's consent for the purpose, every App linked to it, and the App that collected it under
        // a visitor policy (online or offline): those are never linked, the collecting App is implicitly. UNION lists each once.
        String sql = "SELECT app_id FROM consent_validations WHERE user_id = ? AND fiduciary_id = ? AND purpose_id = ? AND app_id IS NOT NULL " +
                "UNION SELECT ap.app_id FROM app_purposes ap JOIN apps a ON a.id = ap.app_id WHERE a.fiduciary_id = ? AND ap.purpose_id = ? " +
                "UNION SELECT cr.app_id FROM consent_records cr JOIN apps a ON a.id = cr.app_id AND a.fiduciary_id = cr.fiduciary_id " +
                "WHERE cr.user_id = ? AND cr.fiduciary_id = ? AND cr.data_point_consents @> jsonb_build_array(jsonb_build_object('data_point_id', ?::text)) " +
                "AND EXISTS (SELECT 1 FROM consent_policies p, jsonb_each(p.policy_content) l WHERE p.fiduciary_id = cr.fiduciary_id AND p.id = cr.policy_id " +
                "AND p.version = cr.policy_version AND jsonb_exists_any(l.value -> 'data_subject_categories', array['online_visitor', 'offline_visitor']))";

        PreparedStatement stmt = null;
        ResultSet rs = null;
        JSONObject appIdObj = null;
        PoolDB pool = null;
        Connection conn = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            stmt = conn.prepareStatement(sql);
            stmt.setString(1, userId);
            stmt.setObject(2, UUID.fromString(fiduciaryId));
            stmt.setString(3, purposeId);
            stmt.setObject(4, UUID.fromString(fiduciaryId));
            stmt.setString(5, purposeId);
            stmt.setString(6, userId);
            stmt.setObject(7, UUID.fromString(fiduciaryId));
            stmt.setString(8, purposeId);

            rs = stmt.executeQuery();
            while (rs.next()) {
                appIdObj = new JSONObject();
                appIdObj.put("app_id", rs.getString("app_id"));
                appIds.add(appIdObj);
            }
            System.out.println("[CES DEBUG] getAppIdsByPurpose: user_id='"
                    + userId + "' AND fiduciary_id='" + fiduciaryId + "' AND purpose_id='" + purposeId
                    + "' -> " + appIds.size() + " row(s)");
        } catch (IllegalArgumentException e) {
            System.out.println("[CES DEBUG] getAppIdsByPurpose: failed to parse fiduciaryId='" + fiduciaryId
                    + "' as UUID for userId=" + userId + " purposeId=" + purposeId + " -- " + e.getMessage());
            // Handle UUID parsing issues
            return appIds;
        } finally {
            pool.cleanup(rs,stmt,conn);
        }
        return appIds;
    }

    private void handleRetentionNotification(JSONObject recent, String principalId, String fiduciaryId, Timestamp lastCESRun, Timestamp newCESRun) throws SQLException{
        for (Map.Entry<String, RetentionDue.Due> d : dueDates(recent, UUID.fromString(fiduciaryId)).entrySet()) {
            Instant expiry = d.getValue().at();
            Instant remindAt = expiry.minus(5, ChronoUnit.DAYS);
            if (remindAt.isAfter(lastCESRun.toInstant()) && remindAt.isBefore(newCESRun.toInstant()) && newCESRun.toInstant().isBefore(expiry)) {
                insertNotification("PRINCIPAL", principalId, fiduciaryId, Constants.NOTIF_EXPIRY_REMINDER);
            }
        }
    }

    /**
     * When each purpose of the record falls due: counted from the purpose's own dates, over the period of the active RoPA
     * entry for that purpose in the record's policy, else the policy's own. The reminder and the purge both use this.
     */
    private Map<String, RetentionDue.Due> dueDates(JSONObject recent, UUID fiduciaryId) throws SQLException {
        Map<String, RetentionDue.Due> out = new LinkedHashMap<>();
        String policyId = (String) recent.get("policy_id");
        Timestamp createdAt = (Timestamp) recent.get("created_at");
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            JSONObject block = null;
            try (PreparedStatement p = conn.prepareStatement("SELECT policy_content::text FROM consent_policies WHERE id = ? AND version = ? AND fiduciary_id = ?")) {
                p.setString(1, policyId);
                p.setString(2, (String) recent.get("policy_version"));
                p.setObject(3, fiduciaryId);
                try (ResultSet r = p.executeQuery()) {
                    if (r.next()) block = PolicyBlock.of((JSONObject) new JSONParser().parse(r.getString(1)), null);
                } catch (ParseException e) {
                    System.err.println("[CES] unreadable content of policy " + policyId + ": " + e);
                }
            }
            try (PreparedStatement ropa = conn.prepareStatement("SELECT retention_period_days, retention_start_event FROM ropa_entries " +
                    "WHERE fiduciary_id = ? AND status = 'active' AND source_purpose_id = ? AND linked_policy_ids @> jsonb_build_array(?::text) ORDER BY updated_at DESC LIMIT 1")) {
                for (Object o : (JSONArray) recent.get("consents")) {
                    JSONObject consent = (JSONObject) o;
                    String purposeId = (String) consent.get("data_point_id");
                    Long days = null;
                    String start = null;
                    ropa.setObject(1, fiduciaryId);
                    ropa.setString(2, purposeId);
                    ropa.setString(3, policyId);
                    try (ResultSet r = ropa.executeQuery()) {
                        if (r.next() && r.getObject(1) != null) { days = r.getLong(1); start = r.getString(2); }
                    }
                    RetentionDue.Due due = RetentionDue.of(consent, days, start, PolicyBlock.purpose(block, purposeId),
                            createdAt == null ? null : createdAt.toInstant());
                    if (due != null) out.put(purposeId, due);
                    else if (consent.get("consent_expiry") != null && org.tsicoop.dpdpcms.util.ExpiryDates.parse(String.valueOf(consent.get("consent_expiry"))) == null) {
                        System.err.println("[CES] unreadable consent_expiry '" + consent.get("consent_expiry") + "' for purpose " + purposeId + ": skipped");
                    }
                }
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        return out;
    }

    /**
     * Raises a purge for every purpose that is overdue and has not had one, however long ago it fell due. A purpose that
     * was already overdue when db/30 was applied is listed for the DPO and raised only once confirmed.
     *
     * @return the number of purge requests raised
     */
    private int handleRetentionPurge(JSONObject recent, String principalId, String fiduciaryId, Timestamp newCESRun) throws SQLException{
        UUID fid = UUID.fromString(fiduciaryId);
        Instant baseline = retentionBaseline();
        List<String> waiting = new ArrayList<>();
        Map<String, Instant> lapsed = new LinkedHashMap<>();   // overdue, and purged or being purged
        int raised = 0;
        for (Map.Entry<String, RetentionDue.Due> d : dueDates(recent, fid).entrySet()) {
            String purposeId = d.getKey();
            RetentionDue.Due due = d.getValue();
            if (!due.at().isBefore(newCESRun.toInstant())) continue;

            // Identify Apps (Data Processors) that have not yet been sent a purge for this due date
            List<JSONObject> appids = getAppIdsByPurpose(principalId, fiduciaryId, purposeId);
            boolean orphan = appids.isEmpty();
            List<String> owed = new ArrayList<>();
            for (JSONObject a : appids) {
                String appId = (String) a.get("app_id");
                if (!hasPurgeSince(fid, principalId, purposeId, appId, due.since())) owed.add(appId);
            }
            if (orphan ? hasPurgeSince(fid, principalId, purposeId, null, due.since()) : owed.isEmpty()) {
                lapsed.put(purposeId, due.at());
                continue;
            }

            if (due.at().isBefore(baseline) && !confirmedOrList(fid, principalId, purposeId, due.at())) {
                waiting.add(purposeId);
                continue;
            }
            lapsed.put(purposeId, due.at());

            if (orphan) {
                recordOrphanComplianceEvent(principalId, fiduciaryId, purposeId, Constants.PURGE_TRIGGER_EXPIRY,
                        "Consent/retention period expired but no linked data processor found for this purpose - manual review/erasure confirmation required.");
                raised++;
            }
            // Notify the Data Principal that purge has been initiated for this purpose,
            // once per purpose, regardless of whether a linked App was found.
            insertNotification("PRINCIPAL", principalId, fiduciaryId,
                    isHeld(fiduciaryId, principalId, purposeId) ? Constants.NOTIF_LEGAL_ONHOLD : Constants.NOTIF_PURGE_INIT);
            for (String appid : owed) {
                JSONObject retentionPurge = insertPurgeRequest(principalId, fiduciaryId, purposeId, appid,
                        Constants.PURGE_TRIGGER_EXPIRY, Constants.EVENT_PURGE_INITIATED);
                raised++;
                // Send purge notification to data processor (not while a legal hold defers the purge)
                if (!Boolean.TRUE.equals(retentionPurge.get("held"))) insertNotification("APP", appid, fiduciaryId, Constants.NOTIF_PURGE_INIT);
                // log audit event
                JSONObject auditContext = new JSONObject();
                auditContext.put("principal", principalId);
                auditContext.put("trigger", Constants.PURGE_TRIGGER_EXPIRY);
                auditContext.put("app", new App().getAppName(UUID.fromString(appid), fid));
                auditContext.put("purpose", purposeId);
                new Audit().logEventAsync(principalId, fid, "SYSTEM", null, Constants.EVENT_PURGE_INITIATED, auditContext.toJSONString());
            }
        }
        supersedeReviews(fid, principalId, waiting);
        correctExpiry(fid, principalId, (String) recent.get("id"), lapsed);
        return raised;
    }

    /**
     * validate_consent goes by the stored consent_expiry, which earlier faults could push past the date the data is due
     * (and a shorter RoPA period never shortened). For a purpose that has lapsed, it is brought back to the due date.
     * Only the principal's current record is touched; if a newer one has been written meanwhile, the next run sees it.
     */
    @SuppressWarnings("unchecked")
    private void correctExpiry(UUID fiduciaryId, String userId, String recordId, Map<String, Instant> lapsed) throws SQLException {
        if (lapsed.isEmpty()) return;
        JSONArray corrected = new JSONArray();
        PoolDB pool = new PoolDB();
        Connection conn = null;
        try {
            conn = pool.getConnection();
            conn.setAutoCommit(false);
            PrincipalLock.acquire(conn, fiduciaryId, userId);
            JSONArray entries = null;
            try (PreparedStatement p = conn.prepareStatement("SELECT id::text, data_point_consents::text FROM consent_records " +
                    "WHERE user_id = ? AND fiduciary_id = ? ORDER BY created_at DESC LIMIT 1")) {
                p.setString(1, userId);
                p.setObject(2, fiduciaryId);
                try (ResultSet r = p.executeQuery()) {
                    if (r.next() && r.getString(1).equals(recordId)) entries = (JSONArray) new JSONParser().parse(r.getString(2));
                }
            }
            if (entries != null) {
                for (Object o : entries) {
                    JSONObject entry = (JSONObject) o;
                    Instant due = lapsed.get((String) entry.get("data_point_id"));
                    if (due == null) continue;
                    Object stored = entry.get("consent_expiry");
                    Instant until = stored == null ? null : ExpiryDates.parse(stored.toString());
                    if (stored != null && (until == null || !until.isAfter(due))) continue;   // unreadable already counts as expired
                    entry.put("consent_expiry", due.toString());
                    JSONObject change = new JSONObject();
                    change.put("purpose", entry.get("data_point_id"));
                    change.put("from", stored);
                    change.put("to", due.toString());
                    corrected.add(change);
                }
            }
            if (!corrected.isEmpty()) {
                org.tsicoop.dpdpcms.util.ConsentChange.allow(conn);
                try (PreparedStatement u = conn.prepareStatement("UPDATE consent_records SET data_point_consents = ?::jsonb, last_updated_at = NOW() WHERE id = ?::uuid")) {
                    u.setString(1, entries.toJSONString());
                    u.setString(2, recordId);
                    u.executeUpdate();
                }
            }
            conn.commit();
        } catch (ParseException e) {
            throw new SQLException("Unreadable data_point_consents on record " + recordId, e);
        } finally {
            if (conn != null) { if (!conn.getAutoCommit()) { conn.rollback(); conn.setAutoCommit(true); } }
            pool.cleanup(null, null, conn);
        }
        if (!corrected.isEmpty()) {
            JSONObject context = new JSONObject();
            context.put("consent_record_id", recordId);
            context.put("corrected", corrected);
            new Audit().logEventAsync(userId, fiduciaryId, "SYSTEM", null, "CONSENT_EXPIRY_CORRECTED", context.toJSONString());
        }
    }

    /** Raises the purges now due for one principal, outside the nightly run (after the DPO confirms overdue ones). */
    public int raiseDuePurges(UUID fiduciaryId, String principalId) throws Exception {
        JSONObject recent = getRecentConsent(principalId, fiduciaryId.toString());
        if (recent == null || Constants.ACTION_ERASURE_REQUEST.equalsIgnoreCase((String) recent.get("mechanism"))) return 0;
        return handleRetentionPurge(recent, principalId, fiduciaryId.toString(), Timestamp.from(Instant.now()));
    }

    private boolean hasPurgeSince(UUID fiduciaryId, String userId, String purposeId, String appId, Instant since) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT 1 FROM purge_requests WHERE fiduciary_id = ? AND user_id = ? AND purpose_id = ? AND initiated_at >= ?" +
                    (appId == null ? "" : " AND app_id = ?::uuid") + " LIMIT 1");
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            p.setString(3, purposeId);
            p.setTimestamp(4, Timestamp.from(since));
            if (appId != null) p.setString(5, appId);
            r = p.executeQuery();
            return r.next();
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    private Instant retentionBaseline() throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT applied_at FROM retention_baseline");
            r = p.executeQuery();
            if (!r.next()) throw new SQLException("retention_baseline is empty: apply db/30_retention_dates.sql");
            return r.getTimestamp(1).toInstant();
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** @return true if the DPO has confirmed this overdue purpose; otherwise it is listed for them */
    private boolean confirmedOrList(UUID fiduciaryId, String userId, String purposeId, Instant dueAt) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("INSERT INTO retention_reviews (fiduciary_id, user_id, purpose_id, due_at) VALUES (?, ?, ?, ?) " +
                    "ON CONFLICT (fiduciary_id, user_id, purpose_id, due_at) DO UPDATE SET status = CASE WHEN retention_reviews.status = 'SUPERSEDED' THEN 'PENDING' ELSE retention_reviews.status END " +
                    "RETURNING status");
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            p.setString(3, purposeId);
            p.setTimestamp(4, Timestamp.from(dueAt.truncatedTo(ChronoUnit.MILLIS)));
            r = p.executeQuery();
            return r.next() && "CONFIRMED".equals(r.getString(1));
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** Entries still waiting for the DPO that are no longer overdue (the principal's consent has since changed). */
    private void supersedeReviews(UUID fiduciaryId, String userId, List<String> stillWaiting) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("UPDATE retention_reviews SET status = 'SUPERSEDED' WHERE fiduciary_id = ? AND user_id = ? AND status = 'PENDING' AND NOT (purpose_id = ANY (?))");
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            p.setArray(3, conn.createArrayOf("varchar", stillWaiting.toArray()));
            p.executeUpdate();
        } finally {
            pool.cleanup(null, p, conn);
        }
    }

    /** Records in the audit log, once per organisation, that db/30 filled dates into stored consent records. */
    private void auditBackfill(UUID fiduciaryId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        ResultSet r = null;
        Integer filled = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("UPDATE retention_backfill SET audited_at = NOW() WHERE fiduciary_id = ? AND audited_at IS NULL RETURNING records_filled");
            p.setObject(1, fiduciaryId);
            r = p.executeQuery();
            if (r.next()) filled = r.getInt(1);
        } finally {
            pool.cleanup(r, p, conn);
        }
        if (filled != null) {
            JSONObject context = new JSONObject();
            context.put("records_filled", filled);
            new Audit().logEventAsync("SYSTEM", fiduciaryId, "SYSTEM", null, "RETENTION_DATES_BACKFILLED", context.toJSONString());
        }
    }

    /** The id of an active legal hold covering this principal and purpose (a hold naming no purpose covers all), or null. */
    public static UUID findActiveHold(Connection conn, String fiduciaryId, String userId, String purposeId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement(
                "SELECT id FROM legal_holds WHERE fiduciary_id = ? AND user_id = ? AND released_at IS NULL AND valid_until > NOW() " +
                "AND (purpose_id IS NULL OR purpose_id = ?) ORDER BY valid_until DESC LIMIT 1")) {
            p.setObject(1, UUID.fromString(fiduciaryId));
            p.setString(2, userId);
            p.setString(3, purposeId);
            try (ResultSet r = p.executeQuery()) { return r.next() ? (UUID) r.getObject(1) : null; }
        }
    }

    private static void rollbackQuietly(Connection conn) {
        if (conn == null) return;
        try { if (!conn.getAutoCommit()) conn.rollback(); } catch (SQLException ignored) { }
    }

    /** True if a legal hold currently covers this principal and purpose. */
    private boolean isHeld(String fiduciaryId, String userId, String purposeId) {
        PoolDB pool = null; Connection conn = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            return findActiveHold(conn, fiduciaryId, userId, purposeId) != null;
        } catch (Exception e) {
            return false;
        } finally {
            if (pool != null) pool.cleanup(null, null, conn);
        }
    }

    /**
     * Inserts a new purge request record into the database based on the altered schema.
     * Uses your specific style with local PoolDB and try-finally cleanup.
     */
    public JSONObject insertPurgeRequest(String userId,
                                         String fiduciaryId,
                                         String purposeId,
                                         String appId,
                                         String triggerEvent,
                                         String status) throws SQLException {
        JSONObject response = new JSONObject();
        String sql = "INSERT INTO purge_requests (user_id, fiduciary_id, purpose_id, app_id, trigger_event, status, action, legal_hold_id, details) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id";
        String action = "ERASE";
        UUID holdId = null;

        PreparedStatement stmt = null;
        ResultSet rs = null;
        PoolDB pool = null;
        Connection conn = null;
        String appName = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            // Checking for a hold and inserting the purge take the principal's lock, which placing a hold also takes:
            // a hold placed meanwhile either sees this purge (and holds it) or is seen here.
            conn.setAutoCommit(false);
            PrincipalLock.acquire(conn, UUID.fromString(fiduciaryId), userId);

            stmt = conn.prepareStatement(sql);

            stmt.setString(1, userId);
            stmt.setObject(2, UUID.fromString(fiduciaryId));
            stmt.setString(3, purposeId);
            stmt.setObject(4, UUID.fromString(appId));
            stmt.setString(5, triggerEvent);
            // While a legal hold covers this principal (and purpose) the purge is recorded but put on hold: the processor
            // is not told to purge, and the daily sweep resumes it when the hold ends.
            holdId = findActiveHold(conn, fiduciaryId, userId, purposeId);
            String effectiveStatus = holdId != null ? Constants.EVENT_LEGAL_HOLD_APPLIED : status;
            stmt.setString(6, effectiveStatus);
            status = effectiveStatus;
            if (holdId != null) response.put("held", true);
            // When the purpose has been CLOSED by the DPO, a purge that falls due because the retention period ran
            // out carries the action the DPO chose (ERASE or DE_IDENTIFY). A principal's own erasure request is
            // always ERASE whatever the purpose says.
            if (Constants.PURGE_TRIGGER_EXPIRY.equals(triggerEvent)) {
                try (PreparedStatement a = conn.prepareStatement("SELECT retention_action FROM purpose_states WHERE fiduciary_id = ? AND purpose_id = ? AND state = 'CLOSED'")) {
                    a.setObject(1, UUID.fromString(fiduciaryId));
                    a.setString(2, purposeId);
                    try (ResultSet ar = a.executeQuery()) { if (ar.next()) action = ar.getString(1); }
                }
            }
            stmt.setString(7, action);
            stmt.setObject(8, holdId);
            stmt.setString(9, holdId != null ? "On legal hold: purge deferred until the hold ends." : null);

            rs = stmt.executeQuery();
            if (rs.next()) {
                response.put("success", true);
                response.put("action", action);
                response.put("id", rs.getObject("id").toString());
                System.out.println("[CES DEBUG] insertPurgeRequest: INSERTED purge_requests id=" + response.get("id")
                        + " user_id=" + userId + " fiduciary_id=" + fiduciaryId + " purpose_id=" + purposeId
                        + " app_id=" + appId + " trigger_event=" + triggerEvent + " status=" + status);
            } else {
                System.out.println("[CES DEBUG] insertPurgeRequest: INSERT returned no row (no id) for user_id=" + userId
                        + " fiduciary_id=" + fiduciaryId + " purpose_id=" + purposeId + " app_id=" + appId);
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly(conn);
            System.out.println("[CES DEBUG] insertPurgeRequest: SQLException while inserting purge_requests for user_id=" + userId
                    + " fiduciary_id=" + fiduciaryId + " purpose_id=" + purposeId + " app_id=" + appId
                    + " trigger_event=" + triggerEvent + " -- " + e.getMessage());
            e.printStackTrace();
            throw e;
        } catch (IllegalArgumentException e) {
            rollbackQuietly(conn);
            System.out.println("[CES DEBUG] insertPurgeRequest: invalid UUID -- fiduciary_id='" + fiduciaryId
                    + "' app_id='" + appId + "' user_id=" + userId + " purpose_id=" + purposeId + " -- " + e.getMessage());
            e.printStackTrace();
            throw e;
        } finally {
            if (conn != null) { try { conn.setAutoCommit(true); } catch (SQLException ignored) { } }
            pool.cleanup(rs,stmt,conn);
        }

        if (Boolean.TRUE.equals(response.get("success"))) {
            JSONObject payload = new JSONObject();
            payload.put("id", response.get("id"));
            payload.put("user_id", userId);
            payload.put("purpose_id", purposeId);
            payload.put("app_id", appId);
            payload.put("trigger_event", triggerEvent);
            payload.put("status", status);
            payload.put("action", action);
            WebhookDispatcher.dispatch(fiduciaryId, "PURGE", "purge_request_created", payload);
        }
        return response;
    }

    /**
     * Records a visible compliance event for a purpose that has no linked data
     * processor (getAppIdsByPurpose returned an empty list). Without this, an
     * erasure request or a retention/consent expiry for such a purpose would
     * silently disappear -- there is no app to send a purge to, so no
     * purge_requests row and no DPO-visible trace would ever be created.
     * Inserts a purge_requests row with app_id = NULL so the DPO can see it
     * in the compliance console and confirm manual review/erasure.
     */
    private void recordOrphanComplianceEvent(String principalId,
                                              String fiduciaryId,
                                              String purposeId,
                                              String triggerEvent,
                                              String details) throws SQLException {
        String sql = "INSERT INTO purge_requests (user_id, fiduciary_id, purpose_id, app_id, trigger_event, status, details, legal_hold_id) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id";

        PreparedStatement stmt = null;
        ResultSet rs = null;
        PoolDB pool = null;
        Connection conn = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            // The same lock and hold check as insertPurgeRequest: a hold also covers the DPO's manual-review entry.
            conn.setAutoCommit(false);
            PrincipalLock.acquire(conn, UUID.fromString(fiduciaryId), principalId);
            UUID holdId = findActiveHold(conn, fiduciaryId, principalId, purposeId);

            stmt = conn.prepareStatement(sql);

            stmt.setString(1, principalId);
            stmt.setObject(2, UUID.fromString(fiduciaryId));
            stmt.setString(3, purposeId);
            stmt.setNull(4, Types.OTHER);
            stmt.setString(5, triggerEvent);
            stmt.setString(6, holdId != null ? Constants.EVENT_LEGAL_HOLD_APPLIED : Constants.EVENT_PURGE_INITIATED);
            stmt.setString(7, holdId != null ? details + " On legal hold: deferred until the hold ends." : details);
            stmt.setObject(8, holdId);

            rs = stmt.executeQuery();
            if (rs.next()) {
                System.out.println("[CES DEBUG] recordOrphanComplianceEvent: INSERTED purge_requests id=" + rs.getObject("id")
                        + " principal=" + principalId + " fiduciary=" + fiduciaryId + " purpose=" + purposeId
                        + " trigger_event=" + triggerEvent + " app_id=NULL");
            } else {
                System.out.println("[CES DEBUG] recordOrphanComplianceEvent: INSERT returned no row (no id) for principal=" + principalId
                        + " fiduciary=" + fiduciaryId + " purpose=" + purposeId);
            }
            conn.commit();
        } catch (SQLException e) {
            rollbackQuietly(conn);
            System.out.println("[CES DEBUG] recordOrphanComplianceEvent: SQLException while inserting orphan purge_requests for principal=" + principalId
                    + " fiduciary=" + fiduciaryId + " purpose=" + purposeId + " trigger_event=" + triggerEvent + " -- " + e.getMessage());
            e.printStackTrace();
            throw e;
        } finally {
            if (conn != null) { try { conn.setAutoCommit(true); } catch (SQLException ignored) { } }
            pool.cleanup(rs, stmt, conn);
        }

        JSONObject auditContext = new JSONObject();
        auditContext.put("principal", principalId);
        auditContext.put("trigger", triggerEvent);
        auditContext.put("app", "No Linked Processor");
        auditContext.put("purpose", purposeId);
        auditContext.put("details", details);
        new Audit().logEventAsync(principalId, UUID.fromString(fiduciaryId), "SYSTEM", null, Constants.EVENT_PURGE_INITIATED, auditContext.toJSONString());
    }

    private boolean isAnonymousVisitor(String fiduciaryId, String userId) throws SQLException {
        PoolDB pool = new PoolDB();
        Connection conn = null;
        PreparedStatement p = null;
        ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT 1 FROM data_principal WHERE fiduciary_id = ? AND user_id = ? AND principal_type = 'ANONYMOUS'");
            p.setObject(1, UUID.fromString(fiduciaryId));
            p.setString(2, userId);
            r = p.executeQuery();
            return r.next();
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /**
     * Inserts a new notification record into the database.
     * Follows the specific parameter-based style and try-finally cleanup.
     */
    public JSONObject insertNotification(String recipientType,
                                         String recipientId,
                                         String fiduciaryId,
                                         String notificationType) throws SQLException {
        return insertNotification(recipientType, recipientId, fiduciaryId, notificationType, null);
    }

    /**
     * As above, for a notification that belongs to a breach incident (breachId may be null).
     * The message bundle in effect now is saved on the row (message_snapshot), so the
     * Notification Log can show what was sent even if the template is edited later.
     */
    public JSONObject insertNotification(String recipientType,
                                         String recipientId,
                                         String fiduciaryId,
                                         String notificationType,
                                         UUID breachId) throws SQLException {
        JSONObject response = new JSONObject();
        // A website visitor the CMS named itself has nowhere to receive a notice.
        if ("PRINCIPAL".equals(recipientType) && isAnonymousVisitor(fiduciaryId, recipientId)) {
            response.put("success", true);
            response.put("skipped", "ANONYMOUS_VISITOR");
            return response;
        }
        JSONObject messages = resolveNotificationMessages(fiduciaryId, notificationType);
        String sql = "INSERT INTO notifications (recipient_type, recipient_id, fiduciary_id, notification_type, message_snapshot, breach_id) " +
                "VALUES (?, ?, ?, ?, ?::jsonb, ?) RETURNING id, created_at";

        PreparedStatement stmt = null;
        ResultSet rs = null;
        PoolDB pool = null;
        Connection conn = null;
        String newId = null;
        String createdAt = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            // An affected person is told about the breach itself, not only the template (r.7(1)).
            if (breachId != null && "PRINCIPAL".equals(recipientType)) {
                messages = org.tsicoop.dpdpcms.util.BreachMessage.forBreach(conn, UUID.fromString(fiduciaryId), recipientId, breachId, messages);
            }
            stmt = conn.prepareStatement(sql);
            stmt.setString(1, recipientType);
            stmt.setString(2, recipientId);
            stmt.setObject(3, UUID.fromString(fiduciaryId));
            stmt.setString(4, notificationType);
            stmt.setString(5, messages != null ? messages.toJSONString() : null);
            stmt.setObject(6, breachId);

            rs = stmt.executeQuery();
            if (rs.next()) {
                response.put("success", true);
                newId = rs.getObject("id").toString();
                createdAt = rs.getTimestamp("created_at").toInstant().toString();
                response.put("id", newId);
            }
        } finally {
            pool.cleanup(rs,stmt,conn);
        }

        if (newId != null) {
            JSONObject payload = new JSONObject();
            payload.put("id", newId);
            payload.put("recipient_type", recipientType);
            payload.put("recipient_id", recipientId);
            payload.put("notification_type", notificationType);
            payload.put("created_at", createdAt);
            payload.put("messages", messages);
            WebhookDispatcher.dispatch(fiduciaryId, "NOTIFICATION", "notification_created", payload);
        }
        return response;
    }

    /**
     * Looks up the DPO-configured message bundle for (fiduciaryId, notificationType),
     * same table/shape Notification.java's list_notifications JOIN already uses --
     * so the NOTIFICATION webhook payload is self-sufficient (no follow-up poll
     * needed just to get the configured message). Returns null if none configured.
     */
    private JSONObject resolveNotificationMessages(String fiduciaryId, String notificationType) {
        String sql = "SELECT messages FROM notification_message_templates WHERE fiduciary_id = ? AND notification_type = ?";
        PoolDB pool = null;
        Connection conn = null;
        PreparedStatement pstmt = null;
        ResultSet rs = null;
        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            pstmt = conn.prepareStatement(sql);
            pstmt.setObject(1, UUID.fromString(fiduciaryId));
            pstmt.setString(2, notificationType);
            rs = pstmt.executeQuery();
            if (rs.next()) {
                return (JSONObject) new JSONParser().parse(rs.getString("messages"));
            }
        } catch (Exception e) {
            e.printStackTrace();
        } finally {
            if (pool != null) pool.cleanup(rs, pstmt, conn);
        }
        // No template stored for this fiduciary (it was created before this notification type existed): use the
        // built-in text, so a new type is never sent blank.
        java.util.Map<String, String> defaults = org.tsicoop.dpdpcms.util.DefaultNotificationMessages.getAll().get(notificationType);
        if (defaults != null) {
            JSONObject o = new JSONObject();
            o.putAll(defaults);
            return o;
        }
        return null;
    }

    /**
     * Updates the last_consent_mechanism and sets last_ces_run to current time
     * in the data_principal table for a given user.
     */
    public JSONObject updatePrincipalComplianceMetadata(String fiduciaryId, String userId, String mechanism, Timestamp lastCESRun) throws SQLException {
        JSONObject response = new JSONObject();
        String sql = "UPDATE data_principal SET last_consent_mechanism = ?, last_ces_run=?::timestamp WHERE user_id = ? and fiduciary_id=?";

        PreparedStatement stmt = null;
        PoolDB pool = null;
        Connection conn = null;

        try {
            pool = new PoolDB();
            conn = pool.getConnection();
            stmt = conn.prepareStatement(sql);
            stmt.setString(1, mechanism);
            stmt.setTimestamp(2, lastCESRun);
            stmt.setString(3, userId);
            stmt.setObject(4,UUID.fromString(fiduciaryId));
            int rowsAffected = stmt.executeUpdate();
            if (rowsAffected > 0) {
                response.put("success", true);
                response.put("message", "Data principal compliance metadata updated.");
            } else {
                response.put("success", false);
                response.put("message", "Principal not found.");
            }
        } finally {
            pool.cleanup(null,stmt,conn);
        }
        return response;
    }

}
