package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.util.RecordCheck;
import org.tsicoop.dpdpcms.util.GuardianActions;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.framework.*;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * One principal's whole life, through the same calls the console and an App make: the DPO uploads an example policy
 * and sends it for review, publishes its RoPA entries (which makes it live) and links the App; the App records and
 * validates consent, a withdrawal and then an erasure request; the compliance engine turns the erasure into purge
 * requests the DPO can see, including one for the purpose resting on data the principal gave voluntarily (s.7(a)).
 * A second person, who has a lawful guardian, goes from declared to verified to ended. A child's consent waits for the
 * parent, and with their own sign-in the child can only withdraw.
 * Uses examples/policy/retail/apna_mart_customer_v1.json (a consent purpose, an s.7 purpose
 * and a child-restricted one). Needs every db/ script.
 */
class LifecycleSanityDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static final String ACCOUNT = "purpose_account_loyalty", ORDERS = "purpose_order_fulfillment", OFFERS = "purpose_personalized_offers";
    private static UUID fid, app, key;
    private static String dpo, policyId;

    @BeforeAll
    static void config() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = UUID.randomUUID();
        sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", fid, "f" + fid.toString().substring(0, 8), fid.toString().substring(0, 8) + ".test");
        app = UUID.randomUUID(); key = UUID.randomUUID();
        sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", app, fid, "Store " + app.toString().substring(0, 6));
        sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", key, new PasswordHasher().hashPassword(SECRET), fid, app);
        dpo = operator("DPO", fid);
        policyId = "apna-" + UUID.randomUUID().toString().substring(0, 8);
    }

    // ---- db ----
    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static List<String> rows(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; List<String> out = new ArrayList<>(); try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); while (rs.next()) out.add(rs.getString(1)); return out; } finally { pool.cleanup(rs, ps, c); } }
    private static String operator(String role, UUID f) throws Exception {
        String email = "ls-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO operators (id, name, email_plaintext, email_enc, email_hmac, password_hash, role, status, fiduciary_id, created_at, last_updated_at) VALUES (uuid_generate_v4(), ?, ?, " + DbEncryption.ENCRYPT + ", " + DbEncryption.HMAC + ", 'x', ?, 'ACTIVE', ?, NOW() - interval '1 hour', NOW())");
            int i = 1; ps.setString(i++, "u" + UUID.randomUUID().toString().substring(0, 8)); ps.setString(i++, email);
            i = DbEncryption.bindEncrypt(ps, i, email); i = DbEncryption.bindHmac(ps, i, email); ps.setString(i++, role); ps.setObject(i, f); ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
        return email;
    }

    // ---- servlet fakes ----
    static final class Call { int status = 200; final StringWriter out = new StringWriter(); final Map<String, Object> attrs = new HashMap<>(); final Map<String, String> headers = new HashMap<>(); JSONObject json() throws Exception { return (JSONObject) new JSONParser().parse(out.toString()); } JSONArray array() throws Exception { return (JSONArray) new JSONParser().parse(out.toString()); } }
    private interface Svc { void run(HttpServletRequest q, HttpServletResponse r); }
    private static Call call(Svc svc, JSONObject body, Consumer<Call> cred) {
        Call k = new Call(); k.attrs.put(InputProcessor.REQUEST_DATA, body.toJSONString()); cred.accept(k);
        k.headers.put("User-Agent", "Sanity/1.0");
        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(LifecycleSanityDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        HttpServletResponse res = (HttpServletResponse) Proxy.newProxyInstance(LifecycleSanityDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(req, res); return k;
    }
    private static final Consumer<Call> APP = c -> { c.headers.put("X-API-Key", key.toString()); c.headers.put("X-API-Secret", SECRET); };
    private static final Consumer<Call> DPO = c -> { JSONObject t = new JSONObject(); t.put("email", dpo); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); };
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static JSONArray list(Object... v) { JSONArray a = new JSONArray(); a.addAll(Arrays.asList(v)); return a; }
    private static Call ok(int status, Call k) { assertEquals(status, k.status, k.out.toString()); return k; }
    private static Call policy(JSONObject b) { return call((q, r) -> new Policy().post(q, r), b, DPO); }
    private static Call ropa(JSONObject b) { return call((q, r) -> new Ropa().post(q, r), b, DPO); }
    private static Call consent(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Consent().post(q, r), b, c); }
    private static JSONArray choices(Object... kv) { JSONArray a = new JSONArray(); for (int i = 0; i < kv.length; i += 2) a.add(body("data_point_id", kv[i], "consent_granted", kv[i + 1])); return a; }
    private static Call record(String user, JSONArray cs, Object... extra) { JSONObject b = body("_func", "record_consent", "user_id", user, "policy_id", policyId, "data_point_consents", cs); for (int i = 0; i < extra.length; i += 2) b.put(extra[i], extra[i + 1]); return consent(b, APP); }
    private static JSONObject validate(String user, String purpose) throws Exception { return ok(200, consent(body("_func", "validate_consent", "user_id", user, "required_purpose_id", purpose), APP)).json(); }

    @Test
    void fromPolicyUploadToAPurgeRequestForAnErasure() throws Exception {
        // 1. The DPO uploads the policy, sends it for review, and the RoPA is derived from it.
        JSONObject content = (JSONObject) new JSONParser().parse(Files.readString(Paths.get("examples/policy/retail/apna_mart_customer_v1.json")));
        Call created = ok(201, policy(body("_func", "create_policy", "policy_id", policyId, "version", "1.0", "jurisdiction", "IN", "policy_content", content, "fiduciary_id", fid.toString())));
        assertNull(created.json().get("warnings"), "the example raises no warnings: " + created.out);
        ok(200, policy(body("_func", "publish_policy", "policy_id", policyId, "version", "1.0", "fiduciary_id", fid.toString())));
        assertEquals("UNDER_REVIEW", scalar("SELECT status FROM consent_policies WHERE id = ? AND version = '1.0'", policyId));

        JSONArray entries = ok(200, ropa(body("_func", "list_entries", "fiduciary_id", fid.toString(), "limit", 50L))).array();
        assertFalse(entries.isEmpty(), "RoPA entries were derived");
        Map<String, JSONObject> byPurpose = new HashMap<>();
        for (Object o : entries) { JSONObject e = (JSONObject) o; byPurpose.put(String.valueOf(e.get("source_purpose_id")), e); }
        JSONObject orders = byPurpose.get(ORDERS);
        assertEquals("7(a)", orders.get("s7_clause"), "the s.7 purpose reaches the register with its clause");
        assertNotNull(orders.get("basis_justification"));
        assertEquals(Boolean.TRUE, byPurpose.get(OFFERS).get("child_restricted"), "the child-restricted purpose is flagged in the RoPA");
        assertEquals(Boolean.FALSE, byPurpose.get(ACCOUNT).get("child_restricted"));

        // 2. The DPO publishes every entry; the last one makes the policy live.
        for (Object o : entries) {
            JSONObject e = (JSONObject) o;
            Call p = ropa(body("_func", "publish_entry", "id", e.get("id")));
            assertEquals(200, p.status, "publish_entry " + e.get("activity_name") + ": " + p.out);
            assertNull(p.json().get("warnings"), p.out.toString());
        }
        assertEquals("ACTIVE", scalar("SELECT status FROM consent_policies WHERE id = ? AND version = '1.0'", policyId));

        // 3. The DPO links the App to the policy's purposes.
        ok(200, call((q, r) -> new App().post(q, r), body("_func", "set_app_link", "app_id", app.toString(),
                "links", list(body("audience", "signed_in", "policy_id", policyId, "purpose_ids", list(ACCOUNT, ORDERS, OFFERS)))), DPO));

        // 4. Consent: a child is refused the offers; an adult gives everything that takes a choice.
        Call child = record("kid-" + UUID.randomUUID().toString().substring(0, 8), choices(ACCOUNT, true, OFFERS, true), "is_minor", Boolean.TRUE);
        assertEquals(403, child.status, child.out.toString());
        Call info = record("x-" + UUID.randomUUID().toString().substring(0, 8), choices(ORDERS, true));
        assertEquals(403, info.status, "an s.7 purpose takes no choice: " + info.out);

        String user = "cust-" + UUID.randomUUID().toString().substring(0, 8);
        ok(201, record(user, choices(ACCOUNT, true, OFFERS, true)));
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND is_active_consent", user));

        // 5. Validation before processing.
        assertEquals(Boolean.TRUE, validate(user, ACCOUNT).get("consent_granted"));
        assertEquals(Boolean.TRUE, validate(user, OFFERS).get("consent_granted"));
        JSONObject s7 = validate(user, ORDERS);
        assertEquals(Boolean.FALSE, s7.get("consent_granted"));
        assertEquals("NOT_CONSENT_BASED", s7.get("reason"));
        assertEquals(List.of(app.toString()), rows("SELECT DISTINCT app_id::text FROM consent_validations WHERE user_id = ? AND fiduciary_id = ?", user, fid), "the App's processing is logged");

        // 6. The principal withdraws the offers; the account consent stands.
        ok(200, consent(body("_func", "withdraw_consent", "user_id", user, "purpose_ids", list(OFFERS)), APP));
        assertEquals(Boolean.FALSE, validate(user, OFFERS).get("consent_granted"));
        assertEquals(Boolean.TRUE, validate(user, ACCOUNT).get("consent_granted"));

        // 7. The principal asks for erasure: the record ends, and nothing validates any more.
        Instant beforeErasure = Instant.now().minus(Duration.ofSeconds(5));
        ok(200, consent(body("_func", "erasure_request", "user_id", user, "reason", "close my account"), APP));
        assertEquals("ERASURE_REQUEST", scalar("SELECT consent_mechanism FROM consent_records WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", user));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND is_active_consent", user));
        assertEquals(Boolean.FALSE, validate(user, ACCOUNT).get("consent_granted"));

        // 8. The compliance engine turns the erasure into purge requests for the App, and tells the principal and the App.
        new CESService().processPrincipal(fid.toString(), user, Timestamp.from(beforeErasure), null);
        List<String> purges = rows("SELECT purpose_id || '|' || app_id || '|' || status || '|' || trigger_event || '|' || action FROM purge_requests WHERE user_id = ? AND fiduciary_id = ? ORDER BY purpose_id", user, fid);
        System.out.println("[lifecycle] purge_requests: " + purges);
        assertTrue(purges.contains(ACCOUNT + "|" + app + "|PURGE_INITIATED|ErasureRequest|ERASE"), purges.toString());
        assertTrue(purges.contains(OFFERS + "|" + app + "|PURGE_INITIATED|ErasureRequest|ERASE"), "a withdrawn purpose's data is erased too: " + purges);
        assertTrue(purges.contains(ORDERS + "|" + app + "|PURGE_INITIATED|ErasureRequest|ERASE"), "data given voluntarily (s.7(a)) is covered by erasure (s.12(1)): " + purges);
        assertEquals(3, purges.size(), purges.toString());
        assertTrue(Integer.parseInt(scalar("SELECT COUNT(*) FROM notifications WHERE fiduciary_id = ? AND recipient_id IN (?, ?)", fid, user, app.toString())) > 0, "principal and App are told");

        // 9. The DPO sees the purge requests in the console.
        JSONArray listed = ok(200, call((q, r) -> new Compliance().post(q, r), body("_func", "list_purge_requests", "fiduciary_id", fid.toString(), "trigger_event", "ErasureRequest"), DPO)).array();
        assertEquals(purges.size(), listed.size(), "every purge is listed for the DPO: " + listed.toJSONString());

        aPersonWithALawfulGuardian();
        aChildWithTheirOwnSignIn();
        theDatabaseRefusesToAlterTheEvidence();
        theDayIsNotedAndARebuiltLogWouldShow();
        everyRecordAgreesWithItsAuditEntry();
        aConsentsAuditEntryIsSavedWithIt();
    }

    /** db/42: what was recorded cannot be altered or removed, even with SQL. */
    private void theDatabaseRefusesToAlterTheEvidence() throws Exception {
        String off = scalar("SELECT id::text FROM consent_records WHERE fiduciary_id = ? AND NOT is_active_consent LIMIT 1", fid);
        for (String tamper : List.of("UPDATE consent_records SET data_point_consents = '[]'::jsonb WHERE id = ?::uuid",
                "UPDATE consent_records SET user_id = 'another' WHERE id = ?::uuid",
                "UPDATE consent_records SET timestamp = timestamp - interval '1 day' WHERE id = ?::uuid",
                "UPDATE consent_records SET is_active_consent = TRUE WHERE id = ?::uuid",
                "DELETE FROM consent_records WHERE id = ?::uuid")) {
            java.sql.SQLException e = assertThrows(java.sql.SQLException.class, () -> sql(tamper, off), tamper);
            assertTrue(e.getMessage().contains("append-only"), e.getMessage());
        }
    }

    /** db/43: the day's checkpoint matches the log; one whose hash the log no longer holds says so. */
    private void theDayIsNotedAndARebuiltLogWouldShow() throws Exception {
        Audit audit = new Audit();
        audit.logEvents();
        audit.saveCheckpoint();
        audit.saveCheckpoint();
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_checkpoints WHERE day = ?", java.time.LocalDate.now()));
        sql("INSERT INTO audit_checkpoints (day, last_seq, log_hash) VALUES ('2000-01-01', (SELECT MIN(seq) FROM audit_logs), 'noted before a rewrite') ON CONFLICT DO NOTHING");
        JSONArray listed = ok(200, call((q, r) -> new Audit().post(q, r), body("_func", "list_audit_checkpoints"), DPO)).array();
        Map<String, Object> matches = new HashMap<>();
        for (Object o : listed) matches.put((String) ((JSONObject) o).get("day"), ((JSONObject) o).get("matches"));
        assertEquals(Boolean.TRUE, matches.get(java.time.LocalDate.now().toString()), listed.toString());
        assertEquals(Boolean.FALSE, matches.get("2000-01-01"), listed.toString());
    }

    /** db/45: the entry is in the database as soon as the consent is, then moves to the log once, keeping its time. */
    private void aConsentsAuditEntryIsSavedWithIt() throws Exception {
        String user = "outbox-" + UUID.randomUUID().toString().substring(0, 8);
        new Audit().logEvents();
        ok(201, record(user, choices(ACCOUNT, true)));
        ok(200, consent(body("_func", "withdraw_consent", "user_id", user), APP));
        assertEquals(List.of("CONSENT_GIVEN", "CONSENT_WITHDRAWN"), rows("SELECT audit_action FROM audit_outbox WHERE user_id = ? ORDER BY id", user));
        String saved = scalar("SELECT to_char(event_time, 'YYYY-MM-DD HH24:MI:SS.MS') FROM audit_outbox WHERE user_id = ? ORDER BY id LIMIT 1", user);
        new Audit().logEvents();
        new Audit().logEvents();
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM audit_outbox WHERE user_id = ?", user));
        assertEquals(List.of("CONSENT_GIVEN", "CONSENT_WITHDRAWN"), rows("SELECT audit_action FROM audit_logs WHERE user_id = ? ORDER BY seq", user));
        assertEquals(saved, scalar("SELECT to_char(\"timestamp\", 'YYYY-MM-DD HH24:MI:SS.MS') FROM audit_logs WHERE user_id = ? ORDER BY seq LIMIT 1", user));
        assertTrue(new Audit().verifyChain().intact());
    }

    private static JSONObject recordCheck() throws Exception {
        new Audit().logEvents();
        RecordCheck.run(java.time.Duration.ZERO);
        return ok(200, call((q, r) -> new Audit().post(q, r), body("_func", "get_record_checks", "fiduciary_id", fid.toString()), DPO)).json();
    }

    /** db/44: every record written above, by any route, has its audit entry; a change or addition by SQL is found. */
    private void everyRecordAgreesWithItsAuditEntry() throws Exception {
        sql("INSERT INTO record_check_start (since) VALUES ('2000-01-01') ON CONFLICT (id) DO UPDATE SET since = EXCLUDED.since");

        // The wallet's two writes too.
        String walker = "wallet-" + UUID.randomUUID().toString().substring(0, 8);
        ok(201, record(walker, choices(ACCOUNT, true, OFFERS, true)));
        String token = JWTUtil.generateSyncToken(walker, fid.toString());
        ok(200, call((q, r) -> new Wallet().post(q, r), body("sync_token", token, "command", "REVOKE_PURPOSE", "purpose_id", OFFERS), c -> {}));
        JSONObject clean = recordCheck();
        assertEquals(0L, clean.get("no_entry"), clean.toJSONString());
        assertEquals(0L, clean.get("differs"), clean.toJSONString());
        assertEquals(3L, clean.get("matched"), "the active records of the child, the ward and the wallet user: " + clean.toJSONString());
        // Wallet erasure, after everything was already withdrawn: still recorded, and the CMS's own free text is cleared.
        String complaint = (String) ok(201, grievance(body("_func", "submit_grievance", "user_id", walker, "fiduciary_id", fid.toString(), "type", "DATA_ACCESS",
                "subject", "s", "description", "my address is wrong"))).json().get("grievance_id");
        sql("UPDATE grievances SET status = 'RESOLVED' WHERE id = ?::uuid", complaint);
        ok(200, consent(body("_func", "withdraw_consent", "user_id", walker), APP));
        ok(200, call((q, r) -> new Wallet().post(q, r), body("sync_token", token, "command", "GLOBAL_ERASURE"), c -> {}));
        assertNotEquals("my address is wrong", scalar("SELECT description FROM grievances WHERE id = ?::uuid", complaint));
        new Audit().logEvents();
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE audit_action = 'ERASURE_REQUEST' AND user_id = ?", walker));

        // Someone with the database account changes one record and adds another.
        String changed = scalar("SELECT id::text FROM consent_records WHERE fiduciary_id = ? AND is_active_consent LIMIT 1", fid);
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (java.sql.Statement s = c.createStatement()) {
            s.execute("SET tsi.consent_change = 'on'");
            s.execute("UPDATE consent_records SET data_point_consents = '[]'::jsonb WHERE id = '" + changed + "'");
            s.execute("INSERT INTO consent_records (user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents) " +
                    "SELECT 'never-asked', fiduciary_id, policy_id, policy_version, NOW(), jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents " +
                    "FROM consent_records WHERE id = '" + changed + "'");
            s.execute("RESET tsi.consent_change");
        } finally { pool.cleanup(null, null, c); }
        JSONObject found = recordCheck();
        assertEquals(1L, found.get("differs"), found.toJSONString());
        assertEquals(1L, found.get("no_entry"), found.toJSONString());
    }

    private static Consumer<Call> signedInAs(String user) {
        return c -> { c.attrs.put("auth_via_principal_jwt", Boolean.TRUE); c.attrs.put("principal_user_id", user); c.attrs.put("fiduciary_id", fid.toString()); };
    }

    private Call own(String user, String func, Object... extra) {
        JSONObject b = body("_func", func, "user_id", user);
        for (int i = 0; i < extra.length; i += 2) b.put(extra[i], extra[i + 1]);
        return consent(b, signedInAs(user));
    }

    private void aChildWithTheirOwnSignIn() throws Exception {
        String kid = "kid-" + UUID.randomUUID().toString().substring(0, 8), mum = "mum-" + UUID.randomUUID().toString().substring(0, 8);
        ok(201, record(kid, choices(ACCOUNT, true), "is_minor", Boolean.TRUE));
        assertEquals("GUARDIAN_VERIFICATION_PENDING", validate(kid, ACCOUNT).get("reason"));
        assertEquals("PENDING", ok(200, consent(body("_func", "get_active_consent", "user_id", kid), APP)).json().get("guardian_verification_status"));

        String parentLog = (String) ok(201, consent(body("_func", "record_parent_consent", "child_principal_id", kid, "guardian_principal_id", mum,
                "verification_mechanism", "OTP", "provider_name", "x", "verification_ref_id", "r"), APP)).json().get("verification_log_id");
        assertEquals(Boolean.TRUE, validate(kid, ACCOUNT).get("consent_granted"), "the same consent, once the parent is verified");
        assertEquals("VERIFIED", ok(200, consent(body("_func", "get_active_consent", "user_id", kid), APP)).json().get("guardian_verification_status"));

        // Saving the same choices changes nothing; a new yes and erasure are refused; withdrawing works.
        String records = scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ?", kid);
        ok(200, own(kid, "record_consent", "policy_id", policyId, "data_point_consents", choices(ACCOUNT, true)));
        assertEquals(records, scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ?", kid));
        assertEquals(403, own(kid, "erasure_request", "reason", "x").status);
        ok(201, own(kid, "record_consent", "policy_id", policyId, "data_point_consents", choices(ACCOUNT, false)));
        assertEquals(Boolean.FALSE, validate(kid, ACCOUNT).get("consent_granted"));
        assertEquals(403, own(kid, "record_consent", "policy_id", policyId, "data_point_consents", choices(ACCOUNT, true)).status);
        ok(201, record(kid, choices(ACCOUNT, true))); // the application, for the parent, can
        assertEquals(Boolean.TRUE, validate(kid, ACCOUNT).get("consent_granted"));
        ok(200, own(kid, "withdraw_consent"));
        assertEquals(Boolean.FALSE, validate(kid, ACCOUNT).get("consent_granted"));

        aParentActsForTheChild(kid, mum, parentLog);
    }

    private static Call grievance(JSONObject b) { return call((q, r) -> new Grievance().post(q, r), b, APP); }
    private static Call rights(JSONObject b) { return call((q, r) -> new Rights().post(q, r), b, APP); }

    /** The application may name the parent's verification on a withdrawal, erasure, grievance or rights request. */
    private void aParentActsForTheChild(String kid, String mum, String parentLog) throws Exception {
        ok(201, record(kid, choices(ACCOUNT, true)));
        assertEquals(400, consent(body("_func", "withdraw_consent", "user_id", kid, "verification_log_id", UUID.randomUUID().toString()), APP).status);
        assertEquals(400, own(kid, "withdraw_consent", "verification_log_id", parentLog).status, "not with their own sign-in");
        assertEquals(400, consent(body("_func", "withdraw_consent", "user_id", "someone-else", "verification_log_id", parentLog), APP).status);
        ok(200, consent(body("_func", "withdraw_consent", "user_id", kid, "verification_log_id", parentLog), APP));
        String g = (String) ok(201, grievance(body("_func", "submit_grievance", "user_id", kid, "fiduciary_id", fid.toString(), "type", "DATA_ACCESS",
                "subject", "s", "description", "raised by the parent", "verification_log_id", parentLog))).json().get("grievance_id");
        String r = (String) ok(201, rights(body("_func", "submit_rights_request", "user_id", kid, "type", "ACCESS",
                "description", "a copy of my child's data", "verification_log_id", parentLog))).json().get("request_id");
        ok(200, consent(body("_func", "erasure_request", "user_id", kid, "reason", "x", "verification_log_id", parentLog), APP));

        for (Call seen : List.of(grievance(body("_func", "get_grievance", "grievance_id", g, "fiduciary_id", fid.toString())),
                rights(body("_func", "get_rights_request", "request_id", r, "user_id", kid)))) {
            assertEquals(mum, ((JSONObject) ok(200, seen).json().get("raised_by_guardian")).get("guardian_principal_id"), seen.out.toString());
        }
        java.sql.Timestamp from = java.sql.Timestamp.from(java.time.Instant.now().minusSeconds(3600)), to = java.sql.Timestamp.from(java.time.Instant.now().plusSeconds(60));
        String report = "SELECT action || ' ' || finding || ' ' || COALESCE(guardian, '-') FROM (" + GuardianActions.REPORT_SQL + ") t WHERE principal = ?";
        List<String> actions = rows(report, fid, from, to, kid);
        for (String action : List.of("WITHDRAWAL", "ERASURE", "GRIEVANCE", "RIGHTS_REQUEST")) {
            assertTrue(actions.contains(action + " GUARDIAN_NAMED " + mum), action + " in " + actions);
        }
        assertTrue(actions.contains("WITHDRAWAL NO_GUARDIAN_NAMED -"), "the child's own withdrawal is listed too: " + actions);

        // At 18 the application clears the mark. The parent's consent stands until the new adult gives their own.
        ok(201, record(kid, choices(ACCOUNT, true)));
        assertEquals(403, own(kid, "mark_adult").status);
        ok(200, consent(body("_func", "mark_adult", "user_id", kid), APP));
        assertEquals(409, consent(body("_func", "mark_adult", "user_id", kid), APP).status);
        assertEquals(Boolean.TRUE, validate(kid, ACCOUNT).get("consent_granted"));
        ok(201, own(kid, "record_consent", "policy_id", policyId, "data_point_consents", choices(ACCOUNT, false)));
        ok(201, own(kid, "record_consent", "policy_id", policyId, "data_point_consents", choices(ACCOUNT, true)));
        assertEquals(Boolean.TRUE, validate(kid, ACCOUNT).get("consent_granted"), "their own yes");
    }

    /** Declared, verified, consented by the guardian, carried into a later record, then ended. */
    private void aPersonWithALawfulGuardian() throws Exception {
        String ward = "ward-" + UUID.randomUUID().toString().substring(0, 8), guardian = "g-" + UUID.randomUUID().toString().substring(0, 8);

        // A principal's own token records no guardian, so nobody can mark another person.
        Consumer<Call> signedIn = c -> { c.attrs.put("auth_via_principal_jwt", Boolean.TRUE); c.attrs.put("principal_user_id", guardian); c.attrs.put("fiduciary_id", fid.toString()); };
        assertEquals(403, consent(body("_func", "record_parent_consent", "child_principal_id", ward, "guardian_principal_id", guardian, "verification_mechanism", "OTP"), signedIn).status);
        assertEquals(403, consent(body("_func", "record_guardian_consent", "principal_id", ward, "guardian_principal_id", guardian,
                "verification_mechanism", "OTP", "appointing_authority", "COURT", "order_reference", "ORD/0", "order_date", "2026-01-15"), signedIn).status);
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM parental_verification_logs WHERE child_principal_id = ?", ward));
        // Nor can it move records between IDs.
        assertEquals(403, consent(body("_func", "link_user", "anonymous_user_id", ward, "authenticated_user_id", guardian), signedIn).status);

        // Declared but not checked: recorded, not to be acted on.
        ok(201, record(ward, choices(ACCOUNT, true), "has_lawful_guardian", Boolean.TRUE));
        assertEquals("GUARDIAN_VERIFICATION_PENDING", validate(ward, ACCOUNT).get("reason"));

        // The application checks the appointment. The person is not thereby a child.
        String log = (String) ok(201, consent(body("_func", "record_guardian_consent", "principal_id", ward, "guardian_principal_id", guardian,
                "verification_mechanism", "DOCUMENT_CHECK", "appointing_authority", "COURT", "order_reference", "ORD/1", "order_date", "2026-01-15"), APP)).json().get("verification_log_id");
        assertEquals("ADULT|VERIFIED", scalar("SELECT age_category || '|' || guardianship_status FROM data_principal WHERE user_id = ? AND fiduciary_id = ?", ward, fid));
        assertEquals("GUARDIAN_CONSENT_REQUIRED", validate(ward, ACCOUNT).get("reason"), "what was given before the guardian was recorded does not count");

        assertEquals(403, record(ward, choices(ACCOUNT, true)).status, "a yes without the guardian");
        assertEquals(403, record(ward, new JSONArray() {{ add(body("data_point_id", ACCOUNT, "consent_granted", true, "guardian_log_id", log)); }}).status, "a caller cannot claim the mark");
        ok(201, record(ward, choices(ACCOUNT, true, OFFERS, true), "verification_log_id", log)); // s.9(3) is for children only
        assertEquals(Boolean.TRUE, validate(ward, ACCOUNT).get("consent_granted"));
        assertEquals(Boolean.TRUE, validate(ward, OFFERS).get("consent_granted"));
        assertEquals(409, consent(body("_func", "record_parent_consent", "child_principal_id", ward, "guardian_principal_id", guardian), APP).status);

        // A withdrawal writes a new record; the guardian's other choice stays the guardian's.
        ok(200, consent(body("_func", "withdraw_consent", "user_id", ward, "purpose_ids", list(OFFERS)), APP));
        assertEquals(Boolean.TRUE, validate(ward, ACCOUNT).get("consent_granted"));

        // Only console staff can end it, with a reason.
        assertEquals(403, consent(body("_func", "end_guardianship", "user_id", ward, "fiduciary_id", fid.toString(), "reason", "x"), APP).status);
        ok(200, consent(body("_func", "end_guardianship", "user_id", ward, "fiduciary_id", fid.toString(), "reason", "order revoked"), DPO));
        assertEquals("GUARDIANSHIP_ENDED", validate(ward, ACCOUNT).get("reason"), "carried into the withdrawal record, still the guardian's");
        assertEquals(403, record(ward, choices(ACCOUNT, true), "verification_log_id", log).status, "the former guardian");
        ok(201, record(ward, choices(ACCOUNT, true)));
        assertEquals(Boolean.TRUE, validate(ward, ACCOUNT).get("consent_granted"));
    }
}
