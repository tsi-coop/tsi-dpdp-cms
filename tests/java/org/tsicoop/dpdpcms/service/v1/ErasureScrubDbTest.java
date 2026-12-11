package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.ErasureScrub;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** On erasure the CMS clears free text and files about the person, and keeps the opaque ID as proof. Needs db/01..39. */
class ErasureScrubDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static final String REASON = "The person phoned and asked us to delete their data.";
    private static UUID fid, key;
    private static String dpoEmail, dpoId, pol;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = UUID.randomUUID();
        sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", fid, "f" + fid.toString().substring(0, 8), fid.toString().substring(0, 8) + ".test");
        UUID app = UUID.randomUUID(); key = UUID.randomUUID();
        sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", app, fid, "app" + app.toString().substring(0, 8));
        sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", key, new PasswordHasher().hashPassword(SECRET), fid, app);
        dpoEmail = "sa-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO operators (id, name, email_plaintext, email_enc, email_hmac, password_hash, role, status, fiduciary_id, created_at, last_updated_at) VALUES (uuid_generate_v4(), ?, ?, " + DbEncryption.ENCRYPT + ", " + DbEncryption.HMAC + ", 'x', 'DPO', 'ACTIVE', ?, NOW() - interval '1 hour', NOW())");
            int i = 1; ps.setString(i++, "dpo-" + UUID.randomUUID().toString().substring(0, 8)); ps.setString(i++, dpoEmail);
            i = DbEncryption.bindEncrypt(ps, i, dpoEmail); i = DbEncryption.bindHmac(ps, i, dpoEmail);
            ps.setObject(i, fid); ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
        dpoId = scalar("SELECT id::text FROM operators WHERE email_hmac = " + DbEncryption.HMAC, dpoEmail, DbEncryption.key());
        pol = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW(), 'ACTIVE', 'IN', ?::jsonb, NOW(), NOW())", pol, fid,
                "{\"en\":{\"grievance_redressal_info\":\"" + TestNotice.CONTACT + "\"}}");
    }

    @BeforeEach void reset() { OperatorSessions.useDatabaseStore(); }

    // ---- fixtures ----
    private static void sql(String q, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); }
    }
    private static String scalar(String q, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null;
        try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); }
    }
    /** A person with one active consent record. */
    private static String person() throws Exception {
        String u = "sa-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_records (id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents, is_active_consent) VALUES (uuid_generate_v4(), ?, ?, ?, '1', NOW() - interval '1 minute', 'IN', 'en', 'CONSENT_GIVEN', 'CONSENT_GIVEN', 'x', '[{\"data_point_id\":\"p1\",\"consent_granted\":true}]'::jsonb, TRUE)", u, fid, pol);
        return u;
    }
    private static long records(String u) throws Exception { return Long.parseLong(scalar("SELECT COUNT(*) FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", u, fid)); }

    // ---- fakes ----
    static final class Call { int status = 200; final StringWriter out = new StringWriter(); final Map<String, Object> attrs = new HashMap<>(); final Map<String, String> headers = new HashMap<>(); HttpServletRequest req; HttpServletResponse res; JSONObject json() throws Exception { return (JSONObject) new JSONParser().parse(out.toString()); } }
    private static Call call(int target, JSONObject body, Consumer<Call> cred) {
        Call k = new Call(); k.attrs.put(InputProcessor.REQUEST_DATA, body.toJSONString()); cred.accept(k);
        k.req = (HttpServletRequest) Proxy.newProxyInstance(ErasureScrubDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "getAttribute": return k.attrs.get((String) a[0]);
                case "setAttribute": k.attrs.put((String) a[0], a[1]); return null;
                case "getHeader": return k.headers.get((String) a[0]);
                case "getRemoteAddr": return "10.0.0.1";
                case "getRequestURI": return "/api/v1/x";
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(ErasureScrubDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "setStatus": k.status = (Integer) a[0]; return null;
                case "getWriter": return new PrintWriter(k.out, true);
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        if (target == 0) new Consent().post(k.req, k.res); else if (target == 1) new Grievance().post(k.req, k.res); else if (target == 2) new Rights().post(k.req, k.res); else new Compliance().post(k.req, k.res);
        return k;
    }
    private static final Consumer<Call> DPO = c -> { JSONObject t = new JSONObject(); t.put("email", dpoEmail); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); };
    private static final Consumer<Call> APP = c -> { c.headers.put("X-API-Key", key.toString()); c.headers.put("X-API-Secret", SECRET); };
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); o.put("fiduciary_id", fid.toString()); return o; }

    private static final String ERASED = ErasureScrub.ERASED_TEXT;

    /** One person with everything the scrub touches: closed and open grievances, closed and open requests, a nominee, guardian proof. */
    private static final class P { String u, closedG, openG, closedR, openR, guardianLog; }
    private static P setUp() throws Exception {
        P p = new P(); p.u = person();
        p.closedG = grievance(p.u, "RESOLVED"); p.openG = grievance(p.u, "IN_PROGRESS");
        sql("INSERT INTO grievance_attachments (grievance_id, fiduciary_id, file_name, content_type, size_bytes, sha256, content, uploaded_by, uploaded_by_type) VALUES (?::uuid, ?, 'id-proof.pdf', 'application/pdf', 4, ?, ?, ?, 'PRINCIPAL')", p.closedG, fid, "0".repeat(64), new byte[]{1, 2, 3, 4}, p.u);
        sql("INSERT INTO grievance_attachments (grievance_id, fiduciary_id, file_name, content_type, size_bytes, sha256, content, uploaded_by, uploaded_by_type) VALUES (?::uuid, ?, 'open.pdf', 'application/pdf', 4, ?, ?, ?, 'PRINCIPAL')", p.openG, fid, "0".repeat(64), new byte[]{1, 2, 3, 4}, p.u);
        p.closedR = request(p.u, "FULFILLED"); p.openR = request(p.u, "NEW");
        sql("INSERT INTO nominations (fiduciary_id, user_id, nominee_name_enc, nominee_contact_enc) VALUES (?, ?, 'enc-name', 'enc-contact')", fid, p.u);
        p.guardianLog = UUID.randomUUID().toString();
        sql("INSERT INTO parental_verification_logs (id, child_principal_id, guardian_principal_id, verification_mechanism, proof_metadata, fiduciary_id) VALUES (?::uuid, ?, ?, 'OTP', '{\"guardian_name\":\"A Parent\"}'::jsonb, ?)", p.guardianLog, p.u, "g-" + p.u, fid);
        return p;
    }
    private static String grievance(String u, String status) throws Exception {
        String id = UUID.randomUUID().toString();
        sql("INSERT INTO grievances (id, user_id, fiduciary_id, type, subject, description, status, reference_number, feedback_rating, feedback_comment, attachments) VALUES (?::uuid, ?, ?, 'OTHER', 'My address is 12 Main St', 'Call me on 98450 00000', ?, ?, ?, ?, '[{\"name\":\"old\"}]'::jsonb)",
                id, u, fid, status, "GRV-2026-" + (100000 + (int) (Math.random() * 899999)), status.equals("RESOLVED") ? 4 : null, status.equals("RESOLVED") ? "Thanks, Meera" : null);
        return id;
    }
    private static String request(String u, String status) throws Exception {
        String id = UUID.randomUUID().toString();
        sql("INSERT INTO rights_requests (id, reference_number, user_id, fiduciary_id, type, description, status) VALUES (?::uuid, ?, ?, ?, 'CORRECTION', 'My new phone is 98450 00000', ?)",
                id, "RR-2026-" + (100000 + (int) (Math.random() * 899999)), u, fid, status);
        return id;
    }
    private static void eraseByApp(String u) throws Exception {
        Call k = call(0, body("_func", "erasure_request", "user_id", u), APP);
        assertEquals(200, k.status, k.out.toString());
    }
    private static String g(String col, String id) throws Exception { return scalar("SELECT " + col + "::text FROM grievances WHERE id = ?::uuid", id); }
    private static String r(String col, String id) throws Exception { return scalar("SELECT " + col + " FROM rights_requests WHERE id = ?::uuid", id); }
    private static long count(String q, Object... p) throws Exception { return Long.parseLong(scalar(q, p)); }

    @Test
    void erasureClearsClosedContentAndKeepsTheIdsAndReferences() throws Exception {
        P p = setUp();
        String ref = g("reference_number", p.closedG);
        eraseByApp(p.u);

        assertEquals(ERASED, g("description", p.closedG));
        assertEquals(ERASED, g("subject", p.closedG));
        assertNull(g("feedback_comment", p.closedG));
        assertEquals("4", g("feedback_rating", p.closedG), "the rating is not personal and stays");
        assertEquals("[]", g("attachments", p.closedG));
        assertEquals(0, count("SELECT COUNT(*) FROM grievance_attachments WHERE grievance_id = ?::uuid", p.closedG));
        assertEquals(p.u, g("user_id", p.closedG), "the opaque ID stays");
        assertEquals(ref, g("reference_number", p.closedG), "the reference stays");
        assertEquals("RESOLVED", g("status", p.closedG));

        assertEquals("Call me on 98450 00000", g("description", p.openG), "an open grievance is left for the DPO");
        assertEquals(1, count("SELECT COUNT(*) FROM grievance_attachments WHERE grievance_id = ?::uuid", p.openG));
        assertEquals(ERASED, r("description", p.closedR));
        assertEquals("My new phone is 98450 00000", r("description", p.openR));
        assertEquals(0, count("SELECT COUNT(*) FROM nominations WHERE user_id = ? AND fiduciary_id = ?", p.u, fid));
        assertEquals("{}", scalar("SELECT proof_metadata::text FROM parental_verification_logs WHERE id = ?::uuid", p.guardianLog));
        assertTrue(count("SELECT COUNT(*) FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", p.u, fid) >= 2, "consent evidence stays");

        new Audit().logEvents();
        String ctx = scalar("SELECT context_details FROM audit_logs WHERE audit_action = ? AND user_id = ? ORDER BY seq DESC LIMIT 1", Constants.ACTION_PERSONAL_CONTENT_ERASED, p.u);
        assertNotNull(ctx, "audited");
        JSONObject c = (JSONObject) new JSONParser().parse(ctx);
        assertEquals(1L, c.get("grievances")); assertEquals(1L, c.get("grievance_attachments")); assertEquals(1L, c.get("rights_requests"));
        assertEquals(1L, c.get("nominations")); assertEquals(1L, c.get("guardian_proofs"));
        assertFalse(ctx.contains("98450") || ctx.contains("Main St"), "counts only, never the content");
    }

    @Test
    void openItemsAreClearedWhenTheyClose() throws Exception {
        P p = setUp();
        eraseByApp(p.u);
        Call gk = call(1, body("_func", "update_grievance_status", "grievance_id", p.openG, "status", "RESOLVED", "resolution_details", "Handled and closed after the erasure."), DPO);
        assertEquals(200, gk.status, gk.out.toString());
        assertEquals(ERASED, g("description", p.openG));
        assertEquals(0, count("SELECT COUNT(*) FROM grievance_attachments WHERE grievance_id = ?::uuid", p.openG));
        Call rk = call(2, body("_func", "update_rights_request_status", "request_id", p.openR, "status", "REJECTED", "outcome_note", "The person's data has been erased."), DPO);
        assertEquals(200, rk.status, rk.out.toString());
        assertEquals(ERASED, r("description", p.openR));
    }

    @Test
    void withoutAnErasureNothingIsCleared() throws Exception {
        P p = setUp();
        Call gk = call(1, body("_func", "update_grievance_status", "grievance_id", p.openG, "status", "RESOLVED", "resolution_details", "Resolved in the normal way."), DPO);
        assertEquals(200, gk.status, gk.out.toString());
        assertEquals("Call me on 98450 00000", g("description", p.openG));
        assertEquals("Call me on 98450 00000", g("description", p.closedG));
        assertEquals(1, count("SELECT COUNT(*) FROM nominations WHERE user_id = ? AND fiduciary_id = ?", p.u, fid));
    }

    @Test
    void aLegalHoldKeepsEverythingUntilItIsReleased() throws Exception {
        P p = setUp();
        String hold = UUID.randomUUID().toString();
        sql("INSERT INTO legal_holds (id, fiduciary_id, user_id, reason, placed_by, valid_until) VALUES (?::uuid, ?, ?, 'Court case pending', 'dpo', NOW() + interval '30 days')", hold, fid, p.u);
        eraseByApp(p.u);
        assertEquals("Call me on 98450 00000", g("description", p.closedG), "kept while on hold");
        assertEquals(1, count("SELECT COUNT(*) FROM nominations WHERE user_id = ? AND fiduciary_id = ?", p.u, fid));
        Call rel = call(3, body("_func", "release_legal_hold", "hold_id", hold, "reason", "The case was closed by the court."), DPO);
        assertEquals(200, rel.status, rel.out.toString());
        assertEquals(ERASED, g("description", p.closedG), "cleared once the hold ends");
        assertEquals(0, count("SELECT COUNT(*) FROM nominations WHERE user_id = ? AND fiduciary_id = ?", p.u, fid));
    }
}
