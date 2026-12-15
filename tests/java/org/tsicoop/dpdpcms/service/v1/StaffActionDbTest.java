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

/** A withdrawal or erasure by console staff needs a written reason and the person's own reference. Needs db/01..39. */
class StaffActionDbTest {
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
        dpoEmail = operator("DPO");
        dpoId = scalar("SELECT id::text FROM operators WHERE email_hmac = " + DbEncryption.HMAC, dpoEmail, DbEncryption.key());
        pol = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW(), 'ACTIVE', 'IN', ?::jsonb, NOW(), NOW())", pol, fid,
                "{\"en\":{\"grievance_redressal_info\":\"" + TestNotice.CONTACT + "\"}}");
    }

    /** A console user of this fiduciary with the given role; returns the email. */
    private static String operator(String role) throws Exception {
        String email = "sa-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO operators (id, name, email_plaintext, email_enc, email_hmac, password_hash, role, status, fiduciary_id, created_at, last_updated_at) VALUES (uuid_generate_v4(), ?, ?, " + DbEncryption.ENCRYPT + ", " + DbEncryption.HMAC + ", 'x', ?, 'ACTIVE', ?, NOW() - interval '1 hour', NOW())");
            int i = 1; ps.setString(i++, "op-" + UUID.randomUUID().toString().substring(0, 8)); ps.setString(i++, email);
            i = DbEncryption.bindEncrypt(ps, i, email); i = DbEncryption.bindHmac(ps, i, email);
            ps.setString(i++, role); ps.setObject(i, fid); ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
        return email;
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
    private static Call call(boolean consent, JSONObject body, Consumer<Call> cred) {
        Call k = new Call(); k.attrs.put(InputProcessor.REQUEST_DATA, body.toJSONString()); cred.accept(k);
        k.req = (HttpServletRequest) Proxy.newProxyInstance(StaffActionDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "getAttribute": return k.attrs.get((String) a[0]);
                case "setAttribute": k.attrs.put((String) a[0], a[1]); return null;
                case "getHeader": return k.headers.get((String) a[0]);
                case "getRemoteAddr": return "10.0.0.1";
                case "getRequestURI": return "/api/v1/x";
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(StaffActionDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "setStatus": k.status = (Integer) a[0]; return null;
                case "getWriter": return new PrintWriter(k.out, true);
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        if (consent) new Consent().post(k.req, k.res); else new Grievance().post(k.req, k.res);
        return k;
    }
    private static final Consumer<Call> DPO = c -> { JSONObject t = new JSONObject(); t.put("email", dpoEmail); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); };
    private static final Consumer<Call> APP = c -> { c.headers.put("X-API-Key", key.toString()); c.headers.put("X-API-Secret", SECRET); };
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); o.put("fiduciary_id", fid.toString()); return o; }

    private static String grievanceOf(String u) throws Exception {
        Call g = call(false, body("_func", "submit_grievance", "user_id", u, "type", "ERASURE_REQUEST", "subject", "Request to erase my data", "description", REASON, "channel", "PHONE"), DPO);
        assertEquals(201, g.status, g.out.toString());
        assertEquals("PHONE", g.json().get("channel"));
        return (String) g.json().get("reference_number");
    }
    private static Call erase(String u, Object reason, Object reference) {
        return call(true, body("_func", "erasure_request", "user_id", u, "reason", reason, "reference", reference), DPO);
    }

    @Test
    void staffErasureWithoutAReasonIsRefusedAndChangesNothing() throws Exception {
        String u = person(); String ref = grievanceOf(u);
        Call k = erase(u, null, ref);
        assertEquals(400, k.status, k.out.toString());
        assertTrue(k.out.toString().contains("reason"));
        assertEquals(1, records(u), "nothing written");
        assertEquals(400, erase(u, "short", ref).status);
    }

    @Test
    void staffErasureWithoutAReferenceIsRefused() throws Exception {
        String u = person();
        Call k = erase(u, REASON, null);
        assertEquals(400, k.status, k.out.toString());
        assertTrue(k.out.toString().contains("reference"));
        assertEquals(400, erase(u, REASON, "ticket-42").status);
        assertEquals(1, records(u));
    }

    @Test
    void anotherPersonsReferenceIsRefused() throws Exception {
        String u = person(), other = person();
        String othersRef = grievanceOf(other);
        Call k = erase(u, REASON, othersRef);
        assertEquals(400, k.status, k.out.toString());
        assertTrue(k.out.toString().contains("not a grievance or rights request of this principal"));
        assertEquals(1, records(u));
        assertEquals(400, erase(u, REASON, "GRV-2099-999999").status, "an unknown reference");
    }

    @Test
    void staffErasureKeepsTheReasonReferenceAndActorInTheAuditLog() throws Exception {
        String u = person(); String ref = grievanceOf(u);
        Call k = erase(u, "  " + REASON + "  ", ref.toLowerCase());
        assertEquals(200, k.status, k.out.toString());
        assertEquals(true, k.json().get("success"), k.out.toString());
        assertEquals(ref, k.json().get("reference"), "the reference the DPO reads out");
        assertEquals(2, records(u));
        new Audit().logEvents();
        String ctx = scalar("SELECT context_details FROM audit_logs WHERE audit_action = ? AND user_id = ? ORDER BY seq DESC LIMIT 1", Constants.ACTION_ERASURE_REQUEST, u);
        assertNotNull(ctx, "audited");
        JSONObject c = (JSONObject) new JSONParser().parse(ctx);
        assertEquals(REASON, c.get("reason"));
        assertEquals(ref, c.get("reference"));
        assertEquals(dpoId, c.get("acted_by"));
        assertEquals("DPO", c.get("acted_by_role"));
        assertNotNull(c.get("consents"), "the consents before the erasure are still kept");
    }

    @Test
    void aRightsRequestReferenceWorksForAStaffWithdrawal() throws Exception {
        String u = person();
        String ref = "RR-2026-" + String.format("%06d", (int) (Math.random() * 900000) + 100000);
        sql("INSERT INTO rights_requests (reference_number, user_id, fiduciary_id, type, description) VALUES (?, ?, ?, 'CORRECTION', 'd')", ref, u, fid);
        Call none = call(true, body("_func", "withdraw_consent", "user_id", u, "policy_id", pol), DPO);
        assertEquals(400, none.status, "a staff withdrawal needs a reason and reference too");
        Call k = call(true, body("_func", "withdraw_consent", "user_id", u, "policy_id", pol, "reason", REASON, "reference", ref), DPO);
        assertEquals(200, k.status, k.out.toString());
        assertEquals(ref, k.json().get("reference"));
    }

    /** A person an application has declared to be a child. */
    private static String child() throws Exception {
        String u = person();
        sql("INSERT INTO data_principal (user_id, fiduciary_id, age_category, verification_status) VALUES (?, ?, 'MINOR', 'VERIFIED')", u, fid);
        return u;
    }
    private static String ageOf(String u) throws Exception { return scalar("SELECT age_category FROM data_principal WHERE user_id = ? AND fiduciary_id = ?", u, fid); }

    @Test
    void theDpoNeedsAReasonAndReferenceToMarkAChildAsAdult() throws Exception {
        String u = child(); String ref = grievanceOf(u);
        assertEquals(400, call(true, body("_func", "mark_adult", "user_id", u, "reference", ref), DPO).status);
        assertEquals(400, call(true, body("_func", "mark_adult", "user_id", u, "reason", REASON), DPO).status);
        assertEquals("MINOR", ageOf(u), "nothing changed");

        Call k = call(true, body("_func", "mark_adult", "user_id", u, "reason", REASON, "reference", ref), DPO);
        assertEquals(200, k.status, k.out.toString());
        assertEquals(ref, k.json().get("reference"));
        assertEquals("ADULT", ageOf(u));
        new Audit().logEvents();
        String ctx = scalar("SELECT context_details FROM audit_logs WHERE audit_action = 'PRINCIPAL_MARKED_ADULT' AND user_id = ?", u);
        JSONObject c = (JSONObject) new JSONParser().parse(ctx);
        assertEquals(REASON, c.get("reason"));
        assertEquals(ref, c.get("reference"));
        assertEquals(dpoId, c.get("acted_by"));
        assertEquals("DPO", c.get("acted_by_role"));
    }

    @Test
    void anOperatorCannotMarkAChildAsAdult() throws Exception {
        String u = child(); String ref = grievanceOf(u);
        String email = operator("OPERATOR");
        Consumer<Call> asOperator = c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); };
        Call k = call(true, body("_func", "mark_adult", "user_id", u, "reason", REASON, "reference", ref), asOperator);
        assertEquals(403, k.status, k.out.toString());
        assertEquals("MINOR", ageOf(u));
    }

    @Test
    void appsAreNotAskedForAReasonOrReference() throws Exception {
        String u = person();
        Call k = call(true, body("_func", "erasure_request", "user_id", u), APP);
        assertEquals(200, k.status, k.out.toString());
        assertEquals(true, k.json().get("success"));
        assertNull(k.json().get("reference"));
    }
}
