package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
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

/** Loading consents given before the Act (s.5(2)). Needs every db/ script. */
class EarlierConsentsDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static UUID fid, fidOther, key;
    private static String policyId, dpo, operator, otherDpo;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = fiduciary(); fidOther = fiduciary();
        key = apiKey(fid);
        dpo = operator("DPO", fid); operator = operator("OPERATOR", fid); otherDpo = operator("DPO", fidOther);
        policyId = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        String retention = ",\"retention_duration_value\":2,\"retention_duration_unit\":\"YEARS\",\"retention_start_event\":\"COLLECTION\"";
        String content = "{\"en\":{" + TestNotice.ROUTES + "\"data_processing_purposes\":[" +
                "{\"id\":\"orders\",\"name\":\"Orders\"" + retention + "}," +
                "{\"id\":\"offers\",\"name\":\"Offers\",\"child_restricted\":true" + retention + "}," +
                "{\"id\":\"tax\",\"name\":\"Tax records\",\"legal_basis_type\":\"legal_obligation\"" + retention + "}]}}";
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW() - interval '1 day', 'ACTIVE', 'IN', ?::jsonb, NOW(), NOW())", policyId, fid, content);
    }

    @BeforeEach void reset() { OperatorSessions.useDatabaseStore(); }

    // ---- fixtures ----
    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "ec-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO operators (id, name, email_plaintext, email_enc, email_hmac, password_hash, role, status, fiduciary_id, created_at, last_updated_at) VALUES (uuid_generate_v4(), ?, ?, " + DbEncryption.ENCRYPT + ", " + DbEncryption.HMAC + ", 'x', ?, 'ACTIVE', ?, NOW() - interval '1 hour', NOW())");
            int i = 1; ps.setString(i++, "u" + UUID.randomUUID().toString().substring(0, 8)); ps.setString(i++, email);
            i = DbEncryption.bindEncrypt(ps, i, email); i = DbEncryption.bindHmac(ps, i, email); ps.setString(i++, role); ps.setObject(i, f); ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
        return email;
    }

    // ---- fakes ----
    static final class Call { int status = 200; final StringWriter out = new StringWriter(); final Map<String, Object> attrs = new HashMap<>(); final Map<String, String> headers = new HashMap<>(); HttpServletRequest req; HttpServletResponse res; JSONObject json() throws Exception { return (JSONObject) new JSONParser().parse(out.toString()); } JSONArray array() throws Exception { return (JSONArray) new JSONParser().parse(out.toString()); } }
    private interface Svc { void run(HttpServletRequest q, HttpServletResponse r); }
    private static Call call(Svc svc, JSONObject body, Consumer<Call> cred) {
        Call k = new Call(); k.attrs.put(InputProcessor.REQUEST_DATA, body.toJSONString()); cred.accept(k);
        k.req = (HttpServletRequest) Proxy.newProxyInstance(EarlierConsentsDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(EarlierConsentsDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(k.req, k.res); return k;
    }
    private static Call consent(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Consent().post(q, r), b, c); }
    private static Consumer<Call> apiKeyCred(UUID k) { return c -> { c.headers.put("X-API-Key", k.toString()); c.headers.put("X-API-Secret", SECRET); }; }
    private static Consumer<Call> principal(UUID f, String sub) { return c -> { c.attrs.put("auth_via_principal_jwt", Boolean.TRUE); c.attrs.put("fiduciary_id", f.toString()); c.attrs.put("principal_user_id", sub); }; }
    private static Consumer<Call> staff(String email) { return c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); }; }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }

    private static String id() { return "old-" + UUID.randomUUID().toString().substring(0, 8); }

    private static JSONObject person(String user, String date, String... purposes) {
        JSONArray list = new JSONArray();
        for (String p : purposes) list.add(body("purpose_id", p, "consent_date", date));
        return body("customer_id", user, "purposes", list);
    }

    private static Call load(Consumer<Call> cred, boolean dryRun, JSONObject... people) {
        JSONArray list = new JSONArray();
        for (JSONObject p : people) list.add(p);
        return consent(body("_func", "load_earlier_consents", "fiduciary_id", fid.toString(), "policy_id", policyId,
                "load_id", "load-1", "file_name", "customers.csv", "dry_run", dryRun, "people", list), cred);
    }

    private static JSONObject result(Call k, int i) throws Exception {
        assertEquals(200, k.status, k.out.toString());
        return (JSONObject) ((JSONArray) k.json().get("results")).get(i);
    }

    private static String records(String user) throws Exception {
        return scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", user, fid);
    }

    private static String notices(String user) throws Exception {
        return scalar("SELECT COUNT(*)::text FROM notifications WHERE recipient_id = ? AND fiduciary_id = ? AND notification_type = 'EARLIER_CONSENT_NOTIFICATION'", user, fid);
    }

    private static Object valid(String user, String purpose) throws Exception {
        Call k = consent(body("_func", "validate_consent", "user_id", user, "required_purpose_id", purpose), apiKeyCred(key));
        assertEquals(200, k.status, k.out.toString());
        return k.json().get("consent_granted");
    }

    @Test
    void onlyTheFiduciarysDpoMayLoad() throws Exception {
        JSONObject p = person(id(), "2024-03-15", "orders");
        assertEquals(403, load(staff(operator), false, p).status);
        assertEquals(403, load(apiKeyCred(key), false, p).status);
        assertEquals(403, load(staff(otherDpo), false, p).status, "another organisation's DPO");
        assertEquals("0", records((String) p.get("customer_id")));
    }

    @Test
    void checkingWritesNothingAndLoadingRecordsAuditsAndSendsTheNotice() throws Exception {
        String user = id();
        assertEquals("READY", result(load(staff(dpo), true, person(user, "2024-03-15", "orders")), 0).get("status"));
        assertEquals("0", records(user));
        assertEquals("0", notices(user));

        assertEquals("LOADED", result(load(staff(dpo), false, person(user, "2024-03-15", "orders")), 0).get("status"));
        assertEquals("EARLIER_CONSENT", scalar("SELECT capture_mechanism FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", user, fid));
        assertEquals("2024-03-15", scalar("SELECT data_point_consents->0->>'original_consent_date' FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", user, fid));
        String recordId = scalar("SELECT id::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", user, fid);
        // the entry is saved with the record, in the outbox until it is moved into the ledger
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM (SELECT context_details FROM audit_outbox UNION ALL SELECT context_details FROM audit_logs) a WHERE context_details LIKE ?", "%" + recordId + "%"));
        assertEquals("1", notices(user));
        assertEquals(Boolean.TRUE, valid(user, "orders"));
        assertEquals(Boolean.FALSE, valid(user, "offers"), "a purpose not in the file was never agreed to");
        Call loads = consent(body("_func", "list_earlier_consent_loads", "fiduciary_id", fid.toString()), staff(dpo));
        assertTrue(loads.out.toString().contains("customers.csv"), loads.out.toString());
    }

    @Test
    void loadingAgainAddsNothingButSendsAMissingNotice() throws Exception {
        String user = id();
        load(staff(dpo), false, person(user, "2024-03-15", "orders"));
        assertEquals("SKIPPED", result(load(staff(dpo), false, person(user, "2024-03-15", "orders")), 0).get("status"));
        assertEquals("1", records(user));
        assertEquals("1", notices(user));

        // as if the load had stopped between saving the record and sending the notice
        String other = id();
        load(staff(dpo), false, person(other, "2024-03-15", "orders"));
        sql("UPDATE notifications SET notification_type = 'MOVED_ASIDE' WHERE recipient_id = ? AND fiduciary_id = ?", other, fid);
        assertEquals("SKIPPED", result(load(staff(dpo), false, person(other, "2024-03-15", "orders")), 0).get("status"));
        assertEquals("1", notices(other));
    }

    @Test
    void whatTheCmsAlreadyHoldsIsNeverReplaced() throws Exception {
        String user = id();
        load(staff(dpo), false, person(user, "2024-03-15", "orders"));
        Call w = consent(body("_func", "withdraw_consent", "user_id", user, "fiduciary_id", fid.toString()), apiKeyCred(key));
        assertEquals(200, w.status, w.out.toString());
        assertEquals("SKIPPED", result(load(staff(dpo), false, person(user, "2024-03-15", "orders")), 0).get("status"));
        assertEquals(Boolean.FALSE, valid(user, "orders"), "the withdrawal stands");
    }

    @Test
    void aChildIsNotLoadedForARestrictedPurposeAndWaitsForTheGuardian() throws Exception {
        String child = id();
        JSONObject restricted = person(child, "2024-03-15", "orders", "offers");
        restricted.put("is_child", true);
        assertEquals("FAILED", result(load(staff(dpo), false, restricted), 0).get("status"));
        assertEquals("0", records(child));
        JSONObject allowed = person(child, "2024-03-15", "orders");
        allowed.put("is_child", true);
        assertEquals("LOADED", result(load(staff(dpo), false, allowed), 0).get("status"));
        assertEquals(Boolean.FALSE, valid(child, "orders"), "no processing until the guardian is verified");
    }

    /** The server refuses any function with no request schema, and these calls bypass the filter that checks it. */
    @Test
    void theRequestsThePageSendsPassTheirSchemas() throws Exception {
        assertEquals("[]", schemaErrors("load_earlier_consents", body("_func", "load_earlier_consents", "fiduciary_id", fid.toString(),
                "policy_id", policyId, "load_id", "l1", "file_name", "a.csv", "dry_run", true, "people", list(person(id(), "2024-03-15", "orders")))));
        assertEquals("[]", schemaErrors("list_earlier_consent_loads", body("_func", "list_earlier_consent_loads", "fiduciary_id", fid.toString())));
    }

    private static JSONArray list(JSONObject one) { JSONArray a = new JSONArray(); a.add(one); return a; }

    private static String schemaErrors(String func, JSONObject request) throws Exception {
        String schema = java.nio.file.Files.readString(java.nio.file.Path.of("web/WEB-INF/validator/" + func + ".jschema"));
        return com.networknt.schema.JsonSchemaFactory.getInstance(com.networknt.schema.SpecVersion.VersionFlag.V7).getSchema(schema)
                .validate(new com.fasterxml.jackson.databind.ObjectMapper().readTree(request.toJSONString())).toString();
    }

    @Test
    void aBadRowFailsOnItsOwn() throws Exception {
        String good = id();
        Call k = load(staff(dpo), false, person(id(), "2999-01-01", "orders"), person(id(), "2024-03-15", "tax"),
                person(id(), "2024-03-15", "nope"), person(good, "2024-03-15", "orders"));
        assertEquals("FAILED", result(k, 0).get("status"));
        assertEquals("FAILED", result(k, 1).get("status"));
        assertEquals("FAILED", result(k, 2).get("status"));
        assertEquals("LOADED", result(k, 3).get("status"), k.out.toString());
    }
}
