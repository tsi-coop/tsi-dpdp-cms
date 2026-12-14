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

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The persona list, one active policy per persona, and link_user across policies. Needs db/01..29. */
class PersonaDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";

    @BeforeAll
    static void config() {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
    }

    @BeforeEach void reset() { OperatorSessions.useDatabaseStore(); }

    // ---- fixtures ----
    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "pe-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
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
        k.req = (HttpServletRequest) Proxy.newProxyInstance(PersonaDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(PersonaDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(k.req, k.res); return k;
    }
    private static Consumer<Call> apiKeyCred(UUID k) { return c -> { c.headers.put("X-API-Key", k.toString()); c.headers.put("X-API-Secret", SECRET); }; }
    private static Consumer<Call> staff(String email) { return c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); }; }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static Call policy(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Policy().post(q, r), b, c); }

    /** A fiduciary with its own DPO. */
    private static final class Org { final UUID id; final String dpo; Org() throws Exception { id = fiduciary(); dpo = operator("DPO", id); } }

    private static String newId() { return "pp-" + UUID.randomUUID().toString().substring(0, 8); }
    /** Policy content with one purpose of its own (purpose IDs may not repeat across live policies). */
    private static String content(String policyId, String... personas) {
        StringBuilder p = new StringBuilder();
        for (String s : personas) p.append(p.length() == 0 ? "" : ",").append('"').append(s).append('"');
        return "{\"en\":{" + TestNotice.ROUTES + "\"data_subject_categories\":[" + p + "],\"data_processing_purposes\":[{\"id\":\"" + policyId + "-x\",\"name\":\"Service\",\"legal_basis_type\":\"consent\",\"retention_duration_value\":1,\"retention_duration_unit\":\"YEARS\",\"retention_start_event\":\"CESSATION\"}]}}";
    }
    private static void insert(Org o, String policyId, String version, String status, String content) throws Exception {
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, ?, ?, NOW() - interval '1 day', ?, 'IN', ?::jsonb, NOW(), NOW())", policyId, version, o.id, status, content);
    }
    private static String status(String policyId, String version) throws Exception {
        return scalar("SELECT status FROM consent_policies WHERE id = ? AND version = ?", policyId, version);
    }
    private static Call publish(Org o, String policyId, String version) {
        return policy(body("_func", "publish_policy", "policy_id", policyId, "version", version, "fiduciary_id", o.id.toString()), staff(o.dpo));
    }
    private static Call personas(Org o, String func, String id) {
        return policy(id == null ? body("_func", func, "fiduciary_id", o.id.toString()) : body("_func", func, "persona_id", id, "fiduciary_id", o.id.toString()), staff(o.dpo));
    }
    private static JSONObject entry(Call list, String id) throws Exception {
        for (Object x : list.array()) { JSONObject j = (JSONObject) x; if (id.equals(j.get("persona_id"))) return j; }
        return null;
    }

    @Test
    void aNewFiduciaryStartsWithTheDefaultsAndTheDpoMaintainsTheList() throws Exception {
        Org o = new Org(), other = new Org();
        Call list = personas(o, "list_personas", null);
        assertEquals(200, list.status, list.out.toString());
        for (String d : new String[]{"online_visitor", "offline_visitor", "customer", "employee"}) assertNotNull(entry(list, d), d);
        assertEquals(4, list.array().size());
        assertEquals(Boolean.TRUE, entry(list, "online_visitor").get("built_in"));
        assertEquals(409, personas(o, "remove_persona", "online_visitor").status, "built in");
        assertEquals(409, personas(o, "remove_persona", "offline_visitor").status, "built in");
        String mixed = newId();
        insert(o, mixed, "1.0", "DRAFT", content(mixed, "online_visitor\",\"customer"));
        Call shared = publish(o, mixed, "1.0");
        assertEquals(400, shared.status, shared.out.toString());
        assertTrue(shared.out.toString().contains("visitor persona"), shared.out.toString());
        assertEquals(403, policy(body("_func", "list_personas", "fiduciary_id", o.id.toString()), staff(other.dpo)).status, "another fiduciary's DPO");

        String op = operator("OPERATOR", o.id);
        assertEquals(403, policy(body("_func", "add_persona", "persona_id", "beneficiary"), staff(op)).status);
        assertEquals(400, personas(o, "add_persona", "Bad Name").status);
        assertEquals(201, personas(o, "add_persona", "beneficiary").status);
        assertEquals(409, personas(o, "add_persona", "beneficiary").status);
        assertNotNull(entry(personas(o, "list_personas", null), "beneficiary"));
        assertNull(entry(personas(other, "list_personas", null), "beneficiary"), "the list is per fiduciary");

        String pid = newId();
        insert(o, pid, "1.0", "DRAFT", content(pid, "beneficiary"));
        Call inUse = personas(o, "remove_persona", "beneficiary");
        assertEquals(409, inUse.status, inUse.out.toString());
        assertTrue(inUse.out.toString().contains(pid));
        assertEquals(pid, ((JSONObject) ((JSONArray) entry(personas(o, "list_personas", null), "beneficiary").get("used_by")).get(0)).get("policy_id"));

        sql("UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = ?", pid);
        assertEquals(200, personas(o, "remove_persona", "beneficiary").status);
        assertEquals(404, personas(o, "remove_persona", "beneficiary").status);
    }

    @Test
    void aDraftIsWarnedAboutAnUnlistedPersonaAndCannotBeSubmitted() throws Exception {
        Org o = new Org();
        String pid = newId();
        Call create = policy(body("_func", "create_policy", "policy_id", pid, "version", "1.0", "jurisdiction", "IN", "fiduciary_id", o.id.toString(),
                "policy_content", new JSONParser().parse(content(pid, "customers"))), staff(o.dpo));
        assertEquals(201, create.status, create.out.toString());
        assertTrue(create.json().get("warnings").toString().contains("customers"), create.out.toString());

        Call pub = publish(o, pid, "1.0");
        assertEquals(400, pub.status, pub.out.toString());
        assertTrue(pub.out.toString().contains("customers"), "names the value");
        assertTrue(pub.out.toString().contains("customer, employee, offline_visitor, online_visitor"), "lists the valid ones: " + pub.out);
        assertEquals("DRAFT", status(pid, "1.0"));

        Call update = policy(body("_func", "update_policy", "policy_id", pid, "version", "1.0", "fiduciary_id", o.id.toString(),
                "policy_content", new JSONParser().parse(content(pid, "customer"))), staff(o.dpo));
        assertEquals(200, update.status, update.out.toString());
        assertNull(update.json().get("warnings"), "nothing to warn about");
        assertEquals(200, publish(o, pid, "1.0").status);
    }

    @Test
    void aPolicyMustNameAPersona() throws Exception {
        Org o = new Org();
        String pid = newId();
        insert(o, pid, "1.0", "DRAFT", content(pid));
        Call pub = publish(o, pid, "1.0");
        assertEquals(400, pub.status, pub.out.toString());
        assertEquals("DRAFT", status(pid, "1.0"));
    }

    @Test
    void aSecondPolicyForAPersonaIsRefusedButANewVersionIsNot() throws Exception {
        Org o = new Org(), other = new Org();
        String a = newId(), b = newId(), c = newId();
        insert(o, a, "1.0", "ACTIVE", content(a, "customer"));
        insert(o, b, "1.0", "DRAFT", content(b, "employee", "customer"));
        Call pub = publish(o, b, "1.0");
        assertEquals(409, pub.status, pub.out.toString());
        assertTrue(pub.out.toString().contains("customer") && pub.out.toString().contains(a), "names the persona and the other policy: " + pub.out);
        assertEquals("DRAFT", status(b, "1.0"));

        insert(o, a, "1.1", "DRAFT", content(a, "customer"));
        assertEquals(200, publish(o, a, "1.1").status, "a new version of the same policy");

        insert(other, c, "1.0", "DRAFT", content(c, "customer"));
        assertEquals(200, publish(other, c, "1.0").status, "another fiduciary is unaffected");
    }

    @Test
    void anExistingOverlapStaysAndItsNewVersionsStillGoLive() throws Exception {
        Org o = new Org();
        String a = newId(), b = newId();
        insert(o, a, "1.0", "ACTIVE", content(a, "customer"));
        insert(o, b, "1.0", "ACTIVE", content(b, "customer"));
        insert(o, b, "1.1", "DRAFT", content(b, "customer"));
        Call pub = publish(o, b, "1.1");
        assertEquals(200, pub.status, pub.out.toString());
        sql("UPDATE ropa_entries SET status = 'active' WHERE fiduciary_id = ?", o.id);
        assertNull(new Ropa().activatePolicyIfComplete(b, o.id));
        assertEquals("ACTIVE", status(b, "1.1"));
        assertEquals("ACTIVE", status(a, "1.0"));
        assertEquals(2, ((JSONArray) entry(personas(o, "list_personas", null), "customer").get("used_by")).size());
        assertEquals(Boolean.TRUE, entry(personas(o, "list_personas", null), "customer").get("overlap"));
    }

    @Test
    void theOverlapIsCheckedAgainWhenAPolicyGoesLive() throws Exception {
        Org o = new Org();
        String a = newId(), b = newId();
        // both already under review, as could happen with two submissions at once or before the upgrade
        insert(o, a, "1.0", "UNDER_REVIEW", content(a, "customer"));
        insert(o, b, "1.0", "UNDER_REVIEW", content(b, "customer"));
        assertNull(new Ropa().activatePolicyIfComplete(a, o.id));
        assertEquals("ACTIVE", status(a, "1.0"));
        String refusal = new Ropa().activatePolicyIfComplete(b, o.id);
        assertNotNull(refusal);
        assertTrue(refusal.contains("customer") && refusal.contains(a), refusal);
        assertEquals("UNDER_REVIEW", status(b, "1.0"));
    }

    @Test
    void linkUserIsRefusedAcrossPolicies() throws Exception {
        Org o = new Org();
        UUID key = apiKey(o.id);
        String a = newId(), b = newId();
        insert(o, a, "1.0", "ACTIVE", content(a, "online_visitor"));
        insert(o, b, "1.0", "ACTIVE", content(b, "customer"));
        String anon = "anon-" + newId(), account = "user-" + newId(), anon2 = "anon-" + newId();
        record(key, anon, a); record(key, account, b); record(key, anon2, b);

        Call across = link(key, anon, account);
        assertEquals(409, across.status, across.out.toString());
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ? AND is_active_consent AND policy_id = ?", account, o.id, b), "the account's consent is untouched");
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", anon, o.id));

        assertEquals(200, link(key, anon2, account).status, "same policy still links");
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", anon2, o.id));
    }
    private static void record(UUID key, String user, String policyId) {
        JSONObject c = body("data_point_id", policyId + "-x", "consent_granted", Boolean.TRUE);
        JSONArray a = new JSONArray(); a.add(c);
        Call k = call((q, r) -> new Consent().post(q, r), body("_func", "record_consent", "user_id", user, "policy_id", policyId, "data_point_consents", a), apiKeyCred(key));
        assertEquals(201, k.status, k.out.toString());
    }
    private static Call link(UUID key, String anon, String account) {
        return call((q, r) -> new Consent().post(q, r), body("_func", "link_user", "anonymous_user_id", anon, "authenticated_user_id", account), apiKeyCred(key));
    }

    @Test
    void theUpgradeScriptSeedsUsedPersonasAndIsSafeToRerun() throws Exception {
        org.tsicoop.dpdpcms.framework.AllOrganisationsExtension.assumeOwner();
        Org o = new Org();
        String a = newId(), b = newId(), c = newId();
        insert(o, a, "1.0", "ACTIVE", content(a, "beneficiary"));
        insert(o, b, "1.0", "DRAFT", "{\"ta\":{\"data_subject_categories\":[\"zz\"]},\"hi\":{" + TestNotice.ROUTES + "\"data_subject_categories\":[\"member\"]}}");
        insert(o, c, "1.0", "ARCHIVED", content(c, "old_persona"));
        String script = Files.readString(Paths.get("db/29_personas.sql"));
        for (int i = 0; i < 2; i++) {
            PoolDB pool = new PoolDB(); Connection conn = pool.getConnection(); Statement st = null;
            try { st = conn.createStatement(); st.execute(script); } finally { if (st != null) st.close(); pool.cleanup(null, null, conn); }
        }
        assertEquals("beneficiary,customer,employee,member,visitor",
                scalar("SELECT string_agg(persona_id, ',' ORDER BY persona_id) FROM personas WHERE fiduciary_id = ?", o.id));
    }

    @Test
    void theVisitorUpgradeRenamesThePersonaUnlinksWebsitesAndIsSafeToRerun() throws Exception {
        Org o = new Org();
        String pid = newId();
        sql("INSERT INTO personas (fiduciary_id, persona_id, added_by) VALUES (?, 'visitor', 'default') ON CONFLICT DO NOTHING", o.id);
        insert(o, pid, "1.0", "ACTIVE", "{\"en\":{" + TestNotice.ROUTES + "\"data_subject_categories\":[\"visitor\"]},\"hi\":{" + TestNotice.ROUTES + "\"data_subject_categories\":[\"visitor\"]}}");
        UUID key = apiKey(o.id);
        UUID app = UUID.fromString(scalar("SELECT app_id::text FROM api_keys WHERE id = ?", key));
        sql("UPDATE apps SET app_type = 'website' WHERE id = ?", app);
        sql("INSERT INTO app_policy_links (app_id, audience, policy_id, seen_purpose_ids, linked_by) VALUES (?, 'visitor', ?, '[]'::jsonb, 'x')", app, pid);
        String script = Files.readString(Paths.get("db/35_online_visitor.sql"));
        for (int i = 0; i < 2; i++) {
            PoolDB pool = new PoolDB(); Connection conn = pool.getConnection(); Statement st = null;
            try { st = conn.createStatement(); st.execute(script); } finally { if (st != null) st.close(); pool.cleanup(null, null, conn); }
        }
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM personas WHERE fiduciary_id = ? AND persona_id = 'visitor'", o.id));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM personas WHERE fiduciary_id = ? AND persona_id IN ('online_visitor', 'offline_visitor')", o.id));
        assertEquals("online_visitor,online_visitor", scalar("SELECT concat_ws(',', policy_content->'en'->'data_subject_categories'->>0, policy_content->'hi'->'data_subject_categories'->>0) FROM consent_policies WHERE id = ? AND fiduciary_id = ?", pid, o.id));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM app_policy_links WHERE app_id = ?", app));
    }
}
