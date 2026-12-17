package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.util.AppActivation;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.framework.JWTUtil;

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
import java.util.concurrent.*;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** App types and web addresses, purpose links, what the client API then allows, reused IDs and purges. Needs db/01..31. */
class AppLinksDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static String admin;

    @BeforeAll
    static void config() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        admin = operator("ADMIN", null);
    }

    @BeforeEach void reset() throws Exception {
        OperatorSessions.useDatabaseStore();
        sql("UPDATE retention_baseline SET applied_at = NOW() - interval '5000 days'");
    }

    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { if (q.startsWith("UPDATE consent_records")) { c.setAutoCommit(false); org.tsicoop.dpdpcms.util.ConsentChange.allow(c); } ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); if (!c.getAutoCommit()) { c.commit(); c.setAutoCommit(true); } } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "al-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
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
        k.req = (HttpServletRequest) Proxy.newProxyInstance(AppLinksDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(AppLinksDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(k.req, k.res); return k;
    }
    private static Consumer<Call> apiKeyCred(UUID k) { return c -> { c.headers.put("X-API-Key", k.toString()); c.headers.put("X-API-Secret", SECRET); }; }
    private static Consumer<Call> staff(String email) { return c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); }; }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static Call policyApi(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Policy().post(q, r), b, c); }

    private static Call consent(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Consent().post(q, r), b, c); }
    private static Call app(JSONObject b, Consumer<Call> c) { return call((q, r) -> new App().post(q, r), b, c); }
    private static Call compliance(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Compliance().post(q, r), b, c); }
    private static Object json(String s) throws Exception { return new JSONParser().parse(s.replace('\'', '"')); }
    private static JSONArray list(Object... v) { JSONArray a = new JSONArray(); for (Object o : v) a.add(o); return a; }
    private static void ok(int status, Call k) { assertEquals(status, k.status, k.out.toString()); }

    private static final class Key { final UUID key, app; Key(UUID key, UUID app) { this.key = key; this.app = app; } }
    private static Key key(Org o) throws Exception { UUID k = apiKey(o.id); return new Key(k, UUID.fromString(scalar("SELECT app_id::text FROM api_keys WHERE id = ?", k))); }

    /** A fiduciary with a DPO, a visitor policy (v1, v2, v3) and a customer policy (c1, c2, svc). */
    private static final class Org {
        final UUID id; final String dpo, web, cust;
        Org() throws Exception {
            id = fiduciary(); dpo = operator("DPO", id);
            String s = UUID.randomUUID().toString().substring(0, 8);
            web = "web-" + s; cust = "cus-" + s;
            addPolicy(id, web, "1.0", "ACTIVE", "online_visitor", "v1", "v2", "v3");
            addPolicy(id, cust, "1.0", "ACTIVE", "customer", "c1", "c2", "svc");
        }
        String w(String p) { return web + "-" + p; }
        String c(String p) { return cust + "-" + p; }
    }
    private static void addPolicy(UUID fid, String id, String version, String status, String persona, String... purposes) throws Exception {
        StringBuilder p = new StringBuilder();
        for (String s : purposes) p.append(p.length() == 0 ? "" : ",").append("{\"id\":\"" + id + "-" + s + "\",\"name\":\"" + s + "\",\"legal_basis_type\":\"" + (s.equals("svc") ? "legitimate_use" : "consent") + "\",\"retention_duration_value\":365,\"retention_duration_unit\":\"DAYS\",\"retention_start_event\":\"COLLECTION\"}");
        String block = "{\"title\":\"" + id + "\",\"data_subject_categories\":[\"" + persona + "\"],\"data_processing_purposes\":[" + p + "]}";
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, ?, ?, NOW() - interval '1 day', ?, 'IN', ?::jsonb, NOW(), NOW())",
                id, version, fid, status, "{\"en\":" + block + ",\"hi\":" + block + "}");
    }
    private static JSONObject link(String audience, String policyId, Object... purposes) { return body("audience", audience, "policy_id", policyId, "purpose_ids", list(purposes)); }
    private static Call setLink(Org o, UUID app, String who, JSONObject... links) { return app(body("_func", "set_app_link", "app_id", app.toString(), "links", list((Object[]) links)), staff(who)); }
    @SuppressWarnings("unchecked")
    private static Call record(Key k, String user, String policyId, Object... choices) {
        JSONArray l = new JSONArray();
        for (int i = 0; i < choices.length; i += 2) l.add(body("data_point_id", choices[i], "consent_granted", choices[i + 1]));
        return consent(body("_func", "record_consent", "user_id", user, "policy_id", policyId, "data_point_consents", l), apiKeyCred(k.key));
    }
    private static String user() { return "u-" + UUID.randomUUID().toString().substring(0, 8); }
    private static Set<String> purposeIds(Object content, String lang) throws Exception {
        JSONObject c = content instanceof String ? (JSONObject) new JSONParser().parse((String) content) : (JSONObject) content;
        Set<String> ids = new TreeSet<>();
        for (Object p : (JSONArray) ((JSONObject) c.get(lang)).get("data_processing_purposes")) ids.add((String) ((JSONObject) p).get("id"));
        return ids;
    }
    private static Set<String> set(String... v) { return new TreeSet<>(Arrays.asList(v)); }

    // ---- the Admin: type and web addresses ----

    @Test
    void onlyTheAdminSetsAnAppsTypeAndWebAddresses() throws Exception {
        Org o = new Org();
        JSONObject create = body("_func", "create_app", "fiduciary_id", o.id.toString(), "name", "Site " + o.web, "email", "a@example.test", "phone", "1", "processing_purposes", "p",
                "app_type", "website", "web_addresses", list("https://WWW.example.com/", "http://localhost:3000"));
        ok(403, app(create, staff(o.dpo)));
        Call made = app(create, staff(admin));
        ok(201, made);
        String id = (String) ((JSONObject) made.json().get("data")).get("app_id");
        JSONObject got = app(body("_func", "get_app", "app_id", id, "fiduciary_id", o.id.toString()), staff(o.dpo)).json();
        assertEquals("website", got.get("app_type"));
        assertEquals(list("http://localhost:3000", "https://www.example.com"), got.get("web_addresses"));

        JSONObject update = body("_func", "update_app", "fiduciary_id", o.id.toString(), "app_id", id, "web_addresses", list("https://example.com/path"));
        ok(400, app(update, staff(admin)));
        update.put("web_addresses", list("https://shop.example.com"));
        ok(403, app(update, staff(o.dpo)));
        ok(200, app(update, staff(admin)));
        assertEquals("https://shop.example.com", scalar("SELECT string_agg(origin, ',') FROM app_origins WHERE app_id = ?::uuid", id));
        ok(400, app(body("_func", "create_app", "fiduciary_id", o.id.toString(), "name", "Mob " + o.web, "email", "a@example.test", "phone", "1", "processing_purposes", "p",
                "app_type", "mobile", "web_addresses", list("https://example.com")), staff(admin)));
        ok(400, app(body("_func", "update_app", "fiduciary_id", o.id.toString(), "app_id", id, "app_type", "desktop"), staff(admin)));
        ok(200, app(body("_func", "update_app", "fiduciary_id", o.id.toString(), "app_id", id, "app_type", "other"), staff(admin)));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM app_origins WHERE app_id = ?::uuid", id));
    }

    // ---- the DPO: links ----

    @Test
    void theDpoLinksAPolicyAndPurposesWithinTheirOwnOrganisation() throws Exception {
        Org o = new Org(), other = new Org();
        Key k = key(o);
        ok(403, setLink(o, k.app, other.dpo, link("signed_in", o.cust, o.c("c1"))));
        ok(403, setLink(o, k.app, operator("OPERATOR", o.id), link("signed_in", o.cust, o.c("c1"))));
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", other.cust, other.c("c1"))));
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.w("v1"))));
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", o.cust)));
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", o.web, o.w("v1"))));             // a visitor policy
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1")), link("signed_in", o.cust, o.c("c2"))));   // one policy named twice
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM app_policy_links WHERE app_id = ?", k.app), "a refused save changes nothing");

        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"), o.c("svc"))));
        Call got = app(body("_func", "get_app_link", "app_id", k.app.toString()), staff(o.dpo));
        ok(200, got);
        assertEquals(Boolean.TRUE, got.json().get("integrated"), "it has an API key");
        assertTrue(got.out.toString().contains(o.c("c1")));
        assertFalse(got.out.toString().contains(o.w("v1")), "visitor policies are not offered");
        ok(403, app(body("_func", "get_app_link", "app_id", k.app.toString()), staff(other.dpo)));
        ok(403, app(body("_func", "remove_app_link", "app_id", k.app.toString()), staff(other.dpo)));
        ok(200, app(body("_func", "remove_app_link", "app_id", k.app.toString()), staff(o.dpo)));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM app_purposes WHERE app_id = ?", k.app));
        new Audit().logEvents();
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'APP_LINKED'", o.id));
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'APP_LINK_REMOVED'", o.id));
    }

    @Test
    void anAppCanUsePurposesFromSeveralPolicies() throws Exception {
        Org o = new Org();
        String emp = "emp-" + UUID.randomUUID().toString().substring(0, 8);
        addPolicy(o.id, emp, "1.0", "ACTIVE", "employee", "e1", "e2");
        Key k = key(o);
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1")), link("signed_in", emp, emp + "-e1")));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM app_policy_links WHERE app_id = ?", k.app));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM app_purposes WHERE app_id = ?", k.app));
        String u = user(), w = user();                                                  // one ID per persona, as the CMS requires
        ok(201, record(k, u, o.cust, o.c("c1"), true));
        ok(201, record(k, w, emp, emp + "-e1", true));
        ok(403, record(k, w, emp, emp + "-e2", true));                                   // a purpose of a linked policy that was not ticked
        ok(403, policyApi(body("_func", "get_policy", "policy_id", o.web), apiKeyCred(k.key)));   // a policy not linked
        ok(200, policyApi(body("_func", "get_policy", "policy_id", emp), apiKeyCred(k.key)));
        JSONObject active = body("_func", "get_active_policy", "fiduciary_id", o.id.toString(), "jurisdiction", "IN");
        ok(400, policyApi(active, apiKeyCred(k.key)));                                   // which one?
        active.put("policy_id", emp);
        Call one = policyApi(active, apiKeyCred(k.key));
        ok(200, one);
        assertEquals(set(emp + "-e1"), purposeIds(one.json().get("policy_content"), "en"));
        active.put("policy_id", o.web);
        ok(403, policyApi(active, apiKeyCred(k.key)));
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", emp, emp + "-e1")));           // the set is replaced; the first policy leaves
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM app_policy_links WHERE app_id = ?", k.app));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM consent_records WHERE fiduciary_id = ?", o.id), "consent records are never touched");
    }

    // ---- the DPO: activation ----

    @Test
    void anAppWaitsForTheDposGoAhead() throws Exception {
        Org o = new Org(), other = new Org();
        Key k = key(o);
        sql("UPDATE apps SET dpo_activation = 'NOT_ACTIVATED' WHERE id = ?", k.app);
        JSONObject activate = body("_func", "activate_app", "app_id", k.app.toString()), deactivate = body("_func", "deactivate_app", "app_id", k.app.toString());
        assertTrue(AppActivation.refusal(AppActivation.stateForKey(k.key.toString()), "get_policy").contains("not activated"));

        ok(409, app(activate, staff(o.dpo)));                                   // nothing chosen yet
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"))));
        ok(403, app(activate, staff(other.dpo)));
        ok(403, app(activate, staff(operator("OPERATOR", o.id))));
        ok(200, app(activate, staff(o.dpo)));
        assertEquals(null, AppActivation.refusal(AppActivation.stateForKey(k.key.toString()), "record_consent"));

        ok(200, app(deactivate, staff(o.dpo)));
        String state = AppActivation.stateForKey(k.key.toString());
        for (String f : new String[]{"record_consent", "record_parent_consent", "link_user"}) assertTrue(AppActivation.refusal(state, f) != null, f);
        for (String f : new String[]{"withdraw_consent", "erasure_request", "list_purge_requests", "update_purge_status", "get_active_consent", "validate_consent"})
            assertEquals(null, AppActivation.refusal(state, f), f);             // a person's rights are not trapped

        ok(200, app(activate, staff(o.dpo)));
        ok(200, app(body("_func", "remove_app_link", "app_id", k.app.toString()), staff(o.dpo)));
        assertEquals("DEACTIVATED", AppActivation.stateForKey(k.key.toString()), "without a link nothing is approved");

        ok(200, app(body("_func", "update_app", "fiduciary_id", o.id.toString(), "app_id", k.app.toString(), "app_type", "walkin_desk"), staff(admin)));
        assertEquals("NOT_ACTIVATED", AppActivation.stateForKey(k.key.toString()), "a new type needs a new go-ahead");
        ok(409, app(activate, staff(o.dpo)));                                   // no offline visitor policy
        addPolicy(o.id, "off-" + o.web, "1.0", "ACTIVE", "offline_visitor", "o1");
        Call described = app(body("_func", "get_app_link", "app_id", k.app.toString()), staff(o.dpo));
        assertTrue(described.out.toString().contains("off-" + o.web + "-o1"), described.out.toString());
        ok(200, app(activate, staff(o.dpo)));

        new Audit().logEvents();
        assertEquals("3", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'APP_ACTIVATED'", o.id));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'APP_DEACTIVATED'", o.id));
    }

    // ---- the client API ----

    @Test
    void aLinkedAppReadsOnlyItsPurposes() throws Exception {
        Org o = new Org();
        Key k = key(o), free = key(o);
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"), o.c("c2"))));
        for (String lang : new String[]{"en", "hi"}) {
            Call g = policyApi(body("_func", "get_policy", "policy_id", o.cust), apiKeyCred(k.key));
            ok(200, g);
            assertEquals(set(o.c("c1"), o.c("c2")), purposeIds(g.json().get("policy_content"), lang));
        }
        assertEquals(3, purposeIds(policyApi(body("_func", "get_policy", "policy_id", o.cust), apiKeyCred(free.key)).json().get("policy_content"), "en").size(), "an unlinked App sees the whole policy");
        assertEquals(3, purposeIds(policyApi(body("_func", "get_policy", "policy_id", o.cust), staff(o.dpo)).json().get("policy_content"), "en").size(), "so does the console");
        ok(403, policyApi(body("_func", "get_policy", "policy_id", o.web), apiKeyCred(k.key)));

        JSONObject active = body("_func", "get_active_policy", "fiduciary_id", o.id.toString(), "jurisdiction", "IN");
        Call a = policyApi(active, apiKeyCred(k.key));
        ok(200, a);
        assertEquals(o.cust, a.json().get("policy_id"));
        assertEquals(set(o.c("c1"), o.c("c2")), purposeIds(a.json().get("policy_content"), "hi"));
        active.put("purpose_ids", list(o.c("c2")));
        assertEquals(set(o.c("c2")), purposeIds(policyApi(active, apiKeyCred(k.key)).json().get("policy_content"), "en"));
        active.put("purpose_ids", list(o.c("svc")));
        ok(403, policyApi(active, apiKeyCred(k.key)));

        Call l = policyApi(body("_func", "list_active_policies", "fiduciary_id", o.id.toString()), apiKeyCred(k.key));
        assertEquals(1, l.array().size(), l.out.toString());

        assertEquals(set(o.c("c1"), o.c("c2")), purposeIds(policyApi(body("_func", "get_policy", "policy_id", o.cust), apiKeyCred(k.key)).json().get("policy_content"), "en"), "the cached policy was not altered");

        // A website takes no link: changing the type drops it.
        JSONObject toWebsite = body("_func", "update_app", "fiduciary_id", o.id.toString(), "app_id", k.app.toString(), "app_type", "website");
        ok(200, app(toWebsite, staff(admin)));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM app_policy_links WHERE app_id = ?", k.app));
        ok(400, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"))));
    }

    @Test
    void aLinkedAppRecordsOnlyItsPurposes() throws Exception {
        Org o = new Org();
        Key k = key(o), free = key(o);
        String u = user();
        ok(201, record(free, u, o.cust, o.c("c1"), true, o.c("c2"), true));
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"))));
        Call refused = record(k, u, o.cust, o.c("c1"), false, o.c("c2"), false);
        ok(403, refused);
        assertTrue(refused.out.toString().contains(o.c("c2")), refused.out.toString());
        ok(403, record(k, user(), o.web, o.w("v1"), true));
        ok(201, record(k, u, o.cust, o.c("c1"), false));
        String latest = scalar("SELECT data_point_consents::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u);
        assertTrue(latest.contains(o.c("c2")), "the purpose the App does not show keeps its answer");
        assertEquals(k.app.toString(), scalar("SELECT app_id::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u));
        ok(200, consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", o.cust), apiKeyCred(k.key)));   // a withdrawal is never blocked
        assertEquals(k.app.toString(), scalar("SELECT app_id::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1", o.id, u));
    }

    @Test
    void aNewVersionAddsNothingToAnAppAndARemovedPurposeDropsOut() throws Exception {
        Org o = new Org();
        Key k = key(o);
        ok(200, setLink(o, k.app, o.dpo, link("signed_in", o.cust, o.c("c1"), o.c("c2"))));
        sql("UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = ?", o.cust);
        addPolicy(o.id, o.cust, "2.0", "ACTIVE", "customer", "c1", "svc", "extra");
        Call a = policyApi(body("_func", "get_active_policy", "fiduciary_id", o.id.toString(), "jurisdiction", "IN", "purpose_ids", list(o.c("c1"))), apiKeyCred(k.key));
        ok(200, a);
        Call whole = policyApi(body("_func", "get_active_policy", "fiduciary_id", o.id.toString(), "jurisdiction", "IN"), apiKeyCred(k.key));
        assertEquals(set(o.c("c1")), purposeIds(whole.json().get("policy_content"), "en"));
        ok(403, record(k, user(), o.cust, o.c("extra"), true));
        JSONObject got = (JSONObject) ((JSONArray) app(body("_func", "get_app_link", "app_id", k.app.toString()), staff(o.dpo)).json().get("links")).get(0);
        assertEquals(list(o.c("extra")), got.get("new_purposes"));
    }

    // ---- one ID per persona ----

    @Test
    void anIdHoldingConsentUnderAnotherActivePolicyIsRefused() throws Exception {
        Org o = new Org();
        Key k = key(o);
        String u = user();
        ok(201, record(k, u, o.cust, o.c("c1"), true));
        Call second = record(k, u, o.web, o.w("v1"), true);
        ok(409, second);
        assertTrue(second.out.toString().contains(o.cust), second.out.toString());
        assertEquals(o.cust, scalar("SELECT policy_id FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u));
        Call wallet = call((q, r) -> new Wallet().post(q, r), body("command", "GRANT_CONSENT", "sync_token", JWTUtil.generateSyncToken(u, o.id.toString()), "policy_id", o.web,
                "data_point_consents", list(body("data_point_id", o.w("v1"), "consent_granted", true))), c -> { });
        assertEquals(Boolean.FALSE, wallet.json().get("success"), wallet.out.toString());
        assertTrue(wallet.out.toString().contains(o.cust));

        ok(200, consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", o.cust), apiKeyCred(k.key)));
        ok(201, record(k, u, o.web, o.w("v1"), true));                       // nothing current under the other policy

        sql("UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = ?", o.web);
        ok(201, record(k, u, o.cust, o.c("c1"), true));                      // the other policy was archived
    }

    // ---- purges ----

    @Test
    void purgesGoToLinkedAppsAsWellAndOnlyOnceEach() throws Exception {
        Org o = new Org();
        Key writer = key(o), linked = key(o), both = key(o);
        ok(200, setLink(o, linked.app, o.dpo, link("signed_in", o.cust, o.c("c1"))));
        ok(200, setLink(o, both.app, o.dpo, link("signed_in", o.cust, o.c("c1"))));
        String u = user();
        ok(201, record(writer, u, o.cust, o.c("c1"), true));
        sql("INSERT INTO consent_validations (fiduciary_id, app_id, user_id, purpose_id) VALUES (?, ?, ?, ?)", o.id, both.app, u, o.c("c1"));
        ok(200, consent(body("_func", "erasure_request", "user_id", u, "policy_id", o.cust), apiKeyCred(writer.key)));
        new CESService().processPrincipal(o.id.toString(), u, Timestamp.from(Instant.now().minus(Duration.ofDays(1))), null);
        for (UUID a : new UUID[]{linked.app, both.app}) assertEquals("1", scalar("SELECT COUNT(*)::text FROM purge_requests WHERE fiduciary_id = ? AND user_id = ? AND app_id = ?", o.id, u, a));
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM purge_requests WHERE fiduciary_id = ? AND user_id = ?", o.id, u));

        sql("UPDATE retention_baseline SET applied_at = NOW() - interval '20000 days'"); // the 2001 dates below are not a backlog
        String v = user();
        ok(201, record(writer, v, o.cust, o.c("c1"), true));
        sql("UPDATE consent_records SET data_point_consents = replace(data_point_consents::text, to_char(NOW(), 'YYYY'), '2001')::jsonb WHERE fiduciary_id = ? AND user_id = ?", o.id, v);
        new CESService().processPrincipal(o.id.toString(), v, Timestamp.from(Instant.now().minus(Duration.ofDays(1))), null);
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM purge_requests WHERE fiduciary_id = ? AND user_id = ? AND trigger_event = 'RetentionPolicyExpiry'", o.id, v));
    }

    @Test
    void theDpoClosesAnAppsPurgesForOnePurposeInOneStep() throws Exception {
        Org o = new Org(), other = new Org();
        Key site = key(o);
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            String u = user();
            sql("INSERT INTO data_principal (user_id, fiduciary_id) VALUES (?, ?)", u, o.id);
            UUID id = UUID.randomUUID();
            sql("INSERT INTO purge_requests (id, user_id, fiduciary_id, purpose_id, app_id, trigger_event, status) VALUES (?, ?, ?, ?, ?, 'RetentionPolicyExpiry', 'PURGE_INITIATED')", id, u, o.id, o.c("c1"), site.app);
            ids.add(id.toString());
            if (i == 2) sql("INSERT INTO legal_holds (fiduciary_id, user_id, reason, placed_by, valid_until) VALUES (?, ?, 'court order 12345', 'x', NOW() + interval '1 day')", o.id, u);
        }
        Call groups = compliance(body("_func", "list_purge_groups"), staff(o.dpo));
        ok(200, groups);
        JSONObject g = (JSONObject) groups.array().get(0);
        assertEquals(2L, g.get("open")); assertEquals(1L, g.get("held"));

        JSONObject close = body("_func", "bulk_close_purges", "app_id", site.app.toString(), "purpose_id", o.c("c1"), "note", "Browser storage only: cleared by the widget");
        ok(403, compliance(close, staff(operator("OPERATOR", o.id))));
        ok(403, compliance(close, apiKeyCred(site.key)));
        assertEquals(0L, compliance(close, staff(other.dpo)).json().get("closed"));
        ok(400, compliance(body("_func", "bulk_close_purges", "app_id", site.app.toString(), "purpose_id", o.c("c1"), "note", "ok"), staff(o.dpo)));
        Call done = compliance(close, staff(o.dpo));
        ok(200, done);
        assertEquals(2L, done.json().get("closed"));
        assertEquals("PURGE_COMPLETED", scalar("SELECT status FROM purge_requests WHERE id = ?::uuid", ids.get(0)));
        assertEquals("PURGE_INITIATED", scalar("SELECT status FROM purge_requests WHERE id = ?::uuid", ids.get(2)), "under a legal hold");
        assertEquals("2", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'PURGE_COMPLETED'", o.id));
    }
}
