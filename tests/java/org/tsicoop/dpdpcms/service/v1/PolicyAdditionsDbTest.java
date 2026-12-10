package org.tsicoop.dpdpcms.service.v1;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.ces.CESService;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.framework.JWTUtil;
import org.tsicoop.dpdpcms.util.PolicyCache;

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

/** Legal basis types, "ask everyone again" through activation, and what an App is told needs an answer. Needs db/01..32. */
class PolicyAdditionsDbTest {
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

    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "pa-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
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

    private static JSONObject link(String audience, String policyId, Object... purposes) { return body("audience", audience, "policy_id", policyId, "purpose_ids", list(purposes)); }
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

    private static String block(String persona, String prefix, String aText) {
        String keep = ",\"retention_duration_value\":365,\"retention_duration_unit\":\"DAYS\",\"retention_start_event\":\"COLLECTION\"}";
        return "{\"en\":{" + TestNotice.ROUTES + "\"title\":\"T\",\"data_subject_categories\":[\"" + persona + "\"],\"data_processing_purposes\":[" +
                "{\"id\":\"" + prefix + "-a\",\"name\":\"A\",\"legal_basis_type\":\"consent\",\"description\":\"" + aText + "\"" + keep + "," +
                "{\"id\":\"" + prefix + "-b\",\"name\":\"B\",\"legal_basis_type\":\"consent\",\"description\":\"b\"" + keep + "," +
                "{\"id\":\"" + prefix + "-law\",\"name\":\"L\",\"legal_basis_type\":\"legal_obligation\",\"legitimate_use_clause\":\"7(d)\"" + keep + "]}}";
    }
    private static final class Site {
        final UUID id; final String dpo, p; final Key app;
        Site() throws Exception {
            id = fiduciary(); dpo = operator("DPO", id); p = "pol-" + UUID.randomUUID().toString().substring(0, 8); app = key(new Org(id));
            version("1.0", "ACTIVE", "a");
        }
        void version(String v, String status, String aText) throws Exception {
            sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, ?, ?, NOW() - interval '1 day', ?, 'IN', ?::jsonb, clock_timestamp(), NOW())",
                    p, v, id, status, block("customer", p, aText));
        }
        Call submit(String v, Object... extra) {
            JSONObject b = body("_func", "publish_policy", "policy_id", p, "version", v, "fiduciary_id", id.toString());
            for (int i = 0; i < extra.length; i += 2) b.put(extra[i], extra[i + 1]);
            return policyApi(b, staff(dpo));
        }
        void activate() throws Exception {
            sql("UPDATE ropa_entries SET status = 'active' WHERE fiduciary_id = ? AND status <> 'retired'", id);
            assertNull(new Ropa().activatePolicyIfComplete(p, id));
        }
        String at(String suffix) { return p + "-" + suffix; }
    }
    private static final class Org { final UUID id; Org(UUID id) { this.id = id; } }
    private static JSONObject activeConsent(Key k, String user) throws Exception {
        Call g = consent(body("_func", "get_active_consent", "user_id", user), apiKeyCred(k.key));
        ok(200, g);
        return g.json();
    }
    private static Map<String, String> needs(JSONObject active) {
        Map<String, String> out = new TreeMap<>();
        for (Object o : (JSONArray) ((JSONObject) active.get("reconsent")).get("needs_answer")) out.put((String) ((JSONObject) o).get("purpose_id"), (String) ((JSONObject) o).get("why"));
        return out;
    }

    @Test
    void aLegalBasisTypeThatIsUnknownCannotBeSubmitted() throws Exception {
        Site s = new Site();
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '2.0', ?, NOW(), 'DRAFT', 'IN', ?::jsonb, NOW(), NOW())",
                s.p, s.id, block("customer", s.p, "a").replace("legal_obligation", "contract"));
        Call r = s.submit("2.0");
        ok(400, r);
        assertTrue(r.out.toString().contains("legal_basis_type"), r.out.toString());
    }

    @Test
    void aPurposeWithNoTypeOrAnS7PurposeWithNoClauseCannotBeSubmitted() throws Exception {
        Site s = new Site();
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '2.0', ?, NOW(), 'DRAFT', 'IN', ?::jsonb, NOW(), NOW())",
                s.p, s.id, block("customer", s.p, "a").replace(",\"legal_basis_type\":\"consent\"", ""));
        Call untyped = s.submit("2.0");
        ok(400, untyped);
        assertTrue(untyped.out.toString().contains("no legal_basis_type"), untyped.out.toString());
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '3.0', ?, NOW(), 'DRAFT', 'IN', ?::jsonb, NOW(), NOW())",
                s.p, s.id, block("customer", s.p, "a").replace(",\"legitimate_use_clause\":\"7(d)\"", ""));
        Call unclaused = s.submit("3.0");
        ok(400, unclaused);
        assertTrue(unclaused.out.toString().contains("no legitimate_use_clause"), unclaused.out.toString());
    }

    @Test
    void aChangeOfLegalBasisIsAuditedWhenTheVersionGoesLiveAndReachesTheRopa() throws Exception {
        Site s = new Site();
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '2.0', ?, NOW(), 'DRAFT', 'IN', ?::jsonb, clock_timestamp(), NOW())",
                s.p, s.id, block("customer", s.p, "a").replace("-b\",\"name\":\"B\",\"legal_basis_type\":\"consent\"",
                        "-b\",\"name\":\"B\",\"legal_basis_type\":\"legitimate_use\",\"legitimate_use_clause\":\"7(i)\",\"legitimate_use_justification\":\"Employment.\""));
        ok(200, s.submit("2.0"));
        assertEquals("legitimate_use|7(i)|Employment.", scalar("SELECT legal_basis || '|' || s7_clause || '|' || basis_justification FROM ropa_entries WHERE fiduciary_id = ? AND source_purpose_id = ?", s.id, s.at("b")));
        assertEquals("legal_obligation|7(d)|-", scalar("SELECT legal_basis || '|' || s7_clause || '|' || COALESCE(basis_justification, '-') FROM ropa_entries WHERE fiduciary_id = ? AND source_purpose_id = ?", s.id, s.at("law")));
        s.activate();
        new Audit().logEvents();
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'LEGAL_BASIS_CHANGED' AND context_details LIKE ?", s.id,
                "%" + s.at("b") + ": consent -> legitimate_use 7(i)%"));
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'LEGAL_BASIS_CHANGED'", s.id), "unchanged purposes are not logged");
    }

    @Test
    void askEveryoneAgainNeedsAReasonSurvivesActivationAndIsAudited() throws Exception {
        Site s = new Site();
        s.version("2.0", "DRAFT", "a");
        ok(400, s.submit("2.0", "ask_everyone_again", true));
        ok(400, s.submit("2.0", "ask_everyone_again", true, "ask_again_reason", "short"));
        ok(200, s.submit("2.0", "ask_everyone_again", true, "ask_again_reason", "We added a new processor"));
        assertEquals("true|We added a new processor|-", scalar("SELECT ask_everyone_again || '|' || ask_again_reason || '|' || COALESCE(went_live_at::text, '-') FROM consent_policies WHERE id = ? AND version = '2.0'", s.p));
        s.activate();
        assertEquals("ACTIVE|true|true", scalar("SELECT status || '|' || ask_everyone_again || '|' || (went_live_at IS NOT NULL) FROM consent_policies WHERE id = ? AND version = '2.0'", s.p));
        new Audit().logEvents();
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'POLICY_ASK_EVERYONE_AGAIN'", s.id));
    }

    @Test
    void aFlagOnAVersionThatIsOvertakenBeforeItGoesLiveIsKept() throws Exception {
        Site s = new Site();
        s.version("2.0", "DRAFT", "a");
        ok(200, s.submit("2.0", "ask_everyone_again", true, "ask_again_reason", "We added a new processor"));
        s.version("3.0", "DRAFT", "a");
        ok(200, s.submit("3.0"));
        s.activate();
        assertEquals("ACTIVE|true|We added a new processor", scalar("SELECT status || '|' || ask_everyone_again || '|' || ask_again_reason FROM consent_policies WHERE id = ? AND version = '3.0'", s.p));
    }

    @Test
    void anAppIsToldWhichOfItsPurposesNeedAnAnswer() throws Exception {
        Site s = new Site();
        Key free = key(new Org(s.id));
        ok(200, app(body("_func", "set_app_link", "app_id", s.app.app.toString(), "links", list(link("signed_in", s.p, s.at("a"), s.at("law")))), staff(s.dpo)));
        String u = user();
        ok(201, record(s.app, u, s.p, s.at("a"), true));
        assertEquals(Map.of(), needs(activeConsent(s.app, u)));
        assertEquals(Map.of(s.at("b"), "NOT_ANSWERED"), needs(activeConsent(free, u)), "an unlinked App is told about every consent purpose");
        assertNull(consent(body("_func", "get_active_consent", "user_id", u, "fiduciary_id", s.id.toString()), staff(s.dpo)).json().get("reconsent"), "the console is not an App");

        s.version("2.0", "DRAFT", "a changed notice");
        ok(200, s.submit("2.0"));
        s.activate();
        PolicyCache.removeAll(s.p);
        assertEquals(Map.of(s.at("a"), "CHANGED"), needs(activeConsent(s.app, u)));
        ok(201, record(free, u, s.p, s.at("b"), false));                    // another App saves under 2.0: 'a' is carried from 1.0
        assertEquals(Map.of(s.at("a"), "CHANGED"), needs(activeConsent(s.app, u)));
        ok(201, record(s.app, u, s.p, s.at("a"), true));
        assertEquals(Map.of(), needs(activeConsent(s.app, u)));

        s.version("3.0", "DRAFT", "a changed notice");
        ok(200, s.submit("3.0", "ask_everyone_again", true, "ask_again_reason", "We added a new processor"));
        assertEquals(Map.of(), needs(activeConsent(s.app, u)), "not until it is live");
        s.activate();
        PolicyCache.removeAll(s.p);
        JSONObject asked = activeConsent(s.app, u);
        assertEquals(Map.of(s.at("a"), "ASK_EVERYONE_AGAIN"), needs(asked));
        assertEquals("We added a new processor", ((JSONObject) asked.get("reconsent")).get("ask_again_reason"));
        assertEquals("3.0", ((JSONObject) asked.get("reconsent")).get("active_policy_version"));
        ok(201, record(s.app, u, s.p, s.at("a"), true));
        assertEquals(Map.of(), needs(activeConsent(s.app, u)));
    }

    private static JSONObject validate(Site s, String user) throws Exception {
        Call v = consent(body("_func", "validate_consent", "user_id", user, "fiduciary_id", s.id.toString(), "required_purpose_id", s.at("a")), apiKeyCred(s.app.key));
        return v.json();
    }
    private static String reconsentEvents(UUID f) throws Exception {
        return scalar("SELECT COUNT(*)::text FROM webhook_deliveries WHERE fiduciary_id = ? AND event_type = 'policy_reconsent_required'", f);
    }

    @Test
    void validationSaysWhenTheNoticeHasChangedAndOneEventGoesToTheFiduciary() throws Exception {
        Site s = new Site();
        sql("INSERT INTO webhook_configs (fiduciary_id, category, webhook_url, secret_enc, enabled) VALUES (?, 'NOTIFICATION', 'http://127.0.0.1:9/hook', " + DbEncryption.ENCRYPT + ", TRUE)",
                s.id, "hook-secret", DbEncryption.key());
        String u = user();
        ok(201, record(s.app, u, s.p, s.at("a"), true));
        JSONObject now = validate(s, u);
        assertEquals(Boolean.TRUE, now.get("consent_granted"));
        assertEquals(Boolean.FALSE, now.get("reconsent_needed"));
        assertEquals("1.0", now.get("active_policy_version"));

        s.version("2.0", "DRAFT", "a changed notice");
        ok(200, s.submit("2.0"));
        s.activate();
        PolicyCache.removeAll(s.p);
        JSONObject after = validate(s, u);
        assertEquals(Boolean.TRUE, after.get("consent_granted"), "only a signal: the answer stands");
        assertEquals(Boolean.TRUE, after.get("reconsent_needed"));
        assertEquals("CHANGED", after.get("reconsent_why"));
        assertEquals("2.0", after.get("active_policy_version"));
        assertEquals("1", reconsentEvents(s.id), "one event for the version, not one per principal");
        String data = scalar("SELECT body FROM webhook_deliveries WHERE fiduciary_id = ? AND event_type = 'policy_reconsent_required'", s.id);
        assertTrue(data.contains("\"previous_version\":\"1.0\"") && data.contains(s.at("a")), data);
        assertFalse(data.contains(u), "no principal is named in it");

        ok(201, record(s.app, u, s.p, s.at("a"), true));
        assertEquals(Boolean.FALSE, validate(s, u).get("reconsent_needed"));

        s.version("3.0", "DRAFT", "a changed notice");                    // nothing changes for anyone: no event
        ok(200, s.submit("3.0"));
        s.activate();
        PolicyCache.removeAll(s.p);
        assertEquals("1", reconsentEvents(s.id));
        assertEquals(Boolean.FALSE, validate(s, u).get("reconsent_needed"));
    }

    @Test
    void aCallerCannotSayWhichVersionAChoiceWasGivenUnder() throws Exception {
        Site s = new Site();
        String u = user();
        ok(201, consent(body("_func", "record_consent", "user_id", u, "policy_id", s.p, "data_point_consents",
                list(body("data_point_id", s.at("a"), "consent_granted", true, "given_under_policy_version", "0.1", "carried_from_record_id", "x"))), apiKeyCred(s.app.key)));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND data_point_consents::text LIKE '%given_under%'", s.id, u));
    }

    @Test
    void aPurposeNotBasedOnConsentTakesNoChoiceAndNeverValidates() throws Exception {
        Site s = new Site();
        String u = user();
        ok(201, record(s.app, u, s.p, s.at("a"), true, s.at("law"), true));      // an unlinked App behaves as before
        Call v = consent(body("_func", "validate_consent", "user_id", u, "fiduciary_id", s.id.toString(), "required_purpose_id", s.at("law")), apiKeyCred(s.app.key));
        assertEquals(Boolean.FALSE, v.json().get("consent_granted"), v.out.toString());
        assertEquals("NOT_CONSENT_BASED", v.json().get("reason"));
        assertEquals(Boolean.TRUE, consent(body("_func", "validate_consent", "user_id", u, "fiduciary_id", s.id.toString(), "required_purpose_id", s.at("a")), apiKeyCred(s.app.key)).json().get("consent_granted"));

        ok(200, app(body("_func", "set_app_link", "app_id", s.app.app.toString(), "links", list(link("signed_in", s.p, s.at("a"), s.at("law")))), staff(s.dpo)));
        Call refused = record(s.app, u, s.p, s.at("a"), true, s.at("law"), false);
        ok(403, refused);
        assertTrue(refused.out.toString().contains(s.at("law")));

        String token = JWTUtil.generateSyncToken(u, s.id.toString());
        JSONObject shown = wallet(body("command", "GET_POLICY_PURPOSES", "sync_token", token, "policy_id", s.p));
        assertEquals(Boolean.TRUE, shown.get("success"), shown.toString());
        for (Object o : (JSONArray) shown.get("purposes")) assertEquals(((JSONObject) o).get("id").equals(s.at("law")), Boolean.TRUE.equals(((JSONObject) o).get("information_only")), shown.toString());
        assertEquals(list(s.at("law")), wallet(body("command", "GET_CONSENT_DETAILS", "sync_token", token)).get("information_only_purposes"));
        assertEquals(Boolean.FALSE, wallet(body("command", "GRANT_CONSENT", "sync_token", token, "policy_id", s.p, "data_point_consents", list(body("data_point_id", s.at("law"), "consent_granted", true)))).get("success"));
        assertEquals(Boolean.FALSE, wallet(body("command", "REVOKE_PURPOSE", "sync_token", token, "purpose_id", s.at("law"))).get("success"));
        assertEquals(Boolean.TRUE, wallet(body("command", "REVOKE_PURPOSE", "sync_token", token, "purpose_id", s.at("a"))).get("success"));
    }
    private static JSONObject wallet(JSONObject b) throws Exception { return call((q, r) -> new Wallet().post(q, r), b, c -> { }).json(); }

    @Test
    void aDraftWithoutTheWithdrawalRouteOrBoardStatementIsSavedWithAWarningButCannotBeSentForReview() throws Exception {
        Site s = new Site();
        String p2 = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        String bare = block("employee", p2, "a").replace(TestNotice.ROUTES, ""); // employee: Site already has a live customer policy
        Call draft = policyApi(body("_func", "create_policy", "policy_id", p2, "version", "1.0", "jurisdiction", "IN",
                "policy_content", new JSONParser().parse(bare), "fiduciary_id", s.id.toString()), staff(s.dpo));
        ok(201, draft);
        assertTrue(String.valueOf(draft.json().get("warnings")).contains("withdraw"), draft.out.toString());
        Call submit = policyApi(body("_func", "publish_policy", "policy_id", p2, "version", "1.0", "fiduciary_id", s.id.toString()), staff(s.dpo));
        assertEquals(400, submit.status, submit.out.toString());
        assertTrue(submit.out.toString().contains("Data Protection Board"), submit.out.toString());
        assertEquals("DRAFT", scalar("SELECT status FROM consent_policies WHERE id = ? AND version = '1.0'", p2));
    }
}
