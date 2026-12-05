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
import org.tsicoop.dpdpcms.util.CaptureMechanism;
import org.tsicoop.dpdpcms.util.Constants;
import org.tsicoop.dpdpcms.util.WidgetLabels;

import java.io.BufferedReader;
import java.io.PrintWriter;
import java.io.StringReader;
import java.io.StringWriter;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The widget: the DPO's side, activation, and what a browser on another website may and may not do. Needs db/01..33. */
class WidgetDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static final String ORIGIN = "https://www.shop.test";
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
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name) VALUES (?, ?, ?)", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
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
        k.req = (HttpServletRequest) Proxy.newProxyInstance(WidgetDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(WidgetDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(k.req, k.res); return k;
    }
    private static Consumer<Call> apiKeyCred(UUID k) { return c -> { c.headers.put("X-API-Key", k.toString()); c.headers.put("X-API-Secret", SECRET); }; }
    private static Consumer<Call> staff(String email) { return c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); }; }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static Call consent(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Consent().post(q, r), b, c); }
    private static Call app(JSONObject b, Consumer<Call> c) { return call((q, r) -> new App().post(q, r), b, c); }
    private static Call widget(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Widget().post(q, r), b, c); }
    private static Key key(Org o) throws Exception { UUID k = apiKey(o.id); return new Key(k, UUID.fromString(scalar("SELECT app_id::text FROM api_keys WHERE id = ?", k))); }
    private static final class Key { final UUID key, app; Key(UUID key, UUID app) { this.key = key; this.app = app; } }

    /** A fiduciary with a DPO, a visitor policy (v1, v2, v3) and a customer policy (c1, c2, svc). */
    private static final class Org {
        final UUID id; final String dpo, web, cust;
        Org() throws Exception {
            id = fiduciary(); dpo = operator("DPO", id);
            String s = UUID.randomUUID().toString().substring(0, 8);
            web = "web-" + s; cust = "cus-" + s;
            addPolicy(id, web, "1.0", "ACTIVE", "visitor", "v1", "v2", "v3");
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

    private static JSONArray list(Object... v) { JSONArray a = new JSONArray(); a.addAll(Arrays.asList(v)); return a; }
    private static JSONObject ok(int status, Call k) throws Exception { assertEquals(status, k.status, k.out.toString()); return k.json(); }
    private static String user() { return "u-" + UUID.randomUUID().toString().substring(0, 8); }

    private static JSONObject allLabels() {
        JSONObject labels = new JSONObject(), buttons = new JSONObject();
        WidgetLabels.LABELS.keySet().forEach(n -> labels.put(n, "x"));
        WidgetLabels.BUTTONS.keySet().forEach(n -> buttons.put(n, "y"));
        return body("widget_labels", labels, "buttons", buttons);
    }

    /** A website App of a new fiduciary, with a web address and a visitor link to c1, c2 and the non-consent svc. */
    private static final class Site {
        final Org org; final Key key; final UUID app;
        Site() throws Exception {
            org = new Org(); key = key(org); app = key.app;
            sql("UPDATE apps SET app_type = 'website' WHERE id = ?", app);
            sql("INSERT INTO app_origins (app_id, origin) VALUES (?, ?)", app, ORIGIN);
            sql("DELETE FROM consent_policies WHERE id = ? AND fiduciary_id = ?", org.web, org.id);
            addSitePolicy(org, "1.0");
            ok(200, WidgetDbTest.app(body("_func", "set_app_link", "app_id", app.toString(), "links", list(link("visitor", org.web, p("c1"), p("c2"), p("svc")))), staff(org.dpo)));
        }
        String p(String s) { return org.w(s); }
        Site live() throws Exception {
            ok(200, widget(body("_func", "activate_widget", "app_id", app.toString(), "not_directed_at_children", true), staff(org.dpo)));
            return this;
        }
    }

    private static void addSitePolicy(Org o, String version) throws Exception {
        addPolicy(o.id, o.web, version, "ACTIVE", "visitor", "c1", "c2", "svc");
        sql("UPDATE consent_policies SET policy_content = jsonb_set(policy_content, '{hi}', policy_content->'hi' || ?::jsonb) WHERE id = ? AND version = ? AND fiduciary_id = ?",
                allLabels().toJSONString(), o.web, version, o.id);
    }

    /** A browser at one address, holding the visitor token if it has one. */
    private static final class Browser {
        final Site site; String origin = ORIGIN, token, method = "POST", type = "application/json", path;
        final String address = "10." + new Random().nextInt(250) + "." + new Random().nextInt(250) + "." + new Random().nextInt(250);
        final Map<String, String> sent = new HashMap<>();
        Browser(Site site) { this.site = site; path = site.app.toString(); }

        Call send(String text) {
            Call k = new Call();
            sent.clear();
            k.req = (HttpServletRequest) Proxy.newProxyInstance(WidgetDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "getHeader": return "Origin".equals(a[0]) ? origin : "X-Widget-Token".equals(a[0]) ? token : "User-Agent".equals(a[0]) ? "TestBrowser" : null;
                    case "getMethod": return method;
                    case "getContentType": return type;
                    case "getContentLengthLong": return (long) text.length();
                    case "getReader": return new BufferedReader(new StringReader(text));
                    case "getRemoteAddr": return address;
                    case "getRequestURI": return "/api/v1/widget/" + path;
                    default:
                        if (m.getReturnType() == boolean.class) return false;
                        if (m.getReturnType() == int.class) return 0;
                        if (m.getReturnType() == long.class) return 0L;
                        return null;
                }
            });
            k.res = (HttpServletResponse) Proxy.newProxyInstance(WidgetDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> {
                switch (m.getName()) {
                    case "setStatus": k.status = (Integer) a[0]; return null;
                    case "setHeader": sent.put((String) a[0], (String) a[1]); return null;
                    case "getWriter": return new PrintWriter(k.out, true);
                    default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
                }
            });
            WidgetPublic.serve(k.req, k.res, path);
            return k;
        }

        Call get(String func) { return send(body("_func", func).toJSONString()); }

        /** Saves choices given as pairs of purpose and true/false; keeps the token that comes back. */
        Call save(String action, Object... choices) throws Exception { return keep(send(request(action, requestId(), "1.0", choices).toJSONString())); }

        Call keep(Call k) throws Exception {
            if (k.out.toString().length() > 0 && k.json().get("visitor_token") != null) token = (String) k.json().get("visitor_token");
            return k;
        }
    }

    private static String requestId() { return UUID.randomUUID().toString(); }

    @SuppressWarnings("unchecked")
    private static JSONObject request(String action, String requestId, String version, Object... choices) {
        JSONArray l = new JSONArray();
        for (int i = 0; i < choices.length; i += 2) l.add(body("purpose_id", choices[i], "granted", choices[i + 1]));
        return body("_func", "record_consent", "choices", l, "policy_version", version, "language", "hi", "action", action, "request_id", requestId);
    }

    private static String visitorId(Site s, Browser b) { return JWTUtil.getVisitorSubject(b.token, s.app); }
    private static String latest(Site s, String user, String column) throws Exception {
        return scalar("SELECT " + column + " FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1", s.org.id, user);
    }
    private static long records(Site s, String user) throws Exception { return Long.parseLong(scalar("SELECT count(*) FROM consent_records WHERE fiduciary_id = ? AND user_id = ?", s.org.id, user)); }
    private static long visitors(Site s) throws Exception { return Long.parseLong(scalar("SELECT count(*) FROM data_principal WHERE fiduciary_id = ? AND principal_type = 'ANONYMOUS'", s.org.id)); }
    private static JSONObject entry(String entries, String purpose) throws Exception {
        for (Object o : (JSONArray) new JSONParser().parse(entries)) if (purpose.equals(((JSONObject) o).get("data_point_id"))) return (JSONObject) o;
        return null;
    }
    private static Boolean granted(JSONObject answer, String purpose) {
        for (Object o : (JSONArray) answer.get("choices")) if (purpose.equals(((JSONObject) o).get("purpose_id"))) return (Boolean) ((JSONObject) o).get("granted");
        return null;
    }
    private static void publish(Site s, String version) throws Exception {
        sql("UPDATE consent_policies SET status = 'ARCHIVED' WHERE id = ? AND fiduciary_id = ?", s.org.web, s.org.id);
        addSitePolicy(s.org, version);
    }

    // ---- the DPO's side ----

    @Test
    void theDpoSetsUpAndActivatesTheWidgetOfTheirOwnWebsiteOnly() throws Exception {
        Site s = new Site();
        JSONObject read = ok(200, widget(body("_func", "get_widget", "app_id", s.app.toString()), staff(operator("OPERATOR", s.org.id))));
        assertEquals("INACTIVE", read.get("status"));
        assertTrue(((JSONArray) read.get("problems")).isEmpty(), read.toJSONString());     // the policy has only English
        Org other = new Org();
        ok(403, widget(body("_func", "get_widget", "app_id", s.app.toString()), staff(other.dpo)));
        ok(403, widget(body("_func", "save_widget", "app_id", s.app.toString()), staff(operator("OPERATOR", s.org.id))));
        ok(400, widget(body("_func", "save_widget", "app_id", s.app.toString(), "branding", body("logo_url", "javascript:x")), staff(s.org.dpo)));
        ok(400, widget(body("_func", "activate_widget", "app_id", s.app.toString()), staff(s.org.dpo)));       // no declaration
        JSONObject on = ok(200, widget(body("_func", "activate_widget", "app_id", s.app.toString(), "not_directed_at_children", true), staff(s.org.dpo)));
        assertEquals("ACTIVE", on.get("status"));
        assertEquals(s.org.dpo, on.get("declared_not_for_children_by"));
        JSONObject snippet = ok(200, widget(body("_func", "get_snippet", "app_id", s.app.toString()), staff(s.org.dpo)));
        assertTrue(snippet.get("script").toString().contains("/widget/v1/consent.js\" data-app-id=\"" + s.app));
        ok(409, widget(body("_func", "save_widget", "app_id", s.app.toString(), "audiences", list("visitor", "signed_in")), staff(s.org.dpo)));   // no signed-in link
        JSONObject off = ok(200, widget(body("_func", "deactivate_widget", "app_id", s.app.toString()), staff(s.org.dpo)));
        assertEquals("INACTIVE", off.get("status"));
    }

    @Test
    void activationNeedsAWebsiteAnAddressALinkAndEveryLabel() throws Exception {
        Org o = new Org();
        Key k = key(o);
        ok(400, widget(body("_func", "get_widget", "app_id", k.app.toString()), staff(o.dpo)));       // not a website
        sql("UPDATE apps SET app_type = 'website' WHERE id = ?", k.app);
        JSONObject activate = body("_func", "activate_widget", "app_id", k.app.toString(), "not_directed_at_children", true);
        String why = ok(409, widget(activate, staff(o.dpo))).get("message").toString();
        assertTrue(why.contains("web address") && why.contains("visitor purpose link"), why);
        sql("INSERT INTO app_origins (app_id, origin) VALUES (?, ?)", k.app, ORIGIN);
        sql("UPDATE consent_policies SET policy_content = jsonb_set(policy_content, '{ta}', policy_content->'en') WHERE id = ? AND fiduciary_id = ?", o.web, o.id);
        ok(200, app(body("_func", "set_app_link", "app_id", k.app.toString(), "links", list(link("visitor", o.web, o.w("v1")))), staff(o.dpo)));
        why = ok(409, widget(activate, staff(o.dpo))).get("message").toString();
        assertTrue(why.contains("'ta'"), why);
        assertTrue(why.contains("'hi'"), why);
        ok(200, widget(body("_func", "save_widget", "app_id", k.app.toString(), "labels", body("ta", allLabels(), "hi", allLabels())), staff(o.dpo)));
        ok(200, widget(activate, staff(o.dpo)));
    }

    // ---- the browser's side ----

    @Test
    void aVisitorReadsTheNoticeIsNamedByTheServerAndReadsItsChoicesBack() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        JSONObject config = ok(200, b.get("get_config"));
        assertEquals(ORIGIN, b.sent.get("Access-Control-Allow-Origin"));
        assertEquals("Origin", b.sent.get("Vary"));
        assertNull(b.sent.get("Access-Control-Allow-Credentials"));
        JSONObject policy = (JSONObject) config.get("policy");
        assertEquals("1.0", policy.get("version"));
        assertEquals(s.org.web, policy.get("policy_id"));
        assertFalse(config.toJSONString().contains(s.org.cust), "only the linked policy");
        assertNull(config.get("visitor"));
        assertEquals(0, visitors(s), "reading creates nobody");

        JSONObject saved = ok(200, b.save("preferences", s.p("c1"), true, s.p("c2"), false));
        String id = visitorId(s, b);
        assertTrue(id.matches("anon_[0-9a-f]{32}"), id);
        assertNull(saved.get("sync_token"));
        assertEquals(CaptureMechanism.WIDGET_ANONYMOUS, latest(s, id, "capture_mechanism"));
        assertEquals(ORIGIN, latest(s, id, "origin"));
        assertEquals(s.app.toString(), latest(s, id, "app_id::text"));
        assertEquals(s.org.web, latest(s, id, "policy_id"));
        assertEquals("hi", latest(s, id, "language_selected"));
        JSONObject c1 = entry(latest(s, id, "data_point_consents::text"), s.p("c1"));
        assertEquals("c1", c1.get("purpose_agreed_to"));
        assertNotNull(c1.get("consent_expiry"));
        assertNotNull(c1.get("collected_at"));
        assertEquals(1, visitors(s));

        JSONObject mine = ok(200, b.get("get_consent"));
        assertEquals(true, granted(mine, s.p("c1")));
        assertEquals(false, granted(mine, s.p("c2")));
        JSONObject again = (JSONObject) ok(200, b.get("get_config")).get("visitor");
        assertEquals(id, JWTUtil.getVisitorSubject((String) again.get("visitor_token"), s.app));
        assertTrue(((JSONArray) again.get("needs_answer")).isEmpty(), again.toJSONString());

        long before = records(s, id);
        ok(200, b.save("preferences", s.p("c1"), true, s.p("c2"), false));
        assertEquals(before, records(s, id), "nothing changed, nothing written");
        assertEquals("0", scalar("SELECT count(*) FROM notifications WHERE fiduciary_id = ? AND recipient_id = ?", s.org.id, id));
    }

    @Test
    void switchingAPurposeOffIsTheSameWithdrawalAsThroughTheApi() throws Exception {
        Site s = new Site().live();
        String u = user();
        ok(201, consent(body("_func", "record_consent", "user_id", u, "policy_id", s.org.web, "data_point_consents",
                list(body("data_point_id", s.p("c1"), "consent_granted", true), body("data_point_id", s.p("c2"), "consent_granted", true))), apiKeyCred(s.key.key)));
        ok(200, consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", s.org.web, "purpose_ids", list(s.p("c1"))), apiKeyCred(s.key.key)));

        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        JSONObject answer = ok(200, b.save("preferences", s.p("c1"), false, s.p("c2"), true));
        assertEquals(list(s.p("c1")), answer.get("withdrawn"));
        String id = visitorId(s, b);
        assertEquals(2, records(s, id), "one withdrawal record, nothing else changed");
        for (String column : List.of("consent_mechanism", "consent_status_general", "is_active_consent::text", "policy_version", "(supersedes_record_id IS NOT NULL)::text"))
            assertEquals(latest(s, u, column), latest(s, id, column), column);
        assertEquals(Constants.ACTION_CONSENT_WITHDRAWN, latest(s, id, "consent_mechanism"));
        assertEquals("hi", latest(s, id, "language_selected"), "the visitor's language, not 'en'");
        for (String p : List.of(s.p("c1"), s.p("c2"))) {
            JSONObject viaApi = entry(latest(s, u, "data_point_consents::text"), p), viaWidget = entry(latest(s, id, "data_point_consents::text"), p);
            assertEquals(viaApi.get("consent_granted"), viaWidget.get("consent_granted"));
            assertEquals(viaApi.containsKey("consent_expiry"), viaWidget.containsKey("consent_expiry"));
            assertEquals(viaApi.containsKey("collected_at"), viaWidget.containsKey("collected_at"));
        }
        assertEquals(true, entry(latest(s, id, "data_point_consents::text"), s.p("c1")).get("switched_off_individually"));
        assertNull(entry(latest(s, u, "data_point_consents::text"), s.p("c1")).get("switched_off_individually"));
        ok(200, b.save("preferences", s.p("c1"), true));
        assertNull(entry(latest(s, id, "data_point_consents::text"), s.p("c1")).get("switched_off_individually"));
        ok(200, b.save("essential_only", s.p("c1"), false, s.p("c2"), false));
        assertNull(entry(latest(s, id, "data_point_consents::text"), s.p("c1")).get("switched_off_individually"));
    }

    @Test
    void aWithdrawalAndANewYesInOneSaveAreWrittenTogether() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        ok(200, b.save("preferences", s.p("c1"), true, s.p("c2"), false));
        ok(200, b.save("preferences", s.p("c1"), false, s.p("c2"), true));
        String id = visitorId(s, b);
        assertEquals(3, records(s, id));
        String now = latest(s, id, "data_point_consents::text");
        assertEquals(false, entry(now, s.p("c1")).get("consent_granted"));
        assertEquals(true, entry(now, s.p("c2")).get("consent_granted"));
        assertEquals("1", scalar("SELECT count(*) FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", s.org.id, id));
    }

    @Test
    void aRetriedSaveReturnsTheFirstResultAndWritesNothingMore() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        String text = request("accept_all", requestId(), "1.0", s.p("c1"), true).toJSONString();
        JSONObject first = ok(200, b.send(text));
        JSONObject lost = ok(200, b.send(text));                      // the answer, and the token with it, never arrived
        assertEquals(first.get("choices"), lost.get("choices"));
        String id = JWTUtil.getVisitorSubject((String) first.get("visitor_token"), s.app);
        assertEquals(id, JWTUtil.getVisitorSubject((String) lost.get("visitor_token"), s.app));
        assertEquals(1, visitors(s));
        assertEquals(1, records(s, id));
        ok(409, b.send(text.replace("true", "false")));               // the same id for something else
        b.token = (String) first.get("visitor_token");
        String off = request("preferences", requestId(), "1.0", s.p("c1"), false).toJSONString();
        ok(200, b.send(off));
        ok(200, b.send(off));
        assertEquals(2, records(s, id));
        Browser stranger = new Browser(s);
        ok(200, stranger.save("accept_all", s.p("c1"), true));
        ok(409, stranger.send(off));                                  // another visitor cannot borrow the result
    }

    @Test
    void concurrentSavesMakeOneVisitorAndOneChainOfRecords() throws Exception {
        Site s = new Site().live();
        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            Browser b = new Browser(s);
            String text = request("accept_all", requestId(), "1.0", s.p("c1"), true).toJSONString();
            List<Callable<Integer>> same = new ArrayList<>();
            for (int i = 0; i < 6; i++) same.add(() -> { Browser one = new Browser(s); return one.send(text).status; });
            for (Future<Integer> f : pool.invokeAll(same)) assertEquals(200, f.get());
            assertEquals(1, visitors(s));

            ok(200, b.save("accept_all", s.p("c1"), true, s.p("c2"), true));
            String token = b.token, id = visitorId(s, b);
            List<Callable<Integer>> different = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                boolean on = i % 2 == 0;
                different.add(() -> { Browser tab = new Browser(s); tab.token = token; return tab.save("preferences", s.p("c1"), on, s.p("c2"), !on).status; });
            }
            for (Future<Integer> f : pool.invokeAll(different)) assertEquals(200, f.get());
            assertEquals("1", scalar("SELECT count(*) FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", s.org.id, id));
            assertEquals("0", scalar("SELECT count(*) FROM (SELECT supersedes_record_id FROM consent_records WHERE fiduciary_id = ? AND user_id = ? " +
                    "AND supersedes_record_id IS NOT NULL GROUP BY 1 HAVING count(*) > 1) x", s.org.id, id), "no record replaced twice");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void anOldNoticeTakesNoNewYesButNeverBlocksAnOff() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true, s.p("c2"), false));
        String id = visitorId(s, b);
        publish(s, "2.0");
        JSONObject stale = ok(409, b.save("preferences", s.p("c2"), true));
        assertTrue(stale.toJSONString().contains("changed"), stale.toJSONString());
        assertEquals(1, records(s, id));
        JSONObject mixed = ok(409, b.save("preferences", s.p("c1"), false, s.p("c2"), true));
        assertEquals(list(s.p("c1")), mixed.get("withdrawn"));
        assertEquals(false, entry(latest(s, id, "data_point_consents::text"), s.p("c1")).get("consent_granted"));
        assertEquals(false, entry(latest(s, id, "data_point_consents::text"), s.p("c2")).get("consent_granted"));
        ok(200, b.keep(b.send(request("preferences", requestId(), "2.0", s.p("c1"), false, s.p("c2"), true).toJSONString())));
        assertEquals("2.0", latest(s, id, "policy_version"));
    }

    @Test
    void onlyAListedAddressOfAnActiveWidgetIsAnswered() throws Exception {
        Site s = new Site();
        Browser b = new Browser(s);
        ok(403, b.get("get_config"));                                  // not activated
        assertNull(b.sent.get("Access-Control-Allow-Origin"));
        s.live();
        ok(200, b.get("get_config"));
        for (String origin : Arrays.asList("https://evil.test", "http://www.shop.test", "https://www.shop.test.evil.test", "null", null)) {
            b.origin = origin;
            ok(403, b.get("get_config"));
            assertNull(b.sent.get("Access-Control-Allow-Origin"), origin);
        }
        b.origin = ORIGIN;
        b.method = "OPTIONS";
        assertEquals(204, b.send("").status);
        assertEquals("Content-Type, X-Widget-Token", b.sent.get("Access-Control-Allow-Headers"));
        b.method = "GET";
        ok(405, b.send(""));
        b.method = "POST";
        b.type = "text/plain";
        ok(415, b.get("get_config"));
        b.type = "application/json";
        b.path = UUID.randomUUID().toString();
        ok(403, b.get("get_config"));
        b.path = "not-an-id";
        ok(403, b.get("get_config"));
        b.path = s.app.toString();
        sql("UPDATE apps SET status = 'INACTIVE' WHERE id = ?", s.app);
        ok(403, b.get("get_config"));
        sql("UPDATE apps SET status = 'ACTIVE' WHERE id = ?", s.app);
        ok(200, widget(body("_func", "deactivate_widget", "app_id", s.app.toString()), staff(s.org.dpo)));
        ok(403, b.get("get_config"));
    }

    @Test
    void nothingElseIsAcceptedFromTheBrowser() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        for (String func : List.of("withdraw_consent", "erasure_request", "link_user", "get_policy", "list_consent_history")) ok(403, b.get(func));
        ok(400, b.send("[1]"));
        ok(400, b.send("{"));
        ok(413, b.send("{\"_func\":\"get_config\",\"language\":\"" + "x".repeat(33000) + "\"}"));
        JSONObject forged = request("accept_all", requestId(), "1.0", s.p("c1"), true);
        forged.put("user_id", user());
        ok(400, b.send(forged.toJSONString()));
        ok(401, b.get("get_consent"));
        assertEquals(403, b.save("accept_all", s.p("svc"), true).status);          // not consent: no choice taken
        assertEquals(403, b.save("accept_all", s.org.c("c1"), true).status);       // another policy
        assertEquals(403, b.save("accept_all", s.p("c1"), true, "made-up", false).status);
        assertEquals(0, visitors(s), "a refused first save creates nobody");
    }

    @Test
    void aTokenWorksForItsOwnAppAndOpenVisitorOnly() throws Exception {
        Site s = new Site().live(), t = new Site().live();
        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true));
        String token = b.token, id = visitorId(s, b);
        Browser other = new Browser(t);
        other.token = token;
        ok(401, other.get("get_consent"));
        b.token = token.substring(0, token.length() - 4) + (token.endsWith("AAAA") ? "BBBB" : "AAAA");
        ok(401, b.get("get_consent"));
        b.token = JWTUtil.generateVisitorToken(user(), s.app);           // signed, but no such visitor
        ok(401, b.get("get_consent"));
        String account = user();
        ok(201, consent(body("_func", "record_consent", "user_id", account, "policy_id", s.org.web, "data_point_consents",
                list(body("data_point_id", s.p("c1"), "consent_granted", true))), apiKeyCred(s.key.key)));
        b.token = JWTUtil.generateVisitorToken(account, s.app);          // an account holder is not a visitor
        ok(401, b.get("get_consent"));
        sql("UPDATE data_principal SET visitor_closed_at = NOW() WHERE fiduciary_id = ? AND user_id = ?", s.org.id, id);
        b.token = token;
        ok(401, b.get("get_consent"));
        assertEquals(401, b.save("preferences", s.p("c1"), false).status);

        assertFalse(JWTUtil.isTokenValid(token));
        Call asBearer = consent(body("_func", "get_active_consent", "user_id", id), c -> c.headers.put("Authorization", "Bearer " + token));
        assertNotEquals(200, asBearer.status);
    }

    @Test
    void aStoredChildCanWithdrawButNotGrant() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        ok(200, b.save("preferences", s.p("c1"), true, s.p("c2"), false));
        String id = visitorId(s, b);
        sql("UPDATE data_principal SET age_category = 'MINOR' WHERE fiduciary_id = ? AND user_id = ?", s.org.id, id);
        assertEquals(403, b.save("preferences", s.p("c2"), true).status);
        assertEquals(200, b.save("preferences", s.p("c1"), false).status);
    }

    @Test
    void anOffIsStillTakenAfterTheAppIsLinkedToAnotherPolicy() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true));
        String id = visitorId(s, b);
        String other = s.org.web + "-alt";
        addPolicy(s.org.id, other, "1.0", "ACTIVE", "visitor", "a1");
        ok(200, app(body("_func", "set_app_link", "app_id", s.app.toString(), "links", list(link("visitor", other, other + "-a1"))), staff(s.org.dpo)));
        ok(401, b.get("get_consent"));
        assertEquals(401, b.save("accept_all", other + "-a1", true).status);
        assertEquals(200, b.keep(b.send(request("preferences", requestId(), "1.0", s.p("c1"), false).toJSONString())).status);
        assertEquals(false, entry(latest(s, id, "data_point_consents::text"), s.p("c1")).get("consent_granted"));
    }

    @Test
    void tooManyNewVisitorsOrRequestsFromOneAddressAreTurnedAway() throws Exception {
        Site s = new Site().live();
        Browser b = new Browser(s);
        for (int i = 0; i < 20; i++) { b.token = null; ok(200, b.save("accept_all", s.p("c1"), true)); }
        b.token = null;
        assertEquals(429, b.save("accept_all", s.p("c1"), true).status);
        assertEquals(20, visitors(s));
        Browser busy = new Browser(s);
        for (int i = 0; i < 60; i++) ok(200, busy.get("get_config"));
        ok(429, busy.get("get_config"));
    }

    @Test
    void anAppWithItsOwnInterfaceCannotClaimTheMarkYet() throws Exception {
        Site s = new Site();
        String u = user();
        ok(201, consent(body("_func", "record_consent", "user_id", u, "policy_id", s.org.web, "data_point_consents",
                list(body("data_point_id", s.p("c1"), "consent_granted", false, "switched_off_individually", true))), apiKeyCred(s.key.key)));
        assertNull(entry(latest(s, u, "data_point_consents::text"), s.p("c1")).get("switched_off_individually"));
    }
}
