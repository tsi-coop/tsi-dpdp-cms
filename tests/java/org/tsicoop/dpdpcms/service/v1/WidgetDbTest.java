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
import org.tsicoop.dpdpcms.util.VisitorRetention;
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

/** The widget: the DPO's side, activation, and what a browser on another website may and may not do. Needs db/01..34. */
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
    void anAppWithItsOwnInterfaceSaysWhichPurposeWasSwitchedOff() throws Exception {
        Site s = new Site();
        String u = user();
        ok(201, record(s, s.org.web, u, s.p("c1"), false, "switched_off_individually", true));
        assertEquals(true, mark(s, u, s.p("c1")));
        ok(201, record(s, s.org.web, u, s.p("c1"), false));                          // still off: the mark stays
        assertEquals(true, mark(s, u, s.p("c1")));
        ok(201, record(s, s.org.web, u, s.p("c1"), true, "switched_off_individually", true,
                "transferred_from_record_id", UUID.randomUUID().toString()));         // on again: no mark, and no claimed origin
        assertNull(mark(s, u, s.p("c1")));
        assertNull(entry(latest(s, u, "data_point_consents::text"), s.p("c1")).get("transferred_from_record_id"));
        ok(201, record(s, s.org.web, u, s.p("c1"), false));
        assertNull(mark(s, u, s.p("c1")));
    }

    // ---- signed-in users ----

    /** A live widget serving both audiences: visitor c1, c2; customer c1 and c2 paired with them, c3 only for users. */
    private static Site signedInSite() throws Exception {
        Site s = new Site();
        Org o = s.org;
        sql("DELETE FROM consent_policies WHERE id = ? AND fiduciary_id = ?", o.cust, o.id);
        addPolicy(o.id, o.cust, "1.0", "ACTIVE", "customer", "c1", "c2", "c3", "svc");
        sql("UPDATE consent_policies SET policy_content = jsonb_set(policy_content, '{hi}', policy_content->'hi' || ?::jsonb) WHERE id = ? AND fiduciary_id = ?",
                allLabels().toJSONString(), o.cust, o.id);
        JSONObject signedIn = link("signed_in", o.cust, o.c("c1"), o.c("c2"), o.c("c3"), o.c("svc"));
        signedIn.put("pairs", body(o.c("c1"), s.p("c1"), o.c("c2"), s.p("c2")));
        ok(200, setLink(o, s.app, o.dpo, link("visitor", o.web, s.p("c1"), s.p("c2"), s.p("svc")), signedIn));
        ok(200, widget(body("_func", "save_widget", "app_id", s.app.toString(), "audiences", list("visitor", "signed_in")), staff(o.dpo)));
        return s.live();
    }

    private static Call record(Site s, String policy, String user, String purpose, boolean granted, Object... more) {
        JSONObject e = body("data_point_id", purpose, "consent_granted", granted, "purpose_agreed_to", "p", "timestamp_updated", "2026-01-01T00:00:00Z");
        for (int i = 0; i < more.length; i += 2) e.put(more[i], more[i + 1]);
        return consent(body("_func", "record_consent", "user_id", user, "policy_id", policy, "data_point_consents", list(e)), apiKeyCred(s.key.key));
    }
    private static Object mark(Site s, String user, String purpose) throws Exception {
        return entry(latest(s, user, "data_point_consents::text"), purpose).get("switched_off_individually");
    }
    private static JSONObject held(Site s, String user, String purpose) throws Exception { return entry(latest(s, user, "data_point_consents::text"), purpose); }

    /** The token the website's backend obtains for its signed-in user. */
    private static String userToken(Site s, String user) throws Exception {
        JSONObject out = ok(200, consent(body("_func", "issue_widget_token", "user_id", user), apiKeyCred(s.key.key)));
        assertEquals(1800L, out.get("expires_in"));
        return (String) out.get("widget_token");
    }
    private static Browser signedIn(Site s, String user) throws Exception { Browser b = new Browser(s); b.token = userToken(s, user); return b; }
    private static Call transfer(Browser as, String visitorToken) { return as.send(body("_func", "transfer_visitor", "visitor_token", visitorToken).toJSONString()); }
    private static Call userSave(Browser b, String action, Object... choices) { return b.send(request(action, requestId(), "1.0", choices).toJSONString()); }

    @Test
    void signingInCopiesThePairedChoicesAndAsksOnlyTheRest() throws Exception {
        Site s = signedInSite();
        Browser v = new Browser(s);
        ok(200, v.save("preferences", s.p("c1"), true, s.p("c2"), false));
        String visitor = visitorId(s, v), visitorRecord = latest(s, visitor, "id::text"), u = user();
        String collected = (String) held(s, visitor, s.p("c1")).get("collected_at");

        Browser b = signedIn(s, u);
        JSONObject before = ok(200, b.get("get_config"));
        assertEquals(s.org.cust, ((JSONObject) before.get("policy")).get("policy_id"));
        assertEquals(s.org.c("c1"), ((JSONObject) ((JSONObject) before.get("policy")).get("pairs")).get(s.p("c1")));
        assertEquals(list(s.p("svc")), ((JSONObject) before.get("policy")).get("also_runs"));
        assertNull(before.get("visitor"));
        assertTrue(((JSONArray) ((JSONObject) before.get("user")).get("choices")).isEmpty());

        JSONObject done = ok(200, transfer(b, v.token));
        assertEquals(2, ((JSONArray) done.get("copied")).size(), done.toJSONString());
        assertEquals(true, granted(done, s.org.c("c1")));
        assertEquals(false, granted(done, s.org.c("c2")));
        assertNull(granted(done, s.org.c("c3")));                                     // only in the signed-in policy: still to ask
        assertEquals("TRANSFERRED_FROM_VISITOR", latest(s, u, "capture_mechanism"));
        assertEquals(visitorRecord, latest(s, u, "source_record_id::text"));
        assertEquals(s.org.cust, latest(s, u, "policy_id"));
        assertEquals("hi", latest(s, u, "language_selected"));
        assertEquals(ORIGIN, latest(s, u, "origin"));
        JSONObject copy = held(s, u, s.org.c("c1"));
        assertEquals(collected, copy.get("collected_at"), "signing in does not restart the retention period");
        assertEquals(s.org.web, copy.get("given_on_policy_id"));
        assertEquals("1.0", copy.get("given_on_policy_version"));
        assertEquals(visitorRecord, copy.get("transferred_from_record_id"));
        assertEquals(1, records(s, visitor), "the visitor's record is not changed");
        assertEquals(visitorRecord, latest(s, visitor, "id::text"));
        assertEquals("true", latest(s, visitor, "is_active_consent::text"));

        // Repeating it changes nothing; the visitor token is cancelled, and serves no other user.
        JSONObject again = ok(200, transfer(b, v.token));
        assertTrue(((JSONArray) again.get("copied")).isEmpty() && ((JSONArray) again.get("withdrawn")).isEmpty(), again.toJSONString());
        assertEquals(1, records(s, u));
        ok(401, v.get("get_consent"));
        assertEquals(401, v.save("accept_all", s.p("c1"), true).status);
        String other = user();
        assertEquals("invalid_visitor", ok(409, transfer(signedIn(s, other), v.token)).get("error"));
        assertEquals(0, records(s, other));

        // The user answers the rest, and withdraws, through the widget.
        JSONObject saved = ok(200, userSave(b, "preferences", s.org.c("c3"), true));
        assertNull(saved.get("visitor_token"));
        assertEquals("WIDGET_AUTHENTICATED", latest(s, u, "capture_mechanism"));
        assertEquals(true, granted(saved, s.org.c("c1")));
        ok(200, userSave(b, "preferences", s.org.c("c1"), false));
        assertEquals("WIDGET_AUTHENTICATED", latest(s, u, "capture_mechanism"));
        assertEquals(true, mark(s, u, s.org.c("c1")));
        assertEquals(false, granted(ok(200, b.get("get_consent")), s.org.c("c1")));
        ok(403, userSave(b, "preferences", s.p("c2"), true));                           // a visitor purpose is not the user's
    }

    @Test
    void essentialOnlyAsAVisitorKeepsTheUsersYesAndAnIndividualOffWithdrawsIt() throws Exception {
        Site s = signedInSite();
        String u = user();
        ok(201, record(s, s.org.cust, u, s.org.c("c1"), true));

        Browser bulk = new Browser(s);
        ok(200, bulk.save("essential_only", s.p("c1"), false, s.p("c2"), false));
        JSONObject kept = ok(200, transfer(signedIn(s, u), bulk.token));
        assertEquals(true, granted(kept, s.org.c("c1")));
        assertEquals(false, granted(kept, s.org.c("c2")));                              // unanswered before: copied

        Browser one = new Browser(s);
        ok(200, one.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        ok(200, one.save("preferences", s.p("c1"), false));
        JSONObject off = ok(200, transfer(signedIn(s, u), one.token));
        assertEquals(list(s.org.c("c1")), off.get("withdrawn"));
        assertEquals(false, granted(off, s.org.c("c1")));
        assertEquals(false, granted(off, s.org.c("c2")), "a visitor yes does not switch on what the user has off");
        assertEquals("CONSENT_WITHDRAWN", latest(s, u, "consent_status_general"));
        assertEquals("TRANSFERRED_FROM_VISITOR", latest(s, u, "capture_mechanism"));
        assertEquals(true, mark(s, u, s.org.c("c1")));
        assertNotNull(latest(s, u, "source_record_id::text"));
    }

    @Test
    void aNoGivenBeforeAFullWithdrawalIsNotLostToALaterVisitorYes() throws Exception {
        Site s = signedInSite();
        String u = user();
        ok(201, record(s, s.org.cust, u, s.org.c("c1"), true));
        ok(200, consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", s.org.cust), apiKeyCred(s.key.key)));
        ok(201, record(s, s.org.cust, u, s.org.c("c2"), true));                       // the new record does not mention c1
        Browser v = new Browser(s);
        ok(200, v.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        JSONObject done = ok(200, transfer(signedIn(s, u), v.token));
        assertTrue(((JSONArray) done.get("copied")).isEmpty(), done.toJSONString());
        assertNotEquals(true, granted(done, s.org.c("c1")));
    }

    @Test
    void nothingIsCopiedForAChildAndOnlyAWithdrawalIsTaken() throws Exception {
        Site s = signedInSite();
        String u = user();
        ok(201, record(s, s.org.cust, u, s.org.c("c1"), true));
        sql("UPDATE data_principal SET age_category = 'MINOR' WHERE fiduciary_id = ? AND user_id = ?", s.org.id, u);
        Browser v = new Browser(s);
        ok(200, v.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        Browser b = signedIn(s, u);
        assertEquals("guardian_required", ok(403, transfer(b, v.token)).get("error"));
        ok(200, v.get("get_consent"));                                                 // the visitor is not closed
        assertEquals(1, records(s, u));
        assertEquals(true, ((JSONObject) ok(200, b.get("get_config")).get("user")).get("guardian_required"));
        assertEquals("guardian_required", ok(403, userSave(b, "preferences", s.org.c("c2"), true)).get("error"));
        ok(403, userSave(b, "preferences", s.org.c("c2"), false));                     // not a withdrawal either
        assertEquals(1, records(s, u));
        ok(200, userSave(b, "preferences", s.org.c("c1"), false));
        assertEquals(false, held(s, u, s.org.c("c1")).get("consent_granted"));
    }

    @Test
    void aUserTokenIsForOneAppAndNoSessionAndOnlyTheAppsBackendGetsOne() throws Exception {
        Site s = signedInSite(), t = signedInSite();
        String u = user();
        ok(201, record(s, s.org.cust, u, s.org.c("c1"), true));
        String token = userToken(s, u);
        Browser elsewhere = new Browser(t);
        elsewhere.token = token;
        ok(401, elsewhere.get("get_consent"));
        assertFalse(JWTUtil.isTokenValid(token));
        assertNull(JWTUtil.getPrincipalClaims(token));
        for (JSONObject b : new JSONObject[]{body("_func", "get_active_consent", "user_id", u), body("_func", "issue_widget_token", "user_id", u)})
            assertNotEquals(200, consent(b, c -> c.headers.put("Authorization", "Bearer " + token)).status);
        ok(403, consent(body("_func", "issue_widget_token", "user_id", u), staff(s.org.dpo)));
        ok(403, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", "a", "user_id", u), staff(s.org.dpo)));
        Browser v = new Browser(s);
        ok(200, v.save("accept_all", s.p("c1"), true));
        ok(400, consent(body("_func", "issue_widget_token", "user_id", visitorId(s, v)), apiKeyCred(s.key.key)));
        ok(401, transfer(v, v.token));                                                  // a visitor token is not a user token
        assertEquals("invalid_visitor", ok(409, transfer(signedIn(s, u), token)).get("error"));
        ok(200, widget(body("_func", "save_widget", "app_id", s.app.toString(), "audiences", list("visitor")), staff(s.org.dpo)));
        ok(409, consent(body("_func", "issue_widget_token", "user_id", u), apiKeyCred(s.key.key)));
        Browser b = new Browser(s);
        b.token = token;
        ok(401, b.get("get_consent"));                                                  // signed-in users are not served any more
    }

    @Test
    void anAppWithItsOwnInterfaceCopiesByTheSameRules() throws Exception {
        Site s = signedInSite();
        String visitor = "device-" + user(), u = user();
        ok(404, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", visitor, "user_id", u), apiKeyCred(s.key.key)));
        ok(201, record(s, s.org.web, visitor, s.p("c1"), true));
        ok(201, record(s, s.org.web, visitor, s.p("c2"), false, "switched_off_individually", true));
        ok(201, record(s, s.org.cust, u, s.org.c("c3"), true));
        JSONObject done = ok(200, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", visitor, "user_id", u), apiKeyCred(s.key.key)));
        assertEquals(2, ((JSONArray) done.get("copied")).size(), done.toJSONString());
        assertEquals(true, held(s, u, s.org.c("c1")).get("consent_granted"));
        assertEquals(true, held(s, u, s.org.c("c3")).get("consent_granted"));
        assertEquals(true, mark(s, u, s.org.c("c2")));
        assertNull(latest(s, u, "origin"));
        assertTrue(((JSONArray) ok(200, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", visitor, "user_id", u), apiKeyCred(s.key.key))).get("copied")).isEmpty());
        ok(409, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", visitor, "user_id", user()), apiKeyCred(s.key.key)));
        ok(400, consent(body("_func", "transfer_visitor_consent", "anonymous_user_id", u, "user_id", u), apiKeyCred(s.key.key)));
    }

    @Test
    void concurrentTransfersWriteOnce() throws Exception {
        Site s = signedInSite();
        Browser v = new Browser(s);
        ok(200, v.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        String u = user(), token = userToken(s, u), visitorToken = v.token;
        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<Integer>> results = new ArrayList<>();
            for (int i = 0; i < 4; i++) results.add(pool.submit(() -> { Browser b = new Browser(s); b.token = token; return transfer(b, visitorToken).status; }));
            for (Future<Integer> f : results) assertEquals(200, (int) f.get(30, TimeUnit.SECONDS));
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, records(s, u));
    }

    // ---- retention of anonymous visitors, the preview and the dashboard ----

    /** A visitor who saved once and has not been heard from for the given number of days. */
    private static String idle(Site s, int days) throws Exception {
        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        String id = visitorId(s, b);
        age(s, id, days);
        return id;
    }
    private static void age(Site s, String id, int days) throws Exception {
        sql("UPDATE data_principal SET created_at = NOW() - make_interval(days => ?), last_seen_at = NOW() - make_interval(days => ?) WHERE fiduciary_id = ? AND user_id = ?", days, days, s.org.id, id);
        sql("UPDATE consent_records SET created_at = NOW() - make_interval(days => ?) WHERE fiduciary_id = ? AND user_id = ?", days, s.org.id, id);
    }
    private static Call retention(Site s, Object days) { return widget(body("_func", "save_widget", "app_id", s.app.toString(), "anonymous_retention_days", days), staff(s.org.dpo)); }
    private static boolean kept(Site s, String id) throws Exception {
        boolean principal = "1".equals(scalar("SELECT count(*) FROM data_principal WHERE fiduciary_id = ? AND user_id = ?", s.org.id, id));
        assertEquals(principal, records(s, id) > 0, "a principal and its records go or stay together");
        return principal;
    }

    @Test
    void onlyVisitorsIdlePastThePeriodTheDpoSetAreDeleted() throws Exception {
        Site s = new Site().live(), unset = new Site().live();
        String old = idle(s, 400), recent = idle(s, 300), untouched = idle(unset, 4000);
        VisitorRetention.sweep();
        assertTrue(kept(s, old), "blank keeps them");

        ok(400, retention(s, 364));
        ok(200, retention(s, 365));
        Browser returning = new Browser(s);
        ok(200, returning.save("accept_all", s.p("c1"), true));
        String back = visitorId(s, returning);
        age(s, back, 400);
        ok(200, returning.get("get_consent"));                                    // a visit counts, without a save
        sql("INSERT INTO consent_validations (fiduciary_id, app_id, user_id, purpose_id) VALUES (?, ?, ?, ?)", s.org.id, s.app, old, s.p("c1"));
        record(s, s.org.web, old, s.p("c1"), false);                              // a second record, chained to the first
        age(s, old, 400);
        sql("UPDATE consent_records SET app_id = ? WHERE fiduciary_id = ? AND user_id = ?", s.app, s.org.id, old);
        String user = user();
        ok(201, record(s, s.org.web, user, s.p("c1"), true));
        sql("UPDATE data_principal SET created_at = NOW() - interval '900 days', last_seen_at = NULL WHERE fiduciary_id = ? AND user_id = ?", s.org.id, user);
        sql("UPDATE consent_records SET created_at = NOW() - interval '900 days' WHERE fiduciary_id = ? AND user_id = ?", s.org.id, user);

        assertTrue(VisitorRetention.sweep() >= 1);
        assertFalse(kept(s, old));
        assertEquals("0", scalar("SELECT count(*) FROM consent_validations WHERE fiduciary_id = ? AND user_id = ?", s.org.id, old));
        assertTrue(kept(s, recent));
        assertTrue(kept(s, back));
        assertTrue(kept(s, user), "a known user is not a visitor");
        assertTrue(kept(unset, untouched), "another App's visitors follow that App's setting");
        VisitorRetention.sweep();
        assertTrue(kept(s, recent) && kept(s, back));
        new Audit().logEvents();
        assertEquals("1", scalar("SELECT count(*) FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'ANONYMOUS_VISITORS_DELETED' AND context_details LIKE '%count=1 %'", s.org.id));
        assertEquals("1", scalar("SELECT count(*) FROM audit_logs WHERE fiduciary_id = ? AND audit_action = 'WIDGET_RETENTION_CHANGED'", s.org.id));
    }

    @Test
    void aDeletedVisitorsTokenIsRefusedSoTheyAreAskedAgain() throws Exception {
        Site s = new Site().live();
        ok(200, retention(s, 365));
        Browser b = new Browser(s);
        ok(200, b.save("accept_all", s.p("c1"), true));
        String id = visitorId(s, b);
        age(s, id, 366);
        VisitorRetention.sweep();
        assertFalse(kept(s, id));
        assertEquals("invalid_token", ok(401, b.get("get_config")).get("error"));
    }

    @Test
    void holdsComplaintsRequestsAndBreachesKeepAVisitor() throws Exception {
        Site s = new Site().live();
        UUID fid = s.org.id;
        String held = idle(s, 400), complaining = idle(s, 400), cited = idle(s, 400), asking = idle(s, 400), breached = idle(s, 400), done = idle(s, 400);
        sql("INSERT INTO legal_holds (fiduciary_id, user_id, reason, placed_by, valid_until) VALUES (?, ?, 'court', 'dpo', NOW() + interval '30 days')", fid, held);
        String grievance = "INSERT INTO grievances (user_id, fiduciary_id, type, subject, description, status, consent_record_id) VALUES (?, ?, 'OTHER', 's', 'd', ?, ?::uuid)";
        sql(grievance, complaining, fid, "IN_PROGRESS", null);
        sql(grievance, cited, fid, "CLOSED", latest(s, cited, "id::text"));
        sql("INSERT INTO rights_requests (reference_number, user_id, fiduciary_id, type, description) VALUES (?, ?, ?, 'ACCESS', 'd')", "R-" + requestId().substring(0, 20), asking, fid);
        UUID breach = UUID.randomUUID();
        sql("INSERT INTO breach_incidents (id, fiduciary_id, title, description, detected_at, actionable_steps) VALUES (?, ?, 't', 'd', NOW(), 'a')", breach, fid);
        sql("INSERT INTO breach_affected_principals (breach_id, user_id) VALUES (?, ?)", breach, breached);
        // Matters that are over keep nobody.
        sql("INSERT INTO legal_holds (fiduciary_id, user_id, reason, placed_by, valid_until, released_at) VALUES (?, ?, 'court', 'dpo', NOW() + interval '30 days', NOW())", fid, done);
        sql(grievance, done, fid, "RESOLVED", null);

        ok(200, retention(s, 365));
        VisitorRetention.sweep();
        assertTrue(kept(s, held), "legal hold");
        assertTrue(kept(s, complaining), "open grievance");
        assertTrue(kept(s, cited), "a grievance names the record");
        assertTrue(kept(s, asking), "open rights request");
        assertTrue(kept(s, breached), "unresolved breach");
        assertFalse(kept(s, done));

        sql("UPDATE legal_holds SET released_at = NOW() WHERE fiduciary_id = ?", fid);
        sql("UPDATE breach_incidents SET status = 'RESOLVED' WHERE id = ?", breach);
        VisitorRetention.sweep();
        assertFalse(kept(s, held));
        assertFalse(kept(s, breached));
    }

    @Test
    void aVisitorWhoseChoicesWereCopiedToAUserIsKept() throws Exception {
        Site s = signedInSite();
        Browser v = new Browser(s);
        ok(200, v.save("accept_all", s.p("c1"), true, s.p("c2"), true));
        String visitor = visitorId(s, v), u = user();
        ok(200, transfer(signedIn(s, u), v.token));
        age(s, visitor, 4000);
        ok(200, retention(s, 365));
        VisitorRetention.sweep();
        assertTrue(kept(s, visitor));
        assertTrue(kept(s, u));
    }

    @Test
    @SuppressWarnings("unchecked")
    void thePreviewShowsUnsavedSettingsAndWritesNothing() throws Exception {
        Site s = new Site();
        String count = "SELECT (SELECT count(*) FROM data_principal WHERE fiduciary_id = ?) || '/' || (SELECT count(*) FROM consent_records WHERE fiduciary_id = ?) || '/' || (SELECT count(*) FROM widget_settings WHERE app_id = ?)";
        String before = scalar(count, s.org.id, s.org.id, s.app);
        JSONObject ask = body("_func", "preview_widget", "app_id", s.app.toString(), "branding", body("accent_color", "#123456"),
                "labels", body("en", body("buttons", body("accept_all", "Haan"))), "anonymous_retention_days", 400);
        JSONObject shown = ok(200, widget(ask, staff(s.org.dpo)));
        assertEquals("#123456", ((JSONObject) shown.get("branding")).get("accent_color"));
        assertEquals(org.tsicoop.dpdpcms.framework.BrandConfig.name(), shown.get("powered_by"));
        JSONObject content = (JSONObject) ((JSONObject) shown.get("policy")).get("content");
        assertEquals(3, ((JSONArray) ((JSONObject) content.get("en")).get("data_processing_purposes")).size());
        assertTrue(content.get("en").toString().contains("Haan"));
        assertNull(shown.get("visitor"));
        assertEquals(before, scalar(count, s.org.id, s.org.id, s.app));
        ok(200, widget(ask, staff(operator("OPERATOR", s.org.id))));
        ok(403, widget(ask, staff(new Org().dpo)));
        ok(400, widget(body("_func", "preview_widget", "app_id", s.app.toString(), "branding", body("logo_url", "javascript:x")), staff(s.org.dpo)));
        ok(409, widget(body("_func", "preview_widget", "app_id", s.app.toString(), "audience", "signed_in"), staff(s.org.dpo)));
        assertEquals(list("en", "hi"), ok(200, widget(body("_func", "get_widget", "app_id", s.app.toString()), staff(s.org.dpo))).get("languages"));
    }

    @Test
    void theDashboardCountsAnonymousVisitorsApartFromDataPrincipals() throws Exception {
        Site s = new Site().live();
        idle(s, 1);
        idle(s, 1);
        ok(201, record(s, s.org.web, user(), s.p("c1"), true));
        JSONObject metrics = (JSONObject) ok(200, call((q, r) -> new AdminDash().post(q, r),
                body("_func", "get_dpo_metrics", "fiduciary_id", s.org.id.toString(), "start_date", "1970-01-01", "end_date", "9999-12-31"), staff(s.org.dpo))).get("metrics");
        assertEquals(1L, metrics.get("data_principals"));
        assertEquals(2L, metrics.get("anonymous_visitors"));
    }
}
