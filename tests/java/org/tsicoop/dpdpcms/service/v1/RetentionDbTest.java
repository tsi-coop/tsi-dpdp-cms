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

/** Retention dates per purpose, concurrent saves and policies without an "en" block. Needs db/01..30. */
class RetentionDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";

    @BeforeAll
    static void config() {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
    }

    @BeforeEach void reset() throws Exception {
        OperatorSessions.useDatabaseStore();
        sql("UPDATE retention_baseline SET applied_at = NOW() - interval '5000 days'"); // as if upgraded long ago
    }

    // ---- fixtures ----
    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { if (q.startsWith("UPDATE consent_records")) { c.setAutoCommit(false); org.tsicoop.dpdpcms.util.ConsentChange.allow(c); } ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); if (!c.getAutoCommit()) { c.commit(); c.setAutoCommit(true); } } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static UUID apiKey(UUID f) throws Exception { UUID a = UUID.randomUUID(), k = UUID.randomUUID(); sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", a, f, "App " + a.toString().substring(0, 6)); sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", k, new PasswordHasher().hashPassword(SECRET), f, a); return k; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "rd-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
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
        k.req = (HttpServletRequest) Proxy.newProxyInstance(RetentionDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getHeader": return k.headers.get((String) a[0]); case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/x"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(RetentionDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        svc.run(k.req, k.res); return k;
    }
    private static Consumer<Call> apiKeyCred(UUID k) { return c -> { c.headers.put("X-API-Key", k.toString()); c.headers.put("X-API-Secret", SECRET); }; }
    private static Consumer<Call> staff(String email) { return c -> { JSONObject t = new JSONObject(); t.put("email", email); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); }; }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static Call policy(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Policy().post(q, r), b, c); }

    private static Call consent(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Consent().post(q, r), b, c); }

    /** A fiduciary with a DPO, an app key and one active policy whose purposes are all kept a year from collection. */
    private static final class Org {
        final UUID id; final String dpo; final UUID key, app; final String policy;
        Org(String language, String... purposes) throws Exception {
            id = fiduciary(); dpo = operator("DPO", id); key = apiKey(id);
            app = UUID.fromString(scalar("SELECT app_id::text FROM api_keys WHERE id = ?", key));
            policy = "rt-" + UUID.randomUUID().toString().substring(0, 8);
            addPolicy(this, policy, language, purposes);
        }
        String p(String name) { return policy + "-" + name; }
    }
    private static void addPolicy(Org o, String policy, String language, String... purposes) throws Exception {
        StringBuilder p = new StringBuilder();
        for (String s : purposes) p.append(p.length() == 0 ? "" : ",").append("{\"id\":\"" + policy + "-" + s + "\",\"name\":\"" + s + "\",\"retention_duration_value\":365,\"retention_duration_unit\":\"DAYS\",\"retention_start_event\":\"COLLECTION\"}");
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1.0', ?, NOW() - interval '1 day', 'ACTIVE', 'IN', ?::jsonb, NOW(), NOW())",
                policy, o.id, "{\"" + language + "\":{\"data_subject_categories\":[\"customer\"],\"data_processing_purposes\":[" + p + "]}}");
    }
    @SuppressWarnings("unchecked")
    private static Call record(Org o, String user, Object... choices) {
        JSONArray list = new JSONArray();
        for (int i = 0; i < choices.length; i += 2) list.add(body("data_point_id", o.p((String) choices[i]), "consent_granted", choices[i + 1]));
        return consent(body("_func", "record_consent", "user_id", user, "policy_id", o.policy, "data_point_consents", list), apiKeyCred(o.key));
    }
    private static String user() { return "u-" + UUID.randomUUID().toString().substring(0, 8); }

    private static JSONObject entry(Org o, String user, String purpose) throws Exception {
        String json = scalar("SELECT data_point_consents::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1", o.id, user);
        for (Object x : (JSONArray) new JSONParser().parse(json)) { JSONObject e = (JSONObject) x; if (o.p(purpose).equals(e.get("data_point_id"))) return e; }
        return null;
    }

    /** Makes everything recorded for the user look the given number of days old. */
    @SuppressWarnings("unchecked")
    private static void age(Org o, String user, int days) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        List<String[]> rows = new ArrayList<>();
        try (PreparedStatement s = c.prepareStatement("SELECT id::text, data_point_consents::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ?")) {
            s.setObject(1, o.id); s.setString(2, user);
            try (ResultSet r = s.executeQuery()) { while (r.next()) rows.add(new String[]{r.getString(1), r.getString(2)}); }
        } finally { pool.cleanup(null, null, c); }
        for (String[] row : rows) {
            JSONArray list = (JSONArray) new JSONParser().parse(row[1]);
            for (Object x : list) {
                JSONObject e = (JSONObject) x;
                for (String k : new String[]{"consent_expiry", "changed_at", "collected_at"})
                    if (e.get(k) != null) e.put(k, Instant.parse((String) e.get(k)).minus(Duration.ofDays(days)).toString());
            }
            sql("UPDATE consent_records SET data_point_consents = ?::jsonb, created_at = created_at - make_interval(days => ?), timestamp = timestamp - make_interval(days => ?) WHERE id = ?::uuid", list.toJSONString(), days, days, row[0]);
        }
    }
    /** The app validates each purpose, which is how the CMS knows whom to send a purge to. */
    private static void usedBy(Org o, String user, String... purposes) throws Exception {
        for (String p : purposes) sql("INSERT INTO consent_validations (fiduciary_id, app_id, user_id, purpose_id) VALUES (?, ?, ?, ?)", o.id, o.app, user, o.p(p));
    }
    private static void retentionRun(Org o, String user, Instant lastRun) throws Exception {
        new CESService().processPrincipal(o.id.toString(), user, Timestamp.from(lastRun), null);
    }
    private static int purges(Org o, String user, String purpose) throws Exception {
        return Integer.parseInt(scalar("SELECT COUNT(*)::text FROM purge_requests WHERE fiduciary_id = ? AND user_id = ? AND purpose_id = ?", o.id, user, o.p(purpose)));
    }
    private static Instant yesterday() { return Instant.now().minus(Duration.ofDays(1)); }

    // ---- the four reported faults ----

    @Test
    void changingAnotherPurposeDoesNotRestartARopaPeriod() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        sql("INSERT INTO ropa_entries (fiduciary_id, activity_name, purpose, legal_basis, retention_period_days, retention_start_event, linked_policy_ids, source_purpose_id, status) VALUES (?, 'm', 'm', 'consent', 365, 'COLLECTION', jsonb_build_array(?::text), ?, 'active')", o.id, o.policy, o.p("marketing"));
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 365);               // marketing falls due now
        usedBy(o, u, "marketing");
        assertEquals(201, record(o, u, "analytics", false).status);
        retentionRun(o, u, yesterday());
        assertEquals(1, purges(o, u, "marketing"), "the year runs from when marketing was collected");
    }

    @Test
    void aRopaPeriodAppliesOnlyToItsOwnPurpose() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        sql("INSERT INTO ropa_entries (fiduciary_id, activity_name, purpose, legal_basis, retention_period_days, retention_start_event, linked_policy_ids, source_purpose_id, status) VALUES (?, 'a', 'a', 'consent', 10, 'COLLECTION', jsonb_build_array(?::text), ?, 'active')", o.id, o.policy, o.p("analytics"));
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 11);
        usedBy(o, u, "marketing", "analytics");
        retentionRun(o, u, yesterday().minus(Duration.ofDays(1)));
        assertEquals(1, purges(o, u, "analytics"), "its own ten days have passed");
        assertEquals(0, purges(o, u, "marketing"), "marketing is kept for a year");
    }

    @Test
    void withdrawingOnePurposeLeavesTheOthersAsTheyWere() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 100);
        String before = entry(o, u, "marketing").toJSONString();
        String due = (String) entry(o, u, "analytics").get("consent_expiry");
        Call w = consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", o.policy, "purpose_ids", new JSONArray() {{ add(o.p("analytics")); }}), apiKeyCred(o.key));
        assertTrue(w.status < 300, w.out.toString());
        assertEquals(new JSONParser().parse(before), entry(o, u, "marketing"));
        assertEquals(due, entry(o, u, "analytics").get("consent_expiry"), "counted from collection, so withdrawing does not move it");
        assertEquals(Boolean.FALSE, entry(o, u, "analytics").get("consent_granted"));
    }

    @Test
    void savesAtTheSameTimeAllSucceedAndNoneIsLost() throws Exception {
        String[] names = {"p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7"};
        Org o = new Org("en", names);
        ExecutorService pool = Executors.newFixedThreadPool(names.length);
        try {
            for (int round = 0; round < 3; round++) {
                String u = user();
                assertEquals(201, record(o, u, "p0", false).status);
                CountDownLatch go = new CountDownLatch(1);
                List<Future<Call>> calls = new ArrayList<>();
                for (String n : names) calls.add(pool.submit(() -> { go.await(); try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) { return record(o, u, n, true); } }));
                go.countDown();
                for (Future<Call> f : calls) { Call k = f.get(60, TimeUnit.SECONDS); assertEquals(201, k.status, k.out.toString()); }
                for (String n : names) assertEquals(Boolean.TRUE, entry(o, u, n) == null ? null : entry(o, u, n).get("consent_granted"), n + " was lost");
                assertEquals("1", scalar("SELECT COUNT(*)::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u));
                assertEquals("true", scalar("SELECT is_active_consent::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1", o.id, u), "the newest record is the active one");
            }
        } finally { pool.shutdownNow(); }
    }

    @Test
    void aPolicyWithoutEnglishCanTakeConsent() throws Exception {
        Org o = new Org("hi", "marketing");
        String u = user();
        Call k = record(o, u, "marketing", true);
        assertEquals(201, k.status, k.out.toString());
        assertNotNull(entry(o, u, "marketing").get("consent_expiry"));
        Call w = consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", o.policy), apiKeyCred(o.key));
        assertTrue(w.status < 300, w.out.toString());
    }

    // ---- the dates ----

    @Test
    void theCollectionDateFollowsTheAnswer() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        String u = user();
        Call first = consent(body("_func", "record_consent", "user_id", u, "policy_id", o.policy, "data_point_consents",
                new JSONParser().parse("[{\"data_point_id\":\"" + o.p("marketing") + "\",\"consent_granted\":true,\"collected_at\":\"2000-01-01T00:00:00Z\"},{\"data_point_id\":\"" + o.p("analytics") + "\",\"consent_granted\":false}]")), apiKeyCred(o.key));
        assertEquals(201, first.status, first.out.toString());
        assertFalse(((String) entry(o, u, "marketing").get("collected_at")).startsWith("2000"), "the caller's date is not used");
        assertNull(entry(o, u, "analytics").get("collected_at"));
        assertNull(entry(o, u, "analytics").get("consent_expiry"), "never granted: nothing falls due");

        age(o, u, 100);
        String collected = (String) entry(o, u, "marketing").get("collected_at"), expiry = (String) entry(o, u, "marketing").get("consent_expiry");
        assertEquals(201, record(o, u, "marketing", true).status);
        assertEquals(collected, entry(o, u, "marketing").get("collected_at"), "the same yes saved again");
        assertEquals(collected, entry(o, u, "marketing").get("changed_at"));
        assertEquals(expiry, entry(o, u, "marketing").get("consent_expiry"));

        assertEquals(201, record(o, u, "marketing", false).status);
        assertEquals(collected, entry(o, u, "marketing").get("collected_at"), "kept on withdrawal");
        assertNotEquals(collected, entry(o, u, "marketing").get("changed_at"));
        assertEquals(expiry, entry(o, u, "marketing").get("consent_expiry"));

        assertEquals(201, record(o, u, "marketing", true).status);
        assertNotEquals(collected, entry(o, u, "marketing").get("collected_at"), "a yes after a withdrawal starts again");

        Call all = consent(body("_func", "withdraw_consent", "user_id", u, "policy_id", o.policy), apiKeyCred(o.key));
        assertTrue(all.status < 300, all.out.toString());
        assertNotNull(entry(o, u, "marketing").get("collected_at"));
        assertNull(entry(o, u, "analytics").get("consent_expiry"));
        String again = (String) entry(o, u, "marketing").get("collected_at");
        assertEquals(201, record(o, u, "analytics", true).status, "consent after a full withdrawal");
        assertNotEquals(again, entry(o, u, "analytics").get("collected_at"));
    }

    @Test
    void anOverduePurposeIsPurgedOnceHoweverLongAgoItFellDue() throws Exception {
        Org o = new Org("en", "marketing");
        String u = user();
        assertEquals(201, record(o, u, "marketing", true).status);
        age(o, u, 400);
        usedBy(o, u, "marketing");
        retentionRun(o, u, yesterday());        // fell due 35 days ago, long before the last run
        retentionRun(o, u, yesterday());
        assertEquals(1, purges(o, u, "marketing"));
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM notifications WHERE fiduciary_id = ? AND recipient_id = ? AND notification_type = ?", o.id, u, org.tsicoop.dpdpcms.util.Constants.NOTIF_PURGE_INIT));
    }

    @Test
    void whatWasOverdueAtTheUpgradeWaitsForTheDpo() throws Exception {
        Org o = new Org("en", "marketing", "analytics"), other = new Org("en", "x");
        sql("UPDATE retention_baseline SET applied_at = NOW()");
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 400);
        usedBy(o, u, "marketing", "analytics");
        retentionRun(o, u, yesterday());
        retentionRun(o, u, yesterday());
        assertEquals(0, purges(o, u, "marketing"));

        Call list = compliance(body("_func", "list_retention_reviews"), staff(o.dpo));
        assertEquals(200, list.status, list.out.toString());
        assertEquals(2L, list.json().get("total"));
        assertEquals(0L, compliance(body("_func", "list_retention_reviews"), staff(other.dpo)).json().get("total"));
        String first = (String) ((JSONObject) ((JSONArray) list.json().get("reviews")).get(0)).get("id");
        JSONArray ids = new JSONArray(); ids.add(first);
        assertEquals(403, compliance(body("_func", "confirm_retention_reviews", "ids", ids), staff(operator("OPERATOR", o.id))).status);
        assertEquals(403, compliance(body("_func", "confirm_retention_reviews", "ids", ids), apiKeyCred(o.key)).status);
        assertEquals(0L, compliance(body("_func", "confirm_retention_reviews", "ids", ids), staff(other.dpo)).json().get("confirmed"), "not another organisation's");

        Call one = compliance(body("_func", "confirm_retention_reviews", "ids", ids), staff(o.dpo));
        assertEquals(200, one.status, one.out.toString());
        assertEquals(1L, one.json().get("purge_requests_raised"), one.out.toString());
        assertEquals(1, purges(o, u, "marketing") + purges(o, u, "analytics"));
        Call rest = compliance(body("_func", "confirm_retention_reviews", "all", true), staff(o.dpo));
        assertEquals(1L, rest.json().get("purge_requests_raised"), rest.out.toString());
        retentionRun(o, u, yesterday());
        assertEquals(1, purges(o, u, "marketing"));
        assertEquals(1, purges(o, u, "analytics"));
    }

    @Test
    void theUpgradeScriptFillsTheDatesFromHistoryAndIsSafeToRerun() throws Exception {
        org.tsicoop.dpdpcms.framework.AllOrganisationsExtension.assumeOwner();
        Org o = new Org("en", "m", "a", "n", "w");
        String u = user();
        Instant t0 = Instant.parse("2025-01-01T00:00:00Z");
        // history as the old code left it: no dates. m: no, yes, yes. a: yes, no, yes. n: never. w: yes, yes, no.
        old(o, u, t0, false, "m", false, "a", true, "n", false, "w", true);
        old(o, u, t0.plusSeconds(86400), false, "m", true, "a", false, "n", false, "w", true);
        old(o, u, t0.plusSeconds(2 * 86400), true, "m", true, "a", true, "n", false, "w", false);
        runScript();
        assertEquals(t0.plusSeconds(86400), at(entry(o, u, "m"), "collected_at"));
        assertEquals(t0.plusSeconds(86400), at(entry(o, u, "m"), "changed_at"));
        assertEquals(t0.plusSeconds(2 * 86400), at(entry(o, u, "a"), "collected_at"));
        assertNull(entry(o, u, "n").get("collected_at"));
        assertEquals(t0, at(entry(o, u, "n"), "changed_at"));
        assertEquals(t0, at(entry(o, u, "w"), "collected_at"), "the run that ended with the withdrawal");
        assertEquals(t0.plusSeconds(2 * 86400), at(entry(o, u, "w"), "changed_at"));
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND NOT is_active_consent AND data_point_consents::text LIKE '%changed_at%'", o.id, u), "history is left as captured");
        String after = scalar("SELECT data_point_consents::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u);
        runScript();
        assertEquals(after, scalar("SELECT data_point_consents::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? AND is_active_consent", o.id, u));
        assertEquals("1", scalar("SELECT records_filled::text FROM retention_backfill WHERE fiduciary_id = ?", o.id));
    }

    private static Call compliance(JSONObject b, Consumer<Call> c) { return call((q, r) -> new Compliance().post(q, r), b, c); }

    // ---- stored expiry dates the old faults had pushed later ----
    @SuppressWarnings("unchecked")
    private static void pushExpiry(Org o, String user, String purpose) throws Exception {
        String id = scalar("SELECT id::text FROM consent_records WHERE fiduciary_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT 1", o.id, user);
        JSONArray list = (JSONArray) new JSONParser().parse(scalar("SELECT data_point_consents::text FROM consent_records WHERE id = ?::uuid", id));
        for (Object x : list) { JSONObject e = (JSONObject) x; if (o.p(purpose).equals(e.get("data_point_id"))) e.put("consent_expiry", Instant.now().plus(Duration.ofDays(300)).toString()); }
        sql("UPDATE consent_records SET data_point_consents = ?::jsonb WHERE id = ?::uuid", list.toJSONString(), id);
    }
    private static Object mayProcess(Org o, String user, String purpose) throws Exception {
        Call k = consent(body("_func", "validate_consent", "user_id", user, "required_purpose_id", o.p(purpose)), apiKeyCred(o.key));
        assertEquals(200, k.status, k.out.toString());
        return k.json().get("consent_granted");
    }
    private static Instant dueAfterAYear(Org o, String user, String purpose) throws Exception { return at(entry(o, user, purpose), "collected_at").plus(Duration.ofDays(365)); }

    @Test
    void confirmingAnOverduePurposeCorrectsItsStoredExpiry() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        sql("UPDATE retention_baseline SET applied_at = NOW()");
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 400);
        pushExpiry(o, u, "marketing");
        pushExpiry(o, u, "analytics");
        usedBy(o, u, "marketing", "analytics");
        retentionRun(o, u, yesterday());
        assertEquals(Boolean.TRUE, mayProcess(o, u, "marketing"), "nothing changes until the DPO confirms");

        String id = scalar("SELECT id::text FROM retention_reviews WHERE fiduciary_id = ? AND user_id = ? AND purpose_id = ?", o.id, u, o.p("marketing"));
        JSONArray ids = new JSONArray(); ids.add(id);
        assertEquals(200, compliance(body("_func", "confirm_retention_reviews", "ids", ids), staff(o.dpo)).status);
        assertEquals(dueAfterAYear(o, u, "marketing"), at(entry(o, u, "marketing"), "consent_expiry"));
        assertEquals(Boolean.FALSE, mayProcess(o, u, "marketing"));
        assertEquals(Boolean.TRUE, mayProcess(o, u, "analytics"), "not confirmed yet");
    }

    @Test
    void aPurposeThatFallsDueOrAlreadyHasItsPurgeIsCorrectedToo() throws Exception {
        Org o = new Org("en", "marketing", "analytics");
        String u = user();
        assertEquals(201, record(o, u, "marketing", true, "analytics", true).status);
        age(o, u, 400);
        pushExpiry(o, u, "marketing");
        pushExpiry(o, u, "analytics");
        usedBy(o, u, "marketing", "analytics");
        sql("INSERT INTO purge_requests (user_id, fiduciary_id, purpose_id, app_id, trigger_event, status) VALUES (?, ?, ?, ?, 'RetentionPolicyExpiry', 'PURGE_COMPLETED')", u, o.id, o.p("analytics"), o.app);
        retentionRun(o, u, yesterday());
        assertEquals(1, purges(o, u, "marketing"));
        assertEquals(1, purges(o, u, "analytics"), "no second purge");
        for (String p : new String[]{"marketing", "analytics"}) assertEquals(dueAfterAYear(o, u, p), at(entry(o, u, p), "consent_expiry"), p);
        assertEquals(Boolean.FALSE, mayProcess(o, u, "marketing"));
    }
    private static Instant at(JSONObject e, String key) { return Instant.parse((String) e.get(key)); }
    private static void runScript() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (java.sql.Statement s = c.createStatement()) { s.execute("SET tsi.consent_change = 'on'"); s.execute(Files.readString(Paths.get("db/30_retention_dates.sql"))); s.execute("RESET tsi.consent_change"); } // not prepared: the script uses the jsonb ? operator
        finally { pool.cleanup(null, null, c); }
    }
    @SuppressWarnings("unchecked")
    private static void old(Org o, String user, Instant when, boolean active, Object... choices) throws Exception {
        JSONArray list = new JSONArray();
        for (int i = 0; i < choices.length; i += 2) list.add(body("data_point_id", o.p((String) choices[i]), "consent_granted", choices[i + 1]));
        sql("INSERT INTO consent_records (user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents, is_active_consent, created_at) VALUES (?, ?, ?, '1.0', ?, 'IN', 'en', 'CONSENT_GIVEN', 'CONSENT_GIVEN', 'x', ?::jsonb, ?, ?)",
                user, o.id, o.policy, Timestamp.from(when), list.toJSONString(), active, Timestamp.from(when));
    }
}
