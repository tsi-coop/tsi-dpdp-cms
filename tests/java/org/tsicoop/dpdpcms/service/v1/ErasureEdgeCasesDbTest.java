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
import org.tsicoop.dpdpcms.util.PrincipalLock;
import org.tsicoop.dpdpcms.ces.CESService;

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
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Erasure edge cases: the legal-hold race, holds on manual-review purges, the de-identify path, and per-principal scope. Needs db/01..39. */
class ErasureEdgeCasesDbTest {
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
        k.req = (HttpServletRequest) Proxy.newProxyInstance(ErasureEdgeCasesDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "getAttribute": return k.attrs.get((String) a[0]);
                case "setAttribute": k.attrs.put((String) a[0], a[1]); return null;
                case "getHeader": return k.headers.get((String) a[0]);
                case "getRemoteAddr": return "10.0.0.1";
                case "getRequestURI": return "/api/v1/x";
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(ErasureEdgeCasesDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> {
            switch (m.getName()) {
                case "setStatus": k.status = (Integer) a[0]; return null;
                case "getWriter": return new PrintWriter(k.out, true);
                default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null;
            }
        });
        if (target == 0) new Consent().post(k.req, k.res); else new Compliance().post(k.req, k.res);
        return k;
    }
    private static final Consumer<Call> DPO = c -> { JSONObject t = new JSONObject(); t.put("email", dpoEmail); t.put("mfa", true); c.attrs.put(InputProcessor.AUTH_TOKEN, t); };
    private static final Consumer<Call> APP = c -> { c.headers.put("X-API-Key", key.toString()); c.headers.put("X-API-Secret", SECRET); };
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); o.put("fiduciary_id", fid.toString()); return o; }

    private static String appId() throws Exception { return scalar("SELECT app_id::text FROM api_keys WHERE id = ?", key); }
    private static String status(String purgeId) throws Exception { return scalar("SELECT status FROM purge_requests WHERE id = ?::uuid", purgeId); }
    private static void dataPrincipal(String u) throws Exception {
        sql("INSERT INTO data_principal (user_id, fiduciary_id) VALUES (?, ?) ON CONFLICT DO NOTHING", u, fid);
    }

    // ---- 1. the legal-hold race ----

    @Test
    void aPurgeRaisedWhileAHoldIsBeingPlacedWaitsAndIsHeld() throws Exception {
        String u = person(); String app = appId();
        ExecutorService ex = Executors.newSingleThreadExecutor();
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try {
            // The hold is being placed: it holds the principal's lock and has not committed yet.
            c.setAutoCommit(false);
            PrincipalLock.acquire(c, fid, u);
            try (PreparedStatement p = c.prepareStatement("INSERT INTO legal_holds (fiduciary_id, user_id, reason, placed_by, valid_until) VALUES (?, ?, 'Court case pending', 'dpo', NOW() + interval '30 days')")) {
                p.setObject(1, fid); p.setString(2, u); p.executeUpdate();
            }
            Future<JSONObject> purge = ex.submit(() -> { try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) { return new CESService().insertPurgeRequest(u, fid.toString(), "p1", app, Constants.PURGE_TRIGGER_ERASURE, Constants.EVENT_PURGE_INITIATED); } });
            Thread.sleep(700);
            assertFalse(purge.isDone(), "the purge waits for the hold to finish");
            c.commit();
            JSONObject r = purge.get(10, TimeUnit.SECONDS);
            assertEquals(Boolean.TRUE, r.get("held"));
            assertEquals("LEGAL_HOLD_APPLIED", status((String) r.get("id")));
        } finally { c.setAutoCommit(true); pool.cleanup(null, null, c); ex.shutdownNow(); }
    }

    @Test
    void aHoldPlacedWhileAPurgeIsBeingRaisedHoldsThatPurge() throws Exception {
        String u = person(); dataPrincipal(u); String app = appId();
        ExecutorService ex = Executors.newSingleThreadExecutor();
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        String purgeId;
        try {
            // A purge is being raised: it holds the principal's lock and has not committed yet.
            c.setAutoCommit(false);
            PrincipalLock.acquire(c, fid, u);
            try (PreparedStatement p = c.prepareStatement("INSERT INTO purge_requests (user_id, fiduciary_id, purpose_id, app_id, trigger_event, status, action) VALUES (?, ?, 'p1', ?::uuid, 'ERASURE_REQUEST', 'PURGE_INITIATED', 'ERASE') RETURNING id")) {
                p.setString(1, u); p.setObject(2, fid); p.setString(3, app);
                try (ResultSet r = p.executeQuery()) { r.next(); purgeId = r.getString(1); }
            }
            Future<Call> hold = ex.submit(() -> { try (org.tsicoop.dpdpcms.framework.OrgScope.Scope every = org.tsicoop.dpdpcms.framework.OrgScope.all()) { return call(1, body("_func", "place_legal_hold", "user_id", u, "reason", "Court case pending for this person.", "valid_until", java.time.Instant.now().plusSeconds(30L * 86400).toString()), DPO); } });
            Thread.sleep(700);
            assertFalse(hold.isDone(), "placing the hold waits for the purge to finish");
            c.commit();
            Call h = hold.get(10, TimeUnit.SECONDS);
            assertEquals(201, h.status, h.out.toString());
        } finally { c.setAutoCommit(true); pool.cleanup(null, null, c); ex.shutdownNow(); }
        assertEquals("LEGAL_HOLD_APPLIED", status(purgeId), "the purge raised meanwhile is held");
    }

    @Test
    void aManualReviewPurgeRespectsAHold() throws Exception {
        String u = person();
        sql("INSERT INTO legal_holds (fiduciary_id, user_id, reason, placed_by, valid_until) VALUES (?, ?, 'Court case pending', 'dpo', NOW() + interval '30 days')", fid, u);
        java.lang.reflect.Method m = CESService.class.getDeclaredMethod("recordOrphanComplianceEvent", String.class, String.class, String.class, String.class, String.class);
        m.setAccessible(true);
        m.invoke(new CESService(), u, fid.toString(), "p1", Constants.PURGE_TRIGGER_ERASURE, "No linked processor.");
        assertEquals("LEGAL_HOLD_APPLIED", scalar("SELECT status FROM purge_requests WHERE user_id = ? AND fiduciary_id = ? AND app_id IS NULL", u, fid));
        assertNotNull(scalar("SELECT legal_hold_id FROM purge_requests WHERE user_id = ? AND fiduciary_id = ? AND app_id IS NULL", u, fid));
    }

    // ---- 4. the de-identify path ----

    @Test
    void aPersonsOwnErasureIsAlwaysEraseEvenOnADeIdentifyPurpose() throws Exception {
        String u = person(); String app = appId();
        String purpose = "deid-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO purpose_states (fiduciary_id, purpose_id, state, retention_action, reason, changed_by, changed_at, closed_at) VALUES (?, ?, 'CLOSED', 'DE_IDENTIFY', 'old closure', 'dpo', NOW(), NOW())", fid, purpose);
        JSONObject expiry = new CESService().insertPurgeRequest(u, fid.toString(), purpose, app, Constants.PURGE_TRIGGER_EXPIRY, Constants.EVENT_PURGE_INITIATED);
        assertEquals("DE_IDENTIFY", expiry.get("action"), "retention on an old de-identify closure keeps its action");
        JSONObject erasure = new CESService().insertPurgeRequest(u, fid.toString(), purpose, app, Constants.PURGE_TRIGGER_ERASURE, Constants.EVENT_PURGE_INITIATED);
        assertEquals("ERASE", erasure.get("action"), "the person's erasure is never downgraded");
    }

    // ---- 5. per-principal scope ----

    @Test
    void erasingOnePersonLeavesOthersAndTheSameIdAtAnotherFiduciaryUntouched() throws Exception {
        String u = person(), neighbour = person();
        UUID fidB = UUID.randomUUID();
        sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", fidB, "b" + fidB.toString().substring(0, 8), fidB.toString().substring(0, 8) + ".test");
        String polB = "pol-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW(), 'ACTIVE', 'IN', '{}'::jsonb, NOW(), NOW())", polB, fidB);
        sql("INSERT INTO consent_records (id, user_id, fiduciary_id, policy_id, policy_version, timestamp, jurisdiction, language_selected, consent_status_general, consent_mechanism, ip_address, data_point_consents, is_active_consent) VALUES (uuid_generate_v4(), ?, ?, ?, '1', NOW(), 'IN', 'en', 'CONSENT_GIVEN', 'CONSENT_GIVEN', 'x', '[]'::jsonb, TRUE)", u, fidB, polB);
        for (Object[] who : new Object[][]{{u, fid}, {neighbour, fid}, {u, fidB}}) {
            sql("INSERT INTO grievances (user_id, fiduciary_id, type, subject, description, status, reference_number) VALUES (?, ?, 'OTHER', 'Subject', 'Call me on 98450 00000', 'RESOLVED', ?)",
                    who[0], who[1], "GRV-2026-" + (100000 + (int) (Math.random() * 899999)));
            sql("INSERT INTO nominations (fiduciary_id, user_id, nominee_name_enc, nominee_contact_enc) VALUES (?, ?, 'n', 'c')", who[1], who[0]);
        }
        Call k = call(0, body("_func", "erasure_request", "user_id", u), APP);
        assertEquals(200, k.status, k.out.toString());

        assertEquals(ErasureScrub.ERASED_TEXT, scalar("SELECT description FROM grievances WHERE user_id = ? AND fiduciary_id = ?", u, fid));
        for (Object[] who : new Object[][]{{neighbour, fid}, {u, fidB}}) {
            assertEquals("Call me on 98450 00000", scalar("SELECT description FROM grievances WHERE user_id = ? AND fiduciary_id = ?", who[0], who[1]), "untouched: " + who[0] + " at " + who[1]);
            assertEquals("1", scalar("SELECT COUNT(*)::text FROM nominations WHERE user_id = ? AND fiduciary_id = ?", who[0], who[1]));
        }
        assertEquals("1", scalar("SELECT COUNT(*)::text FROM consent_records WHERE user_id = ? AND fiduciary_id = ?", u, fidB), "no erasure record at the other fiduciary");
        assertEquals("CONSENT_GIVEN", scalar("SELECT consent_mechanism FROM consent_records WHERE user_id = ? AND fiduciary_id = ? ORDER BY timestamp DESC LIMIT 1", neighbour, fid));
    }
}
