package org.tsicoop.dpdpcms.util;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.json.simple.JSONObject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.*;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Reads of personal data leave an entry in the activity log (r.6(1)(c)). Needs every db/ script. */
class ViewLogDbTest {
    private static final String SECRET = "s3cret-secret-secret-secret-0123456789";
    private static UUID fid, app, key;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = UUID.randomUUID();
        sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", fid, "v" + fid.toString().substring(0, 8), fid.toString().substring(0, 8) + ".test");
        app = UUID.randomUUID(); key = UUID.randomUUID();
        sql("INSERT INTO apps (id, fiduciary_id, name, dpo_activation) VALUES (?, ?, ?, 'ACTIVE')", app, fid, "App " + app.toString().substring(0, 6));
        sql("INSERT INTO api_keys (id, key_value, fiduciary_id, app_id, status) VALUES (?, ?, ?, ?, 'ACTIVE')", key, new PasswordHasher().hashPassword(SECRET), fid, app);
    }

    private static void sql(String q, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (PreparedStatement ps = c.prepareStatement(q)) { for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); }
        finally { pool.cleanup(null, null, c); }
    }

    private static String scalar(String q, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (PreparedStatement ps = c.prepareStatement(q)) {
            for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]);
            try (ResultSet r = ps.executeQuery()) { return r.next() ? r.getString(1) : null; }
        } finally { pool.cleanup(null, null, c); }
    }

    /** A request from a connected system, or from the person themselves. */
    private static void view(String service, String func, int status, boolean principal, String user) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put(InputProcessor.REQUEST_DATA, "{\"_func\":\"" + func + "\",\"user_id\":\"" + user + "\"}");
        attrs.put("fiduciary_id", fid);
        if (principal) { attrs.put("principal_user_id", user); attrs.put("auth_via_principal_jwt", Boolean.TRUE); }
        Map<String, String> headers = Map.of("X-API-Key", key.toString(), "X-API-Secret", SECRET);
        HttpServletRequest req = (HttpServletRequest) Proxy.newProxyInstance(ViewLogDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class},
                (p, m, a) -> m.getName().equals("getAttribute") ? attrs.get((String) a[0]) : m.getName().equals("getHeader") ? headers.get((String) a[0]) : null);
        HttpServletResponse res = (HttpServletResponse) Proxy.newProxyInstance(ViewLogDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class},
                (p, m, a) -> m.getName().equals("getStatus") ? (Object) status : null);
        ViewLog.record(req, res, service, func);
    }

    private static String entries(String user) throws Exception {
        new Audit().logEvents();
        return scalar("SELECT COUNT(*)::text FROM audit_logs WHERE fiduciary_id = ? AND user_id = ? AND audit_action = ?", fid, user, ViewLog.ACTION);
    }

    @Test
    void aSuccessfulReadOfAPersonsRecordsIsLogged() throws Exception {
        String user = "v-" + UUID.randomUUID().toString().substring(0, 8);
        view("consent", "list_consent_history", 200, false, user);
        assertEquals("1", entries(user));
        assertTrue(scalar("SELECT context_details FROM audit_logs WHERE fiduciary_id = ? AND user_id = ?", fid, user).contains("consent.list_consent_history"));
        assertEquals(app.toString(), scalar("SELECT service_id::text FROM audit_logs WHERE fiduciary_id = ? AND user_id = ?", fid, user), "says which system looked");
    }

    @Test
    void refusalsChecksAndPeopleReadingTheirOwnAreNot() throws Exception {
        String user = "v-" + UUID.randomUUID().toString().substring(0, 8);
        view("consent", "list_consent_history", 403, false, user);
        view("consent", "validate_consent", 200, false, user);
        view("consent", "record_consent", 200, false, user);
        view("consent", "list_consent_history", 200, true, user);
        view("consent", "list_principals", 200, false, user); // a console list, which a system cannot make
        assertEquals("0", entries(user));
    }
}
