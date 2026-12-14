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
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** What an affected person is told (r.7(1)) and what the Board report holds (r.7(2)). Needs db/48. */
class BreachMessageDbTest {
    private static UUID fid, fidOther;
    private static String dpoEmail, opEmail, otherDpoEmail;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        fid = fiduciary(); fidOther = fiduciary();
        dpoEmail = operator("DPO", fid); opEmail = operator("OPERATOR", fid); otherDpoEmail = operator("DPO", fidOther);
    }
    @BeforeEach void reset() { OperatorSessions.useDatabaseStore(); }

    private static void sql(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); ps.executeUpdate(); } finally { pool.cleanup(null, ps, c); } }
    private static String scalar(String q, Object... p) throws Exception { PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null; ResultSet rs = null; try { ps = c.prepareStatement(q); for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]); rs = ps.executeQuery(); return rs.next() ? rs.getString(1) : null; } finally { pool.cleanup(rs, ps, c); } }
    private static UUID fiduciary() throws Exception { UUID id = UUID.randomUUID(); sql("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", id, "f" + id.toString().substring(0, 8), id.toString().substring(0, 8) + ".test"); return id; }
    private static String operator(String role, UUID f) throws Exception {
        String email = "bb-" + UUID.randomUUID().toString().substring(0, 8) + "@example.test";
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection(); PreparedStatement ps = null;
        try {
            ps = c.prepareStatement("INSERT INTO operators (id, name, email_plaintext, email_enc, email_hmac, password_hash, role, status, fiduciary_id, created_at, last_updated_at) VALUES (uuid_generate_v4(), ?, ?, " + DbEncryption.ENCRYPT + ", " + DbEncryption.HMAC + ", 'x', ?, 'ACTIVE', ?, NOW() - interval '1 hour', NOW())");
            int i = 1; ps.setString(i++, "u" + UUID.randomUUID().toString().substring(0, 8)); ps.setString(i++, email);
            i = DbEncryption.bindEncrypt(ps, i, email); i = DbEncryption.bindHmac(ps, i, email); ps.setString(i++, role); ps.setObject(i, f); ps.executeUpdate();
        } finally { pool.cleanup(null, ps, c); }
        return email;
    }

    static final class Call { int status = 200; String contentType; final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream(); final StringWriter out = new StringWriter(); final Map<String, Object> attrs = new HashMap<>(); HttpServletRequest req; HttpServletResponse res; JSONObject json() throws Exception { return (JSONObject) new JSONParser().parse(out.toString()); } JSONArray array() throws Exception { return (JSONArray) new JSONParser().parse(out.toString()); } }
    private static Call breach(JSONObject body, String staffEmail) {
        Call k = new Call(); k.attrs.put(InputProcessor.REQUEST_DATA, body.toJSONString());
        JSONObject t = new JSONObject(); t.put("email", staffEmail); t.put("mfa", true); k.attrs.put(InputProcessor.AUTH_TOKEN, t);
        k.req = (HttpServletRequest) Proxy.newProxyInstance(BreachMessageDbTest.class.getClassLoader(), new Class[]{HttpServletRequest.class}, (p, m, a) -> { switch (m.getName()) { case "getAttribute": return k.attrs.get((String) a[0]); case "setAttribute": k.attrs.put((String) a[0], a[1]); return null; case "getRemoteAddr": return "10.0.0.1"; case "getRequestURI": return "/api/v1/breach"; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        k.res = (HttpServletResponse) Proxy.newProxyInstance(BreachMessageDbTest.class.getClassLoader(), new Class[]{HttpServletResponse.class}, (p, m, a) -> { switch (m.getName()) { case "setStatus": k.status = (Integer) a[0]; return null; case "getWriter": return new PrintWriter(k.out, true); case "setContentType": k.contentType = (String) a[0]; return null; case "getOutputStream": return new jakarta.servlet.ServletOutputStream() { @Override public boolean isReady() { return true; } @Override public void setWriteListener(jakarta.servlet.WriteListener l) { } @Override public void write(int b) { k.bytes.write(b); } @Override public void write(byte[] b, int off, int len) { k.bytes.write(b, off, len); } }; default: return m.getReturnType() == boolean.class ? false : m.getReturnType() == int.class ? 0 : null; } });
        new Breach().post(k.req, k.res); return k;
    }
    private static JSONObject body(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }

    private static JSONObject reportBody(String user, boolean dryRun) {
        JSONArray users = new JSONArray();
        users.add(user);
        return body("_func", "report_breach", "fiduciary_id", fid.toString(), "title", "Leak", "description", "A file of names was copied.",
                "detected_at", Instant.now().minus(1, ChronoUnit.HOURS).toString(), "location", "Mumbai server", "consequences", "You may get fraud calls.",
                "risk_measures", "We closed the access.", "actionable_steps", "Do not share any code.", "affected_user_ids", users, "dry_run", dryRun);
    }

    private static final String[] POINTS = {"What happened: A file of names was copied.", "When it was noticed: ", "What it may mean for you: You may get fraud calls.",
            "What we are doing: We closed the access.", "What you can do: Do not share any code.", "Questions: Write to dpo@example.test"};

    @Test
    void theAffectedPersonIsToldTheFivePointsAfterAPreview() throws Exception {
        String pol = "pol-" + UUID.randomUUID().toString().substring(0, 8), user = "b-" + UUID.randomUUID().toString().substring(0, 8);
        sql("INSERT INTO consent_policies (id, version, fiduciary_id, effective_date, status, jurisdiction, policy_content, created_at, last_updated_at) VALUES (?, '1', ?, NOW(), 'ACTIVE', 'IN', ?::jsonb, NOW(), NOW())", pol, fid,
                "{\"en\":{\"grievance_redressal_info\":\"Write to dpo@example.test\"}}");

        Call preview = breach(reportBody(user, true), dpoEmail);
        assertEquals(200, preview.status, preview.out.toString());
        String shown = (String) ((JSONObject) preview.json().get("messages")).get("en");
        for (String point : POINTS) assertTrue(shown.contains(point), point + " in:\n" + shown);
        assertEquals("0", scalar("SELECT COUNT(*)::text FROM notifications WHERE recipient_id = ?", user), "a preview sends nothing");

        Call reported = breach(reportBody(user, false), dpoEmail);
        assertEquals(201, reported.status, reported.out.toString());
        String id = (String) reported.json().get("id");
        String sent = scalar("SELECT message_snapshot->>'en' FROM notifications WHERE recipient_id = ? AND breach_id = ?::uuid", user, id);
        for (String point : POINTS) assertTrue(sent.contains(point), point + " in:\n" + sent);

        // The Board's points are filled in as the investigation goes, and reach the reports.
        Call updated = breach(body("_func", "update_breach_details", "id", id, "cause", "A stolen password.", "prevention", "Second sign-in step."), dpoEmail);
        assertEquals(200, updated.status, updated.out.toString());
        assertEquals("A stolen password.", get(id).get("cause"));
        assertEquals("You may get fraud calls.", get(id).get("consequences"), "what was not given stays");
        assertTrue(pdf(id, "INFORMATION").contains("A stolen password."));
        assertTrue(pdf(id, "INFORMATION").contains("Not yet recorded."), "who caused it is still open");
        assertTrue(pdf(id, "ACTION").contains("Second sign-in step."));
        assertEquals(403, breach(body("_func", "update_breach_details", "id", id, "cause", "x"), otherDpoEmail).status);
    }

    @Test
    void aReportWithoutTheNewPointsIsRefused() throws Exception {
        JSONObject b = reportBody("b-none", false);
        b.remove("consequences");
        assertEquals(400, breach(b, dpoEmail).status);
    }

    private static JSONObject get(String id) throws Exception { Call k = breach(body("_func", "get_breach", "id", id), dpoEmail); assertEquals(200, k.status, k.out.toString()); return k.json(); }

    private static String pdf(String id, String type) throws Exception {
        Call k = breach(body("_func", "download_breach_report", "id", id, "report_type", type), dpoEmail);
        com.lowagie.text.pdf.PdfReader reader = new com.lowagie.text.pdf.PdfReader(k.bytes.toByteArray());
        com.lowagie.text.pdf.parser.PdfTextExtractor extractor = new com.lowagie.text.pdf.parser.PdfTextExtractor(reader);
        StringBuilder text = new StringBuilder();
        for (int page = 1; page <= reader.getNumberOfPages(); page++) text.append(extractor.getTextFromPage(page)).append('\n');
        return text.toString().replaceAll("\\s+", " ");
    }
}
