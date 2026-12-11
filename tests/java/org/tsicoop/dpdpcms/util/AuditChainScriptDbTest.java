package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.framework.SystemConfig;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * scripts/audit-chain-check.sql (the restore drill's chain check) must reach the same verdict as the app's AuditChain,
 * row for row: on the real ledger, on emoji and empty values, and on copies with an edited or a deleted row.
 * Edits are made to a temporary copy of audit_logs, which shadows the real table in this session only.
 */
class AuditChainScriptDbTest {
    private static String script;
    private static String user;

    @BeforeAll
    static void fixtures() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        script = Files.readString(Path.of("scripts/audit-chain-check.sql"));
        user = "chain-" + UUID.randomUUID().toString().substring(0, 8);
        UUID fid = UUID.randomUUID();
        Audit a = new Audit();
        a.logEventAsync(user, fid, "APP", UUID.randomUUID(), "TEST_PLAIN", "{\"note\":\"plain text\"}");
        a.logEventAsync(user, fid, "APP", null, "TEST_EMOJI", "{\"note\":\"thanks 🙂 नमस्ते\"}");
        a.logEventAsync(user, fid, "SYSTEM", null, "TEST_EMPTY", "");
        a.logEventAsync(user, fid, "SYSTEM", null, "TEST_LAST", "x".repeat(500));
        a.logEvents();
    }

    /** What the SQL script says, read from its own output. */
    private static final class Verdict { long checked, verified, legacy, breaks; String firstBreak; boolean intact; }

    private static Verdict runScript(Connection c) throws Exception {
        String sql = script.replace(":show", "0");
        List<String> out = new ArrayList<>();
        try (Statement s = c.createStatement()) {
            for (String stmt : sql.split(";\\s*\\n")) {
                String t = stmt.replaceAll("(?m)^--.*$", "").trim();
                if (t.isEmpty()) continue;
                if (s.execute(t)) try (ResultSet r = s.getResultSet()) { while (r.next()) out.add(r.getString(1)); }
            }
        }
        String summary = out.get(out.size() - 1);
        Verdict v = new Verdict();
        for (String line : summary.split("\n")) {
            String[] kv = line.split(":", 2);
            String k = kv[0].trim(), val = kv.length > 1 ? kv[1].trim() : "";
            switch (k) {
                case "rows checked": v.checked = Long.parseLong(val); break;
                case "rows verified": v.verified = Long.parseLong(val); break;
                case "link-only (legacy)": v.legacy = Long.parseLong(val); break;
                case "breaks": v.breaks = Long.parseLong(val); break;
                case "first break": v.firstBreak = val; break;
                case "RESULT": v.intact = val.equals("INTACT"); break;
                default:
            }
        }
        return v;
    }

    /** The app's verdict on the same rows, read the way Audit.verifyChain reads them. */
    private static AuditChain.Walker runJava(Connection c) throws Exception {
        AuditChain.Walker w = new AuditChain.Walker();
        try (Statement s = c.createStatement(); ResultSet rs = s.executeQuery(
                "SELECT seq, id, fiduciary_id, \"timestamp\", user_id, service_type, service_id, audit_action, context_details, prev_log_hash, current_log_hash, hash_version FROM audit_logs ORDER BY seq")) {
            while (rs.next()) {
                AuditChain.Row r = new AuditChain.Row();
                r.seq = rs.getLong("seq"); r.id = (UUID) rs.getObject("id"); r.fiduciaryId = (UUID) rs.getObject("fiduciary_id");
                r.eventTime = AuditChain.formatTime(rs.getObject("timestamp", LocalDateTime.class));
                r.userId = rs.getString("user_id"); r.serviceType = rs.getString("service_type"); r.serviceId = (UUID) rs.getObject("service_id");
                r.action = rs.getString("audit_action"); r.context = rs.getString("context_details");
                r.prevHash = rs.getString("prev_log_hash"); r.currentHash = rs.getString("current_log_hash"); r.hashVersion = rs.getInt("hash_version");
                w.accept(r);
            }
        }
        return w;
    }

    private static void assertAgree(Connection c, String label) throws Exception {
        AuditChain.Walker w = runJava(c);
        AuditChain.Result j = w.result();
        Verdict v = runScript(c);
        assertEquals(j.rowsChecked, v.checked, label + ": rows checked");
        assertEquals(j.rowsVerified, v.verified, label + ": rows verified");
        assertEquals(j.legacyLinkageOnly, v.legacy, label + ": link-only rows");
        assertEquals(w.breakCount(), v.breaks, label + ": breaks");
        assertEquals(j.intact(), v.intact, label + ": verdict");
        if (!j.intact()) assertTrue(v.firstBreak.startsWith("seq " + j.firstBreakSeq + " "), label + ": first break " + v.firstBreak + " vs " + j.firstBreakSeq);
    }

    private static long seqOf(Connection c, String action) throws Exception {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT seq FROM audit_logs WHERE user_id = '" + user + "' AND audit_action = '" + action + "'")) {
            r.next(); return r.getLong(1);
        }
    }

    @Test
    void theScriptAndTheAppAgreeOnTheRealLedgerIncludingEmojiAndEmptyValues() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try {
            assertAgree(c, "real ledger");
            runScript(c);
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                    "SELECT count(*) FROM chain_check WHERE user_id = '" + user + "' AND problem IS NULL AND recomputed = current_log_hash")) {
                r.next(); assertEquals(4, r.getLong(1), "all four test rows recompute, emoji and empty context included");
            }
        } finally { pool.cleanup(null, null, c); }
    }

    @Test
    void anEditedRowIsCaughtAtThatRow() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (Statement s = c.createStatement()) {
            s.execute("CREATE TEMP TABLE audit_logs AS SELECT * FROM public.audit_logs");
            long seq = seqOf(c, "TEST_EMOJI");
            s.execute("UPDATE audit_logs SET context_details = '{\"note\":\"edited\"}' WHERE seq = " + seq);
            assertAgree(c, "edited row");
            Verdict v = runScript(c);
            assertFalse(v.intact);
            try (ResultSet r = s.executeQuery("SELECT problem FROM chain_check WHERE seq = " + seq)) {
                r.next(); assertEquals("HASH_MISMATCH", r.getString(1), "the edited row is the one reported");
            }
            s.execute("DROP TABLE pg_temp.audit_logs");
        } finally { pool.cleanup(null, null, c); }
    }

    @Test
    void aDeletedRowBreaksTheLinkOfTheNext() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (Statement s = c.createStatement()) {
            s.execute("CREATE TEMP TABLE audit_logs AS SELECT * FROM public.audit_logs");
            long gone = seqOf(c, "TEST_EMPTY"), next = seqOf(c, "TEST_LAST");
            s.execute("DELETE FROM audit_logs WHERE seq = " + gone);
            assertAgree(c, "deleted row");
            try (ResultSet r = s.executeQuery("SELECT problem FROM chain_check WHERE seq = " + next)) {
                r.next(); assertEquals("LINK_MISMATCH", r.getString(1));
            }
            s.execute("DROP TABLE pg_temp.audit_logs");
        } finally { pool.cleanup(null, null, c); }
    }
}
