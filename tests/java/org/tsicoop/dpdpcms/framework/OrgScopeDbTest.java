package org.tsicoop.dpdpcms.framework;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.sql.*;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Organisation separation in the database (db/47), with two organisations. The policies do not bind the owner, so each
 * check takes an ordinary role with SET ROLE. Needs every db/ script; skipped without POSTGRES_* and DB_ENCRYPTION_KEY,
 * and when the test account may not create a role (as tsi_app, the whole suite runs under the policies anyway).
 */
class OrgScopeDbTest {
    private static final String ROLE = "tsi_rls_test";
    /** Tables that hold nothing of any one organisation. A new table goes here, or gets a policy in a db/ script. */
    private static final Set<String> NO_POLICY = Set.of("audit_chain_verifications", "audit_checkpoints",
            "job_schedule_state", "record_check_start", "retention_baseline", "revoked_tokens");
    private static UUID A, B, APP_A, APP_B;
    private static boolean mayCreateRole;

    @BeforeAll
    static void setup() throws Exception {
        assumeTrue(System.getenv("POSTGRES_HOST") != null && System.getenv("DB_ENCRYPTION_KEY") != null, "DB env not set: skipping");
        SystemConfig.loadAppConfig(null);
        mayCreateRole = "true".equals(owner("SELECT (rolsuper OR rolcreaterole)::text FROM pg_roles WHERE rolname = current_user"));
        A = UUID.randomUUID(); B = UUID.randomUUID(); APP_A = UUID.randomUUID(); APP_B = UUID.randomUUID();
        for (UUID[] o : new UUID[][]{{A, APP_A}, {B, APP_B}}) {
            String tag = o[0].toString().substring(0, 8);
            owner("INSERT INTO fiduciaries (id, name, primary_domain) VALUES (?, ?, ?)", o[0], "rls" + tag, tag + ".test");
            owner("INSERT INTO apps (id, fiduciary_id, name) VALUES (?, ?, 'Store')", o[1], o[0]);
            owner("INSERT INTO app_origins (app_id, origin) VALUES (?, ?)", o[1], "https://" + tag + ".test");
        }
        if (mayCreateRole) {
            owner("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + ROLE + "') THEN CREATE ROLE " + ROLE + "; END IF; END $$");
            owner("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO " + ROLE);
        }
    }

    @AfterAll
    static void cleanup() throws Exception {
        if (!mayCreateRole) return;
        owner("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM " + ROLE);
        owner("DROP ROLE " + ROLE);
    }

    @Test
    void everyTableHasAPolicyOrIsListedAsGlobal() throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(
                "SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p') " +
                "AND NOT (c.relrowsecurity AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)) ORDER BY 1")) {
            Set<String> open = new TreeSet<>();
            while (r.next()) open.add(r.getString(1));
            assertEquals(new TreeSet<>(NO_POLICY), open, "a table without row-level security");
        } finally { pool.cleanup(null, null, c); }
    }

    @Test
    void anOrganisationSeesAndChangesOnlyItsOwnRows() throws Exception {
        asRole(A, c -> {
            assertEquals(List.of(A.toString()), column(c, "SELECT id FROM fiduciaries"));
            assertEquals(List.of(APP_A.toString()), column(c, "SELECT id FROM apps"), "no organisation filter in the query");
            assertEquals(List.of(APP_A.toString()), column(c, "SELECT app_id FROM app_origins"), "a child table");
            assertEquals(0, run(c, "UPDATE apps SET name = 'taken' WHERE id = ?", APP_B));
            assertEquals(0, run(c, "DELETE FROM app_origins WHERE app_id = ?", APP_B));
            assertRefused(c, "INSERT INTO apps (id, fiduciary_id, name) VALUES (uuid_generate_v4(), ?, 'Other')", B);
            assertRefused(c, "UPDATE apps SET fiduciary_id = ? WHERE id = ?", B, APP_A);
            assertRefused(c, "INSERT INTO app_origins (app_id, origin) VALUES (?, 'https://x.test')", APP_B);
        });
    }

    @Test
    void noOrganisationShowsNoRowsAndAllShowsBoth() throws Exception {
        asRole(null, c -> {
            assertEquals(List.of(), column(c, "SELECT id FROM fiduciaries"));
            assertEquals(List.of(), column(c, "SELECT id FROM apps"));
            assertEquals(List.of(), column(c, "SELECT app_id FROM app_origins"));
            assertRefused(c, "INSERT INTO apps (id, fiduciary_id, name) VALUES (uuid_generate_v4(), ?, 'Other')", A);
        });
        try (OrgScope.Scope every = OrgScope.all()) {
            asRoleInCurrentScope(c -> assertEquals(2, column(c, "SELECT id FROM apps WHERE id IN ('" + APP_A + "', '" + APP_B + "')").size()));
        }
    }

    @Test
    void builtInRolesAreReadByAllAndPlatformRowsByNoOrganisation() throws Exception {
        owner("INSERT INTO notifications (id, recipient_type, recipient_id, fiduciary_id, notification_type) VALUES (uuid_generate_v4(), 'ADMIN', 'platform', NULL, 'RLS_TEST')");
        asRole(A, c -> {
            assertFalse(column(c, "SELECT name FROM roles WHERE fiduciary_id IS NULL").isEmpty());
            assertEquals(0, run(c, "UPDATE roles SET description = 'mine' WHERE fiduciary_id IS NULL"));
            assertEquals(List.of(), column(c, "SELECT id FROM notifications WHERE fiduciary_id IS NULL"));
            assertEquals(List.of(), column(c, "SELECT id FROM operators WHERE fiduciary_id IS NULL"));
            assertEquals(List.of(), column(c, "SELECT id FROM audit_logs WHERE fiduciary_id IS DISTINCT FROM '" + A + "'"));
        });
    }

    @Test
    void everyConnectionTakesTheThreadsScopeAndKeepsItThroughARollback() throws Exception {
        try (OrgScope.Scope outer = OrgScope.of(A)) {
            try (OrgScope.Scope inner = OrgScope.of(B)) {
                assertEquals(B.toString(), setting(true));
            }
            assertEquals(A.toString(), setting(true), "closing puts the earlier scope back");
            PoolDB pool = new PoolDB(false); Connection c = pool.getConnection();
            try {
                c.rollback();
                assertEquals(A.toString(), column(c, "SELECT current_setting('tsi.org')").get(0));
                c.rollback();
            } finally { pool.cleanup(null, null, c); }
        }
        try (OrgScope.Scope none = OrgScope.of(null)) {
            assertEquals("", setting(true), "a reused connection does not keep the last organisation");
        }
    }

    // ---- helpers ----
    private interface Work { void run(Connection c) throws Exception; }

    private static void asRole(UUID organisation, Work work) throws Exception {
        try (OrgScope.Scope s = OrgScope.of(organisation)) {
            asRoleInCurrentScope(work);
        }
    }

    private static void asRoleInCurrentScope(Work work) throws Exception {
        assumeTrue(mayCreateRole, "the test account may not create a role");
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try {
            run(c, "SET ROLE " + ROLE);
            work.run(c);
        } finally {
            run(c, "RESET ROLE");
            pool.cleanup(null, null, c);
        }
    }

    private static void assertRefused(Connection c, String sql, Object... p) {
        SQLException e = assertThrows(SQLException.class, () -> run(c, sql, p), sql);
        assertEquals("42501", e.getSQLState(), e.getMessage());
    }

    private static int run(Connection c, String sql, Object... p) throws SQLException {
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]);
            ps.execute();
            return ps.getUpdateCount();
        }
    }

    private static List<String> column(Connection c, String sql) throws SQLException {
        List<String> out = new ArrayList<>();
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            while (r.next()) out.add(r.getString(1));
        }
        return out;
    }

    private static String setting(boolean autocommit) throws SQLException {
        PoolDB pool = new PoolDB(autocommit); Connection c = pool.getConnection();
        try { return column(c, "SELECT current_setting('tsi.org')").get(0); }
        finally { pool.cleanup(null, null, c); }
    }

    private static String owner(String sql, Object... p) throws Exception {
        PoolDB pool = new PoolDB(); Connection c = pool.getConnection();
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < p.length; i++) ps.setObject(i + 1, p[i]);
            if (!ps.execute()) return null;
            try (ResultSet r = ps.getResultSet()) { return r.next() ? r.getString(1) : null; }
        } finally { pool.cleanup(null, null, c); }
    }
}
