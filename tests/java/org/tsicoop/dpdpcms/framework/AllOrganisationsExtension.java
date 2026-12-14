package org.tsicoop.dpdpcms.framework;

import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

/**
 * Tests call services and set up data directly, with no request to take an organisation from. This gives the test thread
 * all organisations, so the suite also runs as the application's own account (tsi_app), where row-level security
 * applies. Requests sent through the filter, and worker threads, still set their own scope.
 * Registered for every test by tests/resources (see pom.xml).
 */
public class AllOrganisationsExtension implements BeforeAllCallback, BeforeEachCallback {
    /** Skips a test that changes the schema (triggers, db/ scripts) when the suite runs as an account that may not. */
    public static void assumeOwner() throws java.sql.SQLException {
        PoolDB pool = new PoolDB();
        java.sql.Connection c = pool.getConnection();
        try (java.sql.Statement s = c.createStatement(); java.sql.ResultSet r = s.executeQuery(
                "SELECT pg_has_role(current_user, relowner, 'member') FROM pg_class WHERE oid = 'audit_logs'::regclass")) {
            org.junit.jupiter.api.Assumptions.assumeTrue(r.next() && r.getBoolean(1), "needs the owner account");
        } finally { pool.cleanup(null, null, c); }
    }

    @Override
    public void beforeAll(ExtensionContext context) { OrgScope.all(); }

    @Override
    public void beforeEach(ExtensionContext context) { OrgScope.all(); }
}
