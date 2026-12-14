package org.tsicoop.dpdpcms.framework;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Which organisation the current thread is working for. {@link PoolDB} passes it to every connection it hands out, and
 * the database's row-level security (db/47) shows only that organisation's rows. The database owner is not subject to
 * the policies; the application's own account (tsi_app) is.
 *
 * A thread that has set nothing sees no rows. Set it where work starts (a request, a job, a worker thread):
 * <pre>try (OrgScope.Scope s = OrgScope.of(fiduciaryId)) { ... }</pre>
 * Closing puts back whatever was set before. A connection keeps the value it was handed out with.
 */
public final class OrgScope {
    private OrgScope() {}

    private static final String ALL = "*";
    private static final ThreadLocal<String> CURRENT = new ThreadLocal<>();

    public interface Scope extends AutoCloseable {
        @Override void close();
    }

    /** Every organisation: sign-in, setup, platform admin, scheduled jobs and the audit chain. */
    public static Scope all() { return enter(ALL); }

    /** One organisation. Null means none: no rows. */
    public static Scope of(UUID fiduciaryId) { return enter(fiduciaryId == null ? null : fiduciaryId.toString()); }

    private static Scope enter(String value) {
        String before = CURRENT.get();
        put(value);
        return () -> put(before);
    }

    private static void put(String value) {
        if (value == null) CURRENT.remove();
        else CURRENT.set(value);
    }

    /**
     * Tells the database who this connection is working for. Call it on every checkout, while the connection is in
     * autocommit: a setting made inside a transaction would be undone by a rollback.
     */
    static void apply(Connection connection) throws SQLException {
        String value = CURRENT.get();
        try (PreparedStatement p = connection.prepareStatement("SELECT set_config('tsi.org', ?, false)")) {
            p.setString(1, value == null ? "" : value);
            p.execute();
        }
    }
}
