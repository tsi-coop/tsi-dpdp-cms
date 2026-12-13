package org.tsicoop.dpdpcms.util;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

/** The database refuses to change or delete consent records (db/42). This is how the few intended changes say so. */
public final class ConsentChange {
    private ConsentChange() {}

    /** Permits changes until this transaction commits or rolls back. */
    public static void allow(Connection conn) throws SQLException {
        if (conn.getAutoCommit()) throw new SQLException("A change to consent records has to be made inside a transaction");
        try (Statement s = conn.createStatement()) { s.execute("SET LOCAL tsi.consent_change = 'on'"); }
    }
}
