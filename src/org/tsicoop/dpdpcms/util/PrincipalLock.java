package org.tsicoop.dpdpcms.util;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.UUID;

/**
 * Makes changes to one principal's consent take turns: reading the earlier record, working out the new one and writing
 * it must not interleave. Held until the transaction ends. While holding it, do not borrow a second pool connection.
 */
public final class PrincipalLock {
    private PrincipalLock() {}

    public static void acquire(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        if (conn.getAutoCommit()) throw new SQLException("PrincipalLock needs a transaction");
        try (PreparedStatement p = conn.prepareStatement("SELECT pg_advisory_xact_lock(30, hashtext(?))")) {
            p.setString(1, fiduciaryId + "|" + userId);
            p.execute();
        }
    }
}
