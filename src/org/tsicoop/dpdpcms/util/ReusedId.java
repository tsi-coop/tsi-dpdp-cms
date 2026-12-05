package org.tsicoop.dpdpcms.util;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

/**
 * One ID per persona: the CMS keeps one current consent record per ID, so a grant under a second active policy would
 * silently switch off the first. Such a grant is refused.
 */
public final class ReusedId {
    private ReusedId() {}

    public static final class Refused extends RuntimeException {
        public Refused(String otherPolicyId) {
            super("This ID holds current consent under another active policy ('" + otherPolicyId + "'). Send a different ID for each persona.");
        }
    }

    /** The other active policy under which this ID holds a current "yes", or null. Call while holding the principal lock. */
    public static String heldElsewhere(Connection conn, UUID fiduciaryId, String userId, String policyId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT r.policy_id FROM consent_records r WHERE r.fiduciary_id = ? AND r.user_id = ? " +
                "AND r.is_active_consent AND r.policy_id <> ? " +
                "AND EXISTS (SELECT 1 FROM consent_policies c WHERE c.id = r.policy_id AND c.fiduciary_id = r.fiduciary_id AND c.status = 'ACTIVE') " +
                "AND EXISTS (SELECT 1 FROM jsonb_array_elements(r.data_point_consents) e WHERE e->>'consent_granted' = 'true') LIMIT 1")) {
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            p.setString(3, policyId);
            try (ResultSet r = p.executeQuery()) { return r.next() ? r.getString(1) : null; }
        }
    }
}
