package org.tsicoop.dpdpcms.util;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/** Reads the lawful guardian held for a person. See {@link Guardianship} for the rules. */
public final class GuardianshipStore {
    private GuardianshipStore() {}

    public static final class State {
        /** Effective status; null when no guardian is on record. */
        public final String status;
        public final String guardianId;
        public final Timestamp endedAt;
        private State(String status, String guardianId, Timestamp endedAt) { this.status = status; this.guardianId = guardianId; this.endedAt = endedAt; }
    }

    private static final State NONE = new State(null, null, null);

    public static State load(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT guardianship_status, guardianship_valid_until, guardian_id, guardianship_ended_at " +
                "FROM data_principal WHERE fiduciary_id = ? AND user_id = ?")) {
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next() || r.getString(1) == null) return NONE;
                return new State(Guardianship.effective(r.getString(1), r.getObject(2, LocalDate.class), LocalDate.now()), r.getString(3), r.getTimestamp(4));
            }
        }
    }

    /** True if consent for this person has to come from someone else: a child, or a lawful guardian pending or in force. */
    public static boolean needsGuardian(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        if (isChild(conn, fiduciaryId, userId)) return true;
        String status = load(conn, fiduciaryId, userId).status;
        return Guardianship.PENDING.equals(status) || Guardianship.VERIFIED.equals(status);
    }

    /** True if the person is recorded as a child at this fiduciary. */
    public static boolean isChild(Connection conn, UUID fiduciaryId, String userId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT age_category FROM data_principal WHERE fiduciary_id = ? AND user_id = ?")) {
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) { return r.next() && Constants.AGE_MINOR.equalsIgnoreCase(r.getString(1)); }
        }
    }

    /** The purposes the person's active record for this policy says yes to. */
    public static Set<String> heldYes(Connection conn, UUID fiduciaryId, String userId, String policyId) throws SQLException {
        Set<String> out = new HashSet<>();
        try (PreparedStatement p = conn.prepareStatement("SELECT e->>'data_point_id' FROM consent_records c, jsonb_array_elements(c.data_point_consents) e " +
                "WHERE c.fiduciary_id = ? AND c.user_id = ? AND c.policy_id = ? AND c.is_active_consent = TRUE AND e->>'consent_granted' = 'true'")) {
            p.setObject(1, fiduciaryId);
            p.setString(2, userId);
            p.setString(3, policyId);
            try (ResultSet r = p.executeQuery()) { while (r.next()) out.add(r.getString(1)); }
        }
        return out;
    }

    /** Whose verification a log is: {@code [current, someGuardian]}. Both false for a parent's log, another person's or an unknown id. */
    public static boolean[] whose(Connection conn, State state, UUID fiduciaryId, String userId, String logId) throws SQLException {
        boolean[] none = {false, false};
        UUID id;
        try { id = logId == null ? null : UUID.fromString(logId); } catch (IllegalArgumentException e) { return none; }
        if (id == null) return none;
        try (PreparedStatement p = conn.prepareStatement("SELECT guardian_principal_id, verified_at FROM parental_verification_logs " +
                "WHERE id = ? AND child_principal_id = ? AND fiduciary_id = ? AND relationship = ? AND verified_at IS NOT NULL")) {
            p.setObject(1, id);
            p.setString(2, userId);
            p.setObject(3, fiduciaryId);
            p.setString(4, Guardianship.LAWFUL_GUARDIAN);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return none;
                boolean current = Guardianship.VERIFIED.equals(state.status) && r.getString(1).equals(state.guardianId)
                        && (state.endedAt == null || r.getTimestamp(2).after(state.endedAt));
                return new boolean[]{current, true};
            }
        }
    }
}
