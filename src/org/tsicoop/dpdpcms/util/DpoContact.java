package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.UUID;

/**
 * The DPO's contact, to put in every reply to a person who uses their rights (DPDP Act s.8(9), Rule 9). It is the
 * {@code grievance_redressal_info} of the policy the person's current consent is under, else of the organisation's most
 * recent live policy, in the person's language where there is one.
 */
public final class DpoContact {
    private DpoContact() {}

    /** The contact text from a policy, or null if it has none. */
    public static String fromPolicy(JSONObject policy, String language) {
        JSONObject block = PolicyBlock.of(policy, language);
        Object v = block == null ? null : block.get(NoticeRoutes.CONTACT);
        if (!(v instanceof String) || ((String) v).trim().isEmpty()) {
            // The language asked for may lack it while another has it.
            if (policy == null) return null;
            JSONObject en = PolicyBlock.of(policy, "en");
            Object e = en == null ? null : en.get(NoticeRoutes.CONTACT);
            return e instanceof String && !((String) e).trim().isEmpty() ? ((String) e).trim() : null;
        }
        return ((String) v).trim();
    }

    /** The contact for this person at this organisation, or null. Never fails the call it is part of. */
    public static String forPrincipal(Connection conn, UUID fiduciaryId, String userId, String language) {
        if (conn == null || fiduciaryId == null) return null;
        try {
            String content = null;
            if (userId != null) {
                try (PreparedStatement p = conn.prepareStatement(
                        "SELECT cp.policy_content::text FROM consent_records cr JOIN consent_policies cp ON cp.id = cr.policy_id AND cp.version = cr.policy_version " +
                        "WHERE cr.user_id = ? AND cr.fiduciary_id = ? AND cr.is_active_consent = TRUE ORDER BY cr.created_at DESC LIMIT 1")) {
                    p.setString(1, userId); p.setObject(2, fiduciaryId);
                    try (ResultSet r = p.executeQuery()) { if (r.next()) content = r.getString(1); }
                }
            }
            if (content == null) {
                try (PreparedStatement p = conn.prepareStatement(
                        "SELECT policy_content::text FROM consent_policies WHERE fiduciary_id = ? AND status = 'ACTIVE' ORDER BY effective_date DESC, created_at DESC LIMIT 1")) {
                    p.setObject(1, fiduciaryId);
                    try (ResultSet r = p.executeQuery()) { if (r.next()) content = r.getString(1); }
                }
            }
            if (content == null) return null;
            return fromPolicy((JSONObject) new JSONParser().parse(content), language);
        } catch (Exception e) {
            return null;
        }
    }
}
