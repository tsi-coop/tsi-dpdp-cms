package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.*;

/** Loads a policy's versions and applies ReconsentRules to a person's current record. */
public final class ReconsentStore {
    private ReconsentStore() {}

    /**
     * @param purposes the purposes to ask about, or null for every purpose of the active version
     * @param closed   purposes the DPO has closed, which can no longer be granted
     * @return {active_policy_version, needs_answer[, ask_again_reason]}, or null if the policy has no active version
     */
    @SuppressWarnings("unchecked")
    public static JSONObject forRecord(UUID fiduciaryId, String policyId, JSONArray entries, String recordVersion,
                                       Collection<String> purposes, Collection<String> closed) throws SQLException {
        Map<String, ReconsentRules.Version> versions = new HashMap<>();
        Map<String, JSONObject> contents = new HashMap<>();
        String active = null;
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT version, policy_content::text, went_live_at, ask_everyone_again, ask_again_reason, " +
                    "(status = 'ACTIVE' AND effective_date <= NOW()) AS live FROM consent_policies WHERE id = ? AND fiduciary_id = ? ORDER BY effective_date DESC, created_at DESC");
            p.setString(1, policyId);
            p.setObject(2, fiduciaryId);
            r = p.executeQuery();
            while (r.next()) {
                JSONObject content;
                try { content = (JSONObject) new JSONParser().parse(r.getString(2)); }
                catch (Exception e) { throw new SQLException("Unreadable content of policy " + policyId + " " + r.getString(1), e); }
                Timestamp live = r.getTimestamp(3);
                versions.put(r.getString(1), new ReconsentRules.Version(content, live == null ? null : live.toInstant(), r.getBoolean(4), r.getString(5)));
                contents.put(r.getString(1), content);
                if (active == null && r.getBoolean(6)) active = r.getString(1);
            }
        } finally {
            pool.cleanup(r, p, conn);
        }
        if (active == null) return null;
        Set<String> asked = new LinkedHashSet<>(purposes != null ? purposes : PolicyBlock.purposeIds(PolicyBlock.of(contents.get(active), null)));
        asked.removeAll(closed);
        JSONArray needs = ReconsentRules.needed(versions, active, asked, entries, recordVersion);
        JSONObject out = new JSONObject();
        out.put("active_policy_version", active);
        out.put("needs_answer", needs);
        for (Object o : needs) if (((JSONObject) o).get("ask_again_reason") != null) out.put("ask_again_reason", ((JSONObject) o).get("ask_again_reason"));
        return out;
    }
}
