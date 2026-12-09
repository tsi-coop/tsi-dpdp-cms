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

    /** Every version of one policy, and which is live now. */
    private static final class Loaded {
        final Map<String, ReconsentRules.Version> versions = new HashMap<>();
        final Map<String, JSONObject> contents = new HashMap<>();
        String active;
        final List<String> archived = new ArrayList<>(); // newest first: versions replaced by a later one
    }

    private static Loaded load(UUID fiduciaryId, String policyId) throws SQLException {
        Loaded l = new Loaded();
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT version, policy_content::text, went_live_at, ask_everyone_again, ask_again_reason, " +
                    "(status = 'ACTIVE' AND effective_date <= NOW()) AS live, status FROM consent_policies WHERE id = ? AND fiduciary_id = ? ORDER BY effective_date DESC, created_at DESC");
            p.setString(1, policyId);
            p.setObject(2, fiduciaryId);
            r = p.executeQuery();
            while (r.next()) {
                JSONObject content;
                try { content = (JSONObject) new JSONParser().parse(r.getString(2)); }
                catch (Exception e) { throw new SQLException("Unreadable content of policy " + policyId + " " + r.getString(1), e); }
                Timestamp live = r.getTimestamp(3);
                l.versions.put(r.getString(1), new ReconsentRules.Version(content, live == null ? null : live.toInstant(), r.getBoolean(4), r.getString(5)));
                l.contents.put(r.getString(1), content);
                if (l.active == null && r.getBoolean(6)) l.active = r.getString(1);
                else if ((l.active == null || !l.active.equals(r.getString(1))) && "ARCHIVED".equals(r.getString(7))) l.archived.add(r.getString(1));
            }
        } finally {
            pool.cleanup(r, p, conn);
        }
        return l;
    }

    /**
     * @param purposes the purposes to ask about, or null for every purpose of the active version
     * @param closed   purposes the DPO has closed, which can no longer be granted
     * @return {active_policy_version, needs_answer[, ask_again_reason]}, or null if the policy has no active version
     */
    @SuppressWarnings("unchecked")
    public static JSONObject forRecord(UUID fiduciaryId, String policyId, JSONArray entries, String recordVersion,
                                       Collection<String> purposes, Collection<String> closed) throws SQLException {
        Loaded l = load(fiduciaryId, policyId);
        String active = l.active;
        if (active == null) return null;
        Set<String> asked = new LinkedHashSet<>(purposes != null ? purposes : PolicyBlock.purposeIds(PolicyBlock.of(l.contents.get(active), null)));
        asked.removeAll(closed);
        JSONArray needs = ReconsentRules.needed(l.versions, active, asked, entries, recordVersion);
        JSONObject out = new JSONObject();
        out.put("active_policy_version", active);
        out.put("needs_answer", needs);
        for (Object o : needs) if (((JSONObject) o).get("ask_again_reason") != null) out.put("ask_again_reason", ((JSONObject) o).get("ask_again_reason"));
        return out;
    }

    /**
     * What a version that has just gone live asks of someone who had answered the version before it: the purposes that were
     * added or changed, or all of them if the DPO chose to ask everyone again.
     * @return {policy_id, policy_version, previous_version, ask_everyone_again, ask_again_reason, purposes:[{purpose_id, why}]},
     *         or null when there is nothing to ask (the first version, or no change that needs an answer)
     */
    @SuppressWarnings("unchecked")
    public static JSONObject onActivation(UUID fiduciaryId, String policyId) throws SQLException {
        Loaded l = load(fiduciaryId, policyId);
        if (l.active == null) return null;
        String previous = null; java.time.Instant latest = null;
        for (Map.Entry<String, ReconsentRules.Version> e : l.versions.entrySet()) {
            java.time.Instant at = e.getValue().wentLive();
            if (e.getKey().equals(l.active) || at == null) continue;
            if (latest == null || at.isAfter(latest)) { latest = at; previous = e.getKey(); }
        }
        // A version that went live before db/32 has no went_live_at: the newest archived one then counts as the one before.
        if (previous == null) for (String v : l.archived) if (!v.equals(l.active)) { previous = v; break; }
        if (previous == null) return null;
        JSONArray answered = new JSONArray();
        for (String id : PolicyBlock.purposeIds(PolicyBlock.of(l.contents.get(previous), null))) {
            JSONObject one = new JSONObject(); one.put("data_point_id", id); answered.add(one);
        }
        JSONArray needs = ReconsentRules.needed(l.versions, l.active,
                new LinkedHashSet<>(PolicyBlock.purposeIds(PolicyBlock.of(l.contents.get(l.active), null))), answered, previous);
        if (needs.isEmpty()) return null;
        ReconsentRules.Version v = l.versions.get(l.active);
        JSONObject out = new JSONObject();
        out.put("policy_id", policyId);
        out.put("policy_version", l.active);
        out.put("previous_version", previous);
        out.put("ask_everyone_again", v.askEveryoneAgain());
        if (v.reason() != null) out.put("ask_again_reason", v.reason());
        out.put("purposes", needs);
        return out;
    }
}
