package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.service.v1.Audit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.*;

/** The DPO's side of an App's link: checking and saving it, and describing it for the console. */
public final class AppLinkStore {
    private AppLinkStore() {}

    private static final class Wanted {
        String audience, policyId;
        final Set<String> purposes = new LinkedHashSet<>(), inPolicy = new LinkedHashSet<>();

    }

    /** A policy's newest active version. */
    private static final class Policy {
        String id, version; JSONObject block;
    }

    private static List<Policy> activePolicies(Connection conn, UUID fid) throws SQLException {
        Map<String, Policy> byId = new LinkedHashMap<>();
        try (PreparedStatement p = conn.prepareStatement("SELECT id, version, policy_content::text FROM consent_policies WHERE fiduciary_id = ? AND status = 'ACTIVE' ORDER BY id, effective_date DESC")) {
            p.setObject(1, fid);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    if (byId.containsKey(r.getString(1))) continue;
                    Policy policy = new Policy();
                    policy.id = r.getString(1); policy.version = r.getString(2);
                    try { policy.block = PolicyBlock.of((JSONObject) new JSONParser().parse(r.getString(3)), null); }
                    catch (Exception e) { throw new SQLException("Unreadable content of policy " + policy.id, e); }
                    byId.put(policy.id, policy);
                }
            }
        }
        return new ArrayList<>(byId.values());
    }

    private static JSONArray array(Collection<?> values) {
        JSONArray a = new JSONArray();
        a.addAll(values);
        return a;
    }

    /** Replaces the App's links with these. @return why they are not acceptable (nothing is changed), or null once saved */
    public static String save(UUID appId, UUID fid, String appType, Object links, String actor, UUID loginUserId) throws SQLException {
        if (!(links instanceof JSONArray) || ((JSONArray) links).isEmpty()) return "'links' must name a policy and its purposes.";
        if ("website".equals(appType)) return "A website App takes its notice from the 'online_visitor' policy and has no purpose link.";
        if ("walkin_desk".equals(appType)) return "A walk-in desk App uses the 'offline_visitor' policy and has no purpose link.";
        JSONArray given = (JSONArray) links;
        PoolDB pool = new PoolDB(); Connection conn = null;
        JSONArray summary = new JSONArray();
        boolean replaced;
        try {
            conn = pool.getConnection();
            Map<String, Policy> policies = new HashMap<>();
            for (Policy p : activePolicies(conn, fid)) policies.put(p.id, p);
            Map<String, Wanted> wanted = new LinkedHashMap<>();
            for (Object o : given) {
                if (!(o instanceof JSONObject)) return "Each link must be an object.";
                JSONObject l = (JSONObject) o;
                Wanted w = new Wanted();
                w.audience = AppPurposes.SIGNED_IN;
                w.policyId = l.get("policy_id") == null ? "" : l.get("policy_id").toString();
                Policy policy = policies.get(w.policyId);
                if (policy == null) return "Policy '" + w.policyId + "' is not an active policy of this organisation.";
                if (PersonaRules.isVisitorPolicy(PersonaRules.personasOf(wrap(policy.block))))
                    return "Purposes are not linked for visitor policies; '" + w.policyId + "' is one.";
                w.inPolicy.addAll(PolicyBlock.purposeIds(policy.block));
                if (!(l.get("purpose_ids") instanceof JSONArray) || ((JSONArray) l.get("purpose_ids")).isEmpty()) return "Choose at least one purpose of policy '" + w.policyId + "'.";
                for (Object id : (JSONArray) l.get("purpose_ids")) {
                    if (!w.inPolicy.contains(String.valueOf(id))) return "Purpose '" + id + "' is not in policy '" + w.policyId + "'.";
                    w.purposes.add(String.valueOf(id));
                }
                if (wanted.put(w.policyId, w) != null) return "Policy '" + w.policyId + "' is named twice.";
            }
            conn.setAutoCommit(false);
            try {
                replaced = delete(conn, appId) > 0;
                for (Wanted w : wanted.values()) {
                    try (PreparedStatement i = conn.prepareStatement("INSERT INTO app_policy_links (app_id, audience, policy_id, seen_purpose_ids, linked_by) VALUES (?, ?, ?, ?::jsonb, ?)")) {
                        i.setObject(1, appId); i.setString(2, w.audience); i.setString(3, w.policyId);
                        i.setString(4, array(w.inPolicy).toJSONString()); i.setString(5, actor == null ? "UNKNOWN" : actor);
                        i.executeUpdate();
                    }
                    for (String purpose : w.purposes) {
                        try (PreparedStatement i = conn.prepareStatement("INSERT INTO app_purposes (app_id, audience, policy_id, purpose_id) VALUES (?, ?, ?, ?)")) {
                            i.setObject(1, appId); i.setString(2, w.audience); i.setString(3, w.policyId); i.setString(4, purpose);
                            i.executeUpdate();
                        }
                    }
                    JSONObject s = new JSONObject();
                    s.put("audience", w.audience); s.put("policy_id", w.policyId); s.put("purpose_ids", array(w.purposes));
                    summary.add(s);
                }
                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        new Audit().logEventAsync("APP", fid, Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, replaced ? "APP_LINK_CHANGED" : "APP_LINKED",
                "app=" + appId + " links=" + summary.toJSONString());
        return null;
    }

    private static JSONObject wrap(JSONObject block) {
        JSONObject content = new JSONObject();
        content.put("en", block);
        return content;
    }

    private static int delete(Connection conn, UUID appId) throws SQLException {
        try (PreparedStatement d = conn.prepareStatement("DELETE FROM app_policy_links WHERE app_id = ?")) {
            d.setObject(1, appId);
            return d.executeUpdate();
        }
    }

    public static void remove(UUID appId, UUID fid, UUID loginUserId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; int removed;
        try {
            conn = pool.getConnection();
            removed = delete(conn, appId);
        } finally {
            pool.cleanup(null, null, conn);
        }
        if (removed > 0) new Audit().logEventAsync("APP", fid, Constants.SERVICE_TYPE_DPO_CONSOLE, loginUserId, "APP_LINK_REMOVED", "app=" + appId);
    }

    /** A policy and its purposes as the console shows them, from a language block or the whole policy content. */
    @SuppressWarnings("unchecked")
    public static JSONObject summary(String policyId, String version, JSONObject content) {
        JSONObject block = content != null && content.get("data_processing_purposes") == null && content.get("en") instanceof JSONObject ? (JSONObject) content.get("en") : content;
        JSONObject c = new JSONObject();
        c.put("policy_id", policyId); c.put("version", version); c.put("title", block == null ? null : block.get("title"));
        JSONArray purposes = new JSONArray();
        for (String id : PolicyBlock.purposeIds(block)) {
            JSONObject source = PolicyBlock.purpose(block, id), one = new JSONObject();
            one.put("id", id); one.put("name", source.get("name")); one.put("description", source.get("description"));
            one.put("consent_based", LegalBasis.isConsent(source));
            Object value = source.get("retention_duration_value"), unit = source.get("retention_duration_unit");
            one.put("retention", value == null || unit == null ? source.get("retention_policy") : value + " " + String.valueOf(unit).toLowerCase());
            purposes.add(one);
        }
        c.put("purposes", purposes);
        return c;
    }

    /**
     * links: each with its chosen purposes and the purposes the policy has gained since it was saved.
     * integrated: the App already has an API key in use, so a link takes effect on a running integration at once.
     * policies: the organisation's active policies, except visitor policies, and their purposes, to choose from.
     */
    @SuppressWarnings("unchecked")
    public static JSONObject describe(UUID appId, UUID fid) throws SQLException {
        JSONObject out = new JSONObject();
        JSONArray links = new JSONArray(), choices = new JSONArray();
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            Map<String, Policy> policies = new LinkedHashMap<>();
            for (Policy p : activePolicies(conn, fid)) policies.put(p.id, p);
            for (Policy p : policies.values()) {
                if (PersonaRules.isVisitorPolicy(PersonaRules.personasOf(wrap(p.block)))) continue;
                JSONObject c = summary(p.id, p.version, p.block);
                c.put("personas", array(PersonaRules.personasOf(wrap(p.block))));
                choices.add(c);
            }
            try (PreparedStatement p = conn.prepareStatement("SELECT audience, policy_id, seen_purpose_ids::text, linked_by, linked_at FROM app_policy_links WHERE app_id = ? ORDER BY audience DESC, policy_id")) {
                p.setObject(1, appId);
                try (ResultSet r = p.executeQuery()) {
                    while (r.next()) {
                        JSONObject link = new JSONObject();
                        link.put("audience", r.getString(1)); link.put("policy_id", r.getString(2));
                        link.put("linked_by", r.getString(4)); link.put("linked_at", r.getTimestamp(5).toInstant().toString());
                        Policy policy = policies.get(r.getString(2));
                        link.put("policy_active", policy != null);
                        List<String> added = new ArrayList<>();
                        if (policy != null) {
                            Set<String> seen = new HashSet<>();
                            try { for (Object id : (JSONArray) new JSONParser().parse(r.getString(3))) seen.add(String.valueOf(id)); }
                            catch (Exception e) { throw new SQLException("Unreadable link of App " + appId, e); }
                            for (String id : PolicyBlock.purposeIds(policy.block)) if (!seen.contains(id)) added.add(id);
                        }
                        link.put("new_purposes", array(added));
                        JSONArray chosen = new JSONArray();
                        try (PreparedStatement q = conn.prepareStatement("SELECT purpose_id FROM app_purposes WHERE app_id = ? AND policy_id = ? ORDER BY purpose_id")) {
                            q.setObject(1, appId); q.setString(2, r.getString(2));
                            try (ResultSet pr = q.executeQuery()) {
                                while (pr.next()) chosen.add(pr.getString(1));
                            }
                        }
                        link.put("purpose_ids", chosen);
                        links.add(link);
                    }
                }
            }
            try (PreparedStatement p = conn.prepareStatement("SELECT EXISTS (SELECT 1 FROM api_keys WHERE app_id = ? AND status = 'ACTIVE')")) {
                p.setObject(1, appId);
                try (ResultSet r = p.executeQuery()) { r.next(); out.put("integrated", r.getBoolean(1)); }
            }
        } finally {
            pool.cleanup(null, null, conn);
        }
        out.put("links", links);
        out.put("policies", choices);
        return out;
    }
}
