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
        final Map<String, String> pairs = new LinkedHashMap<>(); // signed-in purpose -> visitor purpose
        JSONObject block;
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
        boolean website = "website".equals(appType);
        JSONArray given = (JSONArray) links;
        if (given.size() > (website ? 2 : 1)) return website ? "A website App has at most two links: visitor and signed_in." : "Only a website App may have two links.";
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
                w.audience = l.get("audience") == null ? AppPurposes.SIGNED_IN : l.get("audience").toString();
                if (!w.audience.equals(AppPurposes.VISITOR) && !w.audience.equals(AppPurposes.SIGNED_IN)) return "'audience' must be visitor or signed_in.";
                w.policyId = l.get("policy_id") == null ? "" : l.get("policy_id").toString();
                Policy policy = policies.get(w.policyId);
                if (policy == null) return "Policy '" + w.policyId + "' is not an active policy of this organisation.";
                w.block = policy.block;
                w.inPolicy.addAll(PolicyBlock.purposeIds(policy.block));
                if (!(l.get("purpose_ids") instanceof JSONArray) || ((JSONArray) l.get("purpose_ids")).isEmpty()) return "Choose at least one purpose of policy '" + w.policyId + "'.";
                for (Object id : (JSONArray) l.get("purpose_ids")) {
                    if (!w.inPolicy.contains(String.valueOf(id))) return "Purpose '" + id + "' is not in policy '" + w.policyId + "'.";
                    w.purposes.add(String.valueOf(id));
                }
                if (website) {
                    boolean visitorPolicy = PersonaRules.personasOf((JSONObject) wrap(policy.block)).contains(AppPurposes.VISITOR);
                    if (w.audience.equals(AppPurposes.VISITOR) && !visitorPolicy) return "A visitor link needs a policy for the persona 'visitor'; '" + w.policyId + "' is not one.";
                    if (w.audience.equals(AppPurposes.SIGNED_IN) && visitorPolicy) return "A signed-in link cannot use the visitor policy '" + w.policyId + "'.";
                }
                if (l.get("pairs") != null) {
                    if (!(l.get("pairs") instanceof JSONObject)) return "'pairs' must map a signed-in purpose to a visitor purpose.";
                    for (Object e : ((JSONObject) l.get("pairs")).entrySet()) {
                        Map.Entry<?, ?> pair = (Map.Entry<?, ?>) e;
                        if (pair.getValue() != null && !pair.getValue().toString().isEmpty()) w.pairs.put(String.valueOf(pair.getKey()), pair.getValue().toString());
                    }
                }
                if (wanted.put(w.audience, w) != null) return "Each audience may be linked once.";
            }
            Wanted visitor = wanted.get(AppPurposes.VISITOR);
            for (Wanted w : wanted.values()) {
                if (w.pairs.isEmpty()) continue;
                if (!w.audience.equals(AppPurposes.SIGNED_IN) || visitor == null) return "Purposes are paired on the signed-in link, with the visitor link of the same App.";
                Set<String> used = new HashSet<>();
                for (Map.Entry<String, String> pair : w.pairs.entrySet()) {
                    if (!w.purposes.contains(pair.getKey())) return "Paired purpose '" + pair.getKey() + "' is not linked for signed-in users.";
                    if (!visitor.purposes.contains(pair.getValue())) return "Paired purpose '" + pair.getValue() + "' is not linked for visitors.";
                    if (!AppPurposes.isConsentBased(PolicyBlock.purpose(w.block, pair.getKey())) || !AppPurposes.isConsentBased(PolicyBlock.purpose(visitor.block, pair.getValue())))
                        return "Only consent purposes can be paired.";
                    if (!used.add(pair.getValue())) return "Visitor purpose '" + pair.getValue() + "' is paired twice.";
                }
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
                        try (PreparedStatement i = conn.prepareStatement("INSERT INTO app_purposes (app_id, audience, purpose_id, visitor_purpose_id) VALUES (?, ?, ?, ?)")) {
                            i.setObject(1, appId); i.setString(2, w.audience); i.setString(3, purpose); i.setString(4, w.pairs.get(purpose));
                            i.executeUpdate();
                        }
                    }
                    JSONObject s = new JSONObject();
                    s.put("audience", w.audience); s.put("policy_id", w.policyId); s.put("purpose_ids", array(w.purposes));
                    JSONObject pairs = new JSONObject(); pairs.putAll(w.pairs);
                    s.put("pairs", pairs);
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

    private static Object wrap(JSONObject block) {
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

    /**
     * links: each with its chosen purposes, pairs, and the purposes the policy has gained since it was saved.
     * integrated: the App already has an API key in use, so a link takes effect on a running integration at once.
     * policies: the organisation's active policies and their purposes, to choose from.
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
                JSONObject c = new JSONObject();
                c.put("policy_id", p.id); c.put("version", p.version); c.put("title", p.block == null ? null : p.block.get("title"));
                c.put("personas", array(PersonaRules.personasOf((JSONObject) wrap(p.block))));
                JSONArray purposes = new JSONArray();
                for (String id : PolicyBlock.purposeIds(p.block)) {
                    JSONObject source = PolicyBlock.purpose(p.block, id), one = new JSONObject();
                    one.put("id", id); one.put("name", source.get("name")); one.put("description", source.get("description"));
                    one.put("consent_based", AppPurposes.isConsentBased(source));
                    purposes.add(one);
                }
                c.put("purposes", purposes);
                choices.add(c);
            }
            try (PreparedStatement p = conn.prepareStatement("SELECT audience, policy_id, seen_purpose_ids::text, linked_by, linked_at FROM app_policy_links WHERE app_id = ? ORDER BY audience DESC")) {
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
                        JSONObject pairs = new JSONObject();
                        try (PreparedStatement q = conn.prepareStatement("SELECT purpose_id, visitor_purpose_id FROM app_purposes WHERE app_id = ? AND audience = ? ORDER BY purpose_id")) {
                            q.setObject(1, appId); q.setString(2, r.getString(1));
                            try (ResultSet pr = q.executeQuery()) {
                                while (pr.next()) {
                                    chosen.add(pr.getString(1));
                                    if (pr.getString(2) != null) pairs.put(pr.getString(1), pr.getString(2));
                                }
                            }
                        }
                        link.put("purpose_ids", chosen);
                        link.put("pairs", pairs);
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
