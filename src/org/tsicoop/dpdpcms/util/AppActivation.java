package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.tsicoop.dpdpcms.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * The DPO's go-ahead for an App. Until it is given, the App's API key gets nothing. For a website this is the own-banner
 * (backend) route only: the hosted widget has its own switch, and either may be on or off at any time. After it is withdrawn the key takes no
 * new consent, but everything that serves a person's rights (withdrawal, erasure, purge confirmation, reads) goes on working.
 */
public final class AppActivation {

    public static final String NOT_ACTIVATED = "NOT_ACTIVATED", ACTIVE = "ACTIVE", DEACTIVATED = "DEACTIVATED";

    private static final Set<String> NEW_CONSENT = Set.of("record_consent", "record_parent_consent", "record_guardian_consent", "link_user");

    private AppActivation() { }

    /** @return why a client call is refused for an App in this state, or null if it may go on. */
    public static String refusal(String state, String func) {
        if (ACTIVE.equals(state)) return null;
        if (DEACTIVATED.equals(state)) {
            return NEW_CONSENT.contains(String.valueOf(func).toLowerCase())
                    ? "The DPO has deactivated this App: it cannot record new consent. Withdrawals, erasure requests and purge confirmations still work." : null;
        }
        return "The DPO has not activated this App yet.";
    }

    /** The activation state of the App an API key belongs to; ACTIVE for a key with no App. */
    public static String stateForKey(String apiKey) throws SQLException {
        UUID id;
        try { id = UUID.fromString(apiKey); } catch (Exception e) { return ACTIVE; } // not a key: authentication has already decided
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT a.dpo_activation FROM api_keys k JOIN apps a ON a.id = k.app_id WHERE k.id = ?");
            p.setObject(1, id);
            r = p.executeQuery();
            return r.next() ? r.getString(1) : ACTIVE;
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** Records the DPO's decision. Activating also marks the App reviewed. */
    public static void set(UUID appId, String state, String actor) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("UPDATE apps SET dpo_activation = ?, dpo_activation_by = ?, dpo_activation_at = NOW(), " +
                    "dpo_reviewed_at = " + (ACTIVE.equals(state) ? "NOW()" : "dpo_reviewed_at") + " WHERE id = ?");
            p.setString(1, state); p.setString(2, actor == null ? "UNKNOWN" : actor); p.setObject(3, appId);
            p.executeUpdate();
        } finally {
            pool.cleanup(null, p, conn);
        }
    }

    /** A change of type needs a new go-ahead. */
    public static void reset(Connection conn, UUID appId) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("UPDATE apps SET dpo_activation = 'NOT_ACTIVATED', dpo_reviewed_at = NULL, dpo_activation_by = NULL, dpo_activation_at = NULL WHERE id = ?")) {
            p.setObject(1, appId);
            p.executeUpdate();
        }
    }

    /** What stops an App being activated. A website needs nothing: it takes no purpose link. */
    public static List<String> problems(UUID appId, UUID fid, String appType) throws SQLException {
        List<String> out = new ArrayList<>();
        if ("website".equals(appType)) return out;
        if ("walkin_desk".equals(appType)) {
            if (WidgetStore.livePolicy(fid, PersonaRules.OFFLINE_VISITOR) == null)
                out.add("There is no active policy for the persona 'offline_visitor'. Publish one under Policies.");
            return out;
        }
        JSONArray links = (JSONArray) AppLinkStore.describe(appId, fid).get("links");
        if (links.isEmpty()) out.add("Choose the policy and purposes this App uses.");
        for (Object o : links) {
            JSONObject l = (JSONObject) o;
            if (!Boolean.TRUE.equals(l.get("policy_active"))) out.add("The linked policy '" + l.get("policy_id") + "' has no active version.");
        }
        return out;
    }

    /** What the DPO reviews: the state, what the App's keys may do and, for a walk-in desk, the policy it uses. */
    @SuppressWarnings("unchecked")
    public static void describe(JSONObject out, UUID appId, UUID fid, String appType) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("SELECT dpo_activation, dpo_activation_by, dpo_activation_at, dpo_reviewed_at FROM apps WHERE id = ?")) {
                p.setObject(1, appId);
                try (ResultSet r = p.executeQuery()) {
                    if (r.next()) {
                        out.put("activation", r.getString(1));
                        out.put("activation_by", r.getString(2));
                        out.put("activation_at", r.getTimestamp(3) == null ? null : r.getTimestamp(3).toInstant().toString());
                        out.put("reviewed", r.getTimestamp(4) != null);
                    }
                }
            }
            Set<String> scopes = new java.util.TreeSet<>();
            boolean key = false;
            try (PreparedStatement p = conn.prepareStatement("SELECT permissions::text FROM api_keys WHERE app_id = ? AND status = 'ACTIVE'")) {
                p.setObject(1, appId);
                try (ResultSet r = p.executeQuery()) {
                    while (r.next()) {
                        key = true;
                        for (String s : new String[]{"READ", "WRITE", "PURGE"}) if (String.valueOf(r.getString(1)).toUpperCase().contains(s)) scopes.add(s);
                    }
                }
            }
            JSONArray list = new JSONArray();
            list.addAll(scopes);
            out.put("has_key", key);
            out.put("key_permissions", list);
        } finally {
            pool.cleanup(null, null, conn);
        }
        JSONArray problems = new JSONArray();
        problems.addAll(problems(appId, fid, appType));
        out.put("problems", problems);
        if ("walkin_desk".equals(appType)) {
            WidgetStore.Notice n = WidgetStore.livePolicy(fid, PersonaRules.OFFLINE_VISITOR);
            out.put("visitor_policy", n == null ? null : AppLinkStore.summary(n.policyId, n.version, n.content));
        }
    }
}
