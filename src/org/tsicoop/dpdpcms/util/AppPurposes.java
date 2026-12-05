package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.InputProcessor;
import org.tsicoop.dpdpcms.framework.PoolDB;
import org.tsicoop.dpdpcms.service.v1.ApiKey;

import jakarta.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.*;

/**
 * What an App linked to purposes may see and record. An App with no link is not limited. The link names a policy ID, so a
 * new version adds nothing to an App by itself, and a purpose removed from the policy simply drops out.
 */
public final class AppPurposes {
    private AppPurposes() {}

    public static final String VISITOR = "visitor", SIGNED_IN = "signed_in";

    public static final class Link {
        public final String audience, policyId;
        public final Set<String> purposes;
        Link(String audience, String policyId, Set<String> purposes) { this.audience = audience; this.policyId = policyId; this.purposes = purposes; }
    }

    /** The App behind a client API call made with an API key; null for console users and for callers with no key. */
    public static UUID callingApp(HttpServletRequest req) throws SQLException {
        if (req.getAttribute(InputProcessor.AUTH_TOKEN) != null) return null;
        return new ApiKey().getAppId(req.getHeader("X-API-Key"), req.getHeader("X-API-Secret"));
    }

    /** The App's links (visitor first); empty for an App that is not linked, and for no App. */
    public static List<Link> links(UUID appId) throws SQLException {
        List<Link> out = new ArrayList<>();
        if (appId == null) return out;
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT l.audience, l.policy_id, a.purpose_id FROM app_policy_links l " +
                    "LEFT JOIN app_purposes a ON a.app_id = l.app_id AND a.audience = l.audience WHERE l.app_id = ? ORDER BY l.audience DESC, a.purpose_id");
            p.setObject(1, appId);
            r = p.executeQuery();
            Map<String, Link> byAudience = new LinkedHashMap<>();
            while (r.next()) {
                String audience = r.getString(1), policyId = r.getString(2);
                Link l = byAudience.computeIfAbsent(audience, k -> new Link(k, policyId, new LinkedHashSet<>()));
                if (r.getString(3) != null) l.purposes.add(r.getString(3));
            }
            out.addAll(byAudience.values());
            return out;
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** The link for this policy, or null. */
    public static Link forPolicy(List<Link> links, String policyId) {
        for (Link l : links) if (l.policyId.equals(policyId)) return l;
        return null;
    }

    /** A copy of the multilingual policy content in which every language lists only the allowed purposes. */
    public static JSONObject filter(JSONObject content, Set<String> allowed) {
        JSONObject copy;
        try { copy = (JSONObject) new JSONParser().parse(content.toJSONString()); }
        catch (Exception e) { throw new IllegalStateException("Unreadable policy content", e); }
        for (Object block : copy.values()) {
            if (!(block instanceof JSONObject) || !(((JSONObject) block).get("data_processing_purposes") instanceof JSONArray)) continue;
            ((JSONArray) ((JSONObject) block).get("data_processing_purposes"))
                    .removeIf(p -> !(p instanceof JSONObject) || !allowed.contains(((JSONObject) p).get("id")));
        }
        return copy;
    }

    /** The purposes named in data_point_consents that are not allowed, each once, in order of ID. */
    public static List<String> notAllowed(Set<String> allowed, JSONArray consents) {
        TreeSet<String> out = new TreeSet<>();
        for (Object c : consents) {
            Object id = c instanceof JSONObject ? ((JSONObject) c).get("data_point_id") : null;
            if (id != null && !allowed.contains(id.toString())) out.add(id.toString());
        }
        return new ArrayList<>(out);
    }

    /** True if the purpose rests on consent: legal_basis_type if given, else the legal_basis text; nothing stated means consent. */
    public static boolean isConsentBased(JSONObject purpose) {
        if (purpose == null) return false;
        Object basis = purpose.get("legal_basis_type") != null ? purpose.get("legal_basis_type") : purpose.get("legal_basis");
        return basis == null || basis.toString().isBlank() || basis.toString().trim().toLowerCase(Locale.ROOT).startsWith("consent");
    }
}
