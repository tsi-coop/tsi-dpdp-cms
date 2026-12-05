package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.tsicoop.dpdpcms.framework.PoolDB;

import java.sql.*;
import java.util.*;

/** An App's widget: its settings, the facts it depends on and what stops it being activated. */
public final class WidgetStore {
    private WidgetStore() {}

    public static final class Widget {
        public UUID appId, fiduciaryId;
        public String appName, appType, appStatus;
        public final Set<String> origins = new LinkedHashSet<>();
        public boolean saved, active;
        public JSONArray audiences = list(AppPurposes.VISITOR);
        public JSONObject branding = new JSONObject(), labels = new JSONObject(), cleanup = new JSONObject();
        public Integer retentionDays;
        public String declaredBy, declaredAt;

        /** True if the widget answers browsers at all: a website App in use, with its widget activated. */
        public boolean live() { return active && "website".equals(appType) && "ACTIVE".equalsIgnoreCase(appStatus); }
        public boolean serves(String audience) { return audiences.contains(audience); }
    }

    /** A policy's active version. */
    public static final class Notice {
        public String policyId, version, jurisdiction;
        public JSONObject content;
    }

    @SuppressWarnings("unchecked")
    private static JSONArray list(Object... values) {
        JSONArray a = new JSONArray();
        a.addAll(Arrays.asList(values));
        return a;
    }

    private static Object parse(String json) throws SQLException {
        try { return new JSONParser().parse(json); }
        catch (Exception e) { throw new SQLException("Unreadable stored JSON", e); }
    }

    /** The App and its widget settings (defaults when none are saved), or null if there is no such App. */
    public static Widget load(UUID appId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT a.fiduciary_id, a.name, a.app_type, a.status, w.status, w.audiences::text, w.branding::text, w.labels::text, " +
                    "w.cleanup::text, w.anonymous_retention_days, w.declared_not_for_children_by, w.declared_not_for_children_at " +
                    "FROM apps a LEFT JOIN widget_settings w ON w.app_id = a.id WHERE a.id = ?");
            p.setObject(1, appId);
            r = p.executeQuery();
            if (!r.next()) return null;
            Widget w = new Widget();
            w.appId = appId;
            w.fiduciaryId = (UUID) r.getObject(1);
            w.appName = r.getString(2); w.appType = r.getString(3); w.appStatus = r.getString(4);
            w.saved = r.getString(5) != null;
            if (w.saved) {
                w.active = "ACTIVE".equals(r.getString(5));
                w.audiences = (JSONArray) parse(r.getString(6));
                w.branding = (JSONObject) parse(r.getString(7));
                w.labels = (JSONObject) parse(r.getString(8));
                w.cleanup = (JSONObject) parse(r.getString(9));
                w.retentionDays = (Integer) r.getObject(10);
                w.declaredBy = r.getString(11);
                Timestamp at = r.getTimestamp(12);
                w.declaredAt = at == null ? null : at.toInstant().toString();
            }
            try (PreparedStatement o = conn.prepareStatement("SELECT origin FROM app_origins WHERE app_id = ? ORDER BY origin")) {
                o.setObject(1, appId);
                try (ResultSet or = o.executeQuery()) { while (or.next()) w.origins.add(or.getString(1)); }
            }
            return w;
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    public static void save(Widget w, String actor) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("INSERT INTO widget_settings (app_id, status, audiences, branding, labels, cleanup, anonymous_retention_days, " +
                    "declared_not_for_children_by, declared_not_for_children_at, updated_by) VALUES (?, ?, ?::jsonb, ?::jsonb, ?::jsonb, ?::jsonb, ?, ?, ?::timestamptz, ?) " +
                    "ON CONFLICT (app_id) DO UPDATE SET status = EXCLUDED.status, audiences = EXCLUDED.audiences, branding = EXCLUDED.branding, " +
                    "labels = EXCLUDED.labels, cleanup = EXCLUDED.cleanup, anonymous_retention_days = EXCLUDED.anonymous_retention_days, " +
                    "declared_not_for_children_by = EXCLUDED.declared_not_for_children_by, declared_not_for_children_at = EXCLUDED.declared_not_for_children_at, " +
                    "updated_by = EXCLUDED.updated_by, updated_at = NOW()");
            p.setObject(1, w.appId);
            p.setString(2, w.active ? "ACTIVE" : "INACTIVE");
            p.setString(3, w.audiences.toJSONString());
            p.setString(4, w.branding.toJSONString());
            p.setString(5, w.labels.toJSONString());
            p.setString(6, w.cleanup.toJSONString());
            p.setObject(7, w.retentionDays, Types.INTEGER);
            p.setString(8, w.declaredBy);
            p.setString(9, w.declaredAt);
            p.setString(10, actor == null ? "UNKNOWN" : actor);
            p.executeUpdate();
        } finally {
            pool.cleanup(null, p, conn);
        }
    }

    /** The policy's active version, or null. */
    public static Notice notice(UUID fiduciaryId, String policyId) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT version, jurisdiction, policy_content::text FROM consent_policies " +
                    "WHERE id = ? AND fiduciary_id = ? AND status = 'ACTIVE' AND effective_date <= NOW() ORDER BY effective_date DESC, created_at DESC LIMIT 1");
            p.setString(1, policyId);
            p.setObject(2, fiduciaryId);
            r = p.executeQuery();
            if (!r.next()) return null;
            Notice n = new Notice();
            n.policyId = policyId; n.version = r.getString(1); n.jurisdiction = r.getString(2);
            n.content = (JSONObject) parse(r.getString(3));
            return n;
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** Per language of the served policies, the interface labels neither the policy nor the DPO has given. */
    public static Map<String, Set<String>> missingLabels(Widget w) throws SQLException {
        return missingLabels(w, false);
    }

    /** @param everyLink also the policies linked for an audience not served yet, so that the DPO can prepare it */
    public static Map<String, Set<String>> missingLabels(Widget w, boolean everyLink) throws SQLException {
        Map<String, Set<String>> missing = new TreeMap<>();
        for (AppPurposes.Link link : AppPurposes.links(w.appId)) {
            if (!everyLink && !w.serves(link.audience)) continue;
            Notice n = notice(w.fiduciaryId, link.policyId);
            if (n == null) continue;
            WidgetLabels.missing(WidgetRules.withLabels(n.content, w.labels, false))
                    .forEach((language, labels) -> missing.computeIfAbsent(language, k -> new TreeSet<>()).addAll(labels));
        }
        return missing;
    }

    /** What stops the widget being active, apart from the declaration about children. */
    public static List<String> activationProblems(Widget w) throws SQLException {
        List<String> problems = new ArrayList<>();
        if (!"website".equals(w.appType)) problems.add("Only a website App can have a widget.");
        if (!"ACTIVE".equalsIgnoreCase(w.appStatus)) problems.add("The App is not active.");
        if (w.origins.isEmpty()) problems.add("The administrator has not given the App a web address.");
        Map<String, AppPurposes.Link> links = new HashMap<>();
        for (AppPurposes.Link l : AppPurposes.links(w.appId)) links.put(l.audience, l);
        for (Object audience : w.audiences) {
            AppPurposes.Link link = links.get(audience);
            if (link == null) problems.add("The App has no " + audience + " purpose link.");
            else if (notice(w.fiduciaryId, link.policyId) == null) problems.add("Policy '" + link.policyId + "' has no active version.");
        }
        missingLabels(w).forEach((language, labels) -> problems.add("Language '" + language + "' lacks interface labels: " + String.join(", ", labels) + "."));
        return problems;
    }
}
