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
        public JSONObject branding = new JSONObject(), labels = new JSONObject(), cleanup = new JSONObject(), integrations = new JSONObject();
        public Integer retentionDays;
        public String declaredBy, declaredAt;

        /** True if the widget answers browsers at all: a website App in use, with its widget activated. */
        public boolean live() { return active && "website".equals(appType) && "ACTIVE".equalsIgnoreCase(appStatus); }
    }

    /** A policy's active version. */
    public static final class Notice {
        public String policyId, version, jurisdiction;
        public JSONObject content;

        /** Every purpose of the notice: the website shows the policy in full. */
        public Set<String> purposes() { return PolicyBlock.purposeIds(PolicyBlock.of(content, null)); }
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
            p = conn.prepareStatement("SELECT a.fiduciary_id, a.name, a.app_type, a.status, w.status, w.branding::text, w.labels::text, " +
                    "w.cleanup::text, w.anonymous_retention_days, w.declared_not_for_children_by, w.declared_not_for_children_at, w.integrations::text " +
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
                w.branding = (JSONObject) parse(r.getString(6));
                w.labels = (JSONObject) parse(r.getString(7));
                w.cleanup = (JSONObject) parse(r.getString(8));
                w.retentionDays = (Integer) r.getObject(9);
                w.declaredBy = r.getString(10);
                Timestamp at = r.getTimestamp(11);
                w.declaredAt = at == null ? null : at.toInstant().toString();
                w.integrations = (JSONObject) parse(r.getString(12));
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
            p = conn.prepareStatement("INSERT INTO widget_settings (app_id, status, branding, labels, cleanup, anonymous_retention_days, " +
                    "declared_not_for_children_by, declared_not_for_children_at, updated_by, integrations) VALUES (?, ?, ?::jsonb, ?::jsonb, ?::jsonb, ?, ?, ?::timestamptz, ?, ?::jsonb) " +
                    "ON CONFLICT (app_id) DO UPDATE SET status = EXCLUDED.status, branding = EXCLUDED.branding, " +
                    "labels = EXCLUDED.labels, cleanup = EXCLUDED.cleanup, anonymous_retention_days = EXCLUDED.anonymous_retention_days, " +
                    "declared_not_for_children_by = EXCLUDED.declared_not_for_children_by, declared_not_for_children_at = EXCLUDED.declared_not_for_children_at, " +
                    "updated_by = EXCLUDED.updated_by, integrations = EXCLUDED.integrations, updated_at = NOW()");
            p.setObject(1, w.appId);
            p.setString(2, w.active ? "ACTIVE" : "INACTIVE");
            p.setString(3, w.branding.toJSONString());
            p.setString(4, w.labels.toJSONString());
            p.setString(5, w.cleanup.toJSONString());
            p.setObject(6, w.retentionDays, Types.INTEGER);
            p.setString(7, w.declaredBy);
            p.setString(8, w.declaredAt);
            p.setString(9, actor == null ? "UNKNOWN" : actor);
            p.setString(10, w.integrations.toJSONString());
            p.executeUpdate();
        } finally {
            pool.cleanup(null, p, conn);
        }
    }

    /** The website notice: the live policy of the persona online_visitor, or null. */
    public static Notice visitorNotice(UUID fiduciaryId) throws SQLException {
        return livePolicy(fiduciaryId, PersonaRules.ONLINE_VISITOR);
    }

    /** The newest live policy naming a persona, or null. */
    public static Notice livePolicy(UUID fiduciaryId, String persona) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null; PreparedStatement p = null; ResultSet r = null;
        try {
            conn = pool.getConnection();
            p = conn.prepareStatement("SELECT id, version, jurisdiction, policy_content::text FROM consent_policies " +
                    "WHERE fiduciary_id = ? AND status = 'ACTIVE' AND effective_date <= NOW() ORDER BY effective_date DESC, created_at DESC");
            p.setObject(1, fiduciaryId);
            r = p.executeQuery();
            while (r.next()) {
                JSONObject content = (JSONObject) parse(r.getString(4));
                if (!PersonaRules.personasOf(content).contains(persona)) continue;
                Notice n = new Notice();
                n.policyId = r.getString(1); n.version = r.getString(2); n.jurisdiction = r.getString(3);
                n.content = content;
                return n;
            }
            return null;
        } finally {
            pool.cleanup(r, p, conn);
        }
    }

    /** Per language of the notice, the interface labels neither the policy nor the DPO has given. */
    public static Map<String, Set<String>> missingLabels(Widget w) throws SQLException {
        Map<String, Set<String>> missing = new TreeMap<>();
        Notice n = visitorNotice(w.fiduciaryId);
        if (n != null) WidgetLabels.missing(WidgetRules.withLabels(n.content, w.labels, false))
                .forEach((language, labels) -> missing.put(language, new TreeSet<>(labels)));
        return missing;
    }

    /** What stops the widget being active, apart from the declaration about children. */
    public static List<String> activationProblems(Widget w) throws SQLException {
        List<String> problems = new ArrayList<>();
        if (!"website".equals(w.appType)) problems.add("Only a website App can have a widget.");
        if (!"ACTIVE".equalsIgnoreCase(w.appStatus)) problems.add("The App is not active.");
        if (w.origins.isEmpty()) problems.add("The administrator has not given the App a web address.");
        Notice n = visitorNotice(w.fiduciaryId);
        if (n == null) problems.add("There is no active policy for the persona 'online_visitor'. Publish one under Policies.");
        else if (PersonaRules.mixesVisitors(PersonaRules.personasOf(n.content)))
            problems.add("Policy '" + n.policyId + "' names other personas besides 'online_visitor'. Publish a version for online visitors only.");
        missingLabels(w).forEach((language, labels) -> problems.add("Language '" + language + "' lacks interface labels: " + String.join(", ", labels) + "."));
        return problems;
    }
}
