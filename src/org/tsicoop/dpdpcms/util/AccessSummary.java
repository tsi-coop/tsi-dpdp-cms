package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * A first draft of the summary a person is owed on asking for access (DPDP s.11(1)), in plain English, from what the CMS
 * holds: their consent records, the policy versions they answered and the RoPA. It lists kinds of data, not the data
 * itself, which the CMS does not hold. The DPO checks and completes it before the person sees it.
 */
public final class AccessSummary {
    private AccessSummary() {}

    private static final ZoneId INDIA = ZoneId.of("Asia/Kolkata");
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.ENGLISH);

    public static String draft(Connection conn, UUID fiduciaryId, String userId, String reference) throws SQLException {
        StringBuilder out = new StringBuilder("Summary of your personal data (request " + reference + ")\n"
                + "Prepared on " + DAY.format(LocalDate.now(INDIA)) + ".\n");
        Set<String> listed = new HashSet<>();
        int n = 0;
        // The latest record under each policy the person has answered.
        try (PreparedStatement p = conn.prepareStatement(
                "SELECT DISTINCT ON (r.policy_id) r.consent_mechanism, r.capture_mechanism, r.data_point_consents::text, c.policy_content::text " +
                "FROM consent_records r JOIN consent_policies c ON c.id = r.policy_id AND c.version = r.policy_version AND c.fiduciary_id = r.fiduciary_id " +
                "WHERE r.fiduciary_id = ? AND r.user_id = ? ORDER BY r.policy_id, r.timestamp DESC, r.created_at DESC")) {
            p.setObject(1, fiduciaryId); p.setString(2, userId);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    String action = r.getString(1);
                    boolean earlier = CaptureMechanism.EARLIER_CONSENT.equals(r.getString(2));
                    JSONArray entries = (JSONArray) parse(r.getString(3));
                    JSONObject content = (JSONObject) parse(r.getString(4));
                    JSONObject block = PolicyBlock.of(content, null);
                    if (entries == null || block == null) continue;
                    for (Object o : entries) {
                        JSONObject e = (JSONObject) o;
                        String id = String.valueOf(e.get("data_point_id"));
                        String choice = choice(e, action, earlier);
                        if (choice == null || !listed.add(id)) continue;
                        purpose(out, ++n, conn, fiduciaryId, block, id, choice);
                    }
                    // Uses that do not rest on consent are never recorded as a choice.
                    for (String id : LegalBasis.informationOnly(content)) {
                        if (PolicyBlock.purpose(block, id) == null || !listed.add(id)) continue;
                        purpose(out, ++n, conn, fiduciaryId, block, id, "Your consent is not needed for this use.");
                    }
                }
            }
        }
        if (n == 0) out.append("\nWe hold no record of a choice you made.\n");
        out.append("\nYou can ask us to correct or erase your data, or make a complaint, in My Rights.\n");
        return out.toString();
    }

    /** What the person chose, or null if they never agreed to this purpose. */
    private static String choice(JSONObject e, String action, boolean earlier) {
        if (Boolean.TRUE.equals(e.get("consent_granted"))) {
            Object original = e.get("original_consent_date");
            if (earlier || original != null) return "You agreed" + (original == null ? "." : " on " + day(original) + ".");
            Object since = e.get(ConsentDates.COLLECTED_AT);
            return "You agreed" + (since == null ? "." : " on " + day(since) + ".");
        }
        if (e.get(ConsentDates.COLLECTED_AT) == null) return null;
        Object changed = e.get(ConsentDates.CHANGED_AT);
        String when = changed == null ? "." : " on " + day(changed) + ".";
        return (Constants.ACTION_ERASURE_REQUEST.equals(action) ? "You asked us to erase your data" : "You withdrew your consent") + when;
    }

    private static void purpose(StringBuilder out, int number, Connection conn, UUID fiduciaryId, JSONObject block, String id, String choice)
            throws SQLException {
        JSONObject purpose = PolicyBlock.purpose(block, id);
        out.append('\n').append(number).append(". ").append(text(purpose, "name", id)).append('\n');
        if (purpose == null) { out.append("   ").append(choice).append('\n'); return; }
        line(out, "What it is for", text(purpose, "description", null));
        String clause = LegalBasis.clause(purpose);
        Object type = purpose.get(LegalBasis.FIELD);
        line(out, "Legal basis", type == null || LegalBasis.CONSENT.equals(type) ? "your consent"
                : String.valueOf(type).replace('_', ' ') + (clause == null ? "" : " (" + clause + ")"));
        line(out, "Your choice", choice);

        List<String> data = new ArrayList<>();
        for (Object c : array(purpose, "data_categories_involved")) data.add(categoryName(block, String.valueOf(c)));
        line(out, "Data used", data.isEmpty() ? "not recorded" : String.join(", ", data));

        Object value = purpose.get("retention_duration_value"), unit = purpose.get("retention_duration_unit");
        if (value != null && unit != null) {
            boolean after = Constants.EVENT_CESSATION.equals(purpose.get("retention_start_event"));
            line(out, "Kept for", value + " " + String.valueOf(unit).toLowerCase(Locale.ROOT) + (after ? " after the purpose ends" : " from when you gave it"));
        }

        // Recipients: the active RoPA entry, and any the policy names that the entry does not.
        Map<String, String> recipients = new LinkedHashMap<>();
        List<String> abroad = new ArrayList<>();
        try (PreparedStatement p = conn.prepareStatement("SELECT processors::text, cross_border_transfers::text FROM ropa_entries " +
                "WHERE fiduciary_id = ? AND status = 'active' AND source_purpose_id = ?")) {
            p.setObject(1, fiduciaryId); p.setString(2, id);
            try (ResultSet r = p.executeQuery()) {
                while (r.next()) {
                    Object processors = parse(r.getString(1)), transfers = parse(r.getString(2));
                    if (processors instanceof JSONArray) for (Object o : (JSONArray) processors) recipient(recipients, o);
                    if (transfers instanceof JSONArray) for (Object o : (JSONArray) transfers) {
                        if (!(o instanceof JSONObject)) continue;
                        JSONObject t = (JSONObject) o;
                        String to = text(t, "destination_country", "another country") + (t.get("processor") == null ? "" : " (" + t.get("processor") + ")");
                        if (!abroad.contains(to)) abroad.add(to);
                    }
                }
            }
        }
        for (Object name : array(purpose, "recipients_or_third_parties")) recipients.putIfAbsent(String.valueOf(name).toLowerCase(Locale.ROOT), String.valueOf(name));
        line(out, "Shared with", recipients.isEmpty() ? "no one recorded" : String.join("; ", recipients.values()));
        if (!abroad.isEmpty()) line(out, "Sent outside India to", String.join("; ", abroad));
    }

    private static void recipient(Map<String, String> recipients, Object o) {
        if (!(o instanceof JSONObject) || ((JSONObject) o).get("name") == null) return;
        JSONObject p = (JSONObject) o;
        String name = String.valueOf(p.get("name"));
        List<String> about = new ArrayList<>();
        if (p.get("role") != null) about.add(String.valueOf(p.get("role")));
        if (p.get("country") != null) about.add(String.valueOf(p.get("country")));
        recipients.put(name.toLowerCase(Locale.ROOT), about.isEmpty() ? name : name + " (" + String.join(", ", about) + ")");
    }

    private static String categoryName(JSONObject block, String id) {
        for (Object o : array(block, "data_categories_details")) {
            if (o instanceof JSONObject && id.equals(((JSONObject) o).get("id"))) return text((JSONObject) o, "name", id);
        }
        return id;
    }

    private static JSONArray array(JSONObject o, String key) {
        return o != null && o.get(key) instanceof JSONArray ? (JSONArray) o.get(key) : new JSONArray();
    }

    private static String text(JSONObject o, String key, String fallback) {
        Object v = o == null ? null : o.get(key);
        return v == null || v.toString().isBlank() ? fallback : v.toString().trim();
    }

    private static void line(StringBuilder out, String label, String value) {
        if (value != null) out.append("   ").append(label).append(": ").append(value).append('\n');
    }

    private static String day(Object value) {
        String v = String.valueOf(value);
        try {
            return DAY.format(v.length() == 10 ? LocalDate.parse(v) : Instant.parse(v).atZone(INDIA).toLocalDate());
        } catch (java.time.format.DateTimeParseException e) {
            return v;
        }
    }

    private static Object parse(String json) {
        try { return json == null ? null : new JSONParser().parse(json); }
        catch (ParseException e) { return null; }
    }
}
