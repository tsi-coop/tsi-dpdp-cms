package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.UUID;

/**
 * The message an affected person gets (DPDP r.7(1)): the organisation's template, then what happened, what it may mean for
 * them, what is being done, what they can do and whom to ask. The DPO's words go out as typed, in every language of the
 * template; the contact is the one in the notice, in that language where there is one.
 */
public final class BreachMessage {
    private BreachMessage() {}

    private static final DateTimeFormatter WHEN =
            DateTimeFormatter.ofPattern("d MMMM yyyy, HH:mm", Locale.ENGLISH).withZone(ZoneId.of("Asia/Kolkata"));

    /** What the DPO has said about the breach. */
    public static final class Facts {
        final String description, consequences, measures, steps;
        final Instant noticed;
        public Facts(String description, Instant noticed, String consequences, String measures, String steps) {
            this.description = description; this.noticed = noticed; this.consequences = consequences;
            this.measures = measures; this.steps = steps;
        }
    }

    /** @param templates the message by language, or null if the organisation has none for this type */
    @SuppressWarnings("unchecked")
    public static JSONObject compose(Connection conn, UUID fiduciaryId, String userId, JSONObject templates, Facts facts) {
        JSONObject out = new JSONObject();
        JSONObject by = templates == null || templates.isEmpty() ? null : templates;
        for (Object language : by == null ? java.util.Set.of("en") : by.keySet()) {
            StringBuilder m = new StringBuilder();
            if (by != null && by.get(language) != null) m.append(String.valueOf(by.get(language)).trim()).append("\n\n");
            line(m, "What happened", facts.description);
            line(m, "When it was noticed", facts.noticed == null ? null : WHEN.format(facts.noticed) + " (India time)");
            line(m, "What it may mean for you", facts.consequences);
            line(m, "What we are doing", facts.measures);
            line(m, "What you can do", facts.steps);
            line(m, "Questions", DpoContact.forPrincipal(conn, fiduciaryId, userId, String.valueOf(language)));
            out.put(language, m.toString().trim());
        }
        return out;
    }

    /** The message for one person about a reported breach; the templates unchanged if there is no such breach. */
    public static JSONObject forBreach(Connection conn, UUID fiduciaryId, String userId, UUID breachId, JSONObject templates) throws SQLException {
        try (PreparedStatement p = conn.prepareStatement("SELECT description, detected_at, consequences, risk_measures, actionable_steps " +
                "FROM breach_incidents WHERE id = ? AND fiduciary_id = ?")) {
            p.setObject(1, breachId); p.setObject(2, fiduciaryId);
            try (ResultSet r = p.executeQuery()) {
                if (!r.next()) return templates;
                return compose(conn, fiduciaryId, userId, templates,
                        new Facts(r.getString(1), r.getTimestamp(2).toInstant(), r.getString(3), r.getString(4), r.getString(5)));
            }
        }
    }

    private static void line(StringBuilder m, String label, String value) {
        if (value != null && !value.isBlank()) m.append(label).append(": ").append(value.trim()).append('\n');
    }
}
