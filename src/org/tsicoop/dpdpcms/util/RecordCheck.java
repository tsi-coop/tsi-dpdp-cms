package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.json.simple.parser.ParseException;
import org.tsicoop.dpdpcms.framework.PoolDB;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Do the active consent records and the audit log say the same? Each record is compared with the first audit entry that
 * names it, on the choices only (dates can be corrected later). db/44.
 */
public final class RecordCheck {
    private RecordCheck() {}

    public static final String NO_ENTRY = "NO_ENTRY";
    public static final String DIFFERS = "DIFFERS";

    /** Audit entries are written a few minutes after the record, so the newest records wait for the next run. */
    public static final Duration GRACE = Duration.ofMinutes(15);
    private static final int MAX_PROBLEMS = 200;

    private static final String SQL =
            "SELECT c.id::text, c.user_id, c.data_point_consents::text, c.created_at, c.created_at >= s.since AS expected, a.context_details " +
            "FROM consent_records c CROSS JOIN record_check_start s " +
            "LEFT JOIN LATERAL (SELECT context_details FROM audit_logs a " +
            "  WHERE substring(a.context_details from '\"consent_record_id\":\"([0-9a-f-]{36})\"') = c.id::text " +
            "  AND a.audit_action IN ('CONSENT_GIVEN', 'CONSENT_WITHDRAWN', 'ERASURE_REQUEST') AND a.fiduciary_id = c.fiduciary_id " +
            "  ORDER BY a.seq LIMIT 1) a ON TRUE " +
            "WHERE c.fiduciary_id = ? AND c.is_active_consent AND c.created_at <= NOW() - make_interval(secs => ?) ORDER BY c.created_at DESC";

    /** Checks every organisation and replaces its earlier result. */
    public static void run(Duration grace) throws SQLException {
        PoolDB pool = new PoolDB(); Connection conn = null;
        try {
            conn = pool.getConnection();
            try (PreparedStatement p = conn.prepareStatement("INSERT INTO record_check_start DEFAULT VALUES ON CONFLICT DO NOTHING")) { p.executeUpdate(); }
            List<UUID> fiduciaries = new ArrayList<>();
            try (PreparedStatement p = conn.prepareStatement("SELECT id FROM fiduciaries"); ResultSet r = p.executeQuery()) {
                while (r.next()) fiduciaries.add((UUID) r.getObject(1));
            }
            for (UUID fiduciary : fiduciaries) check(conn, fiduciary, grace);
        } finally { pool.cleanup(null, null, conn); }
    }

    @SuppressWarnings("unchecked")
    private static void check(Connection conn, UUID fiduciary, Duration grace) throws SQLException {
        int matched = 0, notChecked = 0, noEntry = 0, differs = 0;
        JSONArray problems = new JSONArray();
        conn.setAutoCommit(false); // so the rows are read in pages, not all at once
        try {
            try (PreparedStatement p = conn.prepareStatement(SQL)) {
                p.setFetchSize(500);
                p.setObject(1, fiduciary);
                p.setDouble(2, grace.toMillis() / 1000.0);
                try (ResultSet r = p.executeQuery()) {
                    while (r.next()) {
                        String entry = r.getString("context_details");
                        String finding;
                        if (entry == null) {
                            if (!r.getBoolean("expected")) { notChecked++; continue; }
                            finding = NO_ENTRY; noEntry++;
                        } else if (sameChoices(r.getString(3), entry)) {
                            matched++; continue;
                        } else {
                            finding = DIFFERS; differs++;
                        }
                        if (problems.size() < MAX_PROBLEMS) {
                            JSONObject o = new JSONObject();
                            o.put("record", r.getString(1));
                            o.put("user_id", r.getString(2));
                            o.put("finding", finding);
                            o.put("at", r.getTimestamp("created_at").toInstant().toString());
                            problems.add(o);
                        }
                    }
                }
            }
            try (PreparedStatement p = conn.prepareStatement("INSERT INTO record_checks (fiduciary_id, checked_at, matched, not_checked, no_entry, differs, problems) " +
                    "VALUES (?, NOW(), ?, ?, ?, ?, ?::jsonb) ON CONFLICT (fiduciary_id) DO UPDATE SET checked_at = EXCLUDED.checked_at, matched = EXCLUDED.matched, " +
                    "not_checked = EXCLUDED.not_checked, no_entry = EXCLUDED.no_entry, differs = EXCLUDED.differs, problems = EXCLUDED.problems")) {
                p.setObject(1, fiduciary);
                p.setInt(2, matched); p.setInt(3, notChecked); p.setInt(4, noEntry); p.setInt(5, differs);
                p.setString(6, problems.toJSONString());
                p.executeUpdate();
            }
            conn.commit();
        } catch (SQLException e) {
            conn.rollback();
            throw e;
        } finally {
            conn.setAutoCommit(true);
        }
    }

    /** True if the audit entry holds the same purposes with the same yes or no as the record. */
    static boolean sameChoices(String recorded, String entry) {
        try {
            Object context = new JSONParser().parse(entry);
            if (!(context instanceof JSONObject)) return false;
            Object logged = ((JSONObject) context).get("data_point_consents");
            if (logged == null) logged = ((JSONObject) context).get("consents");
            return logged instanceof JSONArray && choices((JSONArray) new JSONParser().parse(recorded)).equals(choices((JSONArray) logged));
        } catch (ParseException e) {
            return false;
        }
    }

    private static Map<Object, Boolean> choices(JSONArray entries) {
        Map<Object, Boolean> out = new HashMap<>();
        for (Object o : entries) {
            JSONObject e = (JSONObject) o;
            out.put(e.get("data_point_id"), Boolean.TRUE.equals(e.get("consent_granted")));
        }
        return out;
    }
}
