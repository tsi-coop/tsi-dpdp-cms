package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.HashMap;
import java.util.Map;

/**
 * The dates the server keeps on each purpose of a consent record, and the expiry that follows from them.
 *
 * changed_at: when the answer for the purpose last changed.
 * collected_at: when the current "yes" was first given. Saving the same "yes" again, changing another purpose or
 * withdrawing does not move it; a "yes" after a withdrawal starts a new one; a purpose never granted has none.
 */
public final class ConsentDates {
    private ConsentDates() {}

    public static final String CHANGED_AT = "changed_at";
    public static final String COLLECTED_AT = "collected_at";
    private static final String GRANTED = "consent_granted";
    private static final String EXPIRY = "consent_expiry";

    /** Copies of the stored entries, keyed by purpose, with dates filled from the record's own time where they are missing. */
    @SuppressWarnings("unchecked")
    public static JSONArray completed(JSONArray stored, Instant recordedAt) {
        JSONArray out = new JSONArray();
        if (stored == null) return out;
        for (Object o : stored) {
            if (!(o instanceof JSONObject)) continue;
            JSONObject e = new JSONObject();
            e.putAll((JSONObject) o);
            if (recordedAt != null && e.get(CHANGED_AT) == null) {
                e.put(CHANGED_AT, recordedAt.toString());
                if (granted(e) && e.get(COLLECTED_AT) == null) e.put(COLLECTED_AT, recordedAt.toString());
            }
            out.add(e);
        }
        return out;
    }

    /**
     * Sets both dates and the expiry on entries about to be written. Dates sent by a caller are discarded.
     *
     * @param entries  the entries being written, with their new true/false
     * @param previous what was held before, already {@link #completed}; may be empty
     * @param block    the policy language block that carries the retention settings; may be null
     * @param action   CONSENT_GIVEN, CONSENT_WITHDRAWN or ERASURE_REQUEST
     */
    public static void apply(JSONArray entries, JSONArray previous, JSONObject block, String action, Instant now) {
        apply(entries, previous, block, action, now, Map.of());
    }

    /**
     * @param collectedSince for purposes whose new "yes" was first given earlier elsewhere (copied from a visitor), when:
     *                       signing in does not start a retention period again
     */
    @SuppressWarnings("unchecked")
    public static void apply(JSONArray entries, JSONArray previous, JSONObject block, String action, Instant now, Map<Object, String> collectedSince) {
        Map<Object, JSONObject> before = new HashMap<>();
        for (Object o : previous) before.put(((JSONObject) o).get("data_point_id"), (JSONObject) o);
        for (Object o : entries) {
            JSONObject e = (JSONObject) o;
            stamp(e, before.get(e.get("data_point_id")), now, collectedSince.get(e.get("data_point_id")));
            expiry(e, PolicyBlock.purpose(block, e.get("data_point_id")), action, now);
        }
    }

    @SuppressWarnings("unchecked")
    private static void stamp(JSONObject e, JSONObject before, Instant now, String since) {
        e.remove(CHANGED_AT);
        e.remove(COLLECTED_AT);
        boolean yes = granted(e), was = before != null && granted(before);
        Object changed = before != null && yes == was ? before.get(CHANGED_AT) : null;
        e.put(CHANGED_AT, changed != null ? changed : now.toString());
        Object collected = null;
        if (yes) collected = was && before.get(COLLECTED_AT) != null ? before.get(COLLECTED_AT) : !was && since != null ? since : now.toString();
        else if (before != null) collected = before.get(COLLECTED_AT);
        if (collected != null) e.put(COLLECTED_AT, collected);
    }

    @SuppressWarnings("unchecked")
    private static void expiry(JSONObject e, JSONObject purpose, String action, Instant now) {
        if (purpose == null) return;
        Object start = purpose.get("retention_start_event");
        boolean collection = Constants.EVENT_COLLECTION.equals(start), cessation = Constants.EVENT_CESSATION.equals(start);
        if (!collection && !cessation) return;
        Instant at;
        if (Constants.ACTION_ERASURE_REQUEST.equals(action)) {
            at = collection ? now : plusRetention(now, purpose);
        } else if (e.get(COLLECTED_AT) == null) {
            e.remove(EXPIRY);                      // never granted: nothing was collected, so nothing falls due
            return;
        } else if (collection) {
            at = plusRetention(ExpiryDates.parse((String) e.get(COLLECTED_AT)), purpose);
        } else if (granted(e)) {
            return;                                // counted from cessation, and it has not ceased
        } else {
            at = plusRetention(ExpiryDates.parse((String) e.get(CHANGED_AT)), purpose);
        }
        if (at != null) e.put(EXPIRY, at.toString());
    }

    /** @return base plus the purpose's retention period, or null if the policy gives none that can be read */
    public static Instant plusRetention(Instant base, JSONObject purpose) {
        if (base == null || purpose == null) return null;
        Object value = purpose.get("retention_duration_value"), unit = purpose.get("retention_duration_unit");
        if (!(value instanceof Number) || !(unit instanceof String)) return null;
        long n = ((Number) value).longValue();
        ZonedDateTime from = base.atZone(ZoneOffset.UTC);
        switch (((String) unit).toUpperCase()) {
            case "YEARS": return from.plusYears(n).toInstant();
            case "MONTHS": return from.plusMonths(n).toInstant();
            case "DAYS": return from.plusDays(n).toInstant();
            case "HOURS": return from.plusHours(n).toInstant();
            case "MINUTES": return from.plusMinutes(n).toInstant();
            default: return null;
        }
    }

    private static boolean granted(JSONObject e) { return Boolean.TRUE.equals(e.get(GRANTED)); }
}
