package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

/** When one purpose of a stored consent record falls due. Used for both the reminder and the purge. */
public final class RetentionDue {
    private RetentionDue() {}

    /** @param since a purge request raised from this moment on already answers this due date */
    public static final class Due {
        private final Instant at, since;
        Due(Instant at, Instant since) { this.at = at; this.since = since; }
        public Instant at() { return at; }
        public Instant since() { return since; }
    }

    /**
     * @param entry      the stored data_point_consents entry
     * @param ropaDays   retention period of the active RoPA entry for this purpose in this policy, or null
     * @param ropaStart  what that period is counted from, or null
     * @param purpose    the purpose as the record's policy version declares it, or null
     * @param recordedAt when the record was written, for entries that carry no dates of their own
     * @return null if nothing falls due
     */
    public static Due of(JSONObject entry, Long ropaDays, String ropaStart, JSONObject purpose, Instant recordedAt) {
        boolean granted = Boolean.TRUE.equals(entry.get("consent_granted"));
        Instant collected = date(entry, ConsentDates.COLLECTED_AT), changed = date(entry, ConsentDates.CHANGED_AT);
        Instant stored = date(entry, "consent_expiry");
        boolean ropa = ropaDays != null && ropaDays > 0 && ropaStart != null;

        if (collected == null && changed == null) {          // written without dates (before db/30)
            Instant at = ropa && Constants.EVENT_COLLECTION.equals(ropaStart) && recordedAt != null
                    ? recordedAt.plus(ropaDays, ChronoUnit.DAYS) : stored;
            return at == null ? null : new Due(at, at);
        }
        if (collected == null) return null;                  // never granted

        Object start = ropa ? ropaStart : purpose == null ? null : purpose.get("retention_start_event");
        boolean ceased = Constants.EVENT_CESSATION.equals(start) && !granted;
        Instant base = Constants.EVENT_COLLECTION.equals(start) ? collected : ceased ? changed : null;
        Instant at = base == null ? null : ropa ? base.plus(ropaDays, ChronoUnit.DAYS) : ConsentDates.plusRetention(base, purpose);
        if (at == null) at = stored;
        return at == null ? null : new Due(at, ceased && changed != null ? changed : collected);
    }

    private static Instant date(JSONObject entry, String key) {
        Object v = entry.get(key);
        return v instanceof String ? ExpiryDates.parse((String) v) : null;
    }
}
