package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class RetentionDueTest {
    private static final Instant RECORDED = Instant.parse("2026-11-01T00:00:00Z");

    @SuppressWarnings("unchecked")
    private static JSONObject json(Object... kv) { JSONObject o = new JSONObject(); for (int i = 0; i < kv.length; i += 2) o.put(kv[i], kv[i + 1]); return o; }
    private static JSONObject purpose(String start) { return json("retention_start_event", start, "retention_duration_value", 1L, "retention_duration_unit", "YEARS"); }
    private static JSONObject yes() { return json("consent_granted", true, "collected_at", "2026-01-01T00:00:00Z", "changed_at", "2026-01-01T00:00:00Z", "consent_expiry", "2030-01-01T00:00:00Z"); }
    private static JSONObject withdrawn() { return json("consent_granted", false, "collected_at", "2026-01-01T00:00:00Z", "changed_at", "2026-06-01T00:00:00Z"); }
    private static Instant at(JSONObject e, Long days, String start, JSONObject p) { RetentionDue.Due d = RetentionDue.of(e, days, start, p, RECORDED); return d == null ? null : d.at(); }

    @Test
    void countedFromCollection() {
        assertEquals(Instant.parse("2027-01-01T00:00:00Z"), at(yes(), null, null, purpose("COLLECTION")), "the policy's period, not the stored expiry or the record's time");
        assertEquals(Instant.parse("2026-01-31T00:00:00Z"), at(yes(), 30L, "COLLECTION", purpose("COLLECTION")), "the RoPA period for the purpose wins");
        assertEquals(Instant.parse("2027-01-01T00:00:00Z"), at(withdrawn(), null, null, purpose("COLLECTION")), "withdrawing does not move it");
    }

    @Test
    void countedFromCessation() {
        assertEquals(Instant.parse("2027-06-01T00:00:00Z"), at(withdrawn(), null, null, purpose("CESSATION")));
        assertEquals(Instant.parse("2026-07-01T00:00:00Z"), at(withdrawn(), 30L, "CESSATION", purpose("CESSATION")));
        assertEquals(Instant.parse("2026-06-01T00:00:00Z"), RetentionDue.of(withdrawn(), null, null, purpose("CESSATION"), RECORDED).since());
        assertEquals(Instant.parse("2030-01-01T00:00:00Z"), at(yes(), 30L, "CESSATION", purpose("CESSATION")), "not ceased: only a stated expiry applies");
    }

    @Test
    void neverGrantedNeverFallsDue() {
        assertNull(at(json("consent_granted", false, "changed_at", "2026-01-01T00:00:00Z", "consent_expiry", "2026-02-01T00:00:00Z"), 1L, "COLLECTION", purpose("COLLECTION")));
    }

    @Test
    void withoutDatesTheEarlierRuleStands() {
        JSONObject legacy = json("consent_granted", true, "consent_expiry", "2030-01-01T00:00:00Z");
        assertEquals(Instant.parse("2026-12-01T00:00:00Z"), at(legacy, 30L, "COLLECTION", null));
        assertEquals(Instant.parse("2030-01-01T00:00:00Z"), at(legacy, null, null, null));
        assertNull(at(json("consent_granted", true, "consent_expiry", "garbage"), null, null, null));
    }
}
