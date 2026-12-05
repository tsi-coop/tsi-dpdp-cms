package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** The copy table of section 6 of the design note, row by row. */
class TransferRulesTest {
    private static final Instant NOW = Instant.parse("2026-06-01T00:00:00Z");
    private static final String EARLIER = "2026-01-01T00:00:00Z", LATER = "2026-03-01T00:00:00Z";
    private static final Map<String, String> PAIRS = Map.of("c", "v");

    @SuppressWarnings("unchecked")
    private static JSONObject answer(boolean granted, String at, Object... more) {
        JSONObject e = new JSONObject();
        e.put("consent_granted", granted);
        e.put("changed_at", at);
        if (granted) e.put("collected_at", at);
        for (int i = 0; i < more.length; i += 2) e.put(more[i], more[i + 1]);
        return e;
    }
    private static JSONObject yes(String at) { return answer(true, at); }
    private static JSONObject no(String at) { return answer(false, at); }
    private static JSONObject switchedOff(String at) { return answer(false, at, "switched_off_individually", true); }

    private static TransferRules.Plan plan(JSONObject visitor, JSONObject user) {
        return TransferRules.plan(PAIRS, visitor == null ? Map.of() : Map.of("v", visitor), user == null ? Map.of() : Map.of("c", user), Set.of(), NOW);
    }
    private static TransferRules.Copy copied(JSONObject visitor) {
        TransferRules.Plan p = plan(visitor, null);
        assertTrue(p.withdrawals.isEmpty());
        assertEquals(1, p.copies.size());
        return p.copies.get(0);
    }
    private static void nothing(JSONObject visitor, JSONObject user) {
        TransferRules.Plan p = plan(visitor, user);
        assertTrue(p.copies.isEmpty(), "copied");
        assertTrue(p.withdrawals.isEmpty(), "withdrawn");
    }

    @Test
    void noAnswerAndAVisitorYesIsCopiedWithTheDateTheVisitorGaveIt() {
        TransferRules.Copy c = copied(answer(true, LATER, "collected_at", EARLIER));
        assertEquals("c", c.purpose);
        assertEquals("v", c.visitorPurpose);
        assertTrue(c.granted);
        assertEquals(EARLIER, c.collectedAt);
        assertFalse(c.switchedOff);
    }

    @Test
    void noAnswerAndAVisitorNoIsCopiedWithItsMark() {
        TransferRules.Copy plain = copied(no(EARLIER));
        assertFalse(plain.granted);
        assertFalse(plain.switchedOff);
        assertNull(plain.collectedAt);
        assertTrue(copied(switchedOff(EARLIER)).switchedOff);
    }

    @Test
    void aYesStaysOnUnlessTheVisitorSwitchedThatPurposeOffLater() {
        assertEquals(List.of("c"), plan(switchedOff(LATER), yes(EARLIER)).withdrawals);
        assertTrue(plan(switchedOff(LATER), yes(EARLIER)).copies.isEmpty());
        nothing(switchedOff(EARLIER), yes(LATER));                         // the user's yes is the later answer
        nothing(switchedOff(LATER), yes(LATER));
    }

    @Test
    void essentialOnlyOrRejectingAllDoesNotTakeAYesAway() {
        nothing(no(LATER), yes(EARLIER));
    }

    @Test
    void theLaterAnswerIsJudgedByWhenTheYesWasFirstGiven() {
        // Copied from a visitor: the record changed late, but the person said yes early.
        JSONObject held = answer(true, "2026-05-01T00:00:00Z", "collected_at", EARLIER);
        assertEquals(List.of("c"), plan(switchedOff(LATER), held).withdrawals);
    }

    @Test
    void anOffWhoseTimeIsUnknownWithdrawsNothing() {
        JSONObject undated = switchedOff(LATER);
        undated.remove("changed_at");
        nothing(undated, yes(EARLIER));
    }

    @Test
    void aNoStaysOff() {
        nothing(yes(LATER), no(EARLIER));
        nothing(yes(LATER), switchedOff(EARLIER));
    }

    @Test
    void theSameAnswerChangesNothing() {
        nothing(yes(LATER), yes(EARLIER));
        nothing(no(LATER), no(EARLIER));
        nothing(switchedOff(LATER), no(EARLIER));
    }

    @Test
    void aVisitorWhoNeverAnsweredGivesNothing() {
        nothing(null, null);
        nothing(null, yes(EARLIER));
    }

    @Test
    void aVisitorYesThatNoLongerCountsIsNotCopied() {
        nothing(answer(true, EARLIER, "consent_expiry", LATER), null);
        assertTrue(TransferRules.plan(PAIRS, Map.of("v", yes(EARLIER)), Map.of(), Set.of("c"), NOW).copies.isEmpty());
        assertTrue(TransferRules.plan(PAIRS, Map.of("v", yes(EARLIER)), Map.of(), Set.of("v"), NOW).copies.isEmpty());
        assertEquals(1, TransferRules.plan(PAIRS, Map.of("v", no(EARLIER)), Map.of(), Set.of("c"), NOW).copies.size());
    }

    @Test
    void onlyPairedPurposesAreLookedAt() {
        TransferRules.Plan p = TransferRules.plan(PAIRS, Map.of("v", yes(EARLIER), "other", yes(EARLIER), "c2", yes(EARLIER)), Map.of(), Set.of(), NOW);
        assertEquals(1, p.copies.size());
        assertTrue(TransferRules.plan(Map.of(), Map.of("v", yes(EARLIER)), Map.of(), Set.of(), NOW).copies.isEmpty());
    }
}
