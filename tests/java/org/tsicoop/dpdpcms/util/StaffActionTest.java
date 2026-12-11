package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class StaffActionTest {
    private static final String REASON = "The person phoned and asked us to delete their data.";

    @Test
    void aReasonAndAReferenceAreBothRequired() {
        assertNotNull(StaffAction.problem(null, "GRV-2026-000001"));
        assertNotNull(StaffAction.problem("too short", "GRV-2026-000001"));
        assertNotNull(StaffAction.problem("x".repeat(1001), "GRV-2026-000001"));
        assertNotNull(StaffAction.problem(REASON, null));
        assertNotNull(StaffAction.problem(REASON, "  "));
        assertNull(StaffAction.problem(REASON, "GRV-2026-000001"));
        assertNull(StaffAction.problem(REASON, "RR-2026-000042"));
    }

    @Test
    void onlyGrievanceAndRightsRequestReferencesAreAccepted() {
        assertNotNull(StaffAction.problem(REASON, "ticket 42"));
        assertNotNull(StaffAction.problem(REASON, "GRV-26-1"));
        assertNotNull(StaffAction.problem(REASON, "BRC-2026-000001"));
        assertNull(StaffAction.problem(REASON, " grv-2026-000001 "), "trimmed and upper-cased");
        assertEquals("GRV-2026-000001", StaffAction.reference(" grv-2026-000001 "));
        assertTrue(StaffAction.isGrievance("GRV-2026-000001"));
        assertFalse(StaffAction.isGrievance("RR-2026-000001"));
    }
}
