package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.*;

class GuardianshipTest {
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 13);

    @Test
    void anEndDateEndsAVerifiedGuardianshipTheDayAfter() {
        assertEquals("VERIFIED", Guardianship.effective("VERIFIED", null, TODAY));
        assertEquals("VERIFIED", Guardianship.effective("VERIFIED", TODAY, TODAY));
        assertEquals("ENDED", Guardianship.effective("VERIFIED", TODAY.minusDays(1), TODAY));
        assertNull(Guardianship.effective(null, null, TODAY));
    }

    @Test
    void whatMayBeRecorded() {
        assertNotNull(Guardianship.recordProblem("VERIFIED", true, false, false), "a yes needs the guardian");
        assertNull(Guardianship.recordProblem("VERIFIED", false, false, false), "a no is always taken");
        assertNull(Guardianship.recordProblem("VERIFIED", true, true, true));
        assertNull(Guardianship.recordProblem("PENDING", true, false, false), "verification can follow");
        assertNotNull(Guardianship.recordProblem("ENDED", true, false, true), "a former guardian cannot consent");
        assertNull(Guardianship.recordProblem("ENDED", true, false, false));
        assertNull(Guardianship.recordProblem(null, true, false, false));
    }

    @Test
    void whatMayBeActedOn() {
        assertNull(Guardianship.processingReason(null, false, false));
        assertEquals("GUARDIAN_VERIFICATION_PENDING", Guardianship.processingReason("PENDING", false, false));
        assertNull(Guardianship.processingReason("VERIFIED", true, true));
        assertEquals("GUARDIAN_CONSENT_REQUIRED", Guardianship.processingReason("VERIFIED", false, false));
        assertEquals("GUARDIANSHIP_ENDED", Guardianship.processingReason("ENDED", false, true));
        assertNull(Guardianship.processingReason("ENDED", false, false), "their own consent counts again");
    }
}
