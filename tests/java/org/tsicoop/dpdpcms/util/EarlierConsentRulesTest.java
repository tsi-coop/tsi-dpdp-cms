package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.*;

class EarlierConsentRulesTest {
    private static final LocalDate LATER = LocalDate.of(2028, 1, 1);

    @Test
    void anEarlierConsentNeedsADateThatIsNotInTheFuture() {
        assertNull(EarlierConsentRules.dateProblem("2024-03-15", LATER));
        assertNull(EarlierConsentRules.dateProblem("2028-01-01", LATER), "today is allowed");
        assertNotNull(EarlierConsentRules.dateProblem("2026-12-15", LocalDate.of(2026, 12, 14)));
        assertNotNull(EarlierConsentRules.dateProblem("15/03/2024", LATER));
        assertNotNull(EarlierConsentRules.dateProblem("", LATER));
        assertNotNull(EarlierConsentRules.dateProblem(null, LATER));
    }
}
