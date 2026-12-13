package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

class DefaultNotificationMessagesTest {

    /** These go to console staff, and the console is in English. */
    private static final Set<String> STAFF_ONLY = Set.of(Constants.NOTIF_RIGHTS_ASSIGNED, Constants.NOTIF_PURGE_SLA,
            Constants.NOTIF_PURGE_OBLIGATION, Constants.NOTIF_BREACH_BOARD);

    @Test
    void everyAlertForAPrincipalHasEveryLanguage() {
        for (Map.Entry<String, Map<String, String>> alert : DefaultNotificationMessages.getAll().entrySet()) {
            if (STAFF_ONLY.contains(alert.getKey())) continue;
            assertEquals(Set.of("en", "hi", "ta", "te", "bn", "mr", "gu", "kn"), alert.getValue().keySet(), alert.getKey());
        }
    }
}
