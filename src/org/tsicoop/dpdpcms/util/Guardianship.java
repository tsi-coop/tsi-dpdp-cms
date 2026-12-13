package org.tsicoop.dpdpcms.util;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Lawful guardian of a person with a disability (DPDP Act s.9(1), Rules r.11). The rules, without the database.
 * A guardian's consent is marked on each choice it covers ({@link #CONSENT_MARK}), so the mark stays with the choice
 * when it is carried into a later record.
 */
public final class Guardianship {
    private Guardianship() {}

    public static final String PENDING = "PENDING";
    public static final String VERIFIED = "VERIFIED";
    public static final String ENDED = "ENDED";

    public static final String PARENT = "PARENT";
    public static final String LAWFUL_GUARDIAN = "LAWFUL_GUARDIAN";

    /** On a choice given by a lawful guardian: the verification log that shows who. Set by the CMS only. */
    public static final String CONSENT_MARK = "guardian_log_id";

    public static final Set<String> AUTHORITIES = Set.of("COURT", "DESIGNATED_AUTHORITY", "LOCAL_LEVEL_COMMITTEE");

    /** What a person for whom a guardian consents is told when they try with their own sign-in. */
    public static final String OWN_SIGN_IN_PROBLEM = "consent for this person has to be given by a parent or guardian, through the organisation. With your own sign-in you can withdraw consent";

    /**
     * For a child, or a person with a lawful guardian, using their own sign-in: they may switch a purpose off, not on.
     * A "yes" they already hold is removed from the request, so it is carried over as it is (not renewed, and keeping
     * who gave it).
     *
     * @param requested  data_point_consents of the request; changed in place
     * @param heldYes    purpose ids the active record already says yes to
     * @return the purpose ids the request tries to switch on
     */
    public static List<String> dropHeldYes(List<Object> requested, Set<String> heldYes) {
        List<String> added = new ArrayList<>();
        for (Iterator<Object> it = requested.iterator(); it.hasNext(); ) {
            Map<?, ?> entry = (Map<?, ?>) it.next();
            if (!Boolean.TRUE.equals(entry.get("consent_granted"))) continue;
            String id = String.valueOf(entry.get("data_point_id"));
            if (heldYes.contains(id)) it.remove(); else added.add(id);
        }
        return added;
    }

    /** The stored status, except that a guardianship past its end date has ended. Null: no guardian on record. */
    public static String effective(String stored, LocalDate validUntil, LocalDate today) {
        if (stored == null) return null;
        if (VERIFIED.equals(stored) && validUntil != null && validUntil.isBefore(today)) return ENDED;
        return stored;
    }

    /**
     * May this record_consent be taken? A pending guardianship accepts it (verification can follow); processing is
     * refused until then.
     *
     * @param status            effective status
     * @param grants            the request says yes to at least one purpose
     * @param currentGuardian   the request carries the current guardian's verification
     * @param someGuardian      the request carries a lawful guardian's verification, current or not
     * @return the problem, or null
     */
    public static String recordProblem(String status, boolean grants, boolean currentGuardian, boolean someGuardian) {
        if (VERIFIED.equals(status) && grants && !currentGuardian) {
            return "this person has a lawful guardian: consent needs the guardian's verification_log_id from record_guardian_consent";
        }
        if (someGuardian && !currentGuardian) {
            return "that guardian verification no longer applies: the guardianship has ended or another guardian is on record";
        }
        return null;
    }

    public static final String REASON_PENDING = "GUARDIAN_VERIFICATION_PENDING";
    public static final String REASON_NEEDS_GUARDIAN = "GUARDIAN_CONSENT_REQUIRED";
    public static final String REASON_ENDED = "GUARDIANSHIP_ENDED";

    /**
     * May this recorded "yes" be acted on?
     *
     * @return the reason it may not, or null
     */
    public static String processingReason(String status, boolean givenByCurrentGuardian, boolean givenByAGuardian) {
        if (status == null) return null;
        if (PENDING.equals(status)) return REASON_PENDING;
        if (VERIFIED.equals(status)) return givenByCurrentGuardian ? null : REASON_NEEDS_GUARDIAN;
        return givenByAGuardian ? REASON_ENDED : null;
    }
}
