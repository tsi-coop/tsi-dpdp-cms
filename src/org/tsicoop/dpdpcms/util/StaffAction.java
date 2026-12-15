package org.tsicoop.dpdpcms.util;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Rules for a withdrawal, erasure or marking as adult that console staff carry out for a data principal. The person did not
 * act themselves, so the record must say why staff did: a written reason, and the reference of the person's grievance
 * (GRV-...) or rights request (RR-...) that the DPO can read out to them. Calls from the person (Rights Portal) and from
 * Apps (API key) are not affected.
 */
public final class StaffAction {
    private StaffAction() {}

    public static final int MIN_REASON_CHARS = 10;
    public static final int MAX_REASON_CHARS = 1000;
    private static final Pattern REFERENCE = Pattern.compile("^(GRV|RR)-\\d{4}-\\d{6}$");

    /** The reference in its stored form (trimmed, upper case), or null if none was given. */
    public static String reference(String raw) {
        if (raw == null || raw.isBlank()) return null;
        return raw.trim().toUpperCase(Locale.ROOT);
    }

    public static boolean isGrievance(String reference) { return reference != null && reference.startsWith("GRV-"); }

    /** What is wrong with the reason and reference, or null if both are acceptable. Ownership is checked separately. */
    public static String problem(String reason, String reference) {
        String r = reason == null ? "" : reason.trim();
        if (r.length() < MIN_REASON_CHARS) return "A written reason of at least " + MIN_REASON_CHARS + " characters is required.";
        if (r.length() > MAX_REASON_CHARS) return "The reason may be at most " + MAX_REASON_CHARS + " characters.";
        String ref = reference(reference);
        if (ref == null) return "A 'reference' is required: the person's grievance (GRV-...) or rights request (RR-...).";
        if (!REFERENCE.matcher(ref).matches()) return "'reference' must look like GRV-2026-000123 or RR-2026-000123.";
        return null;
    }
}
