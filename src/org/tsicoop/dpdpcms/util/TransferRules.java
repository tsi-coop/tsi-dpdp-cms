package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.time.Instant;
import java.util.*;

/**
 * What is copied from a visitor to a user at sign-in, per pair of purposes:
 *
 * <pre>
 *   user has        visitor chose                               result
 *   no answer       on or off                                   the visitor's choice is copied
 *   on              switched off individually, more recently    off (a withdrawal)
 *   on              off by "essential only" or rejecting all    stays on
 *   off             on                                          stays off
 *   same answer     same answer                                 no change
 * </pre>
 *
 * Copying never switches on something the user had switched off. A visitor "yes" that no longer counts (lapsed, or for a
 * closed purpose) is not an answer to copy.
 */
public final class TransferRules {
    private TransferRules() {}

    /** A visitor answer to write on the user's record, where the user has none. */
    public static final class Copy {
        public final String purpose, visitorPurpose;
        public final boolean granted, switchedOff;
        /** For a "yes": when the visitor first gave it. */
        public final String collectedAt;
        Copy(String purpose, String visitorPurpose, boolean granted, boolean switchedOff, String collectedAt) {
            this.purpose = purpose; this.visitorPurpose = visitorPurpose; this.granted = granted; this.switchedOff = switchedOff; this.collectedAt = collectedAt;
        }
    }

    public static final class Plan {
        public final List<Copy> copies = new ArrayList<>();
        /** User purposes held "yes" which the visitor switched off one by one since: withdrawn. */
        public final List<String> withdrawals = new ArrayList<>();
    }

    /**
     * @param pairs   user purpose to visitor purpose; only these are looked at
     * @param visitor the visitor's latest answer per visitor purpose, with its dates
     * @param user    the user's latest answer per user purpose, with its dates
     * @param closed  purposes the DPO has closed
     */
    public static Plan plan(Map<String, String> pairs, Map<String, JSONObject> visitor, Map<String, JSONObject> user, Set<String> closed, Instant now) {
        Plan plan = new Plan();
        for (Map.Entry<String, String> pair : pairs.entrySet()) {
            String purpose = pair.getKey(), from = pair.getValue();
            JSONObject theirs = visitor.get(from), mine = user.get(purpose);
            if (theirs == null) continue;
            boolean yes = granted(theirs), marked = !yes && Boolean.TRUE.equals(theirs.get(ConsentMerge.SWITCHED_OFF));
            if (mine == null) {
                if (yes && (closed.contains(purpose) || closed.contains(from) || lapsed(theirs, now))) continue;
                plan.copies.add(new Copy(purpose, from, yes, marked, yes ? text(theirs, ConsentDates.COLLECTED_AT, ConsentDates.CHANGED_AT) : null));
            } else if (granted(mine) && marked && after(text(theirs, ConsentDates.CHANGED_AT, null), text(mine, ConsentDates.COLLECTED_AT, ConsentDates.CHANGED_AT))) {
                plan.withdrawals.add(purpose);
            }
        }
        return plan;
    }

    private static boolean granted(JSONObject e) { return Boolean.TRUE.equals(e.get("consent_granted")); }

    private static boolean lapsed(JSONObject e, Instant now) {
        Object expiry = e.get("consent_expiry");
        return expiry != null && ExpiryDates.isExpired(expiry.toString(), now);
    }

    private static String text(JSONObject e, String key, String otherwise) {
        Object v = e.get(key);
        if (v == null && otherwise != null) v = e.get(otherwise);
        return v == null ? null : v.toString();
    }

    /** False when either time is unknown: a withdrawal needs the visitor's "off" to be the later answer. */
    private static boolean after(String a, String b) {
        Instant x = ExpiryDates.parse(a), y = ExpiryDates.parse(b);
        return x != null && y != null && x.isAfter(y);
    }
}
