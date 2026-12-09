package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.time.Instant;
import java.util.*;

/**
 * Which purposes need a fresh answer after a new policy version: those added or changed, in any language, since the
 * version the person answered, and every one of them if a version that has since gone live asked for everyone to be
 * asked again. A choice carried into a later record counts from the version it was given under.
 */
public final class ReconsentRules {
    private ReconsentRules() {}

    public static final String NOT_ANSWERED = "NOT_ANSWERED", CHANGED = "CHANGED", ASK_EVERYONE_AGAIN = "ASK_EVERYONE_AGAIN";

    /** One version of a policy. wentLive is null for a version that has not been live since this was recorded. */
    public static final class Version {
        final JSONObject content; final Instant wentLive; final boolean askEveryoneAgain; final String reason;
        public Version(JSONObject content, Instant wentLive, boolean askEveryoneAgain, String reason) {
            this.content = content; this.wentLive = wentLive; this.askEveryoneAgain = askEveryoneAgain; this.reason = reason;
        }
        public java.time.Instant wentLive() { return wentLive; }
        public boolean askEveryoneAgain() { return askEveryoneAgain; }
        public String reason() { return reason; }
    }

    /**
     * @param versions      every version of the policy, by version number
     * @param purposeIds    the purposes asked about (an App's)
     * @param entries       data_point_consents of the person's current record
     * @param recordVersion the policy version of that record
     * @return one {purpose_id, why[, ask_again_reason]} per purpose that needs an answer under the active version
     */
    @SuppressWarnings("unchecked")
    public static JSONArray needed(Map<String, Version> versions, String activeVersion, Collection<String> purposeIds, JSONArray entries, String recordVersion) {
        JSONArray out = new JSONArray();
        Version active = versions.get(activeVersion);
        if (active == null) return out;
        JSONObject block = PolicyBlock.of(active.content, null);
        for (String id : purposeIds) {
            if (!LegalBasis.isConsent(PolicyBlock.purpose(block, id))) continue; // gone from the policy, or nothing to ask
            JSONObject entry = null;
            for (Object o : entries) if (o instanceof JSONObject && id.equals(((JSONObject) o).get("data_point_id"))) entry = (JSONObject) o;
            String why = null, reason = null;
            if (entry == null) {
                why = NOT_ANSWERED;
            } else {
                Object carried = entry.get(ConsentMerge.GIVEN_UNDER);
                String answered = carried == null ? recordVersion : carried.toString();
                if (activeVersion.equals(answered)) continue;
                Version old = versions.get(answered);
                if (old == null || changed(old.content, active.content, id)) {
                    why = CHANGED;
                } else {
                    Version asked = askedSince(versions.values(), old);
                    if (asked != null) { why = ASK_EVERYONE_AGAIN; reason = asked.reason; }
                }
            }
            if (why == null) continue;
            JSONObject one = new JSONObject();
            one.put("purpose_id", id);
            one.put("why", why);
            if (reason != null) one.put("ask_again_reason", reason);
            out.add(one);
        }
        return out;
    }

    /** The latest version asking everyone again that went live after {@code old} did, or null. */
    private static Version askedSince(Collection<Version> versions, Version old) {
        Version latest = null;
        for (Version v : versions) {
            if (!v.askEveryoneAgain || v.wentLive == null || (old.wentLive != null && !v.wentLive.isAfter(old.wentLive))) continue;
            if (latest == null || v.wentLive.isAfter(latest.wentLive)) latest = v;
        }
        return latest;
    }

    /** Compared in each language both versions have: adding a translation is not a change to the purpose. */
    static boolean changed(JSONObject before, JSONObject after, String purposeId) {
        boolean compared = false;
        for (Object lang : after.keySet()) {
            if (!(after.get(lang) instanceof JSONObject) || !(before.get(lang) instanceof JSONObject)) continue;
            compared = true;
            if (differs((JSONObject) before.get(lang), (JSONObject) after.get(lang), purposeId)) return true;
        }
        return !compared && differs(PolicyBlock.of(before, null), PolicyBlock.of(after, null), purposeId);
    }

    private static boolean differs(JSONObject before, JSONObject after, String purposeId) {
        return !Objects.equals(plain(PolicyBlock.purpose(before, purposeId)), plain(PolicyBlock.purpose(after, purposeId)));
    }

    /** Saying "consent" and saying nothing are the same type. */
    private static Map<Object, Object> plain(JSONObject purpose) {
        if (purpose == null) return null;
        Map<Object, Object> m = new HashMap<Object, Object>(purpose);
        if (LegalBasis.CONSENT.equals(m.get(LegalBasis.FIELD))) m.remove(LegalBasis.FIELD);
        return m;
    }
}
