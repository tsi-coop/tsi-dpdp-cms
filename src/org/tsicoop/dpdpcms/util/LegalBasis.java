package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.*;

/**
 * The legal basis a purpose rests on, from its language-neutral legal_basis_type. The legal_basis text is for people to
 * read and drives nothing. A purpose with no type rests on consent, so policies written before the field behave as before;
 * a new version must give every purpose a type (see {@link #problems}).
 * A purpose that does not rest on consent names the clause of DPDP Act s.7 it relies on, and says why.
 */
public final class LegalBasis {
    private LegalBasis() {}

    public static final String FIELD = "legal_basis_type", CONSENT = "consent";
    public static final String CLAUSE = "legitimate_use_clause", JUSTIFICATION = "legitimate_use_justification";
    /** Data the principal gave voluntarily: the one s.7 clause the right to erasure covers (DPDP s.12(1)). */
    public static final String VOLUNTARILY_PROVIDED = "7(a)";
    public static final List<String> TYPES = List.of(CONSENT, "legitimate_use", "legal_obligation");
    /** The clauses of DPDP Act s.7, written as in the Act: 7(a) to 7(i). */
    public static final List<String> CLAUSES = List.of("7(a)", "7(b)", "7(c)", "7(d)", "7(e)", "7(f)", "7(g)", "7(h)", "7(i)");

    private static String type(Object purpose) {
        Object t = purpose instanceof JSONObject ? ((JSONObject) purpose).get(FIELD) : null;
        return t == null ? CONSENT : String.valueOf(t);
    }

    private static String text(Object purpose, String field) {
        Object v = purpose instanceof JSONObject ? ((JSONObject) purpose).get(field) : null;
        return v == null || v.toString().isBlank() ? null : v.toString().trim();
    }

    /** The s.7 clause of a purpose that does not rest on consent, or null. */
    public static String clause(JSONObject purpose) { return isConsent(purpose) ? null : text(purpose, CLAUSE); }

    /** Why a purpose that does not rest on consent may be processed, or null. */
    public static String justification(JSONObject purpose) { return isConsent(purpose) ? null : text(purpose, JUSTIFICATION); }

    public static boolean isConsent(JSONObject purpose) {
        return purpose != null && CONSENT.equals(type(purpose));
    }

    /** The purposes that do not rest on consent: shown for information, with no choice to record. Read from the "en" block, else the first. */
    public static Set<String> informationOnly(JSONObject content) {
        JSONObject block = PolicyBlock.of(content, null);
        Set<String> out = new LinkedHashSet<>();
        for (String id : PolicyBlock.purposeIds(block)) if (!isConsent(PolicyBlock.purpose(block, id))) out.add(id);
        return out;
    }

    /** The purposes named in data_point_consents that are in {@code informationOnly}, each once. */
    public static List<String> chosenAmong(Set<String> informationOnly, JSONArray consents) {
        TreeSet<String> out = new TreeSet<>();
        if (consents != null) for (Object c : consents) {
            Object id = c instanceof JSONObject ? ((JSONObject) c).get("data_point_id") : null;
            if (id != null && informationOnly.contains(id.toString())) out.add(id.toString());
        }
        return new ArrayList<>(out);
    }

    /**
     * What stops a new policy version: a purpose with no type or an unknown one, a purpose that does not rest on consent
     * with no s.7 clause or an unknown one, a clause on a consent purpose, and a type or clause that differs between languages.
     * Versions already approved are not checked again, so their untyped purposes still rest on consent.
     */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        Map<String, Set<String>> seen = new LinkedHashMap<>(), clauses = new LinkedHashMap<>();
        Set<String> untyped = new LinkedHashSet<>(), unclaused = new LinkedHashSet<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            Object purposes = ((JSONObject) content.get(lang)).get("data_processing_purposes");
            if (!(purposes instanceof JSONArray)) continue;
            for (Object p : (JSONArray) purposes) {
                if (!(p instanceof JSONObject)) continue;
                String id = String.valueOf(((JSONObject) p).get("id"));
                Object given = ((JSONObject) p).get(FIELD);
                String clause = text(p, CLAUSE);
                if (given == null) untyped.add(id);
                else if (!TYPES.contains(given)) problems.add("[" + lang + "] Purpose '" + id + "' has an unknown " + FIELD + ": " + given + ". Use " + String.join(", ", TYPES) + ".");
                if (clause != null && !CLAUSES.contains(clause)) problems.add("[" + lang + "] Purpose '" + id + "' has an unknown " + CLAUSE + ": " + clause + ". Use one of " + String.join(", ", CLAUSES) + ".");
                if (given != null && TYPES.contains(given) && !CONSENT.equals(given)) {
                    if (clause == null) unclaused.add(id);
                } else if (CONSENT.equals(given) && clause != null) {
                    problems.add("[" + lang + "] Purpose '" + id + "' rests on consent but gives a " + CLAUSE + ". Remove it, or change " + FIELD + ".");
                }
                seen.computeIfAbsent(id, k -> new TreeSet<>()).add(type(p));
                clauses.computeIfAbsent(id, k -> new TreeSet<>()).add(clause == null ? "(none)" : clause);
            }
        }
        for (String id : untyped) problems.add("Purpose '" + id + "' has no " + FIELD + ". Every purpose of a new version needs one: " + String.join(", ", TYPES) + ".");
        for (String id : unclaused) problems.add("Purpose '" + id + "' does not rest on consent but has no " + CLAUSE + ". Name the clause of DPDP Act s.7 it relies on: one of " + String.join(", ", CLAUSES) + ".");
        seen.forEach((id, types) -> {
            if (types.size() > 1) problems.add("Purpose '" + id + "' has a " + FIELD + " that differs between languages: " + String.join(", ", types) + " (a missing value means consent).");
        });
        clauses.forEach((id, cs) -> {
            if (cs.size() > 1 && seen.get(id).size() == 1) problems.add("Purpose '" + id + "' has a " + CLAUSE + " that differs between languages: " + String.join(", ", cs) + ".");
        });
        return problems;
    }

    /** What is worth fixing but does not stop a version: a purpose that does not rest on consent and does not say why. Read from the "en" block, else the first. */
    public static List<String> warnings(JSONObject content) {
        List<String> warnings = new ArrayList<>();
        JSONObject block = PolicyBlock.of(content, null);
        for (String id : PolicyBlock.purposeIds(block)) {
            JSONObject p = PolicyBlock.purpose(block, id);
            if (!isConsent(p) && justification(p) == null) {
                warnings.add("Purpose '" + id + "' does not rest on consent and has no " + JUSTIFICATION + ". Say why the s.7 clause applies, so the RoPA records it.");
            }
        }
        return warnings;
    }

    /** One purpose's basis, as the RoPA and the audit log show it: the type, then the clause if any (e.g. "legitimate_use 7(i)"). */
    public static String describe(JSONObject purpose) {
        String clause = clause(purpose);
        return type(purpose) + (clause == null ? "" : " " + clause);
    }

    /**
     * The purposes of both versions whose basis changed, as "id: old -> new", in the order of the new version. Purposes
     * added or removed are not listed: the policy's own history shows them. Read from the "en" block, else the first.
     */
    public static List<String> changes(JSONObject before, JSONObject after) {
        List<String> out = new ArrayList<>();
        JSONObject was = PolicyBlock.of(before, null), now = PolicyBlock.of(after, null);
        for (String id : PolicyBlock.purposeIds(now)) {
            JSONObject old = PolicyBlock.purpose(was, id);
            if (old == null) continue;
            String a = describe(old), b = describe(PolicyBlock.purpose(now, id));
            if (!a.equals(b)) out.add(id + ": " + a + " -> " + b);
        }
        return out;
    }
}
