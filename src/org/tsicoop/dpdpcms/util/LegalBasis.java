package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.*;

/**
 * The legal basis a purpose rests on, from its language-neutral legal_basis_type. The legal_basis text is for people to
 * read and drives nothing. A purpose with no type rests on consent, so policies written before the field behave as before.
 */
public final class LegalBasis {
    private LegalBasis() {}

    public static final String FIELD = "legal_basis_type", CONSENT = "consent";
    public static final List<String> TYPES = List.of(CONSENT, "legitimate_use", "legal_obligation");

    private static String type(Object purpose) {
        Object t = purpose instanceof JSONObject ? ((JSONObject) purpose).get(FIELD) : null;
        return t == null ? CONSENT : String.valueOf(t);
    }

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

    /** @return what is wrong with the types in a multilingual policy: unknown values, and purposes whose type differs between languages */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        Map<String, Set<String>> seen = new LinkedHashMap<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            Object purposes = ((JSONObject) content.get(lang)).get("data_processing_purposes");
            if (!(purposes instanceof JSONArray)) continue;
            for (Object p : (JSONArray) purposes) {
                if (!(p instanceof JSONObject)) continue;
                Object id = ((JSONObject) p).get("id"), given = ((JSONObject) p).get(FIELD);
                if (given != null && !TYPES.contains(given)) problems.add("[" + lang + "] Purpose '" + id + "' has an unknown " + FIELD + ": " + given + ". Use " + String.join(", ", TYPES) + ".");
                seen.computeIfAbsent(String.valueOf(id), k -> new TreeSet<>()).add(type(p));
            }
        }
        seen.forEach((id, types) -> {
            if (types.size() > 1) problems.add("Purpose '" + id + "' has a " + FIELD + " that differs between languages: " + String.join(", ", types) + " (a missing value means consent).");
        });
        return problems;
    }
}
