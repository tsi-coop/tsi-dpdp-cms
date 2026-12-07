package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.*;
import java.util.regex.Pattern;

/**
 * Rules for personas (a policy's data_subject_categories): where they are read from, which values are valid, and
 * the rule that a persona belongs to one active policy of a fiduciary.
 */
public final class PersonaRules {
    private PersonaRules() {}

    /** The people the website widget serves, and people who walk in. */
    public static final String ONLINE_VISITOR = "online_visitor", OFFLINE_VISITOR = "offline_visitor";
    /** Every organisation has these; they cannot be removed, and each takes a policy of its own. */
    public static final List<String> BUILT_IN = List.of(ONLINE_VISITOR, OFFLINE_VISITOR);
    public static final List<String> DEFAULTS = List.of(ONLINE_VISITOR, OFFLINE_VISITOR, "customer", "employee");

    private static final Pattern NEW_ID = Pattern.compile("^[a-z][a-z0-9_]{1,63}$");

    /**
     * The personas a policy names. Read from the "en" block, else the first language by code, because some policies
     * translate the values. Matching is exact, so values are returned as written.
     */
    public static Set<String> personasOf(JSONObject policyContent) {
        Set<String> out = new LinkedHashSet<>();
        if (policyContent == null || policyContent.isEmpty()) return out;
        Object block = policyContent.get("en");
        if (block == null) {
            TreeSet<String> languages = new TreeSet<>();
            for (Object k : policyContent.keySet()) languages.add(String.valueOf(k));
            block = policyContent.get(languages.first());
        }
        if (!(block instanceof JSONObject)) return out;
        Object values = ((JSONObject) block).get("data_subject_categories");
        if (!(values instanceof JSONArray)) return out;
        for (Object v : (JSONArray) values) {
            if (v instanceof String && !((String) v).isBlank()) out.add((String) v);
        }
        return out;
    }

    /** True if a visitor persona shares the policy with any other persona, which is not allowed. */
    public static boolean mixesVisitors(Set<String> personas) {
        return personas.size() > 1 && personas.stream().anyMatch(BUILT_IN::contains);
    }

    public static boolean isVisitorPolicy(Set<String> personas) {
        return personas.stream().anyMatch(BUILT_IN::contains);
    }

    /** The personas that are not on the list, sorted. */
    public static List<String> unlisted(Set<String> personas, Set<String> listed) {
        TreeSet<String> out = new TreeSet<>(personas);
        out.removeAll(listed);
        return new ArrayList<>(out);
    }

    /**
     * Personas of the candidate version that another policy already holds, unless the live version of the same policy
     * holds them too (an existing overlap, which stays).
     *
     * @param others personas of the other policies, by policy id
     * @return persona to the id of a policy that holds it
     */
    public static Map<String, String> newOverlaps(Set<String> candidate, Set<String> liveSamePolicy, Map<String, Set<String>> others) {
        Map<String, String> out = new TreeMap<>();
        for (String persona : candidate) {
            if (liveSamePolicy.contains(persona)) continue;
            for (Map.Entry<String, Set<String>> other : new TreeMap<>(others).entrySet()) {
                if (other.getValue().contains(persona)) { out.put(persona, other.getKey()); break; }
            }
        }
        return out;
    }

    /** The format of a persona added to the list. Values seeded from existing policies are kept as they are. */
    public static boolean isValidNewId(String id) {
        return id != null && NEW_ID.matcher(id).matches();
    }

    /** Names that differ only in case, punctuation or a final "s": each name with the others that look like it. */
    public static Map<String, List<String>> lookAlikes(Collection<String> names) {
        Map<String, List<String>> groups = new HashMap<>();
        for (String n : names) {
            String key = n.toLowerCase(Locale.ROOT).replaceAll("[^\\p{L}\\p{N}]", "").replaceAll("s$", "");
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(n);
        }
        Map<String, List<String>> out = new HashMap<>();
        for (List<String> group : groups.values()) {
            if (group.size() < 2) continue;
            for (String n : group) {
                List<String> rest = new ArrayList<>(group);
                rest.remove(n);
                Collections.sort(rest);
                out.put(n, rest);
            }
        }
        return out;
    }
}
