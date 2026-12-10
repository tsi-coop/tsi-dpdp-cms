package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.*;

/**
 * DPDP Act s.9(3): no tracking or behavioural monitoring of children, and no advertising targeted at them. A guardian's
 * consent does not lift it. A policy marks such a purpose with {@code "child_restricted": true}; for a principal who is
 * a child the CMS then takes no "yes" for it and never reports it as granted. Missing means false, so a policy that
 * does not use the field behaves as before. (Exemptions made under the Rules are not modelled yet.)
 */
public final class ChildRestriction {
    private ChildRestriction() {}

    public static final String FIELD = "child_restricted";
    /** The reason validate_consent gives when it refuses a restricted purpose for a child. */
    public static final String REASON = "RESTRICTED_FOR_CHILD";

    /** True if the purpose involves tracking, behavioural monitoring or targeted advertising. */
    public static boolean isRestricted(JSONObject purpose) {
        return purpose != null && Boolean.TRUE.equals(purpose.get(FIELD));
    }

    /** The restricted purposes of a policy, read from the "en" block, else the first. */
    public static Set<String> restricted(JSONObject content) {
        JSONObject block = PolicyBlock.of(content, null);
        Set<String> out = new LinkedHashSet<>();
        for (String id : PolicyBlock.purposeIds(block)) if (isRestricted(PolicyBlock.purpose(block, id))) out.add(id);
        return out;
    }

    /** The restricted purposes that data_point_consents grants ("consent_granted": true), each once. */
    public static List<String> grantedAmong(Set<String> restricted, JSONArray consents) {
        TreeSet<String> out = new TreeSet<>();
        if (consents != null) for (Object c : consents) {
            if (!(c instanceof JSONObject)) continue;
            Object id = ((JSONObject) c).get("data_point_id");
            if (id != null && restricted.contains(id.toString()) && Boolean.TRUE.equals(((JSONObject) c).get("consent_granted"))) out.add(id.toString());
        }
        return new ArrayList<>(out);
    }

    /**
     * What stops a new policy version: a value that is not true or false, a value that differs between languages, and a
     * restricted purpose that does not rest on consent (the CMS can only hold back what it is asked to validate).
     */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        Map<String, Set<Boolean>> seen = new LinkedHashMap<>();
        Set<String> notConsent = new LinkedHashSet<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            Object purposes = ((JSONObject) content.get(lang)).get("data_processing_purposes");
            if (!(purposes instanceof JSONArray)) continue;
            for (Object p : (JSONArray) purposes) {
                if (!(p instanceof JSONObject)) continue;
                String id = String.valueOf(((JSONObject) p).get("id"));
                Object v = ((JSONObject) p).get(FIELD);
                if (v != null && !(v instanceof Boolean)) problems.add("[" + lang + "] Purpose '" + id + "' has a " + FIELD + " that is not true or false: " + v + ".");
                seen.computeIfAbsent(id, k -> new TreeSet<>()).add(Boolean.TRUE.equals(v));
                if (Boolean.TRUE.equals(v) && !LegalBasis.isConsent((JSONObject) p)) notConsent.add(id);
            }
        }
        seen.forEach((id, vs) -> {
            if (vs.size() > 1) problems.add("Purpose '" + id + "' has a " + FIELD + " that differs between languages (a missing value means false).");
        });
        for (String id : notConsent) problems.add("Purpose '" + id + "' is " + FIELD + " but does not rest on consent. Tracking, behavioural monitoring and targeted advertising rest on consent, so the CMS can hold them back for a child.");
        return problems;
    }

    /** What is worth knowing but does not stop a version: a restricted purpose marked mandatory, which a child can then never give. */
    public static List<String> warnings(JSONObject content) {
        List<String> warnings = new ArrayList<>();
        JSONObject block = PolicyBlock.of(content, null);
        for (String id : PolicyBlock.purposeIds(block)) {
            JSONObject p = PolicyBlock.purpose(block, id);
            if (isRestricted(p) && Boolean.TRUE.equals(p.get("is_mandatory_for_service"))) {
                warnings.add("Purpose '" + id + "' is " + FIELD + " and mandatory for the service: a child can never give it, so a child cannot use the service.");
            }
        }
        return warnings;
    }
}
