package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.util.LinkedHashSet;
import java.util.Set;
import java.util.TreeSet;

/** Reads a language block of a policy without assuming the policy has an English one. */
public final class PolicyBlock {
    private PolicyBlock() {}

    /** The block for the language asked for, else "en", else the first by language code; null if there is none. */
    public static JSONObject of(JSONObject policy, String language) {
        if (policy == null) return null;
        if (language != null && policy.get(language) instanceof JSONObject) return (JSONObject) policy.get(language);
        if (policy.get("en") instanceof JSONObject) return (JSONObject) policy.get("en");
        TreeSet<String> codes = new TreeSet<>();
        for (Object k : policy.keySet()) if (policy.get(k) instanceof JSONObject) codes.add(String.valueOf(k));
        return codes.isEmpty() ? null : (JSONObject) policy.get(codes.first());
    }

    /** The IDs of the block's purposes. */
    public static Set<String> purposeIds(JSONObject block) {
        Set<String> ids = new LinkedHashSet<>();
        if (block == null || !(block.get("data_processing_purposes") instanceof JSONArray)) return ids;
        for (Object p : (JSONArray) block.get("data_processing_purposes")) {
            if (p instanceof JSONObject && ((JSONObject) p).get("id") instanceof String) ids.add((String) ((JSONObject) p).get("id"));
        }
        return ids;
    }

    /** The purpose with this ID in the block, or null. */
    public static JSONObject purpose(JSONObject block, Object id) {
        if (block == null || !(block.get("data_processing_purposes") instanceof JSONArray)) return null;
        for (Object p : (JSONArray) block.get("data_processing_purposes")) {
            if (p instanceof JSONObject && id != null && id.equals(((JSONObject) p).get("id"))) return (JSONObject) p;
        }
        return null;
    }
}
