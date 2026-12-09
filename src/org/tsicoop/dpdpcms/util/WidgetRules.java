package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.net.URI;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/** What the widget may send, what the DPO may configure, and which of a visitor's choices change anything. */
public final class WidgetRules {
    private WidgetRules() {}

    public static final String GET_CONFIG = "get_config", RECORD = "record_consent", GET_CONSENT = "get_consent";
    public static final String PREFERENCES = "preferences";
    private static final List<String> ACTIONS = List.of("accept_all", "essential_only", PREFERENCES);
    private static final Map<String, Set<String>> KEYS = Map.of(
            GET_CONFIG, Set.of("_func", "language"),
            GET_CONSENT, Set.of("_func"),
            RECORD, Set.of("_func", "choices", "policy_version", "language", "action", "request_id"));
    public static final int MAX_CHOICES = 100;
    public static final int MIN_RETENTION_DAYS = 365, MAX_RETENTION_DAYS = 36500;

    private static final Pattern LANGUAGE = Pattern.compile("[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})?");
    private static final Pattern REQUEST_ID = Pattern.compile("[A-Za-z0-9_-]{16,64}");
    private static final Pattern COLOUR = Pattern.compile("#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})");
    private static final Pattern COOKIE = Pattern.compile("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,200}");
    private static final Pattern STORAGE_KEY = Pattern.compile("[^\\p{Cntrl}]{1,200}");
    private static final List<String> POSITIONS = List.of("bottom", "bottom-left", "bottom-right");
    private static final Pattern PURPOSE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,100}");
    /** Google Consent Mode's consent types. Kept in one place so it can follow Google's changes. */
    public static final List<String> GOOGLE_TYPES = List.of("ad_storage", "ad_user_data", "ad_personalization",
            "analytics_storage", "functionality_storage", "personalization_storage", "security_storage");
    public static final String GOOGLE = "google_consent_mode";

    public static boolean isFunction(Object func) { return func instanceof String && KEYS.containsKey(func); }

    /** The request schema of each widget function: nothing but the listed fields, each of the right shape. */
    public static String requestProblem(JSONObject input) {
        String func = (String) input.get("_func");
        for (Object key : input.keySet()) if (!KEYS.get(func).contains(key)) return "Unexpected field '" + key + "'.";
        Object language = input.get("language");
        if (language != null && !(language instanceof String && LANGUAGE.matcher((String) language).matches())) return "'language' must be a language code.";
        if (!RECORD.equals(func)) return null;
        Object version = input.get("policy_version");
        if (!(version instanceof String) || ((String) version).length() > 20) return "'policy_version' is required.";
        if (!(input.get("action") instanceof String) || !ACTIONS.contains(input.get("action"))) return "'action' must be one of " + String.join(", ", ACTIONS) + ".";
        if (!(input.get("request_id") instanceof String) || !REQUEST_ID.matcher((String) input.get("request_id")).matches())
            return "'request_id' must be 16 to 64 letters, digits, '-' or '_', new for each save.";
        Object choices = input.get("choices");
        if (!(choices instanceof JSONArray) || ((JSONArray) choices).isEmpty() || ((JSONArray) choices).size() > MAX_CHOICES) return "'choices' must list 1 to " + MAX_CHOICES + " purposes.";
        Set<String> seen = new HashSet<>();
        for (Object o : (JSONArray) choices) {
            if (!(o instanceof JSONObject) || !((JSONObject) o).keySet().equals(Set.of("purpose_id", "granted"))) return "Each choice has exactly 'purpose_id' and 'granted'.";
            Object id = ((JSONObject) o).get("purpose_id");
            if (!(id instanceof String) || ((String) id).isEmpty() || ((String) id).length() > 255 || !(((JSONObject) o).get("granted") instanceof Boolean))
                return "'purpose_id' must be text and 'granted' true or false.";
            if (!seen.add((String) id)) return "Purpose '" + id + "' is listed twice.";
        }
        return null;
    }

    /** @return why these settings are not acceptable, or null. Only the settings present are checked. */
    public static String settingsProblem(JSONObject s) {
        if (s.containsKey("branding")) {
            if (!(s.get("branding") instanceof JSONObject)) return "'branding' must be an object.";
            for (Object o : ((JSONObject) s.get("branding")).entrySet()) {
                Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
                if (!(e.getValue() instanceof String) || ((String) e.getValue()).length() > 500) return "Branding values must be text of at most 500 characters.";
                String v = (String) e.getValue();
                switch (String.valueOf(e.getKey())) {
                    case "logo_url": if (!v.isEmpty() && !isHttps(v)) return "'logo_url' must be an https address."; break;
                    case "privacy_url": if (!v.isEmpty() && !isHttps(v) && !isPath(v)) return "'privacy_url' must be an https address or a path starting with '/'."; break;
                    case "accent_color": if (!v.isEmpty() && !COLOUR.matcher(v).matches()) return "'accent_color' must be a hex colour such as #0f766e."; break;
                    case "position": if (!POSITIONS.contains(v)) return "'position' must be one of " + String.join(", ", POSITIONS) + "."; break;
                    default: return "Unknown branding setting '" + e.getKey() + "'.";
                }
            }
        }
        if (s.containsKey("labels")) {
            if (!(s.get("labels") instanceof JSONObject)) return "'labels' must map a language to its labels.";
            for (Object o : ((JSONObject) s.get("labels")).entrySet()) {
                Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
                if (!LANGUAGE.matcher(String.valueOf(e.getKey())).matches() || !(e.getValue() instanceof JSONObject)) return "'labels' must map a language to its labels.";
                for (Object g : ((JSONObject) e.getValue()).entrySet()) {
                    Map.Entry<?, ?> group = (Map.Entry<?, ?>) g;
                    Map<String, String> known = WidgetLabels.FIELD.equals(group.getKey()) ? WidgetLabels.LABELS : "buttons".equals(group.getKey()) ? WidgetLabels.BUTTONS : null;
                    if (known == null || !(group.getValue() instanceof JSONObject)) return "Labels of a language are 'widget_labels' and 'buttons'.";
                    for (Object l : ((JSONObject) group.getValue()).entrySet()) {
                        Map.Entry<?, ?> label = (Map.Entry<?, ?>) l;
                        if (!known.containsKey(label.getKey()) || !(label.getValue() instanceof String) || ((String) label.getValue()).isBlank() || ((String) label.getValue()).length() > 500)
                            return "Unknown, blank or over-long label '" + label.getKey() + "'.";
                    }
                }
            }
        }
        if (s.containsKey("cleanup")) {
            if (!(s.get("cleanup") instanceof JSONObject) || ((JSONObject) s.get("cleanup")).size() > MAX_CHOICES) return "'cleanup' must map a purpose to the cookies and storage keys to clear.";
            for (Object value : ((JSONObject) s.get("cleanup")).values()) {
                if (!(value instanceof JSONObject)) return "Each cleanup entry has 'cookies' and 'storage_keys'.";
                for (Object o : ((JSONObject) value).entrySet()) {
                    Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
                    Pattern allowed = "cookies".equals(e.getKey()) ? COOKIE : "storage_keys".equals(e.getKey()) ? STORAGE_KEY : null;
                    if (allowed == null || !(e.getValue() instanceof JSONArray) || ((JSONArray) e.getValue()).size() > 50) return "Each cleanup entry has 'cookies' and 'storage_keys', at most 50 of each.";
                    for (Object name : (JSONArray) e.getValue()) if (!(name instanceof String) || !allowed.matcher((String) name).matches()) return "Not a usable name to clear: " + name;
                }
            }
        }
        if (s.containsKey("integrations")) {
            String problem = integrationsProblem(s.get("integrations"));
            if (problem != null) return problem;
        }
        Object days = s.get("anonymous_retention_days");
        if (days != null && (!(days instanceof Long || days instanceof Integer) || ((Number) days).longValue() < MIN_RETENTION_DAYS || ((Number) days).longValue() > MAX_RETENTION_DAYS))
            return "'anonymous_retention_days' must be blank, or " + MIN_RETENTION_DAYS + " to " + MAX_RETENTION_DAYS + " days.";
        return null;
    }

    /** The shape of the integrations setting. Whether the purposes exist is checked against the notice by the caller. */
    public static String integrationsProblem(Object value) {
        if (!(value instanceof JSONObject)) return "'integrations' must be an object.";
        for (Object o : ((JSONObject) value).entrySet()) {
            Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
            if (!GOOGLE.equals(e.getKey())) return "Unknown integration '" + e.getKey() + "'.";
            if (!(e.getValue() instanceof JSONObject)) return "'" + GOOGLE + "' must be an object with 'enabled' and 'map'.";
            JSONObject g = (JSONObject) e.getValue();
            for (Object k : g.keySet()) if (!"enabled".equals(k) && !"map".equals(k)) return "Unknown setting '" + k + "' for " + GOOGLE + ".";
            if (!(g.get("enabled") instanceof Boolean)) return "'enabled' must be true or false.";
            if (!(g.get("map") instanceof JSONObject) || ((JSONObject) g.get("map")).size() > MAX_CHOICES) return "'map' must map a purpose to a list of Google consent types.";
            for (Object m : ((JSONObject) g.get("map")).entrySet()) {
                Map.Entry<?, ?> entry = (Map.Entry<?, ?>) m;
                if (!(entry.getKey() instanceof String) || !PURPOSE_ID.matcher((String) entry.getKey()).matches()) return "Not a purpose id: " + entry.getKey();
                if (!(entry.getValue() instanceof JSONArray) || ((JSONArray) entry.getValue()).size() > GOOGLE_TYPES.size())
                    return "Purpose '" + entry.getKey() + "' must map to a list of Google consent types (empty for no Google signal).";
                Set<Object> seen = new HashSet<>();
                for (Object type : (JSONArray) entry.getValue()) {
                    if (!GOOGLE_TYPES.contains(type)) return "Not a Google consent type: " + type + ". Use " + String.join(", ", GOOGLE_TYPES) + ".";
                    if (!seen.add(type)) return "Google consent type '" + type + "' is listed twice for '" + entry.getKey() + "'.";
                }
            }
        }
        return null;
    }

    /** The mapped purposes that the notice does not have. */
    public static List<String> unknownPurposes(Object integrations, Set<String> noticePurposes) {
        List<String> out = new ArrayList<>();
        if (!(integrations instanceof JSONObject) || !(((JSONObject) integrations).get(GOOGLE) instanceof JSONObject)) return out;
        Object map = ((JSONObject) ((JSONObject) integrations).get(GOOGLE)).get("map");
        if (map instanceof JSONObject) for (Object id : ((JSONObject) map).keySet()) if (!noticePurposes.contains(id)) out.add((String) id);
        Collections.sort(out);
        return out;
    }

    private static boolean isHttps(String v) {
        try {
            URI u = new URI(v);
            return "https".equals(u.getScheme()) && u.getHost() != null && u.getUserInfo() == null;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isPath(String v) { return v.startsWith("/") && !v.startsWith("//") && v.indexOf('\\') < 0 && v.chars().noneMatch(c -> c <= ' '); }

    /** A copy of the policy content with the DPO's labels filled in where the policy gives none. */
    @SuppressWarnings("unchecked")
    public static JSONObject withLabels(JSONObject content, JSONObject overrides, boolean englishBuiltIn) {
        JSONObject out = new JSONObject();
        for (Object o : content.entrySet()) {
            Map.Entry<Object, Object> e = (Map.Entry<Object, Object>) o;
            if (!(e.getValue() instanceof JSONObject)) { out.put(e.getKey(), e.getValue()); continue; }
            JSONObject block = new JSONObject();
            block.putAll((JSONObject) e.getValue());
            Object given = overrides == null ? null : overrides.get(e.getKey());
            for (String group : List.of(WidgetLabels.FIELD, "buttons")) {
                JSONObject merged = new JSONObject();
                if (englishBuiltIn) merged.putAll(WidgetLabels.FIELD.equals(group) ? WidgetLabels.LABELS : WidgetLabels.BUTTONS);
                if (given instanceof JSONObject && ((JSONObject) given).get(group) instanceof JSONObject) merged.putAll((JSONObject) ((JSONObject) given).get(group));
                if (block.get(group) instanceof JSONObject) {
                    for (Object l : ((JSONObject) block.get(group)).entrySet()) {
                        Map.Entry<?, ?> label = (Map.Entry<?, ?>) l;
                        if (label.getValue() instanceof String && !((String) label.getValue()).isBlank()) merged.put(label.getKey(), label.getValue());
                    }
                }
                if (!merged.isEmpty()) block.put(group, merged);
            }
            out.put(e.getKey(), block);
        }
        return out;
    }

    /** What a save changes, given the visitor's latest record. */
    public static final class Plan {
        /** Purposes held "yes" and now "no": they take the withdrawal path, whatever the policy version. */
        public final List<String> withdrawals = new ArrayList<>();
        /** The other choices to record under the active version: new ones, changed ones and ones answering a newer version. */
        public final JSONArray records = new JSONArray();
        /** Among the withdrawals, those switched off one by one. */
        public final Set<String> switchedOff = new LinkedHashSet<>();
        /** True if the request holds anything besides withdrawals. */
        public boolean more;
    }

    /**
     * @param choices        {purpose_id, granted} as validated
     * @param held           data_point_consents of the visitor's latest record; may be empty
     * @param recordVersion  policy version of that record, or null
     * @param activeVersion  the policy's active version
     * @param now            to tell whether a held "yes" has lapsed, so that giving it again is recorded
     */
    @SuppressWarnings("unchecked")
    public static Plan plan(JSONArray choices, JSONArray held, String recordVersion, String activeVersion, String action, Instant now) {
        Plan plan = new Plan();
        Map<Object, JSONObject> before = new HashMap<>();
        for (Object o : held) if (o instanceof JSONObject) before.put(((JSONObject) o).get("data_point_id"), (JSONObject) o);
        for (Object o : choices) {
            JSONObject c = (JSONObject) o;
            String id = (String) c.get("purpose_id");
            boolean granted = (Boolean) c.get("granted");
            JSONObject had = before.get(id);
            boolean hadYes = had != null && Boolean.TRUE.equals(had.get("consent_granted"));
            String answered = had == null ? null : had.get(ConsentMerge.GIVEN_UNDER) == null ? recordVersion : had.get(ConsentMerge.GIVEN_UNDER).toString();
            boolean newerNotice = had != null && !activeVersion.equals(answered);
            Object expiry = had == null ? null : had.get("consent_expiry");
            boolean lapsed = hadYes && expiry != null && ExpiryDates.isExpired(expiry.toString(), now);
            boolean withdrawal = hadYes && !granted;
            if (withdrawal) {
                plan.withdrawals.add(id);
                if (PREFERENCES.equals(action)) plan.switchedOff.add(id);
            } else {
                plan.more = true;
            }
            // A withdrawal made on the current notice also answers that notice.
            if (withdrawal ? !newerNotice : had != null && hadYes == granted && !newerNotice && !lapsed) continue;
            JSONObject e = new JSONObject();
            e.put("data_point_id", id);
            e.put("consent_granted", granted);
            if (!granted && (plan.switchedOff.contains(id) || (had != null && Boolean.TRUE.equals(had.get(ConsentMerge.SWITCHED_OFF))))) e.put(ConsentMerge.SWITCHED_OFF, true);
            plan.records.add(e);
        }
        return plan;
    }
}
