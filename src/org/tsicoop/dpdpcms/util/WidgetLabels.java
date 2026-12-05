package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.util.*;

/**
 * The interface labels of the consent widget. Each language of a policy carries its buttons and a widget_labels object;
 * English is built in. The CMS does not translate: a widget cannot be activated while a language lacks a label.
 */
public final class WidgetLabels {
    private WidgetLabels() {}

    public static final String FIELD = "widget_labels";
    private static final int MAX_CHARS = 500;

    public static final Map<String, String> LABELS = ordered(
            "close", "Close",
            "details", "Details",
            "legal_basis", "Legal basis",
            "data_used", "Data used",
            "shared_with", "Shared with",
            "retention", "Retention",
            "always_on", "Always on",
            "for_information", "For your information",
            "privacy_link", "Privacy notice",
            "language", "Language",
            "save_pending", "Your choice is being saved.",
            "guardian_message", "Consent for a child has to be given by a parent or guardian. Please contact us.");

    public static final Map<String, String> BUTTONS = ordered(
            "accept_all", "Accept all",
            "reject_all_non_essential", "Essential only",
            "manage_preferences", "Settings",
            "save_preferences", "Save");

    private static Map<String, String> ordered(String... pairs) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) m.put(pairs[i], pairs[i + 1]);
        return Collections.unmodifiableMap(m);
    }

    /** @return what is wrong with the widget_labels given; labels that are simply absent are not a problem here */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            Object labels = ((JSONObject) content.get(lang)).get(FIELD);
            if (labels == null) continue;
            if (!(labels instanceof JSONObject)) { problems.add("[" + lang + "] " + FIELD + " must be an object."); continue; }
            for (Object o : ((JSONObject) labels).entrySet()) {
                Map.Entry<?, ?> e = (Map.Entry<?, ?>) o;
                if (!LABELS.containsKey(e.getKey())) problems.add("[" + lang + "] Unknown label '" + e.getKey() + "'. Known labels: " + String.join(", ", LABELS.keySet()) + ".");
                else if (!isText(e.getValue()) || e.getValue().toString().length() > MAX_CHARS) problems.add("[" + lang + "] Label '" + e.getKey() + "' must be text of at most " + MAX_CHARS + " characters.");
            }
        }
        return problems;
    }

    private static boolean isText(Object v) { return v instanceof String && !((String) v).isBlank(); }

    /** @return per language other than English, the labels it lacks; empty when every language is complete */
    public static Map<String, List<String>> missing(JSONObject content) {
        Map<String, List<String>> out = new TreeMap<>();
        for (Object lang : content.keySet()) {
            if ("en".equals(lang) || !(content.get(lang) instanceof JSONObject)) continue;
            List<String> gaps = new ArrayList<>();
            JSONObject block = (JSONObject) content.get(lang);
            gaps(block.get(FIELD), FIELD, LABELS, gaps);
            gaps(block.get("buttons"), "buttons", BUTTONS, gaps);
            if (!gaps.isEmpty()) out.put(lang.toString(), gaps);
        }
        return out;
    }

    private static void gaps(Object given, String name, Map<String, String> wanted, List<String> out) {
        for (String key : wanted.keySet()) {
            if (!(given instanceof JSONObject) || !isText(((JSONObject) given).get(key))) out.add(name + "." + key);
        }
    }
}
