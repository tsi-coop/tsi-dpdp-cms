package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.util.*;

/**
 * The notice must say how to withdraw consent, with a link, and how to complain to the Data Protection Board (DPDP Act
 * s.5(1), DPDP Rules r.3(c)). Each language block carries {@code withdrawal_info}, {@code board_complaint_info} and
 * {@code links.withdraw_consent_url}. The CMS checks that they are there, not that they are true.
 */
public final class NoticeRoutes {
    private NoticeRoutes() {}

    public static final String WITHDRAWAL = "withdrawal_info", BOARD = "board_complaint_info", URL = "withdraw_consent_url";

    /** What stops a version being sent for review. A draft only gets these as warnings. */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        Set<String> urls = new TreeSet<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            JSONObject block = (JSONObject) content.get(lang);
            if (blank(block.get(WITHDRAWAL))) problems.add("[" + lang + "] The notice does not say how to withdraw consent ('" + WITHDRAWAL + "').");
            if (blank(block.get(BOARD))) problems.add("[" + lang + "] The notice does not say how to complain to the Data Protection Board ('" + BOARD + "').");
            Object links = block.get("links");
            Object url = links instanceof JSONObject ? ((JSONObject) links).get(URL) : null;
            if (blank(url)) {
                problems.add("[" + lang + "] The notice gives no link for withdrawing consent ('links." + URL + "').");
            } else {
                String u = url.toString().trim();
                if (!u.startsWith("https://") && !u.startsWith("http://")) problems.add("[" + lang + "] 'links." + URL + "' is not a web address: " + u + ".");
                urls.add(u);
            }
        }
        if (urls.size() > 1) problems.add("'links." + URL + "' differs between languages: " + String.join(", ", urls) + ".");
        return problems;
    }

    private static boolean blank(Object v) {
        return !(v instanceof String) || ((String) v).trim().isEmpty();
    }
}
