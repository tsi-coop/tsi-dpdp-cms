package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;

import java.util.*;

/**
 * The notice must say how to withdraw consent, with a link, and how to complain to the Data Protection Board (DPDP Act
 * s.5(1), DPDP Rules r.3(c)). It must also give the contact of the DPO, or of the person who answers questions about the
 * person's data (s.8(9), Rule 9). Each language block carries {@code withdrawal_info}, {@code board_complaint_info},
 * {@code links.withdraw_consent_url} and {@code grievance_redressal_info}. The CMS checks that they are there, not that
 * they are true.
 */
public final class NoticeRoutes {
    private NoticeRoutes() {}

    public static final String WITHDRAWAL = "withdrawal_info", BOARD = "board_complaint_info", URL = "withdraw_consent_url",
            CONTACT = "grievance_redressal_info";

    private static final java.util.regex.Pattern EMAIL = java.util.regex.Pattern.compile("[^\\s@]+@[^\\s@]+\\.[^\\s@]+");
    private static final java.util.regex.Pattern PHONE = java.util.regex.Pattern.compile("\\+?\\d[\\d\\s().-]{6,}\\d");

    /** What stops a version being sent for review. A draft only gets these as warnings. */
    public static List<String> problems(JSONObject content) {
        List<String> problems = new ArrayList<>();
        Set<String> urls = new TreeSet<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            JSONObject block = (JSONObject) content.get(lang);
            if (blank(block.get(WITHDRAWAL))) problems.add("[" + lang + "] The notice does not say how to withdraw consent ('" + WITHDRAWAL + "').");
            if (blank(block.get(BOARD))) problems.add("[" + lang + "] The notice does not say how to complain to the Data Protection Board ('" + BOARD + "').");
            if (blank(block.get(CONTACT))) problems.add("[" + lang + "] The notice gives no contact for the DPO or for grievances ('" + CONTACT + "').");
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

    /** What only warns: a contact text with no email address or phone number in it. */
    public static List<String> warnings(JSONObject content) {
        List<String> warnings = new ArrayList<>();
        for (Object lang : new TreeSet<Object>(content.keySet())) {
            if (!(content.get(lang) instanceof JSONObject)) continue;
            Object contact = ((JSONObject) content.get(lang)).get(CONTACT);
            if (blank(contact)) continue;
            if (!hasEmailOrPhone((String) contact)) warnings.add("[" + lang + "] '" + CONTACT + "' gives no email address or phone number.");
        }
        return warnings;
    }

    static boolean hasEmailOrPhone(String text) {
        return EMAIL.matcher(text).find() || PHONE.matcher(text).find();
    }

    private static boolean blank(Object v) {
        return !(v instanceof String) || ((String) v).trim().isEmpty();
    }
}
