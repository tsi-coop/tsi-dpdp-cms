package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.Set;

/** What a consent given before the Act (s.5(2)) must look like to be loaded. */
public final class EarlierConsentRules {
    private EarlierConsentRules() {}

    public static final int MAX_PEOPLE_PER_CALL = 100;
    private static final int MAX_ID_LENGTH = 255;

    /** @return what is wrong with the date the person originally agreed, or null */
    public static String dateProblem(Object value, LocalDate today) {
        if (!(value instanceof String) || ((String) value).isBlank()) return "consent_date is missing";
        LocalDate date;
        try {
            date = LocalDate.parse(((String) value).trim());
        } catch (DateTimeParseException e) {
            return "consent_date '" + value + "' is not a date in the form YYYY-MM-DD";
        }
        if (date.isAfter(today)) return "consent_date " + date + " is in the future";
        return null;
    }

    /**
     * @param person  customer_id, language, purposes [{purpose_id, consent_date}]
     * @param content the live policy, by language
     * @param closed  purposes that take no new consent
     * @return what stops this person being loaded, or null
     */
    public static String problem(JSONObject person, JSONObject content, Set<String> closed, LocalDate today) {
        Object id = person.get("customer_id");
        if (!(id instanceof String) || ((String) id).isBlank()) return "customer_id is missing";
        if (((String) id).length() > MAX_ID_LENGTH) return "customer_id is longer than " + MAX_ID_LENGTH + " characters";
        String language = language(person);
        if (!(content.get(language) instanceof JSONObject)) return "the policy has no '" + language + "' language";
        if (!(person.get("purposes") instanceof JSONArray) || ((JSONArray) person.get("purposes")).isEmpty()) return "no purpose is given";
        JSONObject block = (JSONObject) content.get(language);
        Set<String> declared = PolicyBlock.purposeIds(block);
        Set<String> informationOnly = LegalBasis.informationOnly(content);
        Set<String> seen = new HashSet<>();
        for (Object o : (JSONArray) person.get("purposes")) {
            if (!(o instanceof JSONObject) || !(((JSONObject) o).get("purpose_id") instanceof String)) return "a purpose_id is missing";
            String purpose = (String) ((JSONObject) o).get("purpose_id");
            if (!declared.contains(purpose)) return "the policy has no purpose '" + purpose + "'";
            if (!seen.add(purpose)) return "purpose '" + purpose + "' appears twice";
            if (informationOnly.contains(purpose)) return "purpose '" + purpose + "' does not rest on consent";
            if (closed.contains(purpose)) return "purpose '" + purpose + "' is closed";
            String date = dateProblem(((JSONObject) o).get("consent_date"), today);
            if (date != null) return date;
        }
        return null;
    }

    /** The language of the person's row; English if none is given. */
    public static String language(JSONObject person) {
        Object language = person.get("language");
        return language instanceof String && !((String) language).isBlank() ? ((String) language).trim().toLowerCase() : "en";
    }
}
