package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class ReconsentRulesTest {
    private static Object json(String s) { try { return new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static JSONObject content(String a, String b, String hindiB) {
        return (JSONObject) json("{'en':{'data_processing_purposes':[{'id':'a','description':'" + a + "'},{'id':'b','description':'" + b + "'},{'id':'law','legal_basis_type':'legal_obligation','description':'" + a + "'}]}," +
                "'hi':{'data_processing_purposes':[{'id':'a','description':'x'},{'id':'b','description':'" + hindiB + "'},{'id':'law','legal_basis_type':'legal_obligation'}]}}");
    }
    private static ReconsentRules.Version v(JSONObject c, String live, boolean askAll) { return new ReconsentRules.Version(c, live == null ? null : Instant.parse(live), askAll, askAll ? "A new processor" : null); }
    private static final Set<String> ALL = new LinkedHashSet<>(List.of("a", "b", "law"));
    private static final JSONArray ANSWERED = (JSONArray) json("[{'data_point_id':'a','consent_granted':true},{'data_point_id':'b','consent_granted':false}]");

    private static Map<String, String> needed(Map<String, ReconsentRules.Version> versions, String active, JSONArray entries, String recordVersion) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Object o : ReconsentRules.needed(versions, active, ALL, entries, recordVersion)) out.put((String) ((JSONObject) o).get("purpose_id"), (String) ((JSONObject) o).get("why"));
        return out;
    }

    @Test
    void nothingIsAskedForTheVersionAnsweredOrAnUnchangedLaterOne() {
        Map<String, ReconsentRules.Version> v = Map.of("1", v(content("d", "e", "f"), "2026-01-01T00:00:00Z", false), "2", v(content("d", "e", "f"), "2026-02-01T00:00:00Z", false));
        assertEquals(Map.of(), needed(v, "1", ANSWERED, "1"));
        assertEquals(Map.of(), needed(v, "2", ANSWERED, "1"));
    }

    @Test
    void aPurposeChangedInAnyLanguageOrNeverAnsweredIsAsked() {
        Map<String, ReconsentRules.Version> v = Map.of("1", v(content("d", "e", "f"), null, false), "2", v(content("d", "e", "changed"), "2026-02-01T00:00:00Z", false));
        assertEquals(Map.of("b", "CHANGED"), needed(v, "2", ANSWERED, "1"));
        assertEquals(Map.of("a", "NOT_ANSWERED", "b", "NOT_ANSWERED"), needed(v, "2", new JSONArray(), "1"), "a purpose not based on consent is never asked");
        assertEquals(Map.of("a", "CHANGED", "b", "CHANGED"), needed(v, "2", ANSWERED, "0.9"), "the answered version cannot be read");
    }

    @Test
    void statingConsentAsTheTypeIsNotAChange() {
        JSONObject plain = (JSONObject) json("{'en':{'data_processing_purposes':[{'id':'a'}]}}");
        JSONObject typed = (JSONObject) json("{'en':{'data_processing_purposes':[{'id':'a','legal_basis_type':'consent'}]},'ta':{'data_processing_purposes':[{'id':'a'}]}}");
        assertEquals(Map.of(), needed(Map.of("1", v(plain, null, false), "2", v(typed, "2026-02-01T00:00:00Z", false)), "2", ANSWERED, "1"), "nor is a new translation");
    }

    @Test
    void askEveryoneAgainReachesThoseWhoSkippedThatVersionAndStopsOnceAnswered() {
        JSONObject c = content("d", "e", "f");
        Map<String, ReconsentRules.Version> v = Map.of("1", v(c, null, false), "2", v(c, "2026-02-01T00:00:00Z", true), "3", v(c, "2026-03-01T00:00:00Z", false), "4", v(c, null, true));
        assertEquals(Map.of("a", "ASK_EVERYONE_AGAIN", "b", "ASK_EVERYONE_AGAIN"), needed(v, "3", ANSWERED, "1"));
        assertEquals(Map.of(), needed(v, "3", ANSWERED, "2"));
        JSONArray carried = (JSONArray) json("[{'data_point_id':'a','given_under_policy_version':'1'},{'data_point_id':'b'}]");
        assertEquals(Map.of("a", "ASK_EVERYONE_AGAIN"), needed(v, "3", carried, "3"), "a carried choice counts from the version it was given under");
    }
}
