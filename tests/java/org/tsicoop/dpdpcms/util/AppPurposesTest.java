package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AppPurposesTest {
    private static Object json(String s) { try { return new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static final String POLICY = "{'en':{'title':'T','data_processing_purposes':[{'id':'a','legal_basis':'Consent (s.6)'},{'id':'b','legal_basis':'Legitimate Use (s.7)'},{'id':'c'}]}," +
            "'hi':{'title':'H','data_processing_purposes':[{'id':'a'},{'id':'b'},{'id':'c'}]}}";

    @Test
    void everyLanguageIsLimitedAndTheRestOfTheNoticeStays() {
        JSONObject policy = (JSONObject) json(POLICY);
        JSONObject out = AppPurposes.filter(policy, Set.of("a", "c", "gone"));
        for (String lang : new String[]{"en", "hi"}) {
            assertEquals(Set.of("a", "c"), PolicyBlock.purposeIds((JSONObject) out.get(lang)), lang);
            assertNotNull(((JSONObject) out.get(lang)).get("title"));
        }
        assertEquals(json(POLICY), policy, "the original is not changed");
    }

    @Test
    void purposesNotAllowedAreNamedOnce() {
        JSONArray consents = (JSONArray) json("[{'data_point_id':'a'},{'data_point_id':'z'},{'data_point_id':'y'},{'data_point_id':'z'}]");
        assertEquals(List.of("y", "z"), AppPurposes.notAllowed(Set.of("a"), consents));
        assertEquals(List.of(), AppPurposes.notAllowed(Set.of("a", "y", "z"), consents));
    }

    @Test
    void onlyConsentPurposesCanBePaired() {
        JSONObject en = (JSONObject) ((JSONObject) json(POLICY)).get("en");
        assertTrue(AppPurposes.isConsentBased(PolicyBlock.purpose(en, "a")));
        assertFalse(AppPurposes.isConsentBased(PolicyBlock.purpose(en, "b")));
        assertTrue(AppPurposes.isConsentBased(PolicyBlock.purpose(en, "c")), "no legal basis stated counts as consent, as in the RoPA");
    }
}
