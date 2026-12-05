package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class LegalBasisTest {
    private static JSONObject json(String s) { try { return (JSONObject) new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static JSONObject two(String en, String hi) { return json("{'en':{'data_processing_purposes':[" + en + "]},'hi':{'data_processing_purposes':[" + hi + "]}}"); }

    @Test
    void onlyTheTypeFieldDecidesAndMissingMeansConsent() {
        assertTrue(LegalBasis.isConsent(json("{'id':'a'}")));
        assertTrue(LegalBasis.isConsent(json("{'id':'a','legal_basis':'Legitimate Use (s.7)'}")), "free text never drives behaviour");
        assertTrue(LegalBasis.isConsent(json("{'id':'a','legal_basis_type':'consent'}")));
        assertFalse(LegalBasis.isConsent(json("{'id':'a','legal_basis_type':'legitimate_use'}")));
        assertFalse(LegalBasis.isConsent(json("{'id':'a','legal_basis_type':'legal_obligation'}")));
        assertEquals(Set.of("b"), LegalBasis.informationOnly(two("{'id':'a'},{'id':'b','legal_basis_type':'legal_obligation'}", "{'id':'a'},{'id':'b'}")));
    }

    @Test
    void anUnknownValueOrOneThatDiffersBetweenLanguagesIsRefused() {
        assertEquals(List.of(), LegalBasis.problems(two("{'id':'a','legal_basis_type':'consent'}", "{'id':'a'}")), "missing is consent");
        assertEquals(1, LegalBasis.problems(two("{'id':'a','legal_basis_type':'contract'}", "{'id':'a','legal_basis_type':'contract'}")).stream().filter(p -> p.contains("[en]")).count());
        List<String> differs = LegalBasis.problems(two("{'id':'a','legal_basis_type':'legitimate_use'}", "{'id':'a'}"));
        assertEquals(1, differs.size(), differs.toString());
        assertTrue(differs.get(0).contains("'a'"));
        assertFalse(LegalBasis.problems(two("{'id':'a','legal_basis_type':7}", "{'id':'a'}")).isEmpty());
    }
}
