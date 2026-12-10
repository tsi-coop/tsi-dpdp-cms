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

    private static final String LU = "'legal_basis_type':'legitimate_use','legitimate_use_clause':'7(i)'";

    @Test
    void anUnknownValueOrOneThatDiffersBetweenLanguagesIsRefused() {
        assertEquals(List.of(), LegalBasis.problems(two("{'id':'a','legal_basis_type':'consent'}", "{'id':'a','legal_basis_type':'consent'}")));
        assertEquals(1, LegalBasis.problems(two("{'id':'a','legal_basis_type':'contract'}", "{'id':'a','legal_basis_type':'contract'}")).stream().filter(p -> p.contains("[en]")).count());
        List<String> differs = LegalBasis.problems(two("{'id':'a'," + LU + "}", "{'id':'a','legal_basis_type':'consent'}"));
        assertEquals(1, differs.size(), differs.toString());
        assertTrue(differs.get(0).contains("'a'") && differs.get(0).contains("differs"));
        assertFalse(LegalBasis.problems(two("{'id':'a','legal_basis_type':7}", "{'id':'a','legal_basis_type':7}")).isEmpty());
    }

    @Test
    void aNewVersionNeedsATypeOnEveryPurposeOncePerPurpose() {
        List<String> p = LegalBasis.problems(two("{'id':'a'},{'id':'b','legal_basis_type':'consent'}", "{'id':'a'},{'id':'b','legal_basis_type':'consent'}"));
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).contains("'a'") && p.get(0).contains("no legal_basis_type"));
        assertTrue(LegalBasis.isConsent(json("{'id':'a'}")), "an approved version with no type still rests on consent");
    }

    @Test
    void aPurposeNotOnConsentNamesAKnownS7ClauseAndAConsentPurposeNamesNone() {
        assertEquals(List.of(), LegalBasis.problems(two("{'id':'a'," + LU + "}", "{'id':'a'," + LU + "}")));
        List<String> none = LegalBasis.problems(two("{'id':'a','legal_basis_type':'legal_obligation'}", "{'id':'a','legal_basis_type':'legal_obligation'}"));
        assertEquals(1, none.size(), none.toString());
        assertTrue(none.get(0).contains("no legitimate_use_clause"));
        assertTrue(LegalBasis.problems(two("{'id':'a','legal_basis_type':'legitimate_use','legitimate_use_clause':'7(b)(ii)'}", "{'id':'a','legal_basis_type':'legitimate_use','legitimate_use_clause':'7(b)(ii)'}"))
                .stream().anyMatch(x -> x.contains("unknown legitimate_use_clause")));
        assertTrue(LegalBasis.problems(two("{'id':'a','legal_basis_type':'consent','legitimate_use_clause':'7(a)'}", "{'id':'a','legal_basis_type':'consent'}"))
                .stream().anyMatch(x -> x.contains("rests on consent but gives")));
        List<String> clauseDiffers = LegalBasis.problems(two("{'id':'a'," + LU + "}", "{'id':'a','legal_basis_type':'legitimate_use','legitimate_use_clause':'7(a)'}"));
        assertEquals(1, clauseDiffers.size(), clauseDiffers.toString());
        assertTrue(clauseDiffers.get(0).contains("legitimate_use_clause that differs"));
    }

    @Test
    void aMissingJustificationIsOnlyAWarning() {
        JSONObject p = two("{'id':'a'," + LU + "},{'id':'b','legal_basis_type':'consent'}", "{'id':'a'," + LU + "},{'id':'b','legal_basis_type':'consent'}");
        assertEquals(List.of(), LegalBasis.problems(p));
        List<String> w = LegalBasis.warnings(p);
        assertEquals(1, w.size(), w.toString());
        assertTrue(w.get(0).contains("'a'"));
        JSONObject justified = json("{'en':{'data_processing_purposes':[{'id':'a'," + LU + ",'legitimate_use_justification':'Employment.'}]}}");
        assertEquals(List.of(), LegalBasis.warnings(justified));
        assertEquals("7(i)", LegalBasis.clause(PolicyBlock.purpose(PolicyBlock.of(justified, null), "a")));
        assertEquals("Employment.", LegalBasis.justification(PolicyBlock.purpose(PolicyBlock.of(justified, null), "a")));
        assertNull(LegalBasis.clause(json("{'id':'b','legitimate_use_clause':'7(a)'}")), "a consent purpose has no clause");
    }

    @Test
    void aChangeOfTypeOrClauseBetweenVersionsIsListedAddedPurposesAreNot() {
        JSONObject v1 = json("{'en':{'data_processing_purposes':[{'id':'pay'},{'id':'hr'," + LU + "},{'id':'mkt','legal_basis_type':'consent'}]}}");
        JSONObject v2 = json("{'en':{'data_processing_purposes':[{'id':'pay'," + LU + "},{'id':'hr','legal_basis_type':'legitimate_use','legitimate_use_clause':'7(a)'},{'id':'mkt','legal_basis_type':'consent'},{'id':'new'," + LU + "}]}}");
        assertEquals(List.of("pay: consent -> legitimate_use 7(i)", "hr: legitimate_use 7(i) -> legitimate_use 7(a)"), LegalBasis.changes(v1, v2));
        assertEquals(List.of(), LegalBasis.changes(v2, v2));
    }
}
