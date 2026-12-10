package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ChildRestrictionTest {
    private static Object json(String s) { try { return new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static JSONObject two(String en, String hi) { return (JSONObject) json("{'en':{'data_processing_purposes':[" + en + "]},'hi':{'data_processing_purposes':[" + hi + "]}}"); }
    private static final String ADS = "{'id':'ads','legal_basis_type':'consent','child_restricted':true}";
    private static final String SVC = "{'id':'svc','legal_basis_type':'consent'}";

    @Test
    void onlyTrueRestrictsAndMissingMeansNot() {
        assertTrue(ChildRestriction.isRestricted((JSONObject) json(ADS)));
        assertFalse(ChildRestriction.isRestricted((JSONObject) json(SVC)));
        assertFalse(ChildRestriction.isRestricted((JSONObject) json("{'id':'x','child_restricted':'yes'}")));
        assertFalse(ChildRestriction.isRestricted(null));
        assertEquals(Set.of("ads"), ChildRestriction.restricted(two(ADS + "," + SVC, ADS + "," + SVC)));
    }

    @Test
    void onlyAYesForARestrictedPurposeIsCaught() {
        JSONArray c = (JSONArray) json("[{'data_point_id':'ads','consent_granted':true},{'data_point_id':'svc','consent_granted':true}]");
        assertEquals(List.of("ads"), ChildRestriction.grantedAmong(Set.of("ads"), c));
        JSONArray no = (JSONArray) json("[{'data_point_id':'ads','consent_granted':false}]");
        assertEquals(List.of(), ChildRestriction.grantedAmong(Set.of("ads"), no), "a no is always fine");
    }

    @Test
    void aNewVersionIsRefusedForABadValueALanguageMismatchOrANonConsentPurpose() {
        assertEquals(List.of(), ChildRestriction.problems(two(ADS + "," + SVC, ADS + "," + SVC)));
        assertEquals(List.of(), ChildRestriction.problems(two(SVC, "{'id':'svc','legal_basis_type':'consent','child_restricted':false}")), "missing is false");
        assertTrue(ChildRestriction.problems(two("{'id':'ads','legal_basis_type':'consent','child_restricted':'yes'}", ADS))
                .stream().anyMatch(p -> p.contains("not true or false")));
        assertTrue(ChildRestriction.problems(two(ADS, SVC.replace("svc", "ads")))
                .stream().anyMatch(p -> p.contains("differs between languages")));
        String lu = "{'id':'ads','legal_basis_type':'legitimate_use','legitimate_use_clause':'7(i)','child_restricted':true}";
        assertTrue(ChildRestriction.problems(two(lu, lu)).stream().anyMatch(p -> p.contains("does not rest on consent")));
    }

    @Test
    void aRestrictedPurposeMarkedMandatoryIsOnlyAWarning() {
        JSONObject p = two("{'id':'ads','legal_basis_type':'consent','child_restricted':true,'is_mandatory_for_service':true}",
                "{'id':'ads','legal_basis_type':'consent','child_restricted':true,'is_mandatory_for_service':true}");
        assertEquals(List.of(), ChildRestriction.problems(p));
        assertEquals(1, ChildRestriction.warnings(p).size());
        assertEquals(List.of(), ChildRestriction.warnings(two(ADS, ADS)));
    }
}
