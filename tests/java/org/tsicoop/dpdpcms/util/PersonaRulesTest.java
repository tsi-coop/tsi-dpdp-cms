package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class PersonaRulesTest {

    private static JSONObject json(String s) throws Exception { return (JSONObject) new JSONParser().parse(s); }

    @Test
    void personasAreReadFromTheEnglishBlock() throws Exception {
        JSONObject c = json("{\"hi\":{\"data_subject_categories\":[\"grahak\"]},\"en\":{\"data_subject_categories\":[\"customer\",\"visitor\"]}}");
        assertEquals(Set.of("customer", "visitor"), PersonaRules.personasOf(c));
    }

    @Test
    void withoutEnglishTheFirstLanguageByCodeIsRead() throws Exception {
        JSONObject c = json("{\"ta\":{\"data_subject_categories\":[\"b\"]},\"hi\":{\"data_subject_categories\":[\"a\"]}}");
        assertEquals(Set.of("a"), PersonaRules.personasOf(c));
    }

    @Test
    void missingOrUnusableValuesGiveNoPersona() throws Exception {
        assertEquals(Set.of(), PersonaRules.personasOf(null));
        assertEquals(Set.of(), PersonaRules.personasOf(json("{}")));
        assertEquals(Set.of(), PersonaRules.personasOf(json("{\"en\":{}}")));
        assertEquals(Set.of(), PersonaRules.personasOf(json("{\"en\":{\"data_subject_categories\":\"customer\"}}")));
        assertEquals(Set.of(), PersonaRules.personasOf(json("{\"en\":{\"data_subject_categories\":[\"\",\"  \",7,null]}}")));
    }

    @Test
    void matchingIsExact() {
        assertEquals(List.of("Customer", "customers"),
                PersonaRules.unlisted(Set.of("customer", "customers", "Customer"), Set.of("customer", "visitor")));
    }

    @Test
    void aPersonaOfAnotherLivePolicyIsANewOverlap() {
        Map<String, Set<String>> others = Map.of("p-a", Set.of("customer"), "p-b", Set.of("employee"));
        assertEquals(Map.of("customer", "p-a"), PersonaRules.newOverlaps(Set.of("customer", "visitor"), Set.of(), others));
        assertTrue(PersonaRules.newOverlaps(Set.of("visitor"), Set.of(), others).isEmpty());
    }

    @Test
    void anOverlapThatTheLiveVersionAlreadyHasIsAllowed() {
        Map<String, Set<String>> others = Map.of("p-a", Set.of("customer", "employee"));
        // the live version already shares "customer"; adding "employee" is new
        assertEquals(Map.of("employee", "p-a"), PersonaRules.newOverlaps(Set.of("customer", "employee"), Set.of("customer"), others));
    }

    @Test
    void newPersonaIdsFollowAFormat() {
        assertTrue(PersonaRules.isValidNewId("customer"));
        assertTrue(PersonaRules.isValidNewId("client_contact_2"));
        for (String bad : new String[]{null, "", "a", "Customer", "client contact", "client-contact", "2nd", "x".repeat(65)})
            assertFalse(PersonaRules.isValidNewId(bad), String.valueOf(bad));
    }

    @Test
    void lookAlikeNamesAreFound() {
        Map<String, List<String>> alike = PersonaRules.lookAlikes(List.of("customer", "customers", "Client_Contact", "clientcontact", "visitor"));
        assertEquals(List.of("customers"), alike.get("customer"));
        assertEquals(List.of("clientcontact"), alike.get("Client_Contact"));
        assertFalse(alike.containsKey("visitor"));
    }

    @Test
    void aVisitorPersonaTakesAPolicyOfItsOwn() {
        assertTrue(PersonaRules.isVisitorPolicy(Set.of("online_visitor")));
        assertTrue(PersonaRules.isVisitorPolicy(Set.of("offline_visitor")));
        assertFalse(PersonaRules.isVisitorPolicy(Set.of("customer")));
        assertFalse(PersonaRules.mixesVisitors(Set.of("online_visitor")));
        assertFalse(PersonaRules.mixesVisitors(Set.of("customer", "employee")));
        assertTrue(PersonaRules.mixesVisitors(Set.of("online_visitor", "customer")));
        assertTrue(PersonaRules.mixesVisitors(Set.of("online_visitor", "offline_visitor")));
    }
}
