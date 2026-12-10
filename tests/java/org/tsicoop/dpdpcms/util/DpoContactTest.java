package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DpoContactTest {
    private static JSONObject json(String s) { try { return (JSONObject) new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }

    @Test
    void theContactComesInThePersonsLanguage() {
        JSONObject p = json("{'en':{'grievance_redressal_info':' DPO: dpo@x.test '},'hi':{'grievance_redressal_info':'DPO hi: dpo@x.test'}}");
        assertEquals("DPO hi: dpo@x.test", DpoContact.fromPolicy(p, "hi"));
        assertEquals("DPO: dpo@x.test", DpoContact.fromPolicy(p, null), "trimmed; English when no language is asked");
        assertEquals("DPO: dpo@x.test", DpoContact.fromPolicy(p, "ta"), "English when the language is not in the policy");
    }

    @Test
    void aLanguageWithoutTheContactFallsBackToEnglish() {
        JSONObject p = json("{'en':{'grievance_redressal_info':'DPO: dpo@x.test'},'ta':{'title':'T'}}");
        assertEquals("DPO: dpo@x.test", DpoContact.fromPolicy(p, "ta"));
    }

    @Test
    void noContactAnywhereIsNull() {
        assertNull(DpoContact.fromPolicy(json("{'en':{'title':'T'}}"), "en"));
        assertNull(DpoContact.fromPolicy(null, "en"));
        assertNull(DpoContact.forPrincipal(null, null, "u", "en"), "no database: null, never an error");
    }
}
