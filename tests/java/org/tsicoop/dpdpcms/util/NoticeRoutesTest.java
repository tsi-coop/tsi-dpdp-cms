package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NoticeRoutesTest {
    private static JSONObject json(String s) { try { return (JSONObject) new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static String block(String withdrawal, String board, String url, String contact) {
        return "{'withdrawal_info':" + withdrawal + ",'board_complaint_info':" + board + ",'grievance_redressal_info':" + contact +
                ",'links':{'withdraw_consent_url':" + url + "}}";
    }
    private static String block(String withdrawal, String board, String url) { return block(withdrawal, board, url, "'DPO: dpo@x.test'"); }
    private static final String OK = block("'Use Settings, Privacy.'", "'You may complain to the Board.'", "'https://x.test/consents'");

    @Test
    void aNoticeWithEveryPieceInEveryLanguagePasses() {
        assertEquals(List.of(), NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + OK + "}")));
        assertEquals(List.of(), NoticeRoutes.warnings(json("{'en':" + OK + ",'hi':" + OK + "}")));
    }

    @Test
    void eachMissingOrBlankPieceIsNamedWithItsLanguage() {
        List<String> p = NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + block("' '", "null", "'https://x.test/consents'") + "}"));
        assertEquals(2, p.size(), p.toString());
        assertTrue(p.get(0).startsWith("[hi]") && p.get(0).contains("withdraw"), p.toString());
        assertTrue(p.get(1).contains("Data Protection Board"), p.toString());
        assertEquals(4, NoticeRoutes.problems(json("{'en':{'title':'T'}}")).size(), "nothing at all: four problems");
    }

    @Test
    void theDpoContactIsRequiredInEveryLanguage() {
        List<String> p = NoticeRoutes.problems(json("{'en':" + OK + ",'ta':" + block("'a'", "'b'", "'https://x.test/consents'", "'  '") + "}"));
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).startsWith("[ta]") && p.get(0).contains("grievance_redressal_info"), p.toString());
    }

    @Test
    void aContactWithNoEmailOrPhoneOnlyWarns() {
        JSONObject c = json("{'en':" + block("'a'", "'b'", "'https://x.test/c'", "'Write to our office.'") + "}");
        assertEquals(List.of(), NoticeRoutes.problems(c), "a vague contact is not refused");
        List<String> w = NoticeRoutes.warnings(c);
        assertEquals(1, w.size(), w.toString());
        assertTrue(w.get(0).startsWith("[en]") && w.get(0).contains("no email address or phone number"), w.toString());
        assertTrue(NoticeRoutes.hasEmailOrPhone("Phone: +91 80 4455 6677"));
        assertTrue(NoticeRoutes.hasEmailOrPhone("Helpline: 1800-000-0000."));
        assertTrue(NoticeRoutes.hasEmailOrPhone("dpo@thebanyan.example"));
        assertFalse(NoticeRoutes.hasEmailOrPhone("Office hours 9 to 5, room 12"));
    }

    @Test
    void theLinkMustBeAWebAddressAndTheSameInEveryLanguage() {
        assertTrue(NoticeRoutes.problems(json("{'en':" + block("'a'", "'b'", "'javascript:alert(1)'") + "}")).get(0).contains("not a web address"));
        List<String> p = NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + block("'a'", "'b'", "'https://y.test/c'") + "}"));
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).contains("differs between languages"));
    }
}
