package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class NoticeRoutesTest {
    private static JSONObject json(String s) { try { return (JSONObject) new JSONParser().parse(s.replace('\'', '"')); } catch (Exception e) { throw new AssertionError(e); } }
    private static String block(String withdrawal, String board, String url) {
        return "{'withdrawal_info':" + withdrawal + ",'board_complaint_info':" + board + ",'links':{'withdraw_consent_url':" + url + "}}";
    }
    private static final String OK = block("'Use Settings, Privacy.'", "'You may complain to the Board.'", "'https://x.test/consents'");

    @Test
    void aNoticeWithBothRoutesInEveryLanguagePasses() {
        assertEquals(List.of(), NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + OK + "}")));
    }

    @Test
    void eachMissingOrBlankPieceIsNamedWithItsLanguage() {
        List<String> p = NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + block("' '", "null", "'https://x.test/consents'") + "}"));
        assertEquals(2, p.size(), p.toString());
        assertTrue(p.get(0).startsWith("[hi]") && p.get(0).contains("withdraw"), p.toString());
        assertTrue(p.get(1).contains("Data Protection Board"), p.toString());
        assertEquals(3, NoticeRoutes.problems(json("{'en':{'title':'T'}}")).size(), "nothing at all: three problems");
    }

    @Test
    void theLinkMustBeAWebAddressAndTheSameInEveryLanguage() {
        assertTrue(NoticeRoutes.problems(json("{'en':" + block("'a'", "'b'", "'javascript:alert(1)'") + "}")).get(0).contains("not a web address"));
        List<String> p = NoticeRoutes.problems(json("{'en':" + OK + ",'hi':" + block("'a'", "'b'", "'https://y.test/c'") + "}"));
        assertEquals(1, p.size(), p.toString());
        assertTrue(p.get(0).contains("differs between languages"));
    }
}
