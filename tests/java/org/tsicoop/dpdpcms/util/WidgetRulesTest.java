package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;
import org.json.simple.parser.JSONParser;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class WidgetRulesTest {

    private static JSONObject obj(String json) {
        try { return (JSONObject) new JSONParser().parse(json.replace('\'', '"')); }
        catch (Exception e) { throw new AssertionError(e); }
    }

    private static JSONArray arr(String json) { return (JSONArray) obj("{'a':" + json + "}").get("a"); }

    private static final String SAVE = "{'_func':'record_consent','policy_version':'1.0','action':'preferences','request_id':'0123456789abcdef','choices':[{'purpose_id':'p','granted':true}]%s}";

    private static String request(String extra) { return WidgetRules.requestProblem(obj(String.format(SAVE, extra))); }

    // ---- requests ----

    @Test
    void aWellFormedRequestPasses() {
        assertNull(request(""));
        assertNull(request(",'language':'hi'"));
        assertNull(WidgetRules.requestProblem(obj("{'_func':'get_config','language':'en'}")));
        assertNull(WidgetRules.requestProblem(obj("{'_func':'get_consent'}")));
    }

    @Test
    void onlyTheFourFunctionsExist() {
        for (String f : List.of("get_config", "record_consent", "get_consent", "transfer_visitor")) assertTrue(WidgetRules.isFunction(f));
        for (String f : List.of("withdraw_consent", "get_policy", "link_user", "erasure_request")) assertFalse(WidgetRules.isFunction(f));
        assertFalse(WidgetRules.isFunction(null));
        assertFalse(WidgetRules.isFunction(7L));
    }

    @Test
    void aTransferCarriesTheVisitorTokenAndNothingElse() {
        assertNull(WidgetRules.requestProblem(obj("{'_func':'transfer_visitor','visitor_token':'t'}")));
        for (String broken : List.of("{'_func':'transfer_visitor'}", "{'_func':'transfer_visitor','visitor_token':''}",
                "{'_func':'transfer_visitor','visitor_token':'t','user_id':'x'}", "{'_func':'transfer_visitor','visitor_token':7}"))
            assertNotNull(WidgetRules.requestProblem(obj(broken)), broken);
    }

    @Test
    void theBrowserCanNameNeitherThePrincipalNorAnythingTheServerSets() {
        for (String field : List.of("user_id", "fiduciary_id", "app_id", "policy_id", "capture_mechanism", "ip_address", "is_minor", "guardian_id"))
            assertNotNull(request(",'" + field + "':'x'"), field);
        assertNotNull(WidgetRules.requestProblem(obj("{'_func':'get_consent','user_id':'x'}")));
    }

    @Test
    void aSaveNeedsAUnguessableRequestIdAKnownActionAndWellFormedChoices() {
        for (String broken : List.of("'request_id':'short'", "'request_id':'has spaces 0123456789'", "'action':'link'", "'policy_version':1",
                "'choices':[]", "'choices':[{'purpose_id':'p'}]", "'choices':[{'purpose_id':'p','granted':'yes'}]",
                "'choices':[{'purpose_id':'p','granted':true,'timestamp':'x'}]",
                "'choices':[{'purpose_id':'p','granted':true},{'purpose_id':'p','granted':false}]", "'language':'english please'")) {
            JSONObject o = obj(String.format(SAVE, ""));
            o.putAll(obj("{" + broken + "}"));
            assertNotNull(WidgetRules.requestProblem(o), broken);
        }
    }

    // ---- settings ----

    private static String settings(String json) { return WidgetRules.settingsProblem(obj(json)); }

    @Test
    void goodSettingsPass() {
        assertNull(settings("{'audiences':['visitor','signed_in'],'branding':{'logo_url':'https://a.test/l.png','accent_color':'#0f766e','position':'bottom','privacy_url':'/privacy'}," +
                "'labels':{'ta':{'widget_labels':{'close':'x'},'buttons':{'accept_all':'y'}}},'cleanup':{'p':{'cookies':['_ga','_gid'],'storage_keys':['k.a']}},'anonymous_retention_days':365}"));
        assertNull(settings("{'anonymous_retention_days':null}"));
    }

    @Test
    void unsafeOrUnknownSettingsAreRefused() {
        for (String s : List.of("{'audiences':[]}", "{'audiences':['staff']}", "{'audiences':['visitor','visitor']}",
                "{'branding':{'logo_url':'http://a.test/l.png'}}", "{'branding':{'logo_url':'javascript:alert(1)'}}",
                "{'branding':{'privacy_url':'//evil.test'}}", "{'branding':{'privacy_url':'javascript:alert(1)'}}",
                "{'branding':{'accent_color':'red;}body{display:none'}}", "{'branding':{'css':'x'}}",
                "{'labels':{'ta':{'widget_labels':{'nope':'x'}}}}", "{'labels':{'ta':{'widget_labels':{'close':' '}}}}",
                "{'cleanup':{'p':{'cookies':['a=b;c']}}}", "{'cleanup':{'p':{'other':[]}}}",
                "{'anonymous_retention_days':364}", "{'anonymous_retention_days':'400'}"))
            assertNotNull(settings(s), s);
    }

    @Test
    void theDpoFillsOnlyTheLabelsAPolicyLacks() {
        JSONObject content = obj("{'en':{'title':'t'},'ta':{'widget_labels':{'close':'from policy'}}}");
        JSONObject given = obj("{'ta':{'widget_labels':{'close':'from dpo','details':'filled'}}}");
        JSONObject out = WidgetRules.withLabels(content, given, true);
        JSONObject ta = (JSONObject) ((JSONObject) out.get("ta")).get("widget_labels");
        assertEquals("from policy", ta.get("close"));
        assertEquals("filled", ta.get("details"));
        assertNotNull(ta.get("retention"), "the browser gets English where nobody gave a label");
        JSONObject checked = (JSONObject) ((JSONObject) WidgetRules.withLabels(content, given, false).get("ta")).get("widget_labels");
        assertFalse(checked.containsKey("retention"), "English is not passed off as another language when checking");
        JSONObject filled = WidgetRules.withLabels(content, null, false);
        assertNull(((JSONObject) filled.get("en")).get("widget_labels"));
    }

    // ---- what a save changes ----

    private static WidgetRules.Plan plan(String choices, String held, String version, String action) {
        return WidgetRules.plan(arr(choices), arr(held), version, "2.0", action, Instant.parse("2026-12-05T00:00:00Z"));
    }

    private static String entry(String id, boolean granted, String extra) { return "{'data_point_id':'" + id + "','consent_granted':" + granted + extra + "}"; }
    private static String choice(String id, boolean granted) { return "{'purpose_id':'" + id + "','granted':" + granted + "}"; }

    @Test
    void onToOffIsAWithdrawalAndTheRestIsRecordedOnlyIfItChanges() {
        WidgetRules.Plan p = plan("[" + choice("a", false) + "," + choice("b", true) + "," + choice("c", true) + "," + choice("d", false) + "]",
                "[" + entry("a", true, "") + "," + entry("b", true, "") + "," + entry("c", false, "") + "]", "2.0", "preferences");
        assertEquals(List.of("a"), p.withdrawals);
        assertEquals(2, p.records.size(), "b is unchanged; c changes; d is new");
        assertTrue(p.more);
    }

    @Test
    void onlyThePreferenceCentreMarksAPurposeAsSwitchedOffIndividually() {
        String held = "[" + entry("a", true, "") + "]";
        assertTrue(plan("[" + choice("a", false) + "]", held, "2.0", "preferences").switchedOff.contains("a"));
        assertTrue(plan("[" + choice("a", false) + "]", held, "2.0", "essential_only").switchedOff.isEmpty());
        WidgetRules.Plan byDefault = plan("[" + choice("b", false) + "]", held, "2.0", "preferences");
        assertNull(((JSONObject) byDefault.records.get(0)).get(ConsentMerge.SWITCHED_OFF), "a default left off is not a switch");
    }

    @Test
    void theMarkStaysWhileOffAndGoesWhenSwitchedOnAgain() {
        String held = "[" + entry("a", false, ",'" + ConsentMerge.SWITCHED_OFF + "':true") + "]";
        WidgetRules.Plan newNotice = plan("[" + choice("a", false) + "]", held, "1.0", "essential_only");
        assertEquals(true, ((JSONObject) newNotice.records.get(0)).get(ConsentMerge.SWITCHED_OFF));
        assertNull(((JSONObject) plan("[" + choice("a", true) + "]", held, "2.0", "preferences").records.get(0)).get(ConsentMerge.SWITCHED_OFF));
    }

    @Test
    void anAnswerToANewerNoticeIsRecordedEvenWhenItIsTheSame() {
        String held = "[" + entry("a", true, "") + "," + entry("b", true, ",'" + ConsentMerge.GIVEN_UNDER + "':'1.0'") + "]";
        WidgetRules.Plan p = plan("[" + choice("a", true) + "," + choice("b", true) + "]", held, "2.0", "accept_all");
        assertEquals(1, p.records.size(), "b was last answered under 1.0");
        WidgetRules.Plan off = plan("[" + choice("a", false) + "]", held, "1.0", "preferences");
        assertEquals(List.of("a"), off.withdrawals);
        assertEquals(1, off.records.size(), "the withdrawal also answers the new notice");
    }

    @Test
    void aLapsedYesGivenAgainIsRecorded() {
        String held = "[" + entry("a", true, ",'consent_expiry':'2026-01-01T00:00:00Z'") + "]";
        assertEquals(1, plan("[" + choice("a", true) + "]", held, "2.0", "accept_all").records.size());
    }
}
