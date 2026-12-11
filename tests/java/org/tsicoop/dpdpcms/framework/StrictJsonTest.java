package org.tsicoop.dpdpcms.framework;

import org.json.simple.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Request bodies are parsed strictly: one JSON object, nothing after it, each key once. */
class StrictJsonTest {

    @Test
    void aNormalObjectStillParses() throws Exception {
        JSONObject o = JacksonUtil.parse("{\"_func\":\"list\",\"n\":5,\"a\":[1,{\"b\":true}],\"s\":\"x\"}");
        assertEquals("list", o.get("_func"));
        assertEquals(5L, o.get("n"));
        assertEquals(0, JacksonUtil.parse("  ").size(), "an empty body is an empty object, as before");
    }

    @Test
    void trailingContentDuplicateKeysAndNonObjectsAreRefused() {
        for (String bad : new String[]{
                "{\"_func\":\"x\"} trailing",
                "{\"_func\":\"x\"}{\"_func\":\"y\"}",
                "{\"_func\":\"a\",\"_func\":\"b\"}",
                "{\"a\":{\"k\":1,\"k\":2}}",
                "[1,2]",
                "\"text\"",
                "42",
                "{\"a\":1,}",
                "{'a':1}",
                "{\"a\":1"}) {
            assertThrows(Exception.class, () -> JacksonUtil.parse(bad), bad);
        }
    }
}
