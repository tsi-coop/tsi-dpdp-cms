package org.tsicoop.dpdpcms.util;

import org.json.simple.JSONObject;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class WidgetLabelsTest {
    @SuppressWarnings("unchecked")
    private static JSONObject block(Map<String, String> labels, Map<String, String> buttons) {
        JSONObject b = new JSONObject(), l = new JSONObject(), u = new JSONObject();
        l.putAll(labels); u.putAll(buttons);
        b.put("widget_labels", l); b.put("buttons", u);
        return b;
    }

    @SuppressWarnings("unchecked")
    private static JSONObject content(Object... pairs) {
        JSONObject c = new JSONObject();
        for (int i = 0; i < pairs.length; i += 2) c.put(pairs[i], pairs[i + 1]);
        return c;
    }

    @Test
    void englishIsBuiltInAndOtherLanguagesAreCheckedForEveryLabel() {
        assertEquals(Map.of(), WidgetLabels.missing(content("en", new JSONObject())));
        Map<String, List<String>> missing = WidgetLabels.missing(content("en", new JSONObject(), "hi", block(Map.of("close", "x", "details", " "), Map.of("accept_all", "y"))));
        assertTrue(missing.get("hi").contains("widget_labels.details"), "blank counts as missing");
        assertTrue(missing.get("hi").contains("buttons.save_preferences"));
        assertFalse(missing.get("hi").contains("widget_labels.close"));
        assertEquals(Map.of(), WidgetLabels.missing(content("hi", block(WidgetLabels.LABELS, WidgetLabels.BUTTONS))));
    }

    @Test
    void anUnknownKeyOrAValueThatIsNotTextIsRefused() {
        assertEquals(List.of(), WidgetLabels.problems(content("en", new JSONObject(), "hi", block(Map.of("close", "x"), Map.of()))));
        assertEquals(1, WidgetLabels.problems(content("hi", block(Map.of("clsoe", "x"), Map.of()))).size());
        assertEquals(1, WidgetLabels.problems(content("hi", block(Map.of("close", ""), Map.of()))).size());
        JSONObject wrong = new JSONObject();
        wrong.put("widget_labels", "close");
        assertEquals(1, WidgetLabels.problems(content("en", wrong)).size());
    }
}
