package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class OriginRulesTest {
    @Test
    void anAddressIsHttpsHostAndOptionalPortInOneForm() {
        assertEquals("https://www.example.com", OriginRules.normalize("HTTPS://WWW.Example.com/", true));
        assertEquals("https://example.com", OriginRules.normalize(" https://example.com:443 ", true));
        assertEquals("https://example.com:8443", OriginRules.normalize("https://example.com:8443", true));
    }

    @Test
    void anythingElseIsRefused() {
        for (String bad : new String[]{null, "", "example.com", "http://example.com", "https://*.example.com", "https://example.com/shop",
                "https://example.com?x=1", "https://example.com#a", "https://user@example.com", "https://", "https://exa mple.com",
                "https://example.com:0", "https://example.com:70000", "ftp://example.com", "https://example", "null"}) {
            assertNull(OriginRules.normalize(bad, false), String.valueOf(bad));
        }
    }

    @Test
    void localhostIsForNonProductionOnly() {
        assertEquals("http://localhost:3000", OriginRules.normalize("http://localhost:3000", false));
        assertEquals("https://localhost", OriginRules.normalize("https://localhost", false));
        assertEquals("http://127.0.0.1:8080", OriginRules.normalize("http://127.0.0.1:8080", false));
        assertNull(OriginRules.normalize("http://localhost:3000", true));
        assertNull(OriginRules.normalize("https://localhost", true));
        assertNull(OriginRules.normalize("https://127.0.0.1", true));
    }
}
