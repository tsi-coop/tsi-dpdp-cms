package org.tsicoop.dpdpcms.util;

import org.junit.jupiter.api.Test;

import java.net.InetAddress;

import static org.junit.jupiter.api.Assertions.*;

class WebhookTargetRulesTest {
    private static String p(String ip) throws Exception { return WebhookTargetRules.addressProblem(InetAddress.getByName(ip)); }

    @Test
    void everyNonPublicRangeIsRefused() throws Exception {
        for (String ip : new String[]{
                "0.0.0.0", "0.1.2.3", "10.0.0.5", "127.0.0.1", "100.64.0.1", "100.127.255.254", "169.254.169.254",
                "172.16.0.1", "172.31.255.255", "192.168.1.1", "192.0.0.8", "192.0.2.10", "198.18.0.1", "198.19.255.1",
                "198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
                "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "2001:db8::1",
                "::ffff:10.0.0.5", "::ffff:169.254.169.254", "64:ff9b::a00:5", "64:ff9b::7f00:1", "2002:c0a8:0101::1"}) {
            assertNotNull(p(ip), ip + " must be refused");
        }
    }

    @Test
    void publicAddressesAreAllowed() throws Exception {
        for (String ip : new String[]{"8.8.8.8", "1.1.1.1", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1",
                "198.17.0.1", "198.20.0.1", "223.255.255.255", "2606:4700:4700::1111", "64:ff9b::808:808", "2002:0808:0808::1"}) {
            assertNull(p(ip), ip + " is public");
        }
    }

    @Test
    void theAllowListIsOptionalAndMatchesExactlyOrBySubdomain() {
        assertTrue(WebhookTargetRules.hostAllowed("anything.example.org", null));
        assertTrue(WebhookTargetRules.hostAllowed("anything.example.org", "  "));
        String list = "hooks.sunrise-books.in, *.partner.example";
        assertTrue(WebhookTargetRules.hostAllowed("hooks.sunrise-books.in", list));
        assertTrue(WebhookTargetRules.hostAllowed("HOOKS.Sunrise-Books.in.", list), "case and a trailing dot do not matter");
        assertTrue(WebhookTargetRules.hostAllowed("a.partner.example", list));
        assertTrue(WebhookTargetRules.hostAllowed("a.b.partner.example", list));
        assertFalse(WebhookTargetRules.hostAllowed("partner.example", list), "*. does not cover the bare domain");
        assertFalse(WebhookTargetRules.hostAllowed("evilpartner.example", list));
        assertFalse(WebhookTargetRules.hostAllowed("hooks.sunrise-books.in.evil.test", list));
        assertFalse(WebhookTargetRules.hostAllowed("other.sunrise-books.in", list));
    }
}
