package org.tsicoop.dpdpcms.util;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.Locale;

/**
 * Where a webhook may be sent. Pure rules, no network: the address check covers every range that is not the public
 * internet (private, loopback, link-local and cloud metadata, carrier NAT, documentation and benchmarking, multicast,
 * reserved, and IPv6 forms that wrap an IPv4 address), and the optional host allow-list (WEBHOOK_ALLOWED_HOSTS).
 */
public final class WebhookTargetRules {
    private WebhookTargetRules() {}

    /** Why this address may not receive webhooks, or null if it is on the public internet. */
    public static String addressProblem(InetAddress a) {
        if (a == null) return "no address";
        if (a.isAnyLocalAddress() || a.isLoopbackAddress() || a.isLinkLocalAddress() || a.isSiteLocalAddress() || a.isMulticastAddress())
            return "private or internal address " + a.getHostAddress();
        byte[] b = a.getAddress();
        if (a instanceof Inet4Address) return ipv4Problem(b, a.getHostAddress());
        if (a instanceof Inet6Address) {
            int b0 = b[0] & 0xff, b1 = b[1] & 0xff;
            if ((b0 & 0xfe) == 0xfc) return "private IPv6 address " + a.getHostAddress();            // fc00::/7
            if (b0 == 0x20 && b1 == 0x01 && (b[2] & 0xff) == 0x0d && (b[3] & 0xff) == 0xb8)
                return "documentation address " + a.getHostAddress();                               // 2001:db8::/32
            // IPv6 forms that carry an IPv4 address: check the IPv4 inside.
            if (isZero(b, 0, 10) && (b[10] & 0xff) == 0xff && (b[11] & 0xff) == 0xff) return embedded(b, 12, a);   // ::ffff:a.b.c.d
            if (isZero(b, 0, 12)) return embedded(b, 12, a);                                                         // ::a.b.c.d
            if (b0 == 0x00 && b1 == 0x64 && (b[2] & 0xff) == 0xff && (b[3] & 0xff) == 0x9b && isZero(b, 4, 12))
                return embedded(b, 12, a);                                                                           // 64:ff9b::/96 (NAT64)
            if (b0 == 0x20 && b1 == 0x02) return embedded(b, 2, a);                                                  // 2002::/16 (6to4)
            return null;
        }
        return "unknown address type";
    }

    private static String ipv4Problem(byte[] b, String text) {
        int o0 = b[0] & 0xff, o1 = b[1] & 0xff, o2 = b[2] & 0xff;
        if (o0 == 0) return "reserved address " + text;                                           // 0.0.0.0/8
        if (o0 == 10 || o0 == 127) return "private or internal address " + text;
        if (o0 == 100 && (o1 & 0xc0) == 64) return "carrier NAT address " + text;                // 100.64.0.0/10
        if (o0 == 169 && o1 == 254) return "link-local address " + text;                          // includes 169.254.169.254
        if (o0 == 172 && (o1 & 0xf0) == 16) return "private address " + text;                    // 172.16.0.0/12
        if (o0 == 192 && o1 == 168) return "private address " + text;
        if (o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2)) return "reserved address " + text;     // 192.0.0.0/24, 192.0.2.0/24
        if (o0 == 198 && (o1 == 18 || o1 == 19)) return "benchmarking address " + text;          // 198.18.0.0/15
        if (o0 == 198 && o1 == 51 && o2 == 100) return "documentation address " + text;
        if (o0 == 203 && o1 == 0 && o2 == 113) return "documentation address " + text;
        if (o0 >= 224) return "multicast or reserved address " + text;                           // 224.0.0.0/4, 240.0.0.0/4
        return null;
    }

    private static String embedded(byte[] b, int at, InetAddress outer) {
        byte[] v4 = {b[at], b[at + 1], b[at + 2], b[at + 3]};
        String p = ipv4Problem(v4, (v4[0] & 0xff) + "." + (v4[1] & 0xff) + "." + (v4[2] & 0xff) + "." + (v4[3] & 0xff));
        return p == null ? null : p + " inside " + outer.getHostAddress();
    }

    private static boolean isZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) if (b[i] != 0) return false;
        return true;
    }

    /**
     * True if the host may receive webhooks under the allow-list. An empty list allows any host. Entries are separated
     * by commas: an exact host name, or "*.example.com" for any name under example.com (not example.com itself).
     */
    public static boolean hostAllowed(String host, String allowList) {
        if (allowList == null || allowList.isBlank()) return true;
        if (host == null || host.isBlank()) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        for (String raw : allowList.split(",")) {
            String e = raw.trim().toLowerCase(Locale.ROOT);
            if (e.endsWith(".")) e = e.substring(0, e.length() - 1);
            if (e.isEmpty()) continue;
            if (e.startsWith("*.")) { if (h.endsWith(e.substring(1)) && h.length() > e.length() - 1) return true; }
            else if (h.equals(e)) return true;
        }
        return false;
    }
}
