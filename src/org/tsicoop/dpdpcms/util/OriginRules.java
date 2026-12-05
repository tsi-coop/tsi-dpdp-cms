package org.tsicoop.dpdpcms.util;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * A website App's web address: an exact origin, https://host[:port], with no wildcard, path, query or user name.
 * localhost (https or http) is accepted outside production only.
 */
public final class OriginRules {
    private OriginRules() {}

    public static final int MAX_ADDRESSES = 20;
    private static final String LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
    private static final Pattern HOST = Pattern.compile("(" + LABEL + "\\.)+" + LABEL);

    /** @return the address in its one stored form (lower case, no default port, no trailing slash), or null if it is not allowed */
    public static String normalize(String address, boolean production) {
        if (address == null) return null;
        String a = address.trim().toLowerCase(Locale.ROOT);
        if (a.endsWith("/")) a = a.substring(0, a.length() - 1);
        URI u;
        try { u = new URI(a); } catch (Exception e) { return null; }
        String scheme = u.getScheme(), host = u.getHost();
        if (scheme == null || host == null || u.getRawUserInfo() != null || u.getRawQuery() != null || u.getRawFragment() != null
                || (u.getRawPath() != null && !u.getRawPath().isEmpty())) return null;
        int port = u.getPort();
        if (port == 0 || port > 65535 || u.getRawAuthority().endsWith(":")) return null;
        boolean local = host.equals("localhost") || host.equals("127.0.0.1");
        if (local) {
            if (production || !(scheme.equals("http") || scheme.equals("https"))) return null;
        } else if (!scheme.equals("https") || !HOST.matcher(host).matches() || host.length() > 253) {
            return null;
        }
        boolean defaultPort = port == -1 || port == (scheme.equals("https") ? 443 : 80);
        return scheme + "://" + host + (defaultPort ? "" : ":" + port);
    }
}
