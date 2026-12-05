package org.tsicoop.dpdpcms.util;

/** How consent reached the CMS, derived from the authenticated path, never from the request body. */
public final class CaptureMechanism {
    private CaptureMechanism() {}
    public static final String PRINCIPAL_PORTAL = "PRINCIPAL_PORTAL";
    public static final String API_INTEGRATION = "API_INTEGRATION";
    public static final String WALLET = "WALLET";
    /** The hosted widget, for a visitor the CMS named itself: the evidence is the web address and the browser only. */
    public static final String WIDGET_ANONYMOUS = "WIDGET_ANONYMOUS";

    public static String of(boolean viaPrincipalJwt, boolean viaApiKey) {
        return viaPrincipalJwt ? PRINCIPAL_PORTAL : API_INTEGRATION;
    }
}
