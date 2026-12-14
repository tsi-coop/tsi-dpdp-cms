package org.tsicoop.dpdpcms.util;

/** How consent reached the CMS, derived from the authenticated path, never from the request body. */
public final class CaptureMechanism {
    private CaptureMechanism() {}
    public static final String PRINCIPAL_PORTAL = "PRINCIPAL_PORTAL";
    public static final String API_INTEGRATION = "API_INTEGRATION";
    public static final String WALLET = "WALLET";
    /** The hosted widget, for a visitor the CMS named itself: the evidence is the web address and the browser only. */
    public static final String WIDGET_ANONYMOUS = "WIDGET_ANONYMOUS";

    /** The hosted widget, for a user the website's backend named: signed in on the website. */
    public static final String WIDGET_AUTHENTICATED = "WIDGET_AUTHENTICATED";
    /** Copied at sign-in from the choices the person had made as a visitor; the record names the visitor record. */
    public static final String TRANSFERRED_FROM_VISITOR = "TRANSFERRED_FROM_VISITOR";

    /** A consent given before the Act, loaded by the DPO (s.5(2)). The original date is on each purpose. */
    public static final String EARLIER_CONSENT = "EARLIER_CONSENT";

    public static String of(boolean viaPrincipalJwt, boolean viaApiKey) {
        return viaPrincipalJwt ? PRINCIPAL_PORTAL : API_INTEGRATION;
    }
}
