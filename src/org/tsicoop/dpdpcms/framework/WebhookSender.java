package org.tsicoop.dpdpcms.framework;

import org.tsicoop.dpdpcms.util.WebhookTargetRules;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Sends one webhook POST to the exact address that was checked. The host is looked up once, every address it has must be
 * on the public internet (and the host on the allow-list, if one is set), and the connection goes to that checked
 * address: a DNS answer that changes between the check and the connection cannot redirect it. TLS is still verified
 * against the host name. Redirects are never followed: a 3xx is returned as a status like any other, and counts as a
 * failed delivery.
 */
public final class WebhookSender {
    private WebhookSender() {}

    /** A URL the CMS will not send to. The message says why, without the secret or the body. */
    public static final class Refused extends Exception {
        public Refused(String message) { super(message); }
    }

    public interface Resolver { InetAddress[] resolve(String host) throws UnknownHostException; }
    public interface Wrapper { Socket wrap(Socket plain, String host, int port, boolean hostIsAddress) throws IOException; }

    static Resolver resolver = InetAddress::getAllByName;
    static Wrapper wrapper = WebhookSender::tls;
    /** The JVM's default trust store; tests swap in one that trusts their own certificate. */
    static SSLSocketFactory tlsFactory = null;

    /** The checked destination. */
    public static final class Target {
        public final URI uri; public final String host; public final int port; public final InetAddress address; final boolean hostIsAddress;
        Target(URI uri, String host, int port, InetAddress address, boolean hostIsAddress) {
            this.uri = uri; this.host = host; this.port = port; this.address = address; this.hostIsAddress = hostIsAddress;
        }
    }

    public static String allowList() { return System.getenv("WEBHOOK_ALLOWED_HOSTS"); }

    /** Checks the URL and resolves its host once. */
    public static Target check(String url, String allowList) throws Refused {
        if (url == null || url.isBlank()) throw new Refused("The webhook URL is empty.");
        URI uri;
        try { uri = URI.create(url.trim()); } catch (IllegalArgumentException e) { throw new Refused("The webhook URL is not a valid URL."); }
        if (!"https".equalsIgnoreCase(uri.getScheme())) throw new Refused("The webhook URL must use HTTPS.");
        if (uri.getRawUserInfo() != null) throw new Refused("The webhook URL must not contain a user name or password.");
        String host = uri.getHost();
        if (host == null || host.isEmpty()) throw new Refused("The webhook URL has no host.");
        if (host.startsWith("[") && host.endsWith("]")) host = host.substring(1, host.length() - 1);
        if (!WebhookTargetRules.hostAllowed(host, allowList))
            throw new Refused("The webhook host '" + host + "' is not in WEBHOOK_ALLOWED_HOSTS.");
        InetAddress[] all;
        try { all = resolver.resolve(host); } catch (UnknownHostException e) { throw new Refused("The webhook host '" + host + "' could not be found."); }
        if (all == null || all.length == 0) throw new Refused("The webhook host '" + host + "' has no address.");
        for (InetAddress a : all) {
            String p = WebhookTargetRules.addressProblem(a);
            if (p != null) throw new Refused("The webhook host '" + host + "' resolves to a " + p + ".");
        }
        boolean literal = host.matches("[0-9.]+") || host.contains(":");
        return new Target(uri, host, uri.getPort() > 0 ? uri.getPort() : 443, all[0], literal);
    }

    /** POSTs the body to the checked address and returns the HTTP status. Never follows a redirect. */
    public static int post(Target t, Map<String, String> headers, String body, int connectTimeoutMs, int readTimeoutMs) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(t.address, t.port), connectTimeoutMs);
            plain.setSoTimeout(readTimeoutMs);
            try (Socket s = wrapper.wrap(plain, t.host, t.port, t.hostIsAddress)) {
                byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                String path = t.uri.getRawPath() == null || t.uri.getRawPath().isEmpty() ? "/" : t.uri.getRawPath();
                if (t.uri.getRawQuery() != null) path += "?" + t.uri.getRawQuery();
                String hostHeader = (t.host.contains(":") ? "[" + t.host + "]" : t.host) + (t.port == 443 ? "" : ":" + t.port);
                StringBuilder h = new StringBuilder();
                h.append("POST ").append(path).append(" HTTP/1.1\r\n")
                 .append("Host: ").append(hostHeader).append("\r\n")
                 .append("User-Agent: TSI-DPDP-CMS-Webhook\r\n")
                 .append("Content-Type: application/json\r\n")
                 .append("Content-Length: ").append(payload.length).append("\r\n")
                 .append("Connection: close\r\n");
                for (Map.Entry<String, String> e : headers.entrySet()) {
                    if (hasAny(e.getKey(), "\r\n: ") || hasAny(e.getValue(), "\r\n")) throw new IOException("Invalid header.");
                    h.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
                }
                h.append("\r\n");
                OutputStream out = s.getOutputStream();
                out.write(h.toString().getBytes(StandardCharsets.US_ASCII));
                out.write(payload);
                out.flush();
                return readStatus(s.getInputStream());
            }
        } finally {
            if (!plain.isClosed()) plain.close();
        }
    }

    private static boolean hasAny(String s, String chars) {
        for (int i = 0; i < chars.length(); i++) if (s.indexOf(chars.charAt(i)) >= 0) return true;
        return false;
    }

    /** Reads "HTTP/1.1 200 OK" and returns 200. The rest of the response is ignored. */
    static int readStatus(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1 && c != '\n') {
            if (line.size() > 512) throw new IOException("Status line too long.");
            if (c != '\r') line.write(c);
        }
        String[] parts = line.toString(StandardCharsets.US_ASCII).split(" ", 3);
        if (parts.length < 2 || !parts[0].startsWith("HTTP/1.")) throw new IOException("Not an HTTP response.");
        try { return Integer.parseInt(parts[1]); } catch (NumberFormatException e) { throw new IOException("Not an HTTP status."); }
    }

    private static Socket tls(Socket plain, String host, int port, boolean hostIsAddress) throws IOException {
        SSLSocketFactory f = tlsFactory != null ? tlsFactory : (SSLSocketFactory) SSLSocketFactory.getDefault();
        SSLSocket ssl = (SSLSocket) f.createSocket(plain, host, port, true);
        SSLParameters p = ssl.getSSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS");   // the certificate must match the host name, as before
        if (!hostIsAddress) p.setServerNames(List.of(new SNIHostName(host)));
        ssl.setSSLParameters(p);
        ssl.startHandshake();
        return ssl;
    }
}
