package org.tsicoop.dpdpcms.framework;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** The webhook sender: checks before it connects, connects only to the checked address, never follows a redirect. */
class WebhookSenderTest {
    private final WebhookSender.Resolver realResolver = WebhookSender.resolver;
    private final WebhookSender.Wrapper realWrapper = WebhookSender.wrapper;

    @AfterEach void restore() { WebhookSender.resolver = realResolver; WebhookSender.wrapper = realWrapper; WebhookSender.tlsFactory = null; }

    @Test
    void tlsStillChecksTheCertificateAgainstTheHostName(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        java.nio.file.Path ks = dir.resolve("server.p12");
        String keytool = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process p = new ProcessBuilder(keytool, "-genkeypair", "-alias", "s", "-keyalg", "RSA", "-keysize", "2048", "-dname", "CN=hooks.example.org",
                "-ext", "SAN=dns:hooks.example.org", "-validity", "2", "-keystore", ks.toString(), "-storetype", "PKCS12", "-storepass", "changeit")
                .redirectErrorStream(true).start();
        assertEquals(0, p.waitFor(), new String(p.getInputStream().readAllBytes()));
        java.security.KeyStore store = java.security.KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(ks)) { store.load(in, "changeit".toCharArray()); }
        javax.net.ssl.KeyManagerFactory kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, "changeit".toCharArray());
        javax.net.ssl.TrustManagerFactory tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(store);
        javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        WebhookSender.tlsFactory = ctx.getSocketFactory();   // trust this test certificate; the production wrapper does the rest

        try (javax.net.ssl.SSLServerSocket ss = (javax.net.ssl.SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread(() -> {
                for (int i = 0; i < 2; i++) {
                    try (Socket s = ss.accept()) {
                        BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                        String line; while ((line = in.readLine()) != null && !line.isEmpty()) { }
                        s.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                    } catch (Exception ignored) { }
                }
            });
            t.setDaemon(true); t.start();
            WebhookSender.Target right = new WebhookSender.Target(URI.create("https://hooks.example.org/"), "hooks.example.org", ss.getLocalPort(),
                    InetAddress.getLoopbackAddress(), false);
            assertEquals(200, WebhookSender.post(right, Map.of(), "{}", 2000, 2000), "connected by address, verified by name");
            WebhookSender.Target wrong = new WebhookSender.Target(URI.create("https://other.example.org/"), "other.example.org", ss.getLocalPort(),
                    InetAddress.getLoopbackAddress(), false);
            assertThrows(javax.net.ssl.SSLException.class, () -> WebhookSender.post(wrong, Map.of(), "{}", 2000, 2000),
                    "a certificate for another name is refused");
        }
    }

    private static WebhookSender.Resolver answers(String... ips) {
        return host -> { InetAddress[] a = new InetAddress[ips.length]; for (int i = 0; i < ips.length; i++) a[i] = InetAddress.getByName(ips[i]); return a; };
    }
    private static String refusal(String url, String allow) {
        try { WebhookSender.check(url, allow); return null; } catch (WebhookSender.Refused r) { return r.getMessage(); }
    }

    @Test
    void theUrlAndEveryAddressAreCheckedFirst() throws Exception {
        WebhookSender.resolver = answers("93.184.216.34");
        assertNull(refusal("https://hooks.example.org/tsi", null));
        assertNotNull(refusal("http://hooks.example.org/tsi", null), "HTTPS only");
        assertNotNull(refusal("https://user:pw@hooks.example.org/tsi", null), "no credentials in the URL");
        assertTrue(refusal("https://hooks.example.org/tsi", "hooks.sunrise-books.in").contains("WEBHOOK_ALLOWED_HOSTS"));
        assertNull(refusal("https://hooks.sunrise-books.in/tsi", "hooks.sunrise-books.in"));
        WebhookSender.resolver = answers("93.184.216.34", "10.0.0.5");
        assertTrue(refusal("https://hooks.example.org/tsi", null).contains("10.0.0.5"), "one private answer is enough to refuse");
        WebhookSender.resolver = answers("169.254.169.254");
        assertTrue(refusal("https://metadata.example.org/", null).contains("169.254.169.254"));
        WebhookSender.resolver = host -> { throw new UnknownHostException(host); };
        assertNotNull(refusal("https://nowhere.example.org/", null));
    }

    @Test
    void theHostIsLookedUpOnceAndTheConnectionGoesToThatAddress() throws Exception {
        AtomicInteger lookups = new AtomicInteger();
        WebhookSender.resolver = host -> { lookups.incrementAndGet(); return new InetAddress[]{InetAddress.getByName("93.184.216.34")}; };
        WebhookSender.Target checked = WebhookSender.check("https://hooks.example.org/tsi?x=1", null);
        assertEquals(1, lookups.get());
        assertEquals("93.184.216.34", checked.address.getHostAddress());

        // A rebinding DNS answer after the check must not matter: post() never looks the host up again.
        WebhookSender.resolver = host -> { throw new AssertionError("post() must not resolve the host again"); };
        WebhookSender.wrapper = (s, h, p, lit) -> s;   // plain socket in tests; TLS in production
        try (Server srv = new Server("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")) {
            // Same host name, but the test server's address stands in for the checked one.
            WebhookSender.Target t = new WebhookSender.Target(URI.create("https://hooks.example.org/tsi?x=1"), "hooks.example.org", srv.port(),
                    InetAddress.getLoopbackAddress(), false);
            int status = WebhookSender.post(t, Map.of("X-TSI-Signature", "sha256=abc"), "{\"a\":1}", 2000, 2000);
            assertEquals(204, status);
            String req = srv.request();
            assertTrue(req.startsWith("POST /tsi?x=1 HTTP/1.1\r\n"), req);
            assertTrue(req.contains("\r\nHost: hooks.example.org:" + srv.port() + "\r\n"), "the Host header names the host, not the address");
            assertTrue(req.contains("\r\nX-TSI-Signature: sha256=abc\r\n"));
            assertTrue(req.endsWith("\r\n\r\n{\"a\":1}"), req);
        }
    }

    @Test
    void aRedirectIsReturnedAndNotFollowed() throws Exception {
        WebhookSender.wrapper = (s, h, p, lit) -> s;
        try (Server srv = new Server("HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\n\r\n")) {
            WebhookSender.Target t = new WebhookSender.Target(URI.create("https://hooks.example.org/"), "hooks.example.org", srv.port(),
                    InetAddress.getLoopbackAddress(), false);
            assertEquals(302, WebhookSender.post(t, Map.of(), "{}", 2000, 2000));
            Thread.sleep(200);
            assertEquals(1, srv.connections(), "exactly one request: the redirect was not followed");
        }
    }

    @Test
    void headerInjectionIsRefused() throws Exception {
        WebhookSender.wrapper = (s, h, p, lit) -> s;
        try (Server srv = new Server("HTTP/1.1 200 OK\r\n\r\n")) {
            WebhookSender.Target t = new WebhookSender.Target(URI.create("https://hooks.example.org/"), "hooks.example.org", srv.port(),
                    InetAddress.getLoopbackAddress(), false);
            assertThrows(java.io.IOException.class, () -> WebhookSender.post(t, Map.of("X-A", "b\r\nX-Evil: 1"), "{}", 2000, 2000));
        }
    }

    /** A one-shot HTTP server on a plain socket that records what it receives. */
    private static final class Server implements AutoCloseable {
        private final ServerSocket ss = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        private final List<String> requests = new ArrayList<>();
        private final AtomicInteger count = new AtomicInteger();
        private final Thread t;
        Server(String response) throws Exception {
            t = new Thread(() -> {
                while (!ss.isClosed()) {
                    try (Socket s = ss.accept()) {
                        count.incrementAndGet();
                        BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                        StringBuilder sb = new StringBuilder(); String line; int len = 0;
                        while ((line = in.readLine()) != null && !line.isEmpty()) {
                            sb.append(line).append("\r\n");
                            if (line.toLowerCase().startsWith("content-length:")) len = Integer.parseInt(line.substring(15).trim());
                        }
                        sb.append("\r\n");
                        char[] body = new char[len]; int got = 0;
                        while (got < len) { int n = in.read(body, got, len - got); if (n < 0) break; got += n; }
                        sb.append(body, 0, got);
                        synchronized (requests) { requests.add(sb.toString()); }
                        OutputStream out = s.getOutputStream(); out.write(response.getBytes(StandardCharsets.US_ASCII)); out.flush();
                    } catch (Exception ignored) { }
                }
            });
            t.setDaemon(true); t.start();
        }
        int port() { return ss.getLocalPort(); }
        int connections() { return count.get(); }
        String request() throws Exception { for (int i = 0; i < 50 && requests.isEmpty(); i++) Thread.sleep(20); synchronized (requests) { return requests.get(0); } }
        public void close() throws Exception { ss.close(); }
    }
}
