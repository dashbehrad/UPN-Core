package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class DataPathProbeTest {

    /** Response shape of https://api.ip.sb/geoip: JSON with no success flag. */
    private static final String GEOIP_OK =
            "{\"ip\":\"89.93.94.83\",\"country\":\"France\",\"isp\":\"Free SAS\","
                    + "\"asn\":5410,\"asn_organization\":\"Free SAS\",\"latitude\":48.85,"
                    + "\"longitude\":2.35,\"continent_code\":\"EU\",\"timezone\":\"Europe/Paris\"}";

    @Test
    public void extractsAddressFromGeoipJsonResponse() {
        assertEquals("89.93.94.83", DataPathProbe.extractIp(GEOIP_OK));
        // The "ip" field is read even when it is the only field, and surrounding
        // whitespace is tolerated.
        assertEquals("185.19.33.21", DataPathProbe.extractIp("{\"ip\":\"185.19.33.21\"}"));
        assertEquals("185.19.33.21", DataPathProbe.extractIp(" {\"ip\": \" 185.19.33.21 \"} "));
        // IPv6 answers are accepted as well.
        assertEquals("2606:4700:4700::1111",
                DataPathProbe.extractIp("{\"ip\":\"2606:4700:4700::1111\",\"country\":\"US\"}"));
        // HTML block pages, error payloads, JSON without a valid "ip" and
        // empty bodies yield null. There is no success flag to rely on.
        assertNull(DataPathProbe.extractIp("<html><body>blocked</body></html>"));
        assertNull(DataPathProbe.extractIp("{\"error\":\"rate limited\"}"));
        assertNull(DataPathProbe.extractIp("{\"ip\":\"not-an-ip\"}"));
        assertNull(DataPathProbe.extractIp("{\"ip\":\"\"}"));
        assertNull(DataPathProbe.extractIp("{\"ip\":null}"));
        assertNull(DataPathProbe.extractIp("not json at all"));
        assertNull(DataPathProbe.extractIp("89.93.94.83"));
        assertNull(DataPathProbe.extractIp(""));
        assertNull(DataPathProbe.extractIp(null));
    }

    @Test
    public void rejectsHijackedAndPrivateAddresses() {
        // 10.10.34.36 is the Iranian carrier block-page address that used to be
        // reported as the tunnel's public IP; 10.88.0.3 is the tunnel address.
        String[] nonPublic = {
                "10.10.34.36", "10.88.0.3", "10.0.0.1", "127.0.0.1", "172.16.0.1", "172.31.255.255",
                "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                "255.255.255.255", "198.18.0.1", "192.0.2.1", "198.51.100.7", "203.0.113.9",
                "192.0.0.1", "240.0.0.1",
                "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::",
                "not-an-ip", "", "1.2.3", "256.1.1.1", "01.2.3.4", "1.2.3.4.5", "1.2.3.4\n8.8.8.8",
        };
        for (String ip : nonPublic) {
            assertFalse("should reject " + ip, DataPathProbe.isPublicIp(ip));
        }
        String[] publicIps = {
                "185.19.33.21", "88.175.204.78", "8.8.8.8", "1.1.1.1",
                "2606:4700:4700::1111", "2a00:1450:4001:81b::200e",
        };
        for (String ip : publicIps) {
            assertTrue("should accept " + ip, DataPathProbe.isPublicIp(ip));
        }
        // Surrounding whitespace is tolerated.
        assertTrue(DataPathProbe.isPublicIp(" 185.19.33.21 "));
    }

    @Test
    public void probeUsesOnlyApiIpSbGeoipOverHttps() {
        assertEquals("https://api.ip.sb/geoip", DataPathProbe.ENDPOINT_URL);
        assertTrue("the probe endpoint must use HTTPS", DataPathProbe.ENDPOINT_URL.startsWith("https://"));
    }

    @Test
    public void probeReturnsTheAddressFromGeoipJson() throws Exception {
        try (LocalHttpServer server = new LocalHttpServer()) {
            server.route("/geoip", 200, GEOIP_OK);
            String base = "http://127.0.0.1:" + server.port();
            DataPathProbe.Result result = DataPathProbe.probe(base + "/geoip", "UPN-Android/1.0");
            assertTrue("probe should accept the geoip response: " + result.error, result.ok());
            assertEquals("89.93.94.83", result.ip);
            assertNull(result.error);
            assertEquals(1, result.attempts);
            assertEquals(1, server.hits("/geoip"));
        }
    }

    @Test
    public void probeRejectsNonPublicAddressFromGeoip() throws Exception {
        try (LocalHttpServer server = new LocalHttpServer()) {
            // A hijacked answer or block page can still be valid JSON with an
            // "ip" field; it must be rejected because the address is private.
            server.route("/hijack", 200, "{\"ip\":\"10.10.34.36\",\"country\":\"Iran\"}");
            String base = "http://127.0.0.1:" + server.port();
            DataPathProbe.Result result = DataPathProbe.probe(base + "/hijack", "UPN-Android/1.0");
            assertFalse(result.ok());
            assertNull(result.ip);
            assertNotNull(result.error);
            assertTrue("error should mention the hijacked address: " + result.error,
                    result.error.contains("non-public address 10.10.34.36"));
            assertEquals(1, result.attempts);
        }
    }

    @Test
    public void probeReportsHttpErrorsAndUnusableBodies() throws Exception {
        try (LocalHttpServer server = new LocalHttpServer()) {
            server.route("/error", 500, "internal error");
            server.route("/html", 200, "<html><body>blocked</body></html>");
            String base = "http://127.0.0.1:" + server.port();
            DataPathProbe.Result httpError = DataPathProbe.probe(base + "/error", "UPN-Android/1.0");
            assertFalse(httpError.ok());
            assertEquals("HTTP 500", httpError.error);
            DataPathProbe.Result html = DataPathProbe.probe(base + "/html", "UPN-Android/1.0");
            assertFalse(html.ok());
            assertEquals("unexpected response body", html.error);
        }
    }

    @Test
    public void probeRejectsHostnameResolvingToPrivateAddress() throws Exception {
        try (LocalHttpServer server = new LocalHttpServer()) {
            server.route("/should-not-hit", 200, GEOIP_OK);
            String url = "http://localhost:" + server.port() + "/should-not-hit";
            DataPathProbe.Result result = DataPathProbe.probe(url, "UPN-Android/1.0");
            assertFalse("a hostname resolving to 127.0.0.1 must be skipped as hijacked", result.ok());
            assertNotNull(result.error);
            assertTrue("error should explain the non-public DNS answer: " + result.error,
                    result.error.contains("not a public address"));
            assertEquals("no HTTP request should be made to a hijacked hostname", 0, server.hits("/should-not-hit"));
        }
    }

    @Test
    public void lookupStopsWhenTheThreadIsInterrupted() {
        Thread.currentThread().interrupt();
        try {
            DataPathProbe.Result result = DataPathProbe.lookup("UPN-Android/1.0");
            assertFalse(result.ok());
            assertEquals("cancelled", result.error);
            assertEquals(0, result.attempts);
        } finally {
            Thread.interrupted();
        }
    }

    /**
     * Minimal HTTP/1.1 stub for the JVM tests. The Android unit-test classpath
     * does not include com.sun.net.httpserver, so the stub is a plain
     * ServerSocket that answers one request per connection and closes it.
     */
    private static final class LocalHttpServer implements AutoCloseable {
        private final ServerSocket server;
        private final Thread thread;
        private final Map<String, String[]> routes = new ConcurrentHashMap<>();
        private final Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
        private volatile boolean running = true;

        LocalHttpServer() throws IOException {
            server = new ServerSocket();
            server.bind(new InetSocketAddress("127.0.0.1", 0));
            thread = new Thread(this::serve, "test-http");
            thread.setDaemon(true);
            thread.start();
        }

        void route(String path, int status, String body) {
            routes.put(path, new String[]{String.valueOf(status), body});
        }

        int port() {
            return server.getLocalPort();
        }

        int hits(String path) {
            AtomicInteger count = hits.get(path);
            return count == null ? 0 : count.get();
        }

        private void serve() {
            while (running) {
                try (Socket client = server.accept()) {
                    client.setSoTimeout(5000);
                    BufferedReader reader = new BufferedReader(
                            new InputStreamReader(client.getInputStream(), StandardCharsets.US_ASCII));
                    String requestLine = reader.readLine();
                    if (requestLine == null) {
                        continue;
                    }
                    String line;
                    while ((line = reader.readLine()) != null && !line.isEmpty()) {
                        // discard request headers
                    }
                    String path = pathOf(requestLine);
                    hits.computeIfAbsent(path, key -> new AtomicInteger()).incrementAndGet();
                    String[] route = routes.get(path);
                    int status = route == null ? 404 : Integer.parseInt(route[0]);
                    String body = route == null ? "not found" : route[1];
                    byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                    String head = "HTTP/1.1 " + status + (status == 200 ? " OK" : " Error")
                            + "\r\nContent-Type: application/json"
                            + "\r\nContent-Length: " + bytes.length
                            + "\r\nConnection: close\r\n\r\n";
                    OutputStream out = client.getOutputStream();
                    out.write(head.getBytes(StandardCharsets.US_ASCII));
                    out.write(bytes);
                    out.flush();
                } catch (IOException e) {
                    // A closed server socket ends the loop; per-connection
                    // failures are ignored so one bad request cannot stop it.
                }
            }
        }

        private static String pathOf(String requestLine) {
            String[] parts = requestLine.split(" ");
            String path = parts.length > 1 ? parts[1] : "/";
            int query = path.indexOf('?');
            if (query >= 0) {
                path = path.substring(0, query);
            }
            return path;
        }

        @Override
        public void close() {
            running = false;
            try {
                server.close();
            } catch (IOException ignored) {
            }
            try {
                thread.join(2000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
