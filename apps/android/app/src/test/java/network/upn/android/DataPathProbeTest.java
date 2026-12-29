package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.sun.net.httpserver.HttpServer;

import org.junit.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

public class DataPathProbeTest {

    @Test
    public void extractsAddressFromJsonAndPlainResponses() {
        // ipwho.is success payload
        assertEquals("185.19.33.21", DataPathProbe.extractIp(
                "{\"ip\":\"185.19.33.21\",\"success\":true,\"type\":\"IPv4\",\"country\":\"Netherlands\"}", true));
        // ipwho.is error payload (success=false) must never be trusted
        assertNull(DataPathProbe.extractIp(
                "{\"ip\":\"10.10.34.36\",\"success\":false,\"message\":\"Reserved range\"}", true));
        // ipv8.net payload has no success flag
        assertEquals("88.175.204.78", DataPathProbe.extractIp(
                "{\"ip\": \"88.175.204.78\", \"hostname\": \"88.175.204.78\"}", true));
        // Plain-text services answer with the address on the first line
        assertEquals("185.19.33.21", DataPathProbe.extractIp("185.19.33.21\n", false));
        assertEquals("185.19.33.21", DataPathProbe.extractIp("  185.19.33.21 \r\n", false));
        // HTML block pages, garbage and empty bodies yield null
        assertNull(DataPathProbe.extractIp("<html><body>blocked</body></html>", false));
        assertNull(DataPathProbe.extractIp("<html><body>blocked</body></html>", true));
        assertNull(DataPathProbe.extractIp("{\"ip\":\"not-an-ip\"}", true));
        assertNull(DataPathProbe.extractIp("not json at all", true));
        assertNull(DataPathProbe.extractIp("", false));
        assertNull(DataPathProbe.extractIp(null, false));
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
        // Surrounding whitespace from plain-text endpoints is tolerated.
        assertTrue(DataPathProbe.isPublicIp(" 185.19.33.21 "));
    }

    @Test
    public void endpointOrderStartsWithIpwhoisAndIncludesIpv8AndPlainFallbacks() {
        DataPathProbe.Endpoint first = DataPathProbe.ENDPOINTS[0];
        assertEquals("https://ipwho.is/", first.url);
        assertTrue(first.json);
        boolean hasIpv8 = false;
        boolean hasIpify = false;
        boolean hasIfconfig = false;
        for (DataPathProbe.Endpoint endpoint : DataPathProbe.ENDPOINTS) {
            assertTrue("probe endpoints must use HTTPS: " + endpoint.url, endpoint.url.startsWith("https://"));
            if ("https://ipv4.api.ipv8.net/get-ip".equals(endpoint.url)) {
                hasIpv8 = true;
                assertTrue("ipv8.net returns JSON", endpoint.json);
            }
            if ("https://api.ipify.org".equals(endpoint.url)) {
                hasIpify = true;
            }
            if ("https://ifconfig.me/ip".equals(endpoint.url)) {
                hasIfconfig = true;
            }
        }
        assertTrue("ipv8.net fallback missing", hasIpv8);
        assertTrue("api.ipify.org fallback missing", hasIpify);
        assertTrue("ifconfig.me fallback missing", hasIfconfig);
        assertTrue("expected at least four probe endpoints", DataPathProbe.ENDPOINTS.length >= 4);
    }

    @Test
    public void lookupFallsBackAcrossEndpointsUntilValidPublicIp() throws Exception {
        AtomicInteger okHits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/blocked", exchange -> respond(exchange, 200, "{\"ip\":\"10.10.34.36\",\"success\":false,\"message\":\"Reserved range\"}"));
        server.createContext("/hijack", exchange -> respond(exchange, 200, "10.10.34.36\n"));
        server.createContext("/error", exchange -> respond(exchange, 500, "internal error"));
        server.createContext("/ok", exchange -> {
            okHits.incrementAndGet();
            respond(exchange, 200, "{\"ip\":\"185.19.33.21\",\"success\":true,\"type\":\"IPv4\"}");
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            DataPathProbe.Endpoint[] endpoints = new DataPathProbe.Endpoint[]{
                    new DataPathProbe.Endpoint(base + "/blocked", true),
                    new DataPathProbe.Endpoint(base + "/hijack", false),
                    new DataPathProbe.Endpoint(base + "/error", false),
                    new DataPathProbe.Endpoint(base + "/ok", true),
            };
            DataPathProbe.Result result = DataPathProbe.lookup(endpoints, "UPN-Android/1.0.0");
            assertTrue("lookup should succeed through the last endpoint: " + result.error, result.ok());
            assertEquals("185.19.33.21", result.ip);
            assertEquals(4, result.attempts);
            assertEquals(1, okHits.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void lookupRejectsHostnameResolvingToPrivateAddress() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/should-not-hit", exchange -> {
            hits.incrementAndGet();
            respond(exchange, 200, "{\"ip\":\"185.19.33.21\",\"success\":true}");
        });
        server.start();
        try {
            String url = "http://localhost:" + server.getAddress().getPort() + "/should-not-hit";
            DataPathProbe.Result result = DataPathProbe.lookup(
                    new DataPathProbe.Endpoint[]{new DataPathProbe.Endpoint(url, true)}, "UPN-Android/1.0.0");
            assertFalse("a hostname resolving to 127.0.0.1 must be skipped as hijacked", result.ok());
            assertNotNull(result.error);
            assertTrue("error should explain the non-public DNS answer: " + result.error,
                    result.error.contains("not a public address"));
            assertEquals("no HTTP request should be made to a hijacked hostname", 0, hits.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void lookupReportsNonPublicAddressWhenEveryEndpointIsHijacked() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/hijack", exchange -> respond(exchange, 200, "10.10.34.36\n"));
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            DataPathProbe.Result result = DataPathProbe.lookup(new DataPathProbe.Endpoint[]{
                    new DataPathProbe.Endpoint(base + "/hijack", false),
                    new DataPathProbe.Endpoint(base + "/hijack", false),
            }, "UPN-Android/1.0.0");
            assertFalse(result.ok());
            assertNull(result.ip);
            assertNotNull(result.error);
            assertTrue("error should mention the hijacked address: " + result.error,
                    result.error.contains("10.10.34.36"));
            assertEquals(2, result.attempts);
        } finally {
            server.stop(0);
        }
    }

    private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, String body) throws java.io.IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
