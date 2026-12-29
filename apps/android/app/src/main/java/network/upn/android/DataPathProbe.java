package network.upn.android;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Verifies that traffic really leaves through the tunnel by asking a set of
 * independent "what is my IP" services which public address they see.
 *
 * <p>Design notes:
 * <ul>
 *   <li>Several independent endpoints are tried in order (ipwho.is and
 *       ipv8.net return JSON, the others plain text). One filtered or hijacked
 *       domain can no longer fail the whole check: the next endpoint is tried
 *       instead.</li>
 *   <li>Before connecting, a hostname is resolved and every resolved address is
 *       checked to be a global unicast address. Carriers in Iran answer
 *       filtered domains with private block-page addresses such as
 *       10.10.34.36; connecting to those through the tunnel can only time out
 *       because the server's egress policy drops private destinations.</li>
 *   <li>The returned address is validated the same way, so a hijacked block
 *       page or an error payload is never reported as a verified public IP.</li>
 * </ul>
 */
public final class DataPathProbe {
    /** One public-IP lookup service. */
    public static final class Endpoint {
        public final String url;
        public final boolean json;

        public Endpoint(String url, boolean json) {
            this.url = url;
            this.json = json;
        }
    }

    /** Outcome of a lookup: either a public address or the last error. */
    public static final class Result {
        public final String ip;
        public final String error;
        public final int attempts;

        private Result(String ip, String error, int attempts) {
            this.ip = ip;
            this.error = error;
            this.attempts = attempts;
        }

        public boolean ok() {
            return ip != null && !ip.isEmpty();
        }
    }

    /**
     * Probe order. ipwho.is is the primary endpoint (JSON with a success flag);
     * the plain-text services and ipv8.net are fallbacks for when one domain is
     * filtered or blocked.
     */
    static final Endpoint[] ENDPOINTS = new Endpoint[]{
            new Endpoint("https://ipwho.is/", true),
            new Endpoint("https://api.ipify.org", false),
            new Endpoint("https://ipv4.api.ipv8.net/get-ip", true),
            new Endpoint("https://ifconfig.me/ip", false),
            new Endpoint("https://ipv4.icanhazip.com", false),
            new Endpoint("https://checkip.amazonaws.com", false),
    };

    private static final int CONNECT_TIMEOUT_MS = 6000;
    private static final int READ_TIMEOUT_MS = 6000;
    private static final int MAX_BODY_BYTES = 8192;
    private static final String DEFAULT_USER_AGENT = "UPN-Android/1.0.0";

    private DataPathProbe() {
    }

    /** Tries every endpoint in order and returns the first valid public IP. */
    public static Result lookup(String userAgent) {
        return lookup(ENDPOINTS, userAgent);
    }

    static Result lookup(Endpoint[] endpoints, String userAgent) {
        String lastError = "no probe endpoint configured";
        int attempts = 0;
        if (endpoints != null) {
            for (Endpoint endpoint : endpoints) {
                if (Thread.currentThread().isInterrupted()) {
                    return new Result(null, "cancelled", attempts);
                }
                if (endpoint == null || endpoint.url == null || endpoint.url.isEmpty()) {
                    continue;
                }
                attempts++;
                Result result = probe(endpoint, userAgent);
                if (result.ok()) {
                    return new Result(result.ip, null, attempts);
                }
                lastError = endpointLabel(endpoint.url) + ": " + result.error;
            }
        }
        return new Result(null, lastError, attempts);
    }

    /** Probes a single endpoint. Never throws; failures are returned in {@link Result#error}. */
    static Result probe(Endpoint endpoint, String userAgent) {
        HttpURLConnection connection = null;
        InputStream in = null;
        try {
            URL url = new URL(endpoint.url);
            String host = url.getHost();
            if (host == null || host.isEmpty()) {
                return new Result(null, "invalid endpoint URL", 1);
            }
            if (host.startsWith("[") && host.endsWith("]")) {
                host = host.substring(1, host.length() - 1);
            }
            // Resolve hostnames first: a carrier that hijacks DNS answers
            // filtered domains with private block addresses (10.10.34.36).
            if (!isIpLiteral(host)) {
                InetAddress[] resolved;
                try {
                    resolved = InetAddress.getAllByName(host);
                } catch (Exception e) {
                    return new Result(null, "DNS lookup failed (" + shortMessage(e) + ")", 1);
                }
                boolean global = false;
                String blocked = null;
                if (resolved != null) {
                    for (InetAddress address : resolved) {
                        if (address == null) {
                            continue;
                        }
                        if (isPublicAddress(address.getAddress())) {
                            global = true;
                            break;
                        }
                        blocked = address.getHostAddress();
                    }
                }
                if (!global) {
                    return new Result(null, "DNS answer is not a public address (" + host + " -> " + blocked + ")", 1);
                }
            }
            connection = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(READ_TIMEOUT_MS);
            connection.setUseCaches(false);
            connection.setInstanceFollowRedirects(true);
            String ua = userAgent == null || userAgent.isEmpty() ? DEFAULT_USER_AGENT : userAgent;
            connection.setRequestProperty("User-Agent", ua);
            connection.setRequestProperty("Accept", endpoint.json ? "application/json" : "text/plain, */*;q=0.5");
            int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                return new Result(null, "HTTP " + code, 1);
            }
            in = connection.getInputStream();
            String body = readBody(in);
            String ip = extractIp(body, endpoint.json);
            if (ip == null || ip.isEmpty()) {
                return new Result(null, "unexpected response body", 1);
            }
            if (!isPublicIp(ip)) {
                return new Result(null, "non-public address " + ip, 1);
            }
            return new Result(ip, null, 1);
        } catch (Exception e) {
            return new Result(null, shortMessage(e), 1);
        } catch (Throwable t) {
            return new Result(null, String.valueOf(t), 1);
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
            if (connection != null) {
                try {
                    connection.disconnect();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static String readBody(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[512];
        int n;
        while ((n = in.read(buf)) != -1) {
            if (out.size() + n > MAX_BODY_BYTES) {
                throw new IOException("response was too long");
            }
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
    }

    /**
     * Extracts the address from a probe response. JSON endpoints answer with
     * {"ip": "..."} (ipwho.is adds {"success": true|false}); plain-text
     * endpoints answer with the address on the first line. HTML block pages
     * and error payloads yield null.
     */
    static String extractIp(String body, boolean json) {
        if (body == null) {
            return null;
        }
        String text = body.trim();
        if (text.isEmpty()) {
            return null;
        }
        if (json) {
            try {
                JSONObject obj = new JSONObject(text);
                if (obj.has("success") && !obj.optBoolean("success", true)) {
                    return null;
                }
                String ip = obj.optString("ip", "").trim();
                return isIpLiteral(ip) ? ip : null;
            } catch (Exception e) {
                return null;
            }
        }
        int nl = text.indexOf('\n');
        String first = (nl >= 0 ? text.substring(0, nl) : text).trim();
        return isIpLiteral(first) ? first : null;
    }

    /** True when value is a syntactically valid IPv4 or IPv6 literal. */
    static boolean isIpLiteral(String value) {
        if (value == null) {
            return false;
        }
        String s = value.trim();
        if (s.isEmpty() || s.length() > 45) {
            return false;
        }
        if (s.indexOf(':') >= 0) {
            return parseIpv6(s) != null;
        }
        return parseIpv4(s) != null;
    }

    /** True when value is a valid IPv4/IPv6 literal in the global unicast range. */
    public static boolean isPublicIp(String value) {
        if (value == null) {
            return false;
        }
        String s = value.trim();
        if (s.indexOf(':') >= 0) {
            byte[] v6 = parseIpv6(s);
            return v6 != null && isPublicAddress(v6);
        }
        byte[] v4 = parseIpv4(s);
        return v4 != null && isPublicAddress(v4);
    }

    /**
     * True for globally routable unicast addresses. Private, loopback,
     * link-local, CGNAT, documentation, benchmark, multicast and reserved
     * ranges are rejected; 10.10.34.36 (the Iranian carrier block-page address)
     * falls in 10.0.0.0/8 and is therefore rejected.
     */
    public static boolean isPublicAddress(byte[] raw) {
        if (raw == null) {
            return false;
        }
        if (raw.length == 4) {
            int a = raw[0] & 0xff;
            int b = raw[1] & 0xff;
            int c = raw[2] & 0xff;
            if (a == 0) return false;                                 // 0.0.0.0/8
            if (a == 10) return false;                                // 10.0.0.0/8
            if (a == 100 && b >= 64 && b <= 127) return false;        // 100.64.0.0/10 CGNAT
            if (a == 127) return false;                               // loopback
            if (a == 169 && b == 254) return false;                   // link-local
            if (a == 172 && b >= 16 && b <= 31) return false;         // 172.16.0.0/12
            if (a == 192 && b == 0 && c == 0) return false;           // 192.0.0.0/24
            if (a == 192 && b == 0 && c == 2) return false;           // TEST-NET-1
            if (a == 192 && b == 168) return false;                   // 192.168.0.0/16
            if (a == 198 && (b == 18 || b == 19)) return false;       // benchmarking
            if (a == 198 && b == 51 && c == 100) return false;        // TEST-NET-2
            if (a == 203 && b == 0 && c == 113) return false;         // TEST-NET-3
            if (a >= 224) return false;                               // multicast/reserved/broadcast
            return true;
        }
        if (raw.length == 16) {
            boolean prefixZero = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) {
                    prefixZero = false;
                    break;
                }
            }
            if (prefixZero && (raw[10] & 0xff) == 0xff && (raw[11] & 0xff) == 0xff) {
                // IPv4-mapped address: validate the embedded IPv4 address.
                return isPublicAddress(new byte[]{raw[12], raw[13], raw[14], raw[15]});
            }
            if (prefixZero) {
                // ::, ::1, deprecated IPv4-compatible and other reserved forms.
                return false;
            }
            int first = raw[0] & 0xff;
            if ((first & 0xfe) == 0xfc) return false;                 // fc00::/7 unique local
            if (first == 0xfe && (raw[1] & 0xc0) == 0x80) return false; // fe80::/10 link-local
            if (first == 0xff) return false;                          // multicast
            if ((first & 0xe0) != 0x20) return false;                 // only global unicast 2000::/3
            return true;
        }
        return false;
    }

    static byte[] parseIpv4(String s) {
        if (s == null) {
            return null;
        }
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            for (int j = 0; j < p.length(); j++) {
                char ch = p.charAt(j);
                if (ch < '0' || ch > '9') {
                    return null;
                }
            }
            if (p.length() > 1 && p.charAt(0) == '0') {
                return null;
            }
            int v = Integer.parseInt(p);
            if (v > 255) {
                return null;
            }
            out[i] = (byte) v;
        }
        return out;
    }

    private static byte[] parseIpv6(String s) {
        if (s == null || s.indexOf(':') < 0) {
            return null;
        }
        String lower = s.toLowerCase(Locale.US);
        for (int i = 0; i < lower.length(); i++) {
            char ch = lower.charAt(i);
            boolean ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || ch == ':' || ch == '.';
            if (!ok) {
                return null;
            }
        }
        try {
            // A string containing ':' is parsed as an IPv6 literal and never
            // triggers a DNS lookup.
            InetAddress addr = InetAddress.getByName(lower);
            byte[] raw = addr.getAddress();
            return raw != null && raw.length == 16 ? raw : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static String endpointLabel(String url) {
        try {
            return new URL(url).getHost();
        } catch (Exception e) {
            return url;
        }
    }

    private static String shortMessage(Throwable t) {
        String msg = t.getMessage();
        if (msg != null && !msg.isEmpty()) {
            return msg;
        }
        return t.getClass().getSimpleName();
    }
}
