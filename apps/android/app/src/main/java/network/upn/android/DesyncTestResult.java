package network.upn.android;

/**
 * Result of the "Test" button in the Desync settings.
 *
 * <p>The Go core's {@code Mobile.testDesync} runs a real TLS handshake through
 * the desync dialer and answers with JSON such as
 * {@code {"ok":true,"rtt_ms":182,"detail":"tls handshake ok"}} or
 * {@code {"ok":false,"rtt_ms":0,"detail":"i/o timeout"}}. This class reads that
 * answer with a small hand-written parser (no Android or org.json types) so the
 * parsing rules are unit tested on the host JVM and a malformed answer never
 * crashes the screen.
 */
final class DesyncTestResult {
    /** True when the handshake completed. */
    final boolean ok;
    /** Round-trip time of the handshake in milliseconds (0 when it failed). */
    final int rttMs;
    /** The core's detail text ("tls handshake ok" or the failure reason). */
    final String detail;

    private DesyncTestResult(boolean ok, int rttMs, String detail) {
        this.ok = ok;
        this.rttMs = rttMs;
        this.detail = detail;
    }

    /** Parses the core's JSON. Never throws; garbage reads back as a failed test. */
    static DesyncTestResult parse(String json) {
        if (json == null || json.trim().isEmpty()) {
            return new DesyncTestResult(false, 0, "The core returned no result.");
        }
        boolean ok = boolField(json, "ok");
        int rtt = intField(json, "rtt_ms");
        String detail = stringField(json, "detail");
        if (detail == null || detail.trim().isEmpty()) {
            detail = ok ? "tls handshake ok" : "The core returned no detail.";
        }
        if (!ok) {
            rtt = 0;
        }
        return new DesyncTestResult(ok, Math.max(0, rtt), detail.trim());
    }

    /** The result when the call itself could not be made (missing core, exception). */
    static DesyncTestResult fromFailure(String message) {
        String text = message == null ? "" : message.trim();
        if (text.isEmpty()) {
            text = "The test could not be started.";
        }
        return new DesyncTestResult(false, 0, text);
    }

    /** One-line text shown under the Desync buttons. */
    String summary() {
        if (ok) {
            return "Test passed — TLS handshake through the desync dialer took " + rttMs + " ms (" + detail + ").";
        }
        return "Test failed — " + detail;
    }

    private static boolean boolField(String json, String name) {
        String key = "\"" + name + "\"";
        int at = json.indexOf(key);
        if (at < 0) {
            return false;
        }
        int colon = json.indexOf(':', at + key.length());
        if (colon < 0) {
            return false;
        }
        int i = skipSpaces(json, colon + 1);
        return json.startsWith("true", i);
    }

    private static int intField(String json, String name) {
        String key = "\"" + name + "\"";
        int at = json.indexOf(key);
        if (at < 0) {
            return 0;
        }
        int colon = json.indexOf(':', at + key.length());
        if (colon < 0) {
            return 0;
        }
        int i = skipSpaces(json, colon + 1);
        int start = i;
        if (i < json.length() && (json.charAt(i) == '-' || json.charAt(i) == '+')) {
            i++;
        }
        while (i < json.length() && json.charAt(i) >= '0' && json.charAt(i) <= '9') {
            i++;
        }
        if (i == start) {
            return 0;
        }
        try {
            return Integer.parseInt(json.substring(start, i));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String stringField(String json, String name) {
        String key = "\"" + name + "\"";
        int at = json.indexOf(key);
        if (at < 0) {
            return null;
        }
        int colon = json.indexOf(':', at + key.length());
        if (colon < 0) {
            return null;
        }
        int i = skipSpaces(json, colon + 1);
        if (i >= json.length() || json.charAt(i) != '"') {
            return null;
        }
        i++;
        StringBuilder out = new StringBuilder();
        while (i < json.length()) {
            char c = json.charAt(i++);
            if (c == '"') {
                return out.toString();
            }
            if (c != '\\' || i >= json.length()) {
                out.append(c);
                continue;
            }
            char esc = json.charAt(i++);
            switch (esc) {
                case 'n':
                    out.append('\n');
                    break;
                case 't':
                    out.append('\t');
                    break;
                case 'r':
                    out.append('\r');
                    break;
                case 'b':
                    out.append('\b');
                    break;
                case 'f':
                    out.append('\f');
                    break;
                case 'u':
                    if (i + 4 <= json.length()) {
                        try {
                            out.append((char) Integer.parseInt(json.substring(i, i + 4), 16));
                        } catch (NumberFormatException ignored) {
                            // keep the literal text
                        }
                        i += 4;
                    }
                    break;
                default:
                    out.append(esc);
                    break;
            }
        }
        // Unterminated string: keep what was read rather than failing the screen.
        return out.toString();
    }

    private static int skipSpaces(String s, int from) {
        int i = from;
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
            i++;
        }
        return i;
    }
}
