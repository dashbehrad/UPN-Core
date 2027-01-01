package network.upn.android;

import org.json.JSONObject;

import java.util.Locale;

/**
 * The Desync settings of UPN 2.0 (DPI bypass) and their JSON form, which is
 * the same JSON the Go core reads in {@code Mobile.connectDesync} and
 * {@code Mobile.testDesync}: {@code {"mode","split_mode","fake_sni","ttl","dns"}}.
 *
 * <p>The defaults and the validation rules mirror {@code internal/desync} in
 * the Go core (defaults: auto, split at the SNI bytes, fake SNI
 * www.google.com, TTL 3, DNS 9.9.9.9). {@link #validate()} gives the settings
 * screen an immediate inline error; the Go core's
 * {@code Mobile.normalizeDesyncConfigJSON} stays the authority on Save.
 *
 * <p>Pure Java (only {@code org.json}) so it is unit tested on the host JVM.
 */
public final class DesyncConfig {
    /** What happens to the TLS ClientHello (Go: desync.Mode). */
    public static final String MODE_AUTO = "auto";
    public static final String MODE_SPLIT = "split";
    public static final String MODE_DISORDER = "disorder";
    public static final String MODE_FAKE = "fake";
    /** No DPI bypass: the ClientHello is written untouched. */
    public static final String MODE_OFF = "off";

    /** Where the ClientHello is cut (Go: desync.Config.SplitMode). */
    public static final String SPLIT_SNI = "sni";
    public static final String SPLIT_RANDOM = "random";
    /** "chunk" or "chunk:N" with N in 1..255. */
    public static final String SPLIT_CHUNK = "chunk";
    public static final String SPLIT_FIRST_BYTE = "first-byte";
    public static final String SPLIT_NONE = "none";

    public static final String DEFAULT_MODE = MODE_AUTO;
    public static final String DEFAULT_SPLIT_MODE = SPLIT_SNI;
    public static final String DEFAULT_FAKE_SNI = "www.google.com";
    public static final int DEFAULT_TTL = 3;
    public static final String DEFAULT_DNS = "9.9.9.9";
    /** Chunk size used by "chunk" without a ":N" suffix. */
    public static final int DEFAULT_CHUNK_SIZE = 35;
    public static final int MAX_CHUNK_SIZE = 255;
    public static final int MIN_TTL = 1;
    public static final int MAX_TTL = 255;

    /** Inline error texts shown under the Desync fields. */
    static final String ERROR_MODE = "Unknown Desync mode.";
    static final String ERROR_TTL = "TTL must be a whole number between 1 and 255.";
    static final String ERROR_SPLIT = "Unsupported split mode. Use SNI, Random, Chunk (1-255), First byte or None.";
    static final String ERROR_FAKE_SNI = "Fake SNI must be a hostname such as www.google.com (not an IP address, no spaces).";
    static final String ERROR_DNS = "DNS must be an IPv4 address such as 9.9.9.9.";

    public String mode = DEFAULT_MODE;
    public String splitMode = DEFAULT_SPLIT_MODE;
    public String fakeSni = DEFAULT_FAKE_SNI;
    public int ttl = DEFAULT_TTL;
    public String dns = DEFAULT_DNS;

    public DesyncConfig() {
    }

    public DesyncConfig(String mode, String splitMode, String fakeSni, int ttl, String dns) {
        this.mode = mode;
        this.splitMode = splitMode;
        this.fakeSni = fakeSni;
        this.ttl = ttl;
        this.dns = dns;
    }

    /** Auto, split at the SNI bytes, fake SNI www.google.com, TTL 3, DNS 9.9.9.9. */
    public static DesyncConfig defaults() {
        return new DesyncConfig();
    }

    /**
     * Reads stored settings JSON. Missing, empty or unusable fields fall back
     * to their defaults the same way the Go core's Config.Normalize does, so a
     * corrupt preference file can never leave the screen without values.
     */
    public static DesyncConfig fromJson(String json) {
        if (json == null || json.trim().isEmpty()) {
            return defaults();
        }
        try {
            JSONObject o = new JSONObject(json);
            String mode = normalizeMode(o.optString("mode", ""), DEFAULT_MODE);
            String split = normalizeSplitMode(o.optString("split_mode", ""));
            String sni = o.optString("fake_sni", "").trim();
            if (sni.isEmpty()) {
                sni = DEFAULT_FAKE_SNI;
            }
            int ttl = o.optInt("ttl", DEFAULT_TTL);
            if (ttl < MIN_TTL || ttl > MAX_TTL) {
                ttl = DEFAULT_TTL;
            }
            String dns = o.optString("dns", "").trim();
            if (dns.isEmpty()) {
                dns = DEFAULT_DNS;
            }
            return new DesyncConfig(mode, split, sni, ttl, dns);
        } catch (Exception e) {
            return defaults();
        }
    }

    /** This configuration with the given mode (used for the "Desync disabled" case). */
    public DesyncConfig withMode(String newMode) {
        return new DesyncConfig(newMode, splitMode, fakeSni, ttl, dns);
    }

    /**
     * Trims and lower-cases the fields and fills empty ones with their
     * defaults, exactly like the Go core's Config.Normalize. Set values are
     * left alone so {@link #validate()} can still reject them.
     */
    public DesyncConfig normalized() {
        DesyncConfig out = new DesyncConfig();
        out.mode = normalizeMode(mode, DEFAULT_MODE);
        out.splitMode = normalizeSplitMode(splitMode);
        out.fakeSni = trim(fakeSni);
        if (out.fakeSni.isEmpty()) {
            out.fakeSni = DEFAULT_FAKE_SNI;
        }
        out.ttl = ttl == 0 ? DEFAULT_TTL : ttl;
        out.dns = trim(dns);
        if (out.dns.isEmpty()) {
            out.dns = DEFAULT_DNS;
        }
        return out;
    }

    /** The settings JSON handed to the Go core. */
    public String toJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("mode", mode == null ? "" : mode);
            o.put("split_mode", splitMode == null ? "" : splitMode);
            o.put("fake_sni", fakeSni == null ? "" : fakeSni);
            o.put("ttl", ttl);
            o.put("dns", dns == null ? "" : dns);
        } catch (Exception ignored) {
            // org.json only throws on non-finite numbers, which cannot occur here.
        }
        return o.toString();
    }

    /**
     * Validates the configuration as it is (no defaults filled). Returns an
     * inline error message, or null when every field is valid.
     */
    public String validate() {
        String m = trim(mode).toLowerCase(Locale.ROOT);
        if (!isKnownMode(m)) {
            return ERROR_MODE;
        }
        if (ttl < MIN_TTL || ttl > MAX_TTL) {
            return ERROR_TTL;
        }
        if (!isValidSplitMode(trim(splitMode))) {
            return ERROR_SPLIT;
        }
        if (!DnsConfig.isValidIpv4(trim(dns))) {
            return ERROR_DNS;
        }
        String sni = trim(fakeSni);
        if (m.equals(MODE_FAKE) || m.equals(MODE_AUTO)) {
            if (!isValidFakeSni(sni)) {
                return ERROR_FAKE_SNI;
            }
        } else if (!sni.isEmpty() && !isValidFakeSni(sni)) {
            return ERROR_FAKE_SNI;
        }
        return null;
    }

    /** True when the mode is one the core accepts (auto, split, disorder, fake, off). */
    static boolean isKnownMode(String mode) {
        String m = trim(mode).toLowerCase(Locale.ROOT);
        return m.equals(MODE_AUTO) || m.equals(MODE_SPLIT) || m.equals(MODE_DISORDER)
                || m.equals(MODE_FAKE) || m.equals(MODE_OFF);
    }

    /** True for "sni", "random", "chunk", "chunk:N" (N 1..255), "first-byte" and "none". */
    static boolean isValidSplitMode(String splitMode) {
        String s = trim(splitMode).toLowerCase(Locale.ROOT);
        if (s.equals(SPLIT_SNI) || s.equals(SPLIT_RANDOM) || s.equals(SPLIT_CHUNK)
                || s.equals(SPLIT_FIRST_BYTE) || s.equals(SPLIT_NONE)) {
            return true;
        }
        return chunkSizeOf(s) > 0;
    }

    /**
     * The chunk size of a "chunk:N" split mode, or 0 when the value is not a
     * valid "chunk:N" (N in 1..255). "chunk" alone returns the default size.
     */
    static int chunkSizeOf(String splitMode) {
        String s = trim(splitMode).toLowerCase(Locale.ROOT);
        if (s.equals(SPLIT_CHUNK)) {
            return DEFAULT_CHUNK_SIZE;
        }
        if (!s.startsWith(SPLIT_CHUNK + ":")) {
            return 0;
        }
        String rest = s.substring(SPLIT_CHUNK.length() + 1);
        if (rest.isEmpty() || rest.length() > 3) {
            return 0;
        }
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c < '0' || c > '9') {
                return 0;
            }
        }
        int n = Integer.parseInt(rest);
        if (n < 1 || n > MAX_CHUNK_SIZE) {
            return 0;
        }
        return n;
    }

    /**
     * A fake SNI must be a host name: not empty, not an IP literal, at most 253
     * characters and free of spaces and control characters (Go:
     * validateFakeSNI).
     */
    static boolean isValidFakeSni(String sni) {
        String s = trim(sni);
        if (s.isEmpty() || s.length() > 253) {
            return false;
        }
        if (DnsConfig.isValidIpv4(s) || DnsConfig.isValidIpv6(s)) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c <= 0x20 || c >= 0x7f) {
                return false;
            }
        }
        return true;
    }

    private static boolean isKnownSplit(String s) {
        return s.equals(SPLIT_SNI) || s.equals(SPLIT_RANDOM) || s.equals(SPLIT_CHUNK)
                || s.equals(SPLIT_FIRST_BYTE) || s.equals(SPLIT_NONE)
                || s.startsWith(SPLIT_CHUNK + ":");
    }

    /** Lenient normalisation for loading: unknown values become the given fallback mode. */
    private static String normalizeMode(String raw, String fallback) {
        String m = trim(raw).toLowerCase(Locale.ROOT);
        if (m.isEmpty()) {
            return fallback;
        }
        return isKnownMode(m) ? m : fallback;
    }

    /** Lenient normalisation for loading: an unknown split mode becomes the default. */
    private static String normalizeSplitMode(String raw) {
        String s = trim(raw).toLowerCase(Locale.ROOT);
        if (s.isEmpty()) {
            return DEFAULT_SPLIT_MODE;
        }
        if (isKnownSplit(s) && (s.equals(SPLIT_CHUNK) || !s.startsWith(SPLIT_CHUNK + ":") || chunkSizeOf(s) > 0)) {
            return s;
        }
        return DEFAULT_SPLIT_MODE;
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
