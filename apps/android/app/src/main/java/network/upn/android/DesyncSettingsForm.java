package network.upn.android;

/**
 * Turns the Desync settings form (mode radios, split mode radios, chunk size,
 * fake SNI, TTL, DNS) into a validated {@link DesyncConfig} and back.
 *
 * <p>Pure Java so the form rules are unit tested on the host JVM; the screen
 * only reads the widgets and shows {@link Result#error} inline. Nothing is
 * saved when a field is invalid: the caller keeps the stored settings as they
 * were.
 */
final class DesyncSettingsForm {
    /** Split mode choices offered by the screen. */
    static final String SPLIT_CHOICE_CHUNK = "chunk";

    static final String ERROR_TTL = DesyncConfig.ERROR_TTL;
    static final String ERROR_CHUNK = "Chunk size must be a whole number between 1 and 255.";

    static final class Result {
        /** The validated configuration, or null when {@link #error} is set. */
        final DesyncConfig config;
        /** The first problem found, or null when the form is valid. */
        final String error;

        Result(DesyncConfig config, String error) {
            this.config = config;
            this.error = error;
        }

        boolean isValid() {
            return error == null && config != null;
        }
    }

    private DesyncSettingsForm() {
    }

    /**
     * Builds the configuration of the form.
     *
     * @param mode        Desync mode ("auto", "split", "disorder", "fake", "off")
     * @param splitChoice split mode radio value ("sni", "random", "first-byte", "none" or "chunk")
     * @param chunkText   chunk size text, only read when splitChoice is "chunk"
     * @param fakeSniText the fake SNI field
     * @param ttlText     the TTL field (empty = default 3)
     * @param dnsText     the DNS field (empty = default 1.1.1.1)
     */
    static Result build(String mode, String splitChoice, String chunkText, String fakeSniText,
            String ttlText, String dnsText) {
        String m = trim(mode).toLowerCase(java.util.Locale.ROOT);
        if (m.isEmpty()) {
            m = DesyncConfig.DEFAULT_MODE;
        }
        if (!DesyncConfig.isKnownMode(m)) {
            return new Result(null, DesyncConfig.ERROR_MODE);
        }
        String splitMode;
        String choice = trim(splitChoice).toLowerCase(java.util.Locale.ROOT);
        if (choice.isEmpty()) {
            // No split radio selected: the default split mode (cut at the SNI).
            choice = DesyncConfig.DEFAULT_SPLIT_MODE;
        }
        if (SPLIT_CHOICE_CHUNK.equals(choice)) {
            String chunk = trim(chunkText);
            if (chunk.isEmpty()) {
                splitMode = DesyncConfig.SPLIT_CHUNK + ":" + DesyncConfig.DEFAULT_CHUNK_SIZE;
            } else {
                Integer size = parseChunkSize(chunk);
                if (size == null) {
                    return new Result(null, ERROR_CHUNK);
                }
                splitMode = DesyncConfig.SPLIT_CHUNK + ":" + size;
            }
        } else if (choice.equals(DesyncConfig.SPLIT_SNI) || choice.equals(DesyncConfig.SPLIT_RANDOM)
                || choice.equals(DesyncConfig.SPLIT_FIRST_BYTE) || choice.equals(DesyncConfig.SPLIT_NONE)) {
            splitMode = choice;
        } else {
            return new Result(null, DesyncConfig.ERROR_SPLIT);
        }

        Integer ttl = parseTtl(ttlText);
        if (ttl == null) {
            return new Result(null, ERROR_TTL);
        }
        String sni = trim(fakeSniText);
        if (sni.isEmpty()) {
            sni = DesyncConfig.DEFAULT_FAKE_SNI;
        }
        String dns = trim(dnsText);
        if (dns.isEmpty()) {
            dns = DesyncConfig.DEFAULT_DNS;
        }
        DesyncConfig cfg = new DesyncConfig(m, splitMode, sni, ttl, dns);
        String error = cfg.validate();
        if (error != null) {
            return new Result(null, error);
        }
        return new Result(cfg, null);
    }

    /** The TTL of the field: empty means the default 3; anything outside 1..255 is null. */
    static Integer parseTtl(String text) {
        String s = trim(text);
        if (s.isEmpty()) {
            return DesyncConfig.DEFAULT_TTL;
        }
        if (s.length() > 3) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        int value = Integer.parseInt(s);
        if (value < DesyncConfig.MIN_TTL || value > DesyncConfig.MAX_TTL) {
            return null;
        }
        return value;
    }

    /** A chunk size of the field (1..255); anything else is null. */
    static Integer parseChunkSize(String text) {
        String s = trim(text);
        if (s.isEmpty() || s.length() > 3) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        int value = Integer.parseInt(s);
        if (value < 1 || value > DesyncConfig.MAX_CHUNK_SIZE) {
            return null;
        }
        return value;
    }

    /** The split mode radio ("sni", "random", "chunk", "first-byte", "none") of a stored config. */
    static String splitChoiceOf(DesyncConfig cfg) {
        String s = trim(cfg == null ? "" : cfg.splitMode).toLowerCase(java.util.Locale.ROOT);
        if (s.equals(DesyncConfig.SPLIT_RANDOM)) {
            return DesyncConfig.SPLIT_RANDOM;
        }
        if (s.equals(DesyncConfig.SPLIT_FIRST_BYTE)) {
            return DesyncConfig.SPLIT_FIRST_BYTE;
        }
        if (s.equals(DesyncConfig.SPLIT_NONE)) {
            return DesyncConfig.SPLIT_NONE;
        }
        if (s.equals(DesyncConfig.SPLIT_CHUNK) || s.startsWith(DesyncConfig.SPLIT_CHUNK + ":")) {
            return SPLIT_CHOICE_CHUNK;
        }
        return DesyncConfig.SPLIT_SNI;
    }

    /** The chunk size shown next to the Chunk radio (the default when the stored value has none). */
    static int chunkSizeOf(DesyncConfig cfg) {
        int n = DesyncConfig.chunkSizeOf(cfg == null ? "" : cfg.splitMode);
        return n > 0 ? n : DesyncConfig.DEFAULT_CHUNK_SIZE;
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
