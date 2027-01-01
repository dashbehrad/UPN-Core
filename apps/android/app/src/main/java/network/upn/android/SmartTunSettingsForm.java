package network.upn.android;

import java.util.Locale;

/**
 * Turns the Smart TUN settings form (strategy radios, handshake MTU, fake TTL,
 * junk count) into a validated {@link SmartTunConfig} and back.
 *
 * <p>Pure Java so the form rules are unit tested on the host JVM; the screen
 * only reads the widgets and shows {@link Result#error} inline. Nothing is
 * saved when a field is invalid: the caller keeps the stored settings as they
 * were.
 */
final class SmartTunSettingsForm {
    static final class Result {
        /** The validated configuration, or null when {@link #error} is set. */
        final SmartTunConfig config;
        /** The first problem found, or null when the form is valid. */
        final String error;

        Result(SmartTunConfig config, String error) {
            this.config = config;
            this.error = error;
        }

        boolean isValid() {
            return error == null && config != null;
        }
    }

    private SmartTunSettingsForm() {
    }

    /**
     * Builds the configuration of the form.
     *
     * @param strategy  strategy radio value ("auto", "split", "disorder", "fake", "junk", "off")
     * @param mtuText   handshake MTU field (empty = default 64)
     * @param ttlText   fake TTL field (empty = default 4)
     * @param junkText  junk count field (empty = default 0)
     */
    static Result build(String strategy, String mtuText, String ttlText, String junkText) {
        String s = trim(strategy).toLowerCase(Locale.ROOT);
        if (s.isEmpty()) {
            s = SmartTunConfig.DEFAULT_STRATEGY;
        }
        if (!SmartTunConfig.isKnownStrategy(s)) {
            return new Result(null, SmartTunConfig.ERROR_STRATEGY);
        }
        Integer mtu = parseRange(mtuText, SmartTunConfig.DEFAULT_HANDSHAKE_MTU,
                SmartTunConfig.MIN_HANDSHAKE_MTU, SmartTunConfig.MAX_HANDSHAKE_MTU);
        if (mtu == null) {
            return new Result(null, SmartTunConfig.ERROR_MTU);
        }
        Integer ttl = parseRange(ttlText, SmartTunConfig.DEFAULT_FAKE_TTL,
                SmartTunConfig.MIN_FAKE_TTL, SmartTunConfig.MAX_FAKE_TTL);
        if (ttl == null) {
            return new Result(null, SmartTunConfig.ERROR_TTL);
        }
        Integer junk = parseRange(junkText, SmartTunConfig.DEFAULT_JUNK_COUNT,
                SmartTunConfig.MIN_JUNK_COUNT, SmartTunConfig.MAX_JUNK_COUNT);
        if (junk == null) {
            return new Result(null, SmartTunConfig.ERROR_JUNK);
        }
        SmartTunConfig cfg = new SmartTunConfig(s, mtu, ttl, junk);
        String error = cfg.validate();
        if (error != null) {
            return new Result(null, error);
        }
        return new Result(cfg, null);
    }

    /**
     * A whole number of the field within {@code min..max}; an empty field
     * means {@code fallback}. Anything else (letters, sign, out of range) is
     * null.
     */
    static Integer parseRange(String text, int fallback, int min, int max) {
        String s = trim(text);
        if (s.isEmpty()) {
            return fallback;
        }
        if (s.length() > 5) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        int value = Integer.parseInt(s);
        if (value < min || value > max) {
            return null;
        }
        return value;
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
