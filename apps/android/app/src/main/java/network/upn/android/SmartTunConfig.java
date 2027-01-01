package network.upn.android;

import org.json.JSONObject;

import java.util.Locale;

/**
 * The Smart TUN settings of UPN 2.0 and their JSON form, which is the same
 * JSON the Go core reads in {@code Config.setSmartTunConfig} and
 * {@code Mobile.testSmartTun}:
 * {@code {"strategy","handshake_mtu","fake_ttl","junk_count"}}.
 *
 * <p>The defaults and the validation rules mirror {@code internal/smarttun}
 * in the Go core for Android (defaults: strategy disorder, handshake MTU 64,
 * fake TTL 4, junk count 0). {@link #validate()} gives the settings screen an
 * immediate inline error; the Go core's
 * {@code Mobile.normalizeSmartTunConfigJSON} stays the authority on Save.
 *
 * <p>Pure Java (only {@code org.json}) so it is unit tested on the host JVM.
 */
public final class SmartTunConfig {
    /** What happens to the DTLS handshake (Go: smarttun.Strategy). */
    public static final String STRATEGY_AUTO = "auto";
    public static final String STRATEGY_SPLIT = "split";
    public static final String STRATEGY_DISORDER = "disorder";
    public static final String STRATEGY_FAKE = "fake";
    public static final String STRATEGY_JUNK = "junk";
    /** Plain TUN: the handshake is sent untouched. */
    public static final String STRATEGY_OFF = "off";
    /** Strategy choices in UI order. */
    public static final String[] STRATEGIES = {
            STRATEGY_AUTO, STRATEGY_SPLIT, STRATEGY_DISORDER,
            STRATEGY_FAKE, STRATEGY_JUNK, STRATEGY_OFF
    };

    /** The Android default (Go: smarttun.DefaultConfigForGOOS("android")). */
    public static final String DEFAULT_STRATEGY = STRATEGY_DISORDER;
    public static final int DEFAULT_HANDSHAKE_MTU = 64;
    public static final int DEFAULT_FAKE_TTL = 4;
    public static final int DEFAULT_JUNK_COUNT = 0;

    public static final int MIN_HANDSHAKE_MTU = 32;
    public static final int MAX_HANDSHAKE_MTU = 1200;
    public static final int MIN_FAKE_TTL = 1;
    public static final int MAX_FAKE_TTL = 64;
    public static final int MIN_JUNK_COUNT = 0;
    public static final int MAX_JUNK_COUNT = 16;

    /** Inline error texts shown under the Smart TUN fields. */
    static final String ERROR_STRATEGY = "Unknown Smart TUN strategy.";
    static final String ERROR_MTU = "Handshake MTU must be a whole number between 32 and 1200.";
    static final String ERROR_TTL = "Fake TTL must be a whole number between 1 and 64.";
    static final String ERROR_JUNK = "Junk count must be a whole number between 0 and 16.";

    public String strategy = DEFAULT_STRATEGY;
    public int handshakeMtu = DEFAULT_HANDSHAKE_MTU;
    public int fakeTtl = DEFAULT_FAKE_TTL;
    public int junkCount = DEFAULT_JUNK_COUNT;

    public SmartTunConfig() {
    }

    public SmartTunConfig(String strategy, int handshakeMtu, int fakeTtl, int junkCount) {
        this.strategy = strategy;
        this.handshakeMtu = handshakeMtu;
        this.fakeTtl = fakeTtl;
        this.junkCount = junkCount;
    }

    /** Disorder, handshake MTU 64, fake TTL 4, junk count 0 (the Android defaults). */
    public static SmartTunConfig defaults() {
        return new SmartTunConfig();
    }

    static boolean isKnownStrategy(String s) {
        if (s == null) {
            return false;
        }
        for (String known : STRATEGIES) {
            if (known.equals(s)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Reads stored settings JSON. Missing, empty or unusable fields fall back
     * to their defaults the same way the Go core's Config.Normalize does, so a
     * corrupt preference file can never leave the screen without values.
     */
    public static SmartTunConfig fromJson(String json) {
        SmartTunConfig cfg = new SmartTunConfig();
        if (json == null || json.trim().isEmpty()) {
            return cfg;
        }
        try {
            JSONObject o = new JSONObject(json);
            String strategy = o.optString("strategy", "").trim().toLowerCase(Locale.ROOT);
            if (isKnownStrategy(strategy)) {
                cfg.strategy = strategy;
            }
            int mtu = o.optInt("handshake_mtu", DEFAULT_HANDSHAKE_MTU);
            cfg.handshakeMtu = clamp(mtu == 0 ? DEFAULT_HANDSHAKE_MTU : mtu, MIN_HANDSHAKE_MTU, MAX_HANDSHAKE_MTU);
            int ttl = o.optInt("fake_ttl", DEFAULT_FAKE_TTL);
            cfg.fakeTtl = clamp(ttl == 0 ? DEFAULT_FAKE_TTL : ttl, MIN_FAKE_TTL, MAX_FAKE_TTL);
            int junk = o.optInt("junk_count", DEFAULT_JUNK_COUNT);
            cfg.junkCount = clamp(junk, MIN_JUNK_COUNT, MAX_JUNK_COUNT);
        } catch (Exception ignored) {
            // Corrupt stored JSON: the defaults above stay.
        }
        return cfg;
    }

    /**
     * The JSON sent to the Go core (field names match smarttun.Config). Built
     * by hand so the key order is always strategy, handshake_mtu, fake_ttl,
     * junk_count on every org.json implementation.
     */
    public String toJson() {
        return "{\"strategy\":" + JSONObject.quote(strategy == null ? "" : strategy)
                + ",\"handshake_mtu\":" + handshakeMtu
                + ",\"fake_ttl\":" + fakeTtl
                + ",\"junk_count\":" + junkCount + "}";
    }

    /** A copy with another strategy. */
    public SmartTunConfig withStrategy(String newStrategy) {
        return new SmartTunConfig(newStrategy, handshakeMtu, fakeTtl, junkCount);
    }

    /** Null when the configuration is valid, otherwise the inline error. */
    public String validate() {
        String s = strategy == null ? "" : strategy.trim().toLowerCase(Locale.ROOT);
        if (!isKnownStrategy(s)) {
            return ERROR_STRATEGY;
        }
        if (handshakeMtu < MIN_HANDSHAKE_MTU || handshakeMtu > MAX_HANDSHAKE_MTU) {
            return ERROR_MTU;
        }
        if (fakeTtl < MIN_FAKE_TTL || fakeTtl > MAX_FAKE_TTL) {
            return ERROR_TTL;
        }
        if (junkCount < MIN_JUNK_COUNT || junkCount > MAX_JUNK_COUNT) {
            return ERROR_JUNK;
        }
        return null;
    }

    private static int clamp(int v, int min, int max) {
        return v < min ? min : Math.min(v, max);
    }
}
