package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persists the UPN 2.0 Smart TUN settings: the validated settings JSON
 * (strategy, handshake MTU, fake TTL, junk count).
 *
 * <p>The stored JSON is always the one the Go core returned from
 * {@code Mobile.normalizeSmartTunConfigJSON}: {@link #save(String, Normalizer)}
 * never writes a value the core rejected, so the connection can only ever read
 * settings the core accepts. A missing or corrupt stored value reads back as
 * the Android defaults (disorder, handshake MTU 64, fake TTL 4, junk count 0),
 * the same values as {@code Mobile.defaultSmartTunConfigJSON()}.
 */
public final class SmartTunPrefs {
    private static final String PREFS = "upn_smarttun_settings";
    private static final String KEY_CONFIG = "smart_tun_config";

    /** Validates and normalises candidate settings JSON (the Go core in the app). */
    public interface Normalizer {
        String normalize(String json) throws Exception;
    }

    /** The candidate settings were rejected; nothing was saved. */
    public static final class InvalidConfigException extends Exception {
        InvalidConfigException(String message) {
            super(message);
        }
    }

    private final SharedPreferences prefs;

    public SmartTunPrefs(Context context) {
        this(context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE));
    }

    /** Test seam: the same logic over any SharedPreferences implementation. */
    SmartTunPrefs(SharedPreferences prefs) {
        this.prefs = prefs;
    }

    /** The saved settings, or the Android defaults when nothing (usable) is stored. */
    public SmartTunConfig getConfig() {
        return SmartTunConfig.fromJson(prefs.getString(KEY_CONFIG, ""));
    }

    /** The saved settings as JSON, always with every field present. */
    public String getConfigJson() {
        return getConfig().toJson();
    }

    /**
     * Validates candidate JSON through {@code normalizer} and stores the
     * normalised result. Returns the stored JSON. When the normaliser rejects
     * the settings (or fails) an {@link InvalidConfigException} carries the
     * message to show inline and the stored settings are left untouched.
     */
    public String save(String candidateJson, Normalizer normalizer) throws InvalidConfigException {
        if (normalizer == null) {
            throw new InvalidConfigException("Smart TUN settings could not be validated.");
        }
        String normalized;
        try {
            normalized = normalizer.normalize(candidateJson == null ? "" : candidateJson);
        } catch (Exception e) {
            String message = e.getMessage();
            if (message == null || message.trim().isEmpty()) {
                message = "Invalid Smart TUN settings.";
            }
            throw new InvalidConfigException(message.trim());
        }
        if (normalized == null || normalized.trim().isEmpty()) {
            throw new InvalidConfigException("Invalid Smart TUN settings.");
        }
        SmartTunConfig check = SmartTunConfig.fromJson(normalized);
        String error = check.validate();
        if (error != null) {
            throw new InvalidConfigException(error);
        }
        prefs.edit().putString(KEY_CONFIG, normalized).apply();
        return normalized;
    }
}
