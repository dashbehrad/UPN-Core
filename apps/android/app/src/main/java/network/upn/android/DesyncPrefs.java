package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persists the UPN 2.0 Desync settings: whether Desync is enabled and the
 * validated settings JSON (mode, split mode, fake SNI, TTL, DNS).
 *
 * <p>The stored JSON is always the one the Go core returned from
 * {@code Mobile.normalizeDesyncConfigJSON}: {@link #save(String, Normalizer)}
 * never writes a value the core rejected, so the connection can only ever read
 * settings the core accepts. A missing or corrupt stored value reads back as
 * the defaults (auto, split at the SNI bytes, www.google.com, TTL 3,
 * 9.9.9.9), the same values as {@code Mobile.defaultDesyncConfigJSON()}.
 */
public final class DesyncPrefs {
    private static final String PREFS = "upn_desync_settings";
    private static final String KEY_CONFIG = "desync_config";
    private static final String KEY_ENABLED = "desync_enabled";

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

    public DesyncPrefs(Context context) {
        this(context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE));
    }

    /** Test seam: the same logic over any SharedPreferences implementation. */
    DesyncPrefs(SharedPreferences prefs) {
        this.prefs = prefs;
    }

    /** The saved settings, or the defaults when nothing (usable) is stored. */
    public DesyncConfig getConfig() {
        return DesyncConfig.fromJson(prefs.getString(KEY_CONFIG, ""));
    }

    /** The saved settings as JSON, always with every field present. */
    public String getConfigJson() {
        return getConfig().toJson();
    }

    /** True when Desync is enabled. Default: true. */
    public boolean isEnabled() {
        return prefs.getBoolean(KEY_ENABLED, true);
    }

    public void setEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_ENABLED, enabled).apply();
    }

    /**
     * The settings JSON a Desync connection uses: the saved settings, or the
     * same settings with mode "off" (ClientHello untouched) when Desync is
     * disabled.
     */
    public String connectConfigJson() {
        return connectJson(getConfig(), isEnabled());
    }

    /** Pure-Java form of {@link #connectConfigJson()}. */
    static String connectJson(DesyncConfig cfg, boolean enabled) {
        DesyncConfig base = cfg == null ? DesyncConfig.defaults() : cfg;
        if (enabled) {
            return base.toJson();
        }
        return base.withMode(DesyncConfig.MODE_OFF).toJson();
    }

    /**
     * Validates candidate JSON through {@code normalizer} and stores the
     * normalised result. Returns the stored JSON. When the normaliser rejects
     * the settings (or fails) an {@link InvalidConfigException} carries the
     * message to show inline and the stored settings are left untouched.
     */
    public String save(String candidateJson, Normalizer normalizer) throws InvalidConfigException {
        if (normalizer == null) {
            throw new InvalidConfigException("Desync settings could not be validated.");
        }
        String normalized;
        try {
            normalized = normalizer.normalize(candidateJson == null ? "" : candidateJson);
        } catch (Exception e) {
            String message = e.getMessage();
            if (message == null || message.trim().isEmpty()) {
                message = "Invalid Desync settings.";
            }
            throw new InvalidConfigException(message.trim());
        }
        if (normalized == null || normalized.trim().isEmpty()) {
            throw new InvalidConfigException("Invalid Desync settings.");
        }
        DesyncConfig check = DesyncConfig.fromJson(normalized);
        String error = check.validate();
        if (error != null) {
            throw new InvalidConfigException(error);
        }
        prefs.edit().putString(KEY_CONFIG, normalized).apply();
        return normalized;
    }
}
