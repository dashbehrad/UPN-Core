package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

/**
 * Durable DNS preferences: application-wide defaults, per-profile overrides
 * and a write-ahead record for live DNS changes so an interrupted update can
 * be detected on the next service start.
 */
public final class DnsPrefs {
    private static final String PREFS = "upn_dns";
    private static final String KEY_APP = "app_config";
    private static final String KEY_OVERRIDES = "profile_overrides";
    private static final String KEY_TX = "dns_transaction";

    private final SharedPreferences prefs;

    public DnsPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public synchronized DnsConfig getAppConfig() {
        String raw = prefs.getString(KEY_APP, null);
        if (raw == null) {
            return DnsConfig.automatic();
        }
        try {
            return DnsConfig.fromJson(new JSONObject(raw));
        } catch (Exception e) {
            return DnsConfig.automatic();
        }
    }

    public synchronized void setAppConfig(DnsConfig config) {
        prefs.edit().putString(KEY_APP, config.normalized().toJson().toString()).apply();
    }

    private JSONObject readOverrides() {
        String raw = prefs.getString(KEY_OVERRIDES, null);
        if (raw == null) {
            return new JSONObject();
        }
        try {
            return new JSONObject(raw);
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    public synchronized DnsConfig getProfileOverride(String profileId) {
        if (profileId == null || profileId.isEmpty()) {
            return null;
        }
        JSONObject overrides = readOverrides();
        JSONObject entry = overrides.optJSONObject(profileId);
        if (entry == null) {
            return null;
        }
        return DnsConfig.fromJson(entry);
    }

    public synchronized boolean hasProfileOverride(String profileId) {
        if (profileId == null || profileId.isEmpty()) {
            return false;
        }
        return readOverrides().has(profileId);
    }

    public synchronized void setProfileOverride(String profileId, DnsConfig config) {
        if (profileId == null || profileId.isEmpty()) {
            return;
        }
        JSONObject overrides = readOverrides();
        try {
            overrides.put(profileId, config.normalized().toJson());
            prefs.edit().putString(KEY_OVERRIDES, overrides.toString()).apply();
        } catch (Exception ignored) {
        }
    }

    public synchronized void clearProfileOverride(String profileId) {
        if (profileId == null || profileId.isEmpty()) {
            return;
        }
        JSONObject overrides = readOverrides();
        if (overrides.has(profileId)) {
            overrides.remove(profileId);
            prefs.edit().putString(KEY_OVERRIDES, overrides.toString()).apply();
        }
    }

    /** Restores application defaults, or removes the given profile's override. */
    public synchronized void restoreDefaults(String profileId) {
        if (profileId == null) {
            setAppConfig(DnsConfig.automatic());
        } else {
            clearProfileOverride(profileId);
        }
    }

    // ---- Live update transaction ----------------------------------------

    public synchronized void beginTransaction(String previousServers, String previousSource, String previousProfileId) {
        JSONObject tx = new JSONObject();
        try {
            tx.put("previous_servers", previousServers == null ? "" : previousServers);
            tx.put("previous_source", previousSource == null ? "" : previousSource);
            tx.put("profile_id", previousProfileId == null ? "" : previousProfileId);
            tx.put("started_at", System.currentTimeMillis());
        } catch (Exception ignored) {
        }
        prefs.edit().putString(KEY_TX, tx.toString()).apply();
    }

    public synchronized boolean hasTransaction() {
        return prefs.contains(KEY_TX);
    }

    /**
     * Called on service start. New DNS preferences are only written after a
     * live update was verified, so an interrupted update left the previous
     * configuration in place; dropping the stale marker restores a consistent
     * state after a crash or process termination.
     */
    public synchronized void recoverInterruptedTransaction() {
        prefs.edit().remove(KEY_TX).apply();
    }

    public synchronized void clearTransaction() {
        prefs.edit().remove(KEY_TX).apply();
    }
}
