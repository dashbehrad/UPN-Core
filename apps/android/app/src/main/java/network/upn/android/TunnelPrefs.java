package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persists VPN interface tunnel settings: the MTU override, the LAN bypass
 * switch and the manual server-endpoint lock (which server port the app must
 * use on every network, or automatic ordering learned per network).
 */
public final class TunnelPrefs {
    private static final String PREFS = "upn_tunnel_settings";
    private static final String KEY_MTU = "vpn_mtu";
    private static final String KEY_BYPASS_LAN = "bypass_lan";
    private static final String KEY_ENDPOINT_LOCK = "endpoint_lock";

    private final SharedPreferences prefs;

    public TunnelPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /**
     * The user's MTU override, or 0 when none is set. Only values inside the
     * WebRTC tunnel range (1100..1280) are accepted; older builds stored
     * 1280..1500 overrides, which are ignored.
     */
    public int getMtu() {
        int mtu = prefs.getInt(KEY_MTU, 0);
        if (mtu < WebrtcInterfacePolicy.MIN_MTU || mtu > WebrtcInterfacePolicy.MAX_MTU) {
            return 0;
        }
        return mtu;
    }

    public void setMtu(int mtu) {
        prefs.edit().putInt(KEY_MTU, mtu).apply();
    }

    /**
     * Default: off. Every IPv4 destination (including LAN ranges) goes through
     * the VPN unless the user explicitly enables Bypass LAN, which routes only
     * public IPv4 ranges through the VPN, like v2rayNG.
     */
    public boolean isBypassLan() {
        return prefs.getBoolean(KEY_BYPASS_LAN, false);
    }

    public void setBypassLan(boolean enabled) {
        prefs.edit().putBoolean(KEY_BYPASS_LAN, enabled).apply();
    }

    /**
     * The manual endpoint lock: a port ("8443"), a host or "host:port". Empty
     * means automatic ordering (the endpoint that won on this network first).
     * An invalid stored value reads back as empty, matching
     * {@link NetworkKeys#normalizeLock(String)}.
     */
    public String getEndpointLock() {
        return NetworkKeys.normalizeLock(prefs.getString(KEY_ENDPOINT_LOCK, ""));
    }

    /** Stores the endpoint lock normalized; "auto"/"none"/empty clears it. */
    public void setEndpointLock(String lock) {
        prefs.edit().putString(KEY_ENDPOINT_LOCK, NetworkKeys.normalizeLock(lock)).apply();
    }
}
