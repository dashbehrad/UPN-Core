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
    private static final String KEY_CLIENTHELLO = "clienthello_profile";
    private static final String KEY_CONNECTION_MODE = "connection_mode";
    /** DTLS ClientHello mimicry profiles accepted by the Go core. */
    public static final String CLIENTHELLO_AUTO = "auto";
    public static final String CLIENTHELLO_CHROME = "chrome";
    public static final String CLIENTHELLO_FIREFOX = "firefox";
    public static final String CLIENTHELLO_OFF = "off";

    private final SharedPreferences prefs;

    public TunnelPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Test seam: the same logic over any SharedPreferences implementation. */
    TunnelPrefs(SharedPreferences prefs) {
        this.prefs = prefs;
    }

    /**
     * The user's MTU override, or 0 when none is set. Only values inside the
     * WebRTC tunnel range (1100..1500) are accepted; values outside it are
     * ignored and fall back to the server's MTU.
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
    /**
     * The DTLS ClientHello mimicry profile: "auto" (default, a random captured
     * Chrome or Firefox hello per session), "chrome", "firefox" or "off"
     * (plain pion hello). Unknown stored values read back as "auto".
     */
    public String getClientHelloProfile() {
        return normalizeClientHello(prefs.getString(KEY_CLIENTHELLO, CLIENTHELLO_AUTO));
    }
    /** Stores the ClientHello profile normalized ("auto"/"chrome"/"firefox"/"off"). */
    public void setClientHelloProfile(String profile) {
        prefs.edit().putString(KEY_CLIENTHELLO, normalizeClientHello(profile)).apply();
    }

    /**
     * The connection mode the user chose: {@link ConnectionModes#MODE_SMART_TUN}
     * or {@link ConnectionModes#MODE_TUN}. When nothing was ever saved the
     * Android default is returned (Smart TUN); a saved choice is returned as it
     * is and this getter never writes, so the default can never overwrite it.
     */
    public String getConnectionMode() {
        return ConnectionModes.normalize(prefs.getString(KEY_CONNECTION_MODE, ""));
    }

    /** True when the user has saved an explicit connection mode choice. */
    public boolean hasSavedConnectionMode() {
        String stored = prefs.getString(KEY_CONNECTION_MODE, "");
        return stored != null && !stored.trim().isEmpty();
    }

    /** Stores the user's explicit connection mode choice ("smart_tun" or "tun"). */
    public void setConnectionMode(String mode) {
        prefs.edit().putString(KEY_CONNECTION_MODE, ConnectionModes.normalize(mode)).apply();
    }
    /**
     * Normalises a ClientHello profile like the Go core's clienthello.Normalize:
     * empty/random/default/both -> auto, chromium -> chrome, mozilla -> firefox,
     * none/plain/pion/disabled -> off; anything else falls back to auto.
     */
    public static String normalizeClientHello(String profile) {
        String s = profile == null ? "" : profile.trim().toLowerCase(java.util.Locale.ROOT);
        if (s.isEmpty() || s.equals("auto") || s.equals("random") || s.equals("default")
                || s.equals("both")) {
            return CLIENTHELLO_AUTO;
        }
        if (s.equals("chrome") || s.equals("chromium")) {
            return CLIENTHELLO_CHROME;
        }
        if (s.equals("firefox") || s.equals("mozilla")) {
            return CLIENTHELLO_FIREFOX;
        }
        if (s.equals("off") || s.equals("none") || s.equals("plain") || s.equals("pion")
                || s.equals("disabled")) {
            return CLIENTHELLO_OFF;
        }
        return CLIENTHELLO_AUTO;
    }
}
