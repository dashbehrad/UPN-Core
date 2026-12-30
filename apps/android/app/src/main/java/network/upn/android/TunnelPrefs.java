package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/** Persists VPN interface tunnel settings (MTU override and LAN bypass). */
public final class TunnelPrefs {
    private static final String PREFS = "upn_tunnel_settings";
    private static final String KEY_MTU = "vpn_mtu";
    private static final String KEY_BYPASS_LAN = "bypass_lan";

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
}
