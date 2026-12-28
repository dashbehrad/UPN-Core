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

    public int getMtu() {
        int mtu = prefs.getInt(KEY_MTU, 0);
        if (mtu < 1280 || mtu > 1500) {
            return 0;
        }
        return mtu;
    }

    public void setMtu(int mtu) {
        prefs.edit().putInt(KEY_MTU, mtu).apply();
    }

    /** Default: bypass LAN (route only public ranges through VPN), like v2rayNG. */
    public boolean isBypassLan() {
        return prefs.getBoolean(KEY_BYPASS_LAN, true);
    }

    public void setBypassLan(boolean enabled) {
        prefs.edit().putBoolean(KEY_BYPASS_LAN, enabled).apply();
    }
}
