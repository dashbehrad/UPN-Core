package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/** Persists the user's transport preference between TCP and WebSocket. */
public final class TransportPrefs {
    public static final String TCP = "tcp";
    public static final String WS = "ws";

    private static final String PREFS = "upn_transport";
    private static final String KEY_MODE = "mode";

    private final SharedPreferences prefs;

    public TransportPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String get() {
        return WS.equals(prefs.getString(KEY_MODE, TCP)) ? WS : TCP;
    }

    public void set(String mode) {
        prefs.edit().putString(KEY_MODE, WS.equals(mode) ? WS : TCP).apply();
    }
}
