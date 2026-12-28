package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/** Persists the upstream transport preference: plain TCP or WSS (TLS WebSocket). */
public final class TransportPrefs {
    public static final String TCP = "tcp";
    public static final String WSS = "wss";

    private static final String PREFS = "upn_transport";
    private static final String KEY_MODE = "mode";

    private final SharedPreferences prefs;

    public TransportPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String get() {
        // WSS is the default; legacy "ws" values are upgraded to WSS.
        return TCP.equals(prefs.getString(KEY_MODE, WSS)) ? TCP : WSS;
    }

    public void set(String mode) {
        prefs.edit().putString(KEY_MODE, TCP.equals(mode) ? TCP : WSS).apply();
    }
}
