package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

/** Persists the selected DPI-evasion vector. */
public final class DpiPrefs {
    private static final String PREFS = "upn_dpi";
    private static final String KEY_VECTOR = "vector";

    private final SharedPreferences prefs;

    public DpiPrefs(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String get() {
        return DpiOob.normalize(prefs.getString(KEY_VECTOR, DpiOob.AUTO));
    }

    public void set(String vector) {
        prefs.edit().putString(KEY_VECTOR, DpiOob.normalize(vector)).apply();
    }
}
