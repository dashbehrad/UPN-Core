package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;

import java.util.LinkedHashSet;
import java.util.Set;

public class SplitPrefs {
    public static final String MODE_ALL = "all";
    public static final String MODE_SELECTED = "selected";
    public static final String MODE_SMART = "smart";

    private static final String PREFS = "upn_split_tunnel";
    private static final String KEY_MODE = "mode";
    private static final String KEY_SELECTED = "selected_packages";
    private static final String KEY_BYPASS_SELECTED = "bypass_selected";

    private final SharedPreferences prefs;

    public SplitPrefs(Context context) {
        prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public String getMode() {
        return normalize(prefs.getString(KEY_MODE, MODE_ALL));
    }

    public void setMode(String mode) {
        prefs.edit().putString(KEY_MODE, normalize(mode)).apply();
    }

    public Set<String> getSelectedPackages() {
        Set<String> out = new LinkedHashSet<>();
        String raw = prefs.getString(KEY_SELECTED, "[]");
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                String pkg = arr.optString(i, "");
                if (!pkg.isEmpty()) {
                    out.add(pkg);
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    public void setSelectedPackages(Set<String> packages) {
        JSONArray arr = new JSONArray();
        for (String pkg : packages) {
            if (pkg != null && !pkg.isEmpty()) {
                arr.put(pkg);
            }
        }
        prefs.edit().putString(KEY_SELECTED, arr.toString()).apply();
    }

    /** When true, selected apps bypass the VPN and every other app is tunneled. */
    public boolean isBypassSelected() {
        return prefs.getBoolean(KEY_BYPASS_SELECTED, false);
    }

    public void setBypassSelected(boolean bypass) {
        prefs.edit().putBoolean(KEY_BYPASS_SELECTED, bypass).apply();
    }

    public static String normalize(String mode) {
        if (MODE_SELECTED.equals(mode) || MODE_SMART.equals(mode)) {
            return mode;
        }
        return MODE_ALL;
    }
}
