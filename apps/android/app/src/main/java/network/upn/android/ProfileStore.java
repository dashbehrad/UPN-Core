package network.upn.android;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

public final class ProfileStore {
    private static final String PREFS = "upn_profiles";
    private static final String KEY_PROFILES = "profiles";
    private static final String KEY_ACTIVE = "active_id";

    private final SharedPreferences prefs;

    public ProfileStore(Context context) {
        prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public synchronized List<Profile> list() {
        List<Profile> out = new ArrayList<>();
        String raw = prefs.getString(KEY_PROFILES, "[]");
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.optJSONObject(i);
                if (o != null) {
                    out.add(Profile.fromJson(o));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    public synchronized Profile active() {
        String activeId = prefs.getString(KEY_ACTIVE, "");
        List<Profile> all = list();
        for (Profile p : all) {
            if (p.id.equals(activeId)) {
                return p;
            }
        }
        if (!all.isEmpty()) {
            select(all.get(0).id);
            return all.get(0);
        }
        return null;
    }

    public synchronized void save(Profile profile) {
        List<Profile> all = list();
        boolean replaced = false;
        for (int i = 0; i < all.size(); i++) {
            if (all.get(i).id.equals(profile.id)) {
                all.set(i, profile);
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            if (profile.createdAt == 0L) {
                profile.createdAt = System.currentTimeMillis();
            }
            all.add(profile);
        }
        persist(all);
        if (prefs.getString(KEY_ACTIVE, "").isEmpty()) {
            select(profile.id);
        }
    }

    public synchronized void select(String id) {
        prefs.edit().putString(KEY_ACTIVE, id).apply();
    }

    public synchronized void delete(String id) {
        List<Profile> all = list();
        Iterator<Profile> it = all.iterator();
        while (it.hasNext()) {
            if (it.next().id.equals(id)) {
                it.remove();
            }
        }
        persist(all);
        if (id.equals(prefs.getString(KEY_ACTIVE, ""))) {
            if (all.isEmpty()) {
                prefs.edit().remove(KEY_ACTIVE).apply();
            } else {
                select(all.get(0).id);
            }
        }
    }

    private void persist(List<Profile> all) {
        JSONArray arr = new JSONArray();
        for (Profile p : all) {
            try {
                arr.put(p.toJson());
            } catch (Exception ignored) {
            }
        }
        prefs.edit().putString(KEY_PROFILES, arr.toString()).apply();
    }
}
