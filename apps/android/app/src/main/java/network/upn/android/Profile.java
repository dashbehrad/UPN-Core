package network.upn.android;

import org.json.JSONException;
import org.json.JSONObject;

public final class Profile {
    public String id = "";
    public String name = "";
    public String endpoint = "";
    public String peerId = "";
    public String clientId = "";
    public String dns = "1.1.1.1";
    public int mtu = 1380;
    public String fingerprint = "";
    public long createdAt = 0L;

    public Profile() {
    }

    public boolean hasClientId() {
        return clientId != null && !clientId.trim().isEmpty();
    }

    public JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("name", name);
        o.put("endpoint", endpoint);
        o.put("peer_id", peerId);
        o.put("client_id", clientId);
        o.put("dns", dns);
        o.put("mtu", mtu);
        o.put("fingerprint", fingerprint);
        o.put("created_at", createdAt);
        return o;
    }

    public static Profile fromJson(JSONObject o) {
        Profile p = new Profile();
        p.id = o.optString("id", "");
        p.name = o.optString("name", "");
        p.endpoint = o.optString("endpoint", "");
        p.peerId = o.optString("peer_id", "");
        p.clientId = o.optString("client_id", "");
        p.dns = o.optString("dns", "1.1.1.1");
        p.mtu = o.optInt("mtu", 1380);
        p.fingerprint = o.optString("fingerprint", "");
        p.createdAt = o.optLong("created_at", 0L);
        return p;
    }

    public String shortFingerprint() {
        if (fingerprint == null || fingerprint.isEmpty()) {
            return "";
        }
        return fingerprint.length() <= 16 ? fingerprint : fingerprint.substring(0, 16) + "…";
    }
}
