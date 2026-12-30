package network.upn.android;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * A stored UPN profile. Since M8 every profile is a signed {@code upn://v2/}
 * (WebRTC Direct) profile: {@link #webrtcProfileJson} is the signed payload the
 * Go core consumes unchanged. The old v1 fields (client_id, auth_token,
 * server_pin, peer_id, endpoints) are gone; old stored records still load, are
 * reported by {@link #isV2()} as false and are refused at connect time with the
 * "reissue from server" message.
 */
public final class Profile {
    public String id = "";
    public String name = "";
    public String endpoint = "";
    public String dnsMode = "auto";
    public String dnsPrimaryV4 = "";
    public String dnsSecondaryV4 = "";
    public String dnsPrimaryV6 = "";
    public String dnsSecondaryV6 = "";
    /** Tunnel MTU; v2 profiles carry their own (1100..1280, default 1280). */
    public int mtu = 1280;
    public String fingerprint = "";
    public long createdAt = 0L;
    /** Signed upn://v2 profile JSON (plaintext payload) for WebRTC profiles. */
    public String webrtcProfileJson = "";
    /** Expiry of a v2 profile (unix seconds, 0 = never). */
    public long expiresAt = 0L;

    public Profile() {
    }

    /** True for a WebRTC (upn://v2) profile. */
    public boolean isV2() {
        return webrtcProfileJson != null && !webrtcProfileJson.trim().isEmpty();
    }

    /** True when the profile can be connected: only upn://v2 profiles can. */
    public boolean hasCredentials() {
        return isV2();
    }

    public JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("name", name);
        o.put("endpoint", endpoint);
        o.put("dns_mode", dnsMode == null ? "auto" : dnsMode);
        o.put("dns_primary_v4", dnsPrimaryV4 == null ? "" : dnsPrimaryV4);
        o.put("dns_secondary_v4", dnsSecondaryV4 == null ? "" : dnsSecondaryV4);
        o.put("dns_primary_v6", dnsPrimaryV6 == null ? "" : dnsPrimaryV6);
        o.put("dns_secondary_v6", dnsSecondaryV6 == null ? "" : dnsSecondaryV6);
        o.put("mtu", mtu);
        o.put("fingerprint", fingerprint);
        o.put("created_at", createdAt);
        o.put("webrtc_profile_json", webrtcProfileJson == null ? "" : webrtcProfileJson);
        o.put("expires_at", expiresAt);
        return o;
    }

    public static Profile fromJson(JSONObject o) {
        Profile p = new Profile();
        p.id = o.optString("id", "");
        p.name = o.optString("name", "");
        p.endpoint = o.optString("endpoint", "");
        p.dnsMode = o.optString("dns_mode", "auto");
        if (o.has("dns_primary_v4")) {
            p.dnsPrimaryV4 = o.optString("dns_primary_v4", "");
        } else {
            // Legacy single-value field stored by earlier versions.
            p.dnsPrimaryV4 = o.optString("dns", "");
        }
        p.dnsSecondaryV4 = o.optString("dns_secondary_v4", "");
        p.dnsPrimaryV6 = o.optString("dns_primary_v6", "");
        p.dnsSecondaryV6 = o.optString("dns_secondary_v6", "");
        p.mtu = o.optInt("mtu", 1280);
        p.fingerprint = o.optString("fingerprint", "");
        p.createdAt = o.optLong("created_at", 0L);
        p.webrtcProfileJson = o.optString("webrtc_profile_json", "");
        p.expiresAt = o.optLong("expires_at", 0L);
        return p;
    }

    public String shortFingerprint() {
        if (fingerprint == null || fingerprint.isEmpty()) {
            return "";
        }
        return fingerprint.length() <= 16 ? fingerprint : fingerprint.substring(0, 16) + "…";
    }
}
