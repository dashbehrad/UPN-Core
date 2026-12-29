package network.upn.android;

import org.json.JSONException;
import org.json.JSONObject;

public final class Profile {
    public String id = "";
    public String name = "";
    public String endpoint = "";
    public String endpoints = "";
    public String peerId = "";
    public String clientId = "";
    public String authToken = "";
    public String dnsMode = "auto";
    public String dnsPrimaryV4 = "";
    public String dnsSecondaryV4 = "";
    public String dnsPrimaryV6 = "";
    public String dnsSecondaryV6 = "";
    public int mtu = 1380;
    public String fingerprint = "";
    public String serverPin = "";
    public long createdAt = 0L;
    /**
     * Signed upn://v2 profile JSON (plaintext payload) for WebRTC profiles. Empty for legacy
     * upn://v1 profiles, which keep using clientId/authToken/peerId over TCP/WSS.
     */
    public String webrtcProfileJson = "";
    /** Expiry of a v2 profile (unix seconds, 0 = never). */
    public long expiresAt = 0L;

    public Profile() {
    }

    /** True for a WebRTC (upn://v2) profile. */
    public boolean isV2() {
        return webrtcProfileJson != null && !webrtcProfileJson.trim().isEmpty();
    }

    /** True when the profile carries the credentials its transport needs (v1 or v2). */
    public boolean hasCredentials() {
        return isV2() || hasClientId();
    }

    public boolean hasClientId() {
        return clientId != null && !clientId.trim().isEmpty();
    }

    public boolean hasAuthToken() {
        return authToken != null && !authToken.trim().isEmpty();
    }

    public JSONObject toJson() throws JSONException {
        JSONObject o = new JSONObject();
        o.put("id", id);
        o.put("name", name);
        o.put("endpoint", endpoint);
        o.put("endpoints", endpoints == null ? "" : endpoints);
        o.put("peer_id", peerId);
        o.put("client_id", clientId);
        o.put("auth_token", authToken == null ? "" : authToken);
        o.put("dns_mode", dnsMode == null ? "auto" : dnsMode);
        o.put("dns_primary_v4", dnsPrimaryV4 == null ? "" : dnsPrimaryV4);
        o.put("dns_secondary_v4", dnsSecondaryV4 == null ? "" : dnsSecondaryV4);
        o.put("dns_primary_v6", dnsPrimaryV6 == null ? "" : dnsPrimaryV6);
        o.put("dns_secondary_v6", dnsSecondaryV6 == null ? "" : dnsSecondaryV6);
        o.put("mtu", mtu);
        o.put("fingerprint", fingerprint);
        o.put("server_pin", serverPin == null ? "" : serverPin);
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
        p.endpoints = o.optString("endpoints", "");
        p.peerId = o.optString("peer_id", "");
        p.clientId = o.optString("client_id", "");
        p.authToken = o.optString("auth_token", "");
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
        p.mtu = o.optInt("mtu", 1380);
        p.fingerprint = o.optString("fingerprint", "");
        p.serverPin = o.optString("server_pin", "");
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
