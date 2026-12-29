package network.upn.android;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.UUID;

/**
 * Imports a upn://v2 (WebRTC Direct) configuration. Decryption, signature
 * verification and validation happen in the Go core; this class turns the
 * returned import summary into a {@link Profile} that the store can persist
 * and {@link UpnVpnService} can hand back to the Go core unchanged.
 */
final class WebrtcImporter {
    private WebrtcImporter() {
    }

    /** Calls the Go core to import the URI, then builds the profile. */
    static Profile importV2(String uri, String password) throws ProfileImporter.ImportException {
        String summary;
        try {
            summary = WebrtcBridge.importProfileJson(uri, password);
        } catch (Exception e) {
            throw new ProfileImporter.ImportException(friendly(e));
        }
        return fromSummary(summary);
    }

    /** Builds a profile from the Go core's import summary JSON. Pure Java, unit tested. */
    static Profile fromSummary(String summaryJson) throws ProfileImporter.ImportException {
        JSONObject o;
        try {
            o = new JSONObject(summaryJson == null ? "" : summaryJson);
        } catch (Exception e) {
            throw new ProfileImporter.ImportException("Could not read the imported configuration.");
        }
        String profileJson = o.optString("profile_json", "").trim();
        if (profileJson.isEmpty()) {
            throw new ProfileImporter.ImportException("The imported configuration is incomplete.");
        }
        Profile p = new Profile();
        p.id = o.optString("profile_id", "").trim();
        if (p.id.isEmpty()) {
            p.id = UUID.randomUUID().toString();
        }
        p.name = o.optString("profile_name", "").trim();
        if (p.name.isEmpty()) {
            p.name = "WebRTC profile";
        }
        p.webrtcProfileJson = profileJson;
        long expiresAt = o.optLong("expires_at", 0L);
        if (expiresAt > 0 && expiresAt < System.currentTimeMillis() / 1000L) {
            throw new ProfileImporter.ImportException("This configuration has expired.");
        }
        p.expiresAt = expiresAt;
        p.mtu = WebrtcInterfacePolicy.clampMtu(o.optInt("mtu", 0));
        p.fingerprint = o.optString("fingerprint_sha256", "").trim();
        p.dnsMode = "auto";
        p.clientId = "";
        p.authToken = "";
        p.peerId = "";

        JSONArray endpoints = o.optJSONArray("endpoints");
        StringBuilder all = new StringBuilder();
        String first = "";
        if (endpoints != null) {
            for (int i = 0; i < endpoints.length(); i++) {
                JSONObject ep = endpoints.optJSONObject(i);
                if (ep == null) {
                    continue;
                }
                String address = ep.optString("address", "").trim();
                int port = ep.optInt("port", 0);
                if (address.isEmpty() || port <= 0 || port > 65535) {
                    continue;
                }
                String entry = address + ":" + port;
                if (all.length() > 0) {
                    all.append(',');
                }
                all.append(entry);
                if (first.isEmpty()) {
                    first = entry;
                }
            }
        }
        if (first.isEmpty()) {
            throw new ProfileImporter.ImportException("The configuration has no server endpoint.");
        }
        p.endpoint = first;
        p.endpoints = all.toString();
        p.createdAt = System.currentTimeMillis();
        return p;
    }

    /** Go errors arrive as plain messages; make them presentable. */
    static String friendly(Exception e) {
        String message = e == null ? null : e.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return "Could not import the configuration.";
        }
        String m = message.trim();
        if (m.startsWith("mobile: ")) {
            m = m.substring("mobile: ".length()).trim();
        }
        if (m.isEmpty()) {
            return "Could not import the configuration.";
        }
        return Character.toUpperCase(m.charAt(0)) + m.substring(1);
    }
}
