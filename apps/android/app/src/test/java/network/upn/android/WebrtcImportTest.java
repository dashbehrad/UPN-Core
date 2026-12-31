package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.json.JSONObject;
import org.junit.Test;

public class WebrtcImportTest {

    private static String summary(int mtu, long expiresAt) {
        return "{"
                + "\"profile_id\":\"prof-123\","
                + "\"profile_name\":\"Phone\","
                + "\"mtu\":" + mtu + ","
                + "\"fingerprint_sha256\":\"ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12\","
                + "\"expires_at\":" + expiresAt + ","
                + "\"vpn_ipv4_cidr\":\"10.88.0.10/32\","
                + "\"endpoints\":["
                + "{\"transport\":\"webrtc-direct\",\"address\":\"203.0.113.5\",\"port\":3478,\"dtls_fingerprint\":\"sha-256:AA:BB\"},"
                + "{\"transport\":\"webrtc-direct\",\"address\":\"203.0.113.5\",\"port\":8443,\"dtls_fingerprint\":\"sha-256:AA:BB\"}"
                + "],"
                + "\"profile_json\":\"{\\\"protocol_version\\\":\\\"2\\\",\\\"profile_id\\\":\\\"prof-123\\\"}\""
                + "}";
    }

    private static final long FUTURE = 4102444800L; // 2100-01-01

    @Test
    public void buildsAWebRtcProfileFromTheImportSummary() throws Exception {
        Profile p = WebrtcImporter.fromSummary(summary(1120, FUTURE));
        assertEquals("prof-123", p.id);
        assertEquals("Phone", p.name);
        assertEquals(1120, p.mtu);
        assertEquals("203.0.113.5:3478", p.endpoint);
        assertEquals(FUTURE, p.expiresAt);
        assertTrue(p.fingerprint.startsWith("ab12cd34"));
        assertTrue(p.isV2());
        // A v2 profile needs no legacy Client ID: the credentials live in the signed profile JSON.
        assertTrue(p.hasCredentials());
        assertTrue(p.webrtcProfileJson.contains("\"profile_id\""));
        assertTrue(p.createdAt > 0);
    }

    @Test
    public void clampsMtuAndDefaultsMissingMtu() throws Exception {
        assertEquals(1280, WebrtcImporter.fromSummary(summary(0, FUTURE)).mtu);
        assertEquals(1100, WebrtcImporter.fromSummary(summary(576, FUTURE)).mtu);
        assertEquals(1100, WebrtcImporter.fromSummary(summary(1100, FUTURE)).mtu);
        assertEquals(1280, WebrtcImporter.fromSummary(summary(1280, FUTURE)).mtu);
        assertEquals(1281, WebrtcImporter.fromSummary(summary(1281, FUTURE)).mtu);
        assertEquals(1380, WebrtcImporter.fromSummary(summary(1380, FUTURE)).mtu);
        assertEquals(1500, WebrtcImporter.fromSummary(summary(1500, FUTURE)).mtu);
        assertEquals(1500, WebrtcImporter.fromSummary(summary(1501, FUTURE)).mtu);
        assertEquals(1500, WebrtcImporter.fromSummary(summary(9000, FUTURE)).mtu);
    }

    @Test
    public void rejectsExpiredSummary() {
        try {
            WebrtcImporter.fromSummary(summary(1120, 1000000L));
            fail("expired profile accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("expired"));
        }
    }

    @Test
    public void rejectsIncompleteSummaries() {
        try {
            WebrtcImporter.fromSummary("{\"profile_id\":\"x\",\"profile_name\":\"y\"}");
            fail("summary without profile_json accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("incomplete"));
        }
        try {
            WebrtcImporter.fromSummary("{\"profile_json\":\"{}\"}");
            fail("summary without endpoints accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("endpoint"));
        }
        try {
            WebrtcImporter.fromSummary("not json");
            fail("broken summary accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Could not read"));
        }
    }

    @Test
    public void friendlyMessageStripsTheGoPrefix() {
        assertEquals("Could not decrypt configuration: check the password and try again",
                WebrtcImporter.friendly(new Exception("mobile: could not decrypt configuration: check the password and try again")));
        assertEquals("Could not import the configuration.", WebrtcImporter.friendly(new Exception("")));
        assertEquals("Could not import the configuration.", WebrtcImporter.friendly(new Exception()));
    }

    @Test
    public void v2FieldsSurviveTheProfileStoreJsonRoundTrip() throws Exception {
        Profile v2 = WebrtcImporter.fromSummary(summary(1120, FUTURE));
        JSONObject json = v2.toJson();
        Profile back = Profile.fromJson(json);
        assertTrue(back.isV2());
        assertEquals(v2.webrtcProfileJson, back.webrtcProfileJson);
        assertEquals(FUTURE, back.expiresAt);
        assertEquals(v2.endpoint, back.endpoint);
        assertEquals(v2.mtu, back.mtu);
        assertEquals(v2.fingerprint, back.fingerprint);
        assertTrue(back.hasCredentials());

        // Legacy v1 profiles written by older versions still load, but are not
        // connectable: isV2() and hasCredentials() are both false.
        JSONObject legacyJson = new JSONObject();
        legacyJson.put("id", "old");
        legacyJson.put("name", "Old");
        legacyJson.put("client_id", "cid");
        legacyJson.put("server_pin", "pin");
        Profile legacy = Profile.fromJson(legacyJson);
        assertFalse(legacy.isV2());
        assertFalse(legacy.hasCredentials());
        assertEquals("", legacy.webrtcProfileJson);
        assertEquals(0L, legacy.expiresAt);
    }

    @Test
    public void uriDispatchAcceptsV2AndRejectsOtherVersions() {
        try {
            ProfileImporter.importUri("upn://v2/AAAA", "");
            fail("v2 URI without password accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("password"));
        }
        try {
            ProfileImporter.importUri("upn://v1/AAAA", "pw");
            fail("v1 URI accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().toLowerCase(java.util.Locale.ROOT).contains("reissue a upn://v2 profile"));
        }
        try {
            ProfileImporter.importUri("upn://v3/AAAA", "pw");
            fail("unknown version accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().toLowerCase(java.util.Locale.ROOT).contains("reissue a upn://v2 profile"));
        }
        try {
            ProfileImporter.importUri("   ", "pw");
            fail("empty URI accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("upn://v2/"));
        }
        try {
            ProfileImporter.importUri("https://example.com", "pw");
            fail("non-upn URI accepted");
        } catch (ProfileImporter.ImportException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("must start with upn://"));
        }
    }

    @Test
    public void storedProfileJsonCarriesNoLegacyCredentials() throws Exception {
        Profile p = WebrtcImporter.fromSummary(summary(1100, FUTURE));
        assertNotNull(p.webrtcProfileJson);
        JSONObject stored = p.toJson();
        assertFalse(stored.has("client_id"));
        assertFalse(stored.has("auth_token"));
        assertFalse(stored.has("peer_id"));
        assertFalse(stored.has("server_pin"));
        assertFalse(stored.has("endpoints"));
        assertEquals("{\"protocol_version\":\"2\",\"profile_id\":\"prof-123\"}", p.webrtcProfileJson);
    }
}
