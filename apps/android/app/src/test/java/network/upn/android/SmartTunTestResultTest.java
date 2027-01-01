package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Parsing of the Go core's Mobile.testSmartTun JSON for the "Test" button. */
public class SmartTunTestResultTest {
    @Test
    public void successfulHandshake() {
        SmartTunTestResult r = SmartTunTestResult.parse(
                "{\"ok\":true,\"rtt_ms\":182,\"stage\":\"ready\",\"detail\":\"smart tun handshake ok\"}");
        assertTrue(r.ok);
        assertEquals(182, r.rttMs);
        assertEquals("ready", r.stage);
        assertEquals("smart tun handshake ok", r.detail);
        assertTrue(r.summary().contains("182 ms"));
        assertTrue(r.summary().startsWith("Test passed"));
        assertTrue(r.summary().contains("Smart TUN"));
    }

    @Test
    public void failedHandshakeNamesTheStage() {
        SmartTunTestResult r = SmartTunTestResult.parse(
                "{\"ok\":false,\"rtt_ms\":0,\"stage\":\"connect_failed\",\"detail\":\"i/o timeout\"}");
        assertFalse(r.ok);
        assertEquals(0, r.rttMs);
        assertEquals("connect_failed", r.stage);
        assertEquals("i/o timeout", r.detail);
        assertTrue(r.summary().startsWith("Test failed at connect_failed"));
        assertTrue(r.summary().contains("i/o timeout"));
    }

    @Test
    public void failureDetailWithEscapesIsUnescaped() {
        SmartTunTestResult r = SmartTunTestResult.parse(
                "{\"ok\":false,\"detail\":\"line1\\nline2 \\\"quoted\\\" \\u00e9\"}");
        assertFalse(r.ok);
        assertEquals("line1\nline2 \"quoted\" \u00e9", r.detail);
        assertEquals("", r.stage);
        assertTrue(r.summary().startsWith("Test failed — "));
    }

    @Test
    public void missingOrGarbageJsonIsAFailureNotACrash() {
        SmartTunTestResult empty = SmartTunTestResult.parse("");
        assertFalse(empty.ok);
        assertEquals("The core returned no result.", empty.detail);
        SmartTunTestResult junk = SmartTunTestResult.parse("not json");
        assertFalse(junk.ok);
        assertFalse(junk.detail.isEmpty());
        SmartTunTestResult okNoDetail = SmartTunTestResult.parse("{\"ok\":true,\"rtt_ms\":95}");
        assertTrue(okNoDetail.ok);
        assertEquals(95, okNoDetail.rttMs);
        assertEquals("smart tun handshake ok", okNoDetail.detail);
        SmartTunTestResult badRtt = SmartTunTestResult.parse("{\"ok\":true,\"rtt_ms\":\"fast\"}");
        assertTrue(badRtt.ok);
        assertEquals(0, badRtt.rttMs);
    }

    @Test
    public void okWithSpacesAndNegativeRttIsClamped() {
        SmartTunTestResult r = SmartTunTestResult.parse(
                "{ \"ok\" : true , \"rtt_ms\" : -5 , \"stage\" : \" ready \" , \"detail\" : \"ok\" }");
        assertTrue(r.ok);
        assertEquals(0, r.rttMs);
        assertEquals("ready", r.stage);
        SmartTunTestResult failedWithRtt = SmartTunTestResult.parse(
                "{\"ok\":false,\"rtt_ms\":120,\"detail\":\"reset\"}");
        assertFalse(failedWithRtt.ok);
        assertEquals(0, failedWithRtt.rttMs);
    }

    @Test
    public void fromFailureUsesTheMessage() {
        SmartTunTestResult r = SmartTunTestResult.fromFailure("smart tun is not available in this build");
        assertFalse(r.ok);
        assertEquals("smart tun is not available in this build", r.detail);
        assertTrue(r.summary().contains("smart tun is not available in this build"));
        assertFalse(SmartTunTestResult.fromFailure(null).detail.isEmpty());
        assertFalse(SmartTunTestResult.fromFailure("  ").detail.isEmpty());
    }
}
