package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Parsing of the Go core's Mobile.testDesync JSON for the "Test" button. */
public class DesyncTestResultTest {
    @Test
    public void successfulHandshake() {
        DesyncTestResult r = DesyncTestResult.parse("{\"ok\":true,\"rtt_ms\":182,\"detail\":\"tls handshake ok\"}");
        assertTrue(r.ok);
        assertEquals(182, r.rttMs);
        assertEquals("tls handshake ok", r.detail);
        assertTrue(r.summary().contains("182 ms"));
        assertTrue(r.summary().startsWith("Test passed"));
    }

    @Test
    public void failedHandshake() {
        DesyncTestResult r = DesyncTestResult.parse("{\"ok\":false,\"rtt_ms\":0,\"detail\":\"dial tcp 142.250.1.1:443: i/o timeout\"}");
        assertFalse(r.ok);
        assertEquals(0, r.rttMs);
        assertEquals("dial tcp 142.250.1.1:443: i/o timeout", r.detail);
        assertTrue(r.summary().startsWith("Test failed — dial tcp"));
    }

    @Test
    public void failureDetailWithEscapesIsUnescaped() {
        DesyncTestResult r = DesyncTestResult.parse(
                "{\"ok\":false,\"detail\":\"line1\\nline2 \\\"quoted\\\" \\u00e9\"}");
        assertFalse(r.ok);
        assertEquals("line1\nline2 \"quoted\" \u00e9", r.detail);
    }

    @Test
    public void missingOrGarbageJsonIsAFailureNotACrash() {
        DesyncTestResult empty = DesyncTestResult.parse("");
        assertFalse(empty.ok);
        assertEquals("The core returned no result.", empty.detail);

        DesyncTestResult junk = DesyncTestResult.parse("not json");
        assertFalse(junk.ok);
        assertFalse(junk.detail.isEmpty());

        DesyncTestResult noDetail = DesyncTestResult.parse("{\"ok\":false}");
        assertFalse(noDetail.ok);
        assertEquals("The core returned no detail.", noDetail.detail);

        DesyncTestResult okNoDetail = DesyncTestResult.parse("{\"ok\":true}");
        assertTrue(okNoDetail.ok);
        assertEquals("tls handshake ok", okNoDetail.detail);

        DesyncTestResult badRtt = DesyncTestResult.parse("{\"ok\":true,\"rtt_ms\":\"fast\"}");
        assertTrue(badRtt.ok);
        assertEquals(0, badRtt.rttMs);
    }

    @Test
    public void okWithSpacesAndNegativeRttIsClamped() {
        DesyncTestResult r = DesyncTestResult.parse("{ \"ok\" : true , \"rtt_ms\" : -5 , \"detail\" : \"ok\" }");
        assertTrue(r.ok);
        assertEquals(0, r.rttMs);
        DesyncTestResult failedWithRtt = DesyncTestResult.parse("{\"ok\":false,\"rtt_ms\":120,\"detail\":\"reset\"}");
        assertFalse(failedWithRtt.ok);
        assertEquals(0, failedWithRtt.rttMs);
    }

    @Test
    public void fromFailureUsesTheMessage() {
        DesyncTestResult r = DesyncTestResult.fromFailure("Desync is not available in this build");
        assertFalse(r.ok);
        assertEquals("Desync is not available in this build", r.detail);
        assertTrue(r.summary().contains("Desync is not available in this build"));
        assertFalse(DesyncTestResult.fromFailure(null).detail.isEmpty());
        assertFalse(DesyncTestResult.fromFailure("  ").detail.isEmpty());
    }
}
