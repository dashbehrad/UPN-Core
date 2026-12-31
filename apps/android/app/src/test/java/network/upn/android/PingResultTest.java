package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class PingResultTest {
    @Test
    public void formatRttShowsMilliseconds() {
        assertEquals("42 ms", PingResult.formatRtt(42));
        assertEquals("<1 ms", PingResult.formatRtt(0));
        assertEquals("—", PingResult.formatRtt(-1));
        assertEquals("—", PingResult.formatRtt(-99));
    }

    @Test
    public void describeErrorMapsNotConnected() {
        assertEquals(PingResult.NOT_CONNECTED, PingResult.describeError("WebRTC session is not connected."));
        assertEquals(PingResult.NOT_CONNECTED, PingResult.describeError("no session"));
        assertEquals(PingResult.NOT_CONNECTED, PingResult.describeError("tunnel closed"));
        assertEquals(PingResult.NOT_CONNECTED, PingResult.describeError("tunnel is not active"));
        assertEquals("Still connecting…", PingResult.CONNECTING);
    }

    @Test
    public void describeErrorMapsTimeoutsAndCancels() {
        assertEquals(PingResult.TIMEOUT, PingResult.describeError("mobile: ping timeout after 4s"));
        assertEquals(PingResult.TIMEOUT, PingResult.describeError("context deadline exceeded"));
        assertEquals(PingResult.TIMEOUT, PingResult.describeError("ping timed out"));
        assertEquals("Ping cancelled", PingResult.describeError("mobile: ping cancelled"));
    }

    @Test
    public void describeErrorKeepsShortReasonAndNeverEmpty() {
        assertEquals(PingResult.FAILED, PingResult.describeError(null));
        assertEquals(PingResult.FAILED, PingResult.describeError("   "));
        assertEquals("Ping failed: icmp echo failed", PingResult.describeError("mobile: icmp echo failed"));
        assertEquals("Ping failed: broken pipe", PingResult.describeError("Exception: broken pipe"));
        String multi = PingResult.describeError("mobile: first line\nsecond line");
        assertTrue(multi.startsWith("Ping failed: "));
        assertFalse(multi.contains("\n"));
    }

    @Test
    public void rowTextPrefersPendingThenMessageThenPingThenConnectRtt() {
        assertEquals(PingResult.PENDING, PingResult.rowText(true, "Ping timed out", 40, 88));
        assertEquals("Ping timed out", PingResult.rowText(false, "Ping timed out", 40, 88));
        assertEquals("40 ms", PingResult.rowText(false, "", 40, 88));
        assertEquals("88 ms", PingResult.rowText(false, "", -1, 88));
        assertEquals(PingResult.IDLE, PingResult.rowText(false, "", -1, -1));
    }

    @Test
    public void stateOfClassifiesRow() {
        assertEquals(PingResult.STATE_PENDING, PingResult.stateOf(true, "", -1, -1));
        assertEquals(PingResult.STATE_ERROR, PingResult.stateOf(false, "Ping timed out", 40, 88));
        assertEquals(PingResult.STATE_OK, PingResult.stateOf(false, "", 40, -1));
        assertEquals(PingResult.STATE_OK, PingResult.stateOf(false, "", -1, 88));
        assertEquals(PingResult.STATE_IDLE, PingResult.stateOf(false, "", -1, -1));
    }
}
