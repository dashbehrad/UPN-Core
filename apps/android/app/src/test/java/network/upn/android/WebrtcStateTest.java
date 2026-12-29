package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WebrtcStateTest {

    @Test
    public void mapsEveryGoStateToATunnelStatus() {
        assertEquals(TunnelState.Status.ENDPOINT_REACHABLE, WebrtcState.statusFor("endpoint_reachable"));
        assertEquals(TunnelState.Status.SESSION_ESTABLISHING, WebrtcState.statusFor("session_establishing"));
        assertEquals(TunnelState.Status.AUTHENTICATED, WebrtcState.statusFor("authenticated"));
        assertEquals(TunnelState.Status.DATA_PLANE_OPERATIONAL, WebrtcState.statusFor("data_plane_operational"));
        assertEquals(TunnelState.Status.RECONNECTING, WebrtcState.statusFor("reconnecting"));
        assertEquals(TunnelState.Status.DISCONNECTED, WebrtcState.statusFor("disconnected"));
        assertEquals(TunnelState.Status.ERROR, WebrtcState.statusFor("error"));
    }

    @Test
    public void ignoresUnknownAndNullStates() {
        assertNull(WebrtcState.statusFor(null));
        assertNull(WebrtcState.statusFor(""));
        assertNull(WebrtcState.statusFor("something_new"));
    }

    @Test
    public void everyStateHasProgressText() {
        for (String state : new String[]{
                WebrtcState.STATE_ENDPOINT_REACHABLE, WebrtcState.STATE_SESSION_ESTABLISHING,
                WebrtcState.STATE_AUTHENTICATED, WebrtcState.STATE_DATA_PLANE_OPERATIONAL,
                WebrtcState.STATE_RECONNECTING, WebrtcState.STATE_DISCONNECTED, WebrtcState.STATE_ERROR}) {
            assertFalse(state, WebrtcState.statusMessage(state).isEmpty());
        }
        assertEquals("", WebrtcState.statusMessage(null));
    }

    @Test
    public void errorMessageNamesTheStageAndDetail() {
        String msg = WebrtcState.errorMessage("auth_failed", "auth timeout");
        assertTrue(msg, msg.contains("authentication failed"));
        assertTrue(msg, msg.contains("auth timeout"));
        assertEquals("WebRTC session failed: could not reach the server.",
                WebrtcState.errorMessage("connect_failed", ""));
        assertEquals("WebRTC session failed.", WebrtcState.errorMessage("", ""));
        assertEquals("WebRTC session failed: probe timeout",
                WebrtcState.errorMessage(null, "probe timeout"));
        assertEquals("data path probe failed", WebrtcState.stageLabel("probe_failed"));
        assertEquals("", WebrtcState.stageLabel(null));
    }

    @Test
    public void tunnelStatusHelpersCoverBothTransports() {
        // Legacy (v1) states keep their meaning.
        assertTrue(TunnelState.isOperational(TunnelState.Status.CONNECTED));
        assertTrue(TunnelState.isConnecting(TunnelState.Status.CONNECTING));
        assertFalse(TunnelState.isOperational(TunnelState.Status.CONNECTING));
        // WebRTC (v2) states.
        assertTrue(TunnelState.isOperational(TunnelState.Status.DATA_PLANE_OPERATIONAL));
        assertTrue(TunnelState.isConnecting(TunnelState.Status.ENDPOINT_REACHABLE));
        assertTrue(TunnelState.isConnecting(TunnelState.Status.SESSION_ESTABLISHING));
        assertTrue(TunnelState.isConnecting(TunnelState.Status.AUTHENTICATED));
        assertFalse(TunnelState.isConnecting(TunnelState.Status.DATA_PLANE_OPERATIONAL));
        assertTrue(TunnelState.isReconnecting(TunnelState.Status.RECONNECTING));
        assertFalse(TunnelState.isOperational(TunnelState.Status.RECONNECTING));
        // Active = anything that holds the service open (connect button becomes Cancel/Disconnect).
        assertTrue(TunnelState.isActive(TunnelState.Status.CONNECTING));
        assertTrue(TunnelState.isActive(TunnelState.Status.DATA_PLANE_OPERATIONAL));
        assertTrue(TunnelState.isActive(TunnelState.Status.RECONNECTING));
        assertTrue(TunnelState.isActive(TunnelState.Status.AUTHENTICATED));
        assertFalse(TunnelState.isActive(TunnelState.Status.DISCONNECTED));
        assertFalse(TunnelState.isActive(TunnelState.Status.ERROR));
    }

    @Test
    public void snapshotCopyKeepsTheFailureStage() {
        TunnelState.Snapshot snap = new TunnelState.Snapshot();
        snap.status = TunnelState.Status.ERROR;
        snap.stage = "auth_failed";
        snap.message = "WebRTC session failed: authentication failed.";
        TunnelState.Snapshot copy = snap.copy();
        assertEquals(TunnelState.Status.ERROR, copy.status);
        assertEquals("auth_failed", copy.stage);
        assertEquals(snap.message, copy.message);
        assertNotNull(TunnelState.get());
    }
}
