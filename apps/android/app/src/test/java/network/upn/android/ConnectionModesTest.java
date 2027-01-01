package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Connection mode selection: Desync is the Android default only while nothing
 * was saved; a saved choice is returned as-is and never overwritten.
 */
public class ConnectionModesTest {
    @Test
    public void desyncIsTheDefaultOnFirstRun() {
        assertEquals("desync", ConnectionModes.DEFAULT_MODE);
        assertEquals("desync", ConnectionModes.defaultMode());
        assertEquals("desync", ConnectionModes.normalize(null));
        assertEquals("desync", ConnectionModes.normalize(""));
        assertEquals("desync", ConnectionModes.normalize("   "));
        assertEquals("desync", ConnectionModes.normalize("something-else"));
        assertTrue(ConnectionModes.isDesync(null));
        assertTrue(ConnectionModes.isDesync("DESYNC"));
    }

    @Test
    public void savedChoicesAreRecognised() {
        assertEquals("desync", ConnectionModes.normalize("desync"));
        assertEquals("desync", ConnectionModes.normalize(" Desync "));
        assertEquals("desync", ConnectionModes.normalize("dpi"));
        assertEquals("desync", ConnectionModes.normalize("spoofdpi"));
        assertEquals("tun", ConnectionModes.normalize("tun"));
        assertEquals("tun", ConnectionModes.normalize("TUN"));
        assertEquals("tun", ConnectionModes.normalize("webrtc"));
        assertEquals("tun", ConnectionModes.normalize("webrtc_tun"));
        assertEquals("tun", ConnectionModes.normalize("vpn"));
        assertFalse(ConnectionModes.isDesync("tun"));
    }

    @Test
    public void labelsAndDescriptionsMatchTheMode() {
        assertEquals("Desync", ConnectionModes.label("desync"));
        assertEquals("WebRTC TUN", ConnectionModes.label("tun"));
        assertEquals("Desync", ConnectionModes.label(null));
        assertTrue(ConnectionModes.description("desync").contains("without a server"));
        assertTrue(ConnectionModes.description("tun").contains("profile"));
    }

    @Test
    public void firstRunWithoutSavedChoiceUsesDesyncAndWritesNothing() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        TunnelPrefs prefs = new TunnelPrefs(raw);
        assertFalse(prefs.hasSavedConnectionMode());
        assertEquals("desync", prefs.getConnectionMode());
        // Reading the default must not store it: the "nothing saved" state stays
        // detectable and a later default change would still reach this device.
        assertFalse(raw.contains("connection_mode"));
        assertFalse(prefs.hasSavedConnectionMode());
    }

    @Test
    public void savedChoiceIsNeverOverwrittenByTheDefault() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        TunnelPrefs prefs = new TunnelPrefs(raw);
        prefs.setConnectionMode("tun");
        assertTrue(prefs.hasSavedConnectionMode());
        assertEquals("tun", prefs.getConnectionMode());
        assertEquals("tun", prefs.getConnectionMode());
        assertEquals("tun", raw.getString("connection_mode", ""));
        // And an explicit Desync choice is stored too.
        prefs.setConnectionMode("desync");
        assertEquals("desync", prefs.getConnectionMode());
        assertTrue(prefs.hasSavedConnectionMode());
    }

    @Test
    public void unknownStoredValueReadsAsDesyncWithoutRewritingIt() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        raw.putRaw("connection_mode", "legacy-mode");
        TunnelPrefs prefs = new TunnelPrefs(raw);
        assertEquals("desync", prefs.getConnectionMode());
        // The stored value is left alone (only an explicit user choice writes).
        assertEquals("legacy-mode", raw.getString("connection_mode", ""));
    }

    @Test
    public void setConnectionModeStoresTheCanonicalName() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        TunnelPrefs prefs = new TunnelPrefs(raw);
        prefs.setConnectionMode("webrtc");
        assertEquals("tun", raw.getString("connection_mode", ""));
        prefs.setConnectionMode(null);
        assertEquals("desync", raw.getString("connection_mode", ""));
        assertNull(raw.getString("missing", null));
    }
}
