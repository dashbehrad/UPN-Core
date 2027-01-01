package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * Connection mode selection: Smart TUN is the Android default only while
 * nothing was saved; a saved choice is returned as-is and never overwritten;
 * a stored legacy "desync" reads back as Smart TUN.
 */
public class ConnectionModesTest {
    @Test
    public void smartTunIsTheDefaultOnFirstRun() {
        assertEquals("smart_tun", ConnectionModes.DEFAULT_MODE);
        assertEquals("smart_tun", ConnectionModes.defaultMode());
        assertEquals("smart_tun", ConnectionModes.normalize(null));
        assertEquals("smart_tun", ConnectionModes.normalize(""));
        assertEquals("smart_tun", ConnectionModes.normalize("   "));
        assertEquals("smart_tun", ConnectionModes.normalize("something-else"));
        assertTrue(ConnectionModes.isSmartTun(null));
        assertTrue(ConnectionModes.isSmartTun("SMART_TUN"));
    }

    @Test
    public void savedChoicesAreRecognised() {
        assertEquals("smart_tun", ConnectionModes.normalize("smart_tun"));
        assertEquals("smart_tun", ConnectionModes.normalize(" Smart_Tun "));
        assertEquals("tun", ConnectionModes.normalize("tun"));
        assertEquals("tun", ConnectionModes.normalize("TUN"));
        assertEquals("tun", ConnectionModes.normalize("webrtc"));
        assertEquals("tun", ConnectionModes.normalize("webrtc_tun"));
        assertEquals("tun", ConnectionModes.normalize("vpn"));
        assertFalse(ConnectionModes.isSmartTun("tun"));
    }

    @Test
    public void legacyDesyncChoiceBecomesSmartTun() {
        // The removed standalone DPI bypass was stored as "desync" (or one of
        // its older names); those devices now get the Smart TUN tunnel.
        assertEquals("smart_tun", ConnectionModes.normalize("desync"));
        assertEquals("smart_tun", ConnectionModes.normalize(" Desync "));
        assertEquals("smart_tun", ConnectionModes.normalize("dpi"));
        assertEquals("smart_tun", ConnectionModes.normalize("spoofdpi"));
        assertTrue(ConnectionModes.isSmartTun("desync"));
    }

    @Test
    public void labelsAndDescriptionsMatchTheMode() {
        assertEquals("Smart TUN", ConnectionModes.label("smart_tun"));
        assertEquals("WebRTC TUN", ConnectionModes.label("tun"));
        assertEquals("Smart TUN", ConnectionModes.label(null));
        assertEquals("Smart TUN", ConnectionModes.label("desync"));
        assertTrue(ConnectionModes.description("smart_tun").contains("DPI"));
        assertTrue(ConnectionModes.description("smart_tun").contains("upn://v2"));
        assertTrue(ConnectionModes.description("tun").contains("upn://v2"));
    }

    @Test
    public void firstRunWithoutSavedChoiceUsesSmartTunAndWritesNothing() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        TunnelPrefs prefs = new TunnelPrefs(raw);
        assertFalse(prefs.hasSavedConnectionMode());
        assertEquals("smart_tun", prefs.getConnectionMode());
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
        // And an explicit Smart TUN choice is stored too.
        prefs.setConnectionMode("smart_tun");
        assertEquals("smart_tun", prefs.getConnectionMode());
        assertTrue(prefs.hasSavedConnectionMode());
    }

    @Test
    public void storedLegacyDesyncReadsAsSmartTunWithoutRewritingIt() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        raw.putRaw("connection_mode", "desync");
        TunnelPrefs prefs = new TunnelPrefs(raw);
        assertEquals("smart_tun", prefs.getConnectionMode());
        assertTrue(prefs.hasSavedConnectionMode());
        // The stored value is left alone (only an explicit user choice writes).
        assertEquals("desync", raw.getString("connection_mode", ""));
    }

    @Test
    public void unknownStoredValueReadsAsSmartTunWithoutRewritingIt() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        raw.putRaw("connection_mode", "legacy-mode");
        TunnelPrefs prefs = new TunnelPrefs(raw);
        assertEquals("smart_tun", prefs.getConnectionMode());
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
        assertEquals("smart_tun", raw.getString("connection_mode", ""));
        assertNull(raw.getString("missing", null));
    }
}
