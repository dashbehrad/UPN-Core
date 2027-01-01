package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

/** Persistence of the Smart TUN settings: defaults, round-trip and rejected saves. */
public class SmartTunPrefsTest {
    /** Stands in for Mobile.normalizeSmartTunConfigJSON: validates, fills defaults, clamps. */
    private static final SmartTunPrefs.Normalizer CORE = json -> {
        SmartTunConfig cfg = SmartTunConfig.fromJson(json);
        if (json != null && !json.trim().isEmpty() && !json.contains("\"strategy\"")
                && !json.trim().equals("{}")) {
            // Not JSON at all (fromJson silently defaults, the core throws).
            throw new IllegalArgumentException("smart tun settings: invalid character");
        }
        if (json != null && json.contains("\"strategy\":\"bogus\"")) {
            throw new IllegalArgumentException("smart tun strategy \"bogus\" is not supported");
        }
        return cfg.toJson();
    };

    @Test
    public void freshInstallReadsTheAndroidDefaults() {
        SmartTunPrefs prefs = new SmartTunPrefs(new FakeSharedPreferences());
        SmartTunConfig cfg = prefs.getConfig();
        assertEquals("disorder", cfg.strategy);
        assertEquals(64, cfg.handshakeMtu);
        assertEquals(4, cfg.fakeTtl);
        assertEquals(0, cfg.junkCount);
        assertEquals(cfg.toJson(), prefs.getConfigJson());
    }

    @Test
    public void corruptStoredJsonReadsAsDefaults() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        raw.putRaw("smart_tun_config", "{not json");
        SmartTunPrefs prefs = new SmartTunPrefs(raw);
        assertEquals("disorder", prefs.getConfig().strategy);
        assertEquals(64, prefs.getConfig().handshakeMtu);
        raw.putRaw("smart_tun_config", "{\"strategy\":\"fake\",\"fake_ttl\":0,\"handshake_mtu\":9999}");
        SmartTunConfig cfg = prefs.getConfig();
        assertEquals("fake", cfg.strategy);
        assertEquals(1200, cfg.handshakeMtu);
        assertEquals(4, cfg.fakeTtl);
    }

    @Test
    public void saveStoresTheNormalisedJsonAndRoundTrips() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        SmartTunPrefs prefs = new SmartTunPrefs(raw);
        String candidate = new SmartTunConfig("FAKE", 5000, 9, 3).toJson();
        String stored = prefs.save(candidate, CORE);
        assertNotNull(stored);
        assertEquals(stored, raw.getString("smart_tun_config", ""));
        SmartTunConfig back = prefs.getConfig();
        // fromJson lowercases the strategy and clamps the MTU into 32..1200.
        assertEquals("fake", back.strategy);
        assertEquals(1200, back.handshakeMtu);
        assertEquals(9, back.fakeTtl);
        assertEquals(3, back.junkCount);
        assertEquals(stored, prefs.getConfigJson());
        assertTrue(stored.contains("\"strategy\":\"fake\""));
    }

    @Test
    public void rejectedSettingsThrowAndLeaveTheStoredValueAlone() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        SmartTunPrefs prefs = new SmartTunPrefs(raw);
        String good = new SmartTunConfig("split", 100, 6, 2).toJson();
        prefs.save(good, CORE);
        SmartTunPrefs.Normalizer rejecting = json -> {
            throw new IllegalArgumentException("smart tun strategy \"bogus\" is not supported");
        };
        try {
            prefs.save(new SmartTunConfig("bogus", 100, 6, 2).toJson(), rejecting);
            fail("expected InvalidConfigException");
        } catch (SmartTunPrefs.InvalidConfigException e) {
            assertTrue(e.getMessage().contains("bogus"));
        }
        assertEquals(good, raw.getString("smart_tun_config", ""));
        assertEquals("split", prefs.getConfig().strategy);
    }

    @Test
    public void failingOrEmptyNormalizerIsReportedNotStored() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        SmartTunPrefs prefs = new SmartTunPrefs(raw);
        try {
            prefs.save("{}", json -> {
                throw new IllegalStateException();
            });
            fail("expected InvalidConfigException");
        } catch (SmartTunPrefs.InvalidConfigException e) {
            assertFalse(e.getMessage().isEmpty());
        }
        try {
            prefs.save("{}", json -> "  ");
            fail("expected InvalidConfigException");
        } catch (SmartTunPrefs.InvalidConfigException e) {
            assertFalse(e.getMessage().isEmpty());
        }
        try {
            prefs.save("{}", null);
            fail("expected InvalidConfigException");
        } catch (SmartTunPrefs.InvalidConfigException e) {
            assertFalse(e.getMessage().isEmpty());
        }
        assertFalse(raw.contains("smart_tun_config"));
    }

    @Test
    public void emptyCandidateAsksTheCoreForTheDefaults() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        SmartTunPrefs prefs = new SmartTunPrefs(raw);
        String stored = prefs.save("", CORE);
        assertEquals("{\"strategy\":\"disorder\",\"handshake_mtu\":64,\"fake_ttl\":4,\"junk_count\":0}", stored);
    }
}
