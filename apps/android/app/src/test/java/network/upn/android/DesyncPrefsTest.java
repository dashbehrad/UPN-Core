package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

/** Persistence of the Desync settings: defaults, round-trip and rejected saves. */
public class DesyncPrefsTest {
    /** Stands in for Mobile.normalizeDesyncConfigJSON: trims, lowercases, fills defaults. */
    private static final DesyncPrefs.Normalizer CORE = json -> DesyncConfig.fromJson(json).normalized().toJson();

    @Test
    public void freshInstallReadsTheDefaults() {
        DesyncPrefs prefs = new DesyncPrefs(new FakeSharedPreferences());
        DesyncConfig cfg = prefs.getConfig();
        assertEquals("auto", cfg.mode);
        assertEquals("sni", cfg.splitMode);
        assertEquals("www.google.com", cfg.fakeSni);
        assertEquals(3, cfg.ttl);
        assertEquals("1.1.1.1", cfg.dns);
        assertTrue(prefs.isEnabled());
        assertEquals(cfg.toJson(), prefs.getConfigJson());
    }

    @Test
    public void corruptStoredJsonReadsAsDefaults() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        raw.putRaw("desync_config", "{not json");
        DesyncPrefs prefs = new DesyncPrefs(raw);
        assertEquals("auto", prefs.getConfig().mode);
        assertEquals("1.1.1.1", prefs.getConfig().dns);
        raw.putRaw("desync_config", "{\"mode\":\"fake\",\"ttl\":0,\"dns\":\"\"}");
        DesyncConfig cfg = prefs.getConfig();
        assertEquals("fake", cfg.mode);
        assertEquals(3, cfg.ttl);
        assertEquals("1.1.1.1", cfg.dns);
    }

    @Test
    public void saveStoresTheNormalisedJsonAndRoundTrips() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        String candidate = new DesyncConfig("FAKE", "chunk:48", "  cdn.example.com ", 7, " 1.1.1.1 ").toJson();
        String stored = prefs.save(candidate, CORE);
        assertNotNull(stored);
        assertEquals(stored, raw.getString("desync_config", ""));
        DesyncConfig back = prefs.getConfig();
        assertEquals("fake", back.mode);
        assertEquals("chunk:48", back.splitMode);
        assertEquals("cdn.example.com", back.fakeSni);
        assertEquals(7, back.ttl);
        assertEquals("1.1.1.1", back.dns);
        assertEquals(stored, prefs.getConfigJson());
    }

    @Test
    public void rejectedSettingsThrowAndLeaveTheStoredValueAlone() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        String good = new DesyncConfig("split", "sni", "www.google.com", 3, "9.9.9.9").toJson();
        prefs.save(good, CORE);

        DesyncPrefs.Normalizer rejecting = json -> {
            throw new IllegalArgumentException("ttl must be between 1 and 255");
        };
        try {
            prefs.save(new DesyncConfig("split", "sni", "www.google.com", 999, "9.9.9.9").toJson(), rejecting);
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertEquals("ttl must be between 1 and 255", e.getMessage());
        }
        assertEquals("split", prefs.getConfig().mode);
        assertEquals(3, prefs.getConfig().ttl);
        assertEquals(good, raw.getString("desync_config", ""));
    }

    @Test
    public void normaliserReturningInvalidJsonIsNotSaved() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        DesyncPrefs.Normalizer broken = json -> "{\"mode\":\"auto\",\"ttl\":3,\"dns\":\"not-an-ip\"}";
        try {
            prefs.save("{}", broken);
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertEquals(DesyncConfig.ERROR_DNS, e.getMessage());
        }
        assertFalse(raw.contains("desync_config"));
    }

    @Test
    public void normaliserReturningNothingIsNotSaved() throws Exception {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        try {
            prefs.save("{}", json -> "");
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertNotNull(e.getMessage());
        }
        try {
            prefs.save("{}", json -> null);
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertNotNull(e.getMessage());
        }
        try {
            prefs.save("{}", null);
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertNotNull(e.getMessage());
        }
        assertFalse(raw.contains("desync_config"));
    }

    @Test
    public void normaliserWithoutMessageStillGivesAnError() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        DesyncPrefs.Normalizer silent = json -> {
            throw new IllegalStateException();
        };
        try {
            prefs.save("{}", silent);
            fail("expected InvalidConfigException");
        } catch (DesyncPrefs.InvalidConfigException e) {
            assertEquals("Invalid Desync settings.", e.getMessage());
        }
    }

    @Test
    public void connectJsonUsesOffWhenDesyncIsDisabled() {
        DesyncConfig cfg = new DesyncConfig("disorder", "random", "cdn.example.com", 5, "8.8.8.8");
        assertEquals(cfg.toJson(), DesyncPrefs.connectJson(cfg, true));
        DesyncConfig disabled = DesyncConfig.fromJson(DesyncPrefs.connectJson(cfg, false));
        assertEquals("off", disabled.mode);
        assertEquals("random", disabled.splitMode);
        assertEquals("cdn.example.com", disabled.fakeSni);
        assertEquals(5, disabled.ttl);
        assertEquals("8.8.8.8", disabled.dns);
        assertNull(disabled.validate());
    }

    @Test
    public void connectConfigJsonFollowsTheEnableFlag() {
        FakeSharedPreferences raw = new FakeSharedPreferences();
        DesyncPrefs prefs = new DesyncPrefs(raw);
        prefs.setEnabled(true);
        assertEquals("auto", DesyncConfig.fromJson(prefs.connectConfigJson()).mode);
        prefs.setEnabled(false);
        assertFalse(prefs.isEnabled());
        assertEquals("off", DesyncConfig.fromJson(prefs.connectConfigJson()).mode);
        prefs.setEnabled(true);
        assertTrue(prefs.isEnabled());
        assertEquals("auto", DesyncConfig.fromJson(prefs.connectConfigJson()).mode);
        // Null config: the defaults are used, never a crash.
        assertEquals("auto", DesyncConfig.fromJson(DesyncPrefs.connectJson(null, true)).mode);
    }
}
