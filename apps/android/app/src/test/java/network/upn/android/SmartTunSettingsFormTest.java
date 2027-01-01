package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The Smart TUN form: strategy radios, handshake MTU, fake TTL, junk count. */
public class SmartTunSettingsFormTest {
    @Test
    public void validFormBuildsTheConfiguration() {
        SmartTunSettingsForm.Result r = SmartTunSettingsForm.build("fake", "100", "7", "3");
        assertTrue(r.isValid());
        assertNull(r.error);
        assertEquals("fake", r.config.strategy);
        assertEquals(100, r.config.handshakeMtu);
        assertEquals(7, r.config.fakeTtl);
        assertEquals(3, r.config.junkCount);
        assertEquals("{\"strategy\":\"fake\",\"handshake_mtu\":100,\"fake_ttl\":7,\"junk_count\":3}",
                r.config.toJson());
    }

    @Test
    public void emptyNumbersMeanTheDefaults() {
        SmartTunSettingsForm.Result r = SmartTunSettingsForm.build("auto", "", "  ", null);
        assertTrue(r.isValid());
        assertEquals("auto", r.config.strategy);
        assertEquals(64, r.config.handshakeMtu);
        assertEquals(4, r.config.fakeTtl);
        assertEquals(0, r.config.junkCount);
    }

    @Test
    public void emptyOrUnknownStrategyFallsBackToTheDefault() {
        assertEquals("disorder", SmartTunSettingsForm.build("", "64", "4", "0").config.strategy);
        assertEquals("disorder", SmartTunSettingsForm.build(null, "64", "4", "0").config.strategy);
        SmartTunSettingsForm.Result bad = SmartTunSettingsForm.build("bogus", "64", "4", "0");
        assertFalse(bad.isValid());
        assertEquals(SmartTunConfig.ERROR_STRATEGY, bad.error);
        assertNull(bad.config);
        // Trimmed and case-insensitive.
        assertEquals("split", SmartTunSettingsForm.build("  SPLIT ", "64", "4", "0").config.strategy);
    }

    @Test
    public void outOfRangeOrNonNumericFieldsShowTheirInlineError() {
        assertEquals(SmartTunConfig.ERROR_MTU, SmartTunSettingsForm.build("disorder", "31", "4", "0").error);
        assertEquals(SmartTunConfig.ERROR_MTU, SmartTunSettingsForm.build("disorder", "1201", "4", "0").error);
        assertEquals(SmartTunConfig.ERROR_MTU, SmartTunSettingsForm.build("disorder", "abc", "4", "0").error);
        assertEquals(SmartTunConfig.ERROR_MTU, SmartTunSettingsForm.build("disorder", "-64", "4", "0").error);
        assertEquals(SmartTunConfig.ERROR_TTL, SmartTunSettingsForm.build("disorder", "64", "0", "0").error);
        assertEquals(SmartTunConfig.ERROR_TTL, SmartTunSettingsForm.build("disorder", "64", "65", "0").error);
        assertEquals(SmartTunConfig.ERROR_TTL, SmartTunSettingsForm.build("disorder", "64", "4.5", "0").error);
        assertEquals(SmartTunConfig.ERROR_JUNK, SmartTunSettingsForm.build("disorder", "64", "4", "17").error);
        assertEquals(SmartTunConfig.ERROR_JUNK, SmartTunSettingsForm.build("disorder", "64", "4", "x").error);
        SmartTunSettingsForm.Result r = SmartTunSettingsForm.build("disorder", "64", "4", "99");
        assertFalse(r.isValid());
        assertNotNull(r.error);
        assertNull(r.config);
    }

    @Test
    public void boundariesAreAccepted() {
        SmartTunSettingsForm.Result low = SmartTunSettingsForm.build("split", "32", "1", "0");
        assertTrue(low.isValid());
        SmartTunSettingsForm.Result high = SmartTunSettingsForm.build("junk", "1200", "64", "16");
        assertTrue(high.isValid());
        SmartTunSettingsForm.Result off = SmartTunSettingsForm.build("off", "64", "4", "0");
        assertTrue(off.isValid());
        assertEquals("off", off.config.strategy);
    }

    @Test
    public void parseRangeHandlesWhitespaceAndLongInput() {
        assertEquals(Integer.valueOf(64), SmartTunSettingsForm.parseRange(" 64 ", 4, 1, 100));
        assertEquals(Integer.valueOf(4), SmartTunSettingsForm.parseRange("", 4, 1, 100));
        assertNull(SmartTunSettingsForm.parseRange("123456", 4, 1, 100000));
        assertNull(SmartTunSettingsForm.parseRange("+5", 4, 1, 100));
        assertNull(SmartTunSettingsForm.parseRange("5 ", 4, 100, 200));
    }
}
