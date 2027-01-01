package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Smart TUN settings model: Android defaults, JSON round-trip, validation, clamping. */
public class SmartTunConfigTest {
    @Test
    public void androidDefaultsMatchTheGoCore() {
        SmartTunConfig c = SmartTunConfig.defaults();
        assertEquals("disorder", c.strategy);
        assertEquals(64, c.handshakeMtu);
        assertEquals(4, c.fakeTtl);
        assertEquals(0, c.junkCount);
        assertNull(c.validate());
        assertEquals("{\"strategy\":\"disorder\",\"handshake_mtu\":64,\"fake_ttl\":4,\"junk_count\":0}", c.toJson());
    }

    @Test
    public void everyKnownStrategyIsValid() {
        for (String s : SmartTunConfig.STRATEGIES) {
            SmartTunConfig c = new SmartTunConfig(s, 64, 4, 0);
            assertNull(s, c.validate());
        }
        assertEquals(6, SmartTunConfig.STRATEGIES.length);
        assertNotNull(new SmartTunConfig("bogus", 64, 4, 0).validate());
        assertNotNull(new SmartTunConfig(null, 64, 4, 0).validate());
    }

    @Test
    public void numericRangesAreEnforced() {
        assertNotNull(new SmartTunConfig("disorder", 31, 4, 0).validate());
        assertNotNull(new SmartTunConfig("disorder", 1201, 4, 0).validate());
        assertNull(new SmartTunConfig("disorder", 32, 4, 0).validate());
        assertNull(new SmartTunConfig("disorder", 1200, 4, 0).validate());
        assertNotNull(new SmartTunConfig("disorder", 64, 0, 0).validate());
        assertNotNull(new SmartTunConfig("disorder", 64, 65, 0).validate());
        assertNull(new SmartTunConfig("disorder", 64, 1, 0).validate());
        assertNull(new SmartTunConfig("disorder", 64, 64, 0).validate());
        assertNotNull(new SmartTunConfig("disorder", 64, 4, -1).validate());
        assertNotNull(new SmartTunConfig("disorder", 64, 4, 17).validate());
        assertNull(new SmartTunConfig("disorder", 64, 4, 16).validate());
    }

    @Test
    public void jsonRoundTripsThroughFromJson() {
        SmartTunConfig c = new SmartTunConfig("fake", 100, 7, 3);
        SmartTunConfig back = SmartTunConfig.fromJson(c.toJson());
        assertEquals("fake", back.strategy);
        assertEquals(100, back.handshakeMtu);
        assertEquals(7, back.fakeTtl);
        assertEquals(3, back.junkCount);
    }

    @Test
    public void missingOrCorruptJsonFallsBackToDefaults() {
        for (String junk : new String[] {null, "", "  ", "{not json", "[]", "42"}) {
            SmartTunConfig c = SmartTunConfig.fromJson(junk);
            assertEquals("disorder", c.strategy);
            assertEquals(64, c.handshakeMtu);
            assertEquals(4, c.fakeTtl);
            assertEquals(0, c.junkCount);
        }
    }

    @Test
    public void partialJsonFillsDefaultsAndClampsNumbers() {
        SmartTunConfig c = SmartTunConfig.fromJson("{\"strategy\":\" Split \",\"handshake_mtu\":5000,\"fake_ttl\":-3}");
        assertEquals("split", c.strategy);
        assertEquals(1200, c.handshakeMtu);
        assertEquals(1, c.fakeTtl);
        assertEquals(0, c.junkCount);

        SmartTunConfig unknown = SmartTunConfig.fromJson("{\"strategy\":\"nope\",\"handshake_mtu\":10}");
        assertEquals("disorder", unknown.strategy);
        assertEquals(32, unknown.handshakeMtu);

        SmartTunConfig junk = SmartTunConfig.fromJson("{\"junk_count\":99}");
        assertEquals(16, junk.junkCount);
        assertEquals(64, junk.handshakeMtu);
        assertFalse(junk.toJson().isEmpty());
    }

    @Test
    public void withStrategyKeepsTheOtherFields() {
        SmartTunConfig c = new SmartTunConfig("split", 100, 6, 2).withStrategy("junk");
        assertEquals("junk", c.strategy);
        assertEquals(100, c.handshakeMtu);
        assertEquals(6, c.fakeTtl);
        assertEquals(2, c.junkCount);
    }
}
