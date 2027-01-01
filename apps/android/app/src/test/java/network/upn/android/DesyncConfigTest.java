package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Desync settings model: defaults, lenient loading, JSON round-trip and validation. */
public class DesyncConfigTest {
    @Test
    public void defaultsMatchTheGoCore() {
        DesyncConfig c = DesyncConfig.defaults();
        assertEquals("auto", c.mode);
        assertEquals("sni", c.splitMode);
        assertEquals("www.google.com", c.fakeSni);
        assertEquals(3, c.ttl);
        assertEquals("9.9.9.9", c.dns);
        assertNull(c.validate());
    }

    @Test
    public void emptyOrCorruptJsonReadsAsDefaults() {
        assertConfig(DesyncConfig.fromJson(null));
        assertConfig(DesyncConfig.fromJson(""));
        assertConfig(DesyncConfig.fromJson("   "));
        assertConfig(DesyncConfig.fromJson("not json at all"));
        assertConfig(DesyncConfig.fromJson("[]"));
    }

    @Test
    public void missingFieldsFallBackToDefaults() {
        DesyncConfig c = DesyncConfig.fromJson("{\"mode\":\"fake\"}");
        assertEquals("fake", c.mode);
        assertEquals("sni", c.splitMode);
        assertEquals("www.google.com", c.fakeSni);
        assertEquals(3, c.ttl);
        assertEquals("9.9.9.9", c.dns);
        assertNull(c.validate());
    }

    @Test
    public void jsonRoundTripsEveryField() {
        DesyncConfig c = new DesyncConfig("split", "chunk:64", "example.com", 5, "1.1.1.1");
        DesyncConfig back = DesyncConfig.fromJson(c.toJson());
        assertEquals("split", back.mode);
        assertEquals("chunk:64", back.splitMode);
        assertEquals("example.com", back.fakeSni);
        assertEquals(5, back.ttl);
        assertEquals("1.1.1.1", back.dns);
        assertTrue(c.toJson().contains("\"split_mode\""));
    }

    @Test
    public void unknownStoredValuesFallBackOnLoad() {
        DesyncConfig c = DesyncConfig.fromJson(
                "{\"mode\":\"bogus\",\"split_mode\":\"chunk:0\",\"ttl\":999,\"dns\":\"\",\"fake_sni\":\"  \"}");
        assertEquals("auto", c.mode);
        assertEquals("sni", c.splitMode);
        assertEquals("www.google.com", c.fakeSni);
        assertEquals(3, c.ttl);
        assertEquals("9.9.9.9", c.dns);
    }

    @Test
    public void validateAcceptsEveryModeAndSplitMode() {
        for (String mode : new String[]{"auto", "split", "disorder", "fake", "off"}) {
            DesyncConfig c = new DesyncConfig(mode, "sni", "www.google.com", 3, "9.9.9.9");
            assertNull(mode, c.validate());
        }
        for (String split : new String[]{"sni", "random", "chunk", "chunk:1", "chunk:255", "first-byte", "none"}) {
            DesyncConfig c = new DesyncConfig("split", split, "www.google.com", 3, "9.9.9.9");
            assertNull(split, c.validate());
        }
    }

    @Test
    public void validateRejectsBadModeTtlSplitDnsAndSni() {
        assertEquals(DesyncConfig.ERROR_MODE,
                new DesyncConfig("turbo", "sni", "www.google.com", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_TTL,
                new DesyncConfig("auto", "sni", "www.google.com", 0, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_TTL,
                new DesyncConfig("auto", "sni", "www.google.com", 256, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_SPLIT,
                new DesyncConfig("auto", "chunk:0", "www.google.com", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_SPLIT,
                new DesyncConfig("auto", "chunk:256", "www.google.com", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_SPLIT,
                new DesyncConfig("auto", "middle", "www.google.com", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_DNS,
                new DesyncConfig("auto", "sni", "www.google.com", 3, "dns.google").validate());
        assertEquals(DesyncConfig.ERROR_DNS,
                new DesyncConfig("auto", "sni", "www.google.com", 3, "9.9.9.999").validate());
        assertEquals(DesyncConfig.ERROR_FAKE_SNI,
                new DesyncConfig("fake", "sni", "1.2.3.4", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_FAKE_SNI,
                new DesyncConfig("auto", "sni", "", 3, "9.9.9.9").validate());
        assertEquals(DesyncConfig.ERROR_FAKE_SNI,
                new DesyncConfig("fake", "sni", "bad host", 3, "9.9.9.9").validate());
    }

    @Test
    public void fakeSniIsOptionalInModesThatDoNotSendAFakeHello() {
        assertNull(new DesyncConfig("split", "sni", "", 3, "9.9.9.9").validate());
        assertNull(new DesyncConfig("disorder", "sni", "", 3, "9.9.9.9").validate());
        assertNull(new DesyncConfig("off", "sni", "", 3, "9.9.9.9").validate());
        // But a set SNI must still be a valid hostname.
        assertEquals(DesyncConfig.ERROR_FAKE_SNI,
                new DesyncConfig("split", "sni", "10.0.0.1", 3, "9.9.9.9").validate());
    }

    @Test
    public void fakeSniRules() {
        assertTrue(DesyncConfig.isValidFakeSni("www.google.com"));
        assertTrue(DesyncConfig.isValidFakeSni("a.b"));
        assertFalse(DesyncConfig.isValidFakeSni(""));
        assertFalse(DesyncConfig.isValidFakeSni("  "));
        assertFalse(DesyncConfig.isValidFakeSni("9.9.9.9"));
        assertFalse(DesyncConfig.isValidFakeSni("2001:db8::1"));
        assertFalse(DesyncConfig.isValidFakeSni("has space.com"));
        assertFalse(DesyncConfig.isValidFakeSni("tab\there.com"));
        assertFalse(DesyncConfig.isValidFakeSni("unicode\u00e9.com"));
        StringBuilder longName = new StringBuilder();
        for (int i = 0; i < 254; i++) {
            longName.append('a');
        }
        assertFalse(DesyncConfig.isValidFakeSni(longName.toString()));
        assertTrue(DesyncConfig.isValidFakeSni(longName.substring(0, 253)));
    }

    @Test
    public void chunkSizeParsing() {
        assertEquals(0, DesyncConfig.chunkSizeOf("sni"));
        assertEquals(35, DesyncConfig.chunkSizeOf("chunk"));
        assertEquals(64, DesyncConfig.chunkSizeOf("chunk:64"));
        assertEquals(64, DesyncConfig.chunkSizeOf(" CHUNK:64 "));
        assertEquals(1, DesyncConfig.chunkSizeOf("chunk:1"));
        assertEquals(255, DesyncConfig.chunkSizeOf("chunk:255"));
        assertEquals(0, DesyncConfig.chunkSizeOf("chunk:0"));
        assertEquals(0, DesyncConfig.chunkSizeOf("chunk:256"));
        assertEquals(0, DesyncConfig.chunkSizeOf("chunk:"));
        assertEquals(0, DesyncConfig.chunkSizeOf("chunk:abc"));
        assertEquals(0, DesyncConfig.chunkSizeOf(null));
    }

    @Test
    public void withModeKeepsTheOtherFields() {
        DesyncConfig c = new DesyncConfig("split", "random", "example.org", 7, "8.8.8.8");
        DesyncConfig off = c.withMode("off");
        assertEquals("off", off.mode);
        assertEquals("random", off.splitMode);
        assertEquals("example.org", off.fakeSni);
        assertEquals(7, off.ttl);
        assertEquals("8.8.8.8", off.dns);
    }

    @Test
    public void normalizedFillsEmptyValuesAndLowercases() {
        DesyncConfig c = new DesyncConfig("  FAKE ", " SNI ", "  ", 0, "  ");
        DesyncConfig n = c.normalized();
        assertEquals("fake", n.mode);
        assertEquals("sni", n.splitMode);
        assertEquals("www.google.com", n.fakeSni);
        assertEquals(3, n.ttl);
        assertEquals("9.9.9.9", n.dns);
        // Validation still sees the bad values of the original.
        assertNotNull(new DesyncConfig("  FAKE ", " SNI ", "  ", 0, "  ").validate());
    }

    private static void assertConfig(DesyncConfig c) {
        assertEquals("auto", c.mode);
        assertEquals("sni", c.splitMode);
        assertEquals("www.google.com", c.fakeSni);
        assertEquals(3, c.ttl);
        assertEquals("9.9.9.9", c.dns);
    }
}
