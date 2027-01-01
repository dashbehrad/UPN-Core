package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** The Desync settings screen: form -> config, config -> form, and inline errors. */
public class DesyncSettingsFormTest {
    @Test
    public void buildReadsEveryField() {
        DesyncSettingsForm.Result r = DesyncSettingsForm.build(
                "disorder", "random", "", "cdn.example.com", "7", "1.1.1.1");
        assertTrue(r.isValid());
        assertNull(r.error);
        assertEquals("disorder", r.config.mode);
        assertEquals("random", r.config.splitMode);
        assertEquals("cdn.example.com", r.config.fakeSni);
        assertEquals(7, r.config.ttl);
        assertEquals("1.1.1.1", r.config.dns);
    }

    @Test
    public void emptyFieldsUseTheDefaults() {
        DesyncSettingsForm.Result r = DesyncSettingsForm.build("", "", "", "", "", "");
        assertTrue(r.isValid());
        assertEquals("auto", r.config.mode);
        assertEquals("sni", r.config.splitMode);
        assertEquals("www.google.com", r.config.fakeSni);
        assertEquals(3, r.config.ttl);
        assertEquals("1.1.1.1", r.config.dns);
    }

    @Test
    public void chunkChoiceBuildsChunkSplitMode() {
        DesyncSettingsForm.Result r = DesyncSettingsForm.build("split", "chunk", "64", "www.google.com", "3", "9.9.9.9");
        assertTrue(r.isValid());
        assertEquals("chunk:64", r.config.splitMode);
        // An empty chunk field uses the default size.
        DesyncSettingsForm.Result def = DesyncSettingsForm.build("split", "chunk", "", "www.google.com", "3", "9.9.9.9");
        assertTrue(def.isValid());
        assertEquals("chunk:35", def.config.splitMode);
    }

    @Test
    public void invalidChunkSizeIsRejected() {
        for (String bad : new String[]{"0", "256", "abc", "1000", "-5"}) {
            DesyncSettingsForm.Result r = DesyncSettingsForm.build("split", "chunk", bad, "www.google.com", "3", "9.9.9.9");
            assertFalse(bad, r.isValid());
            assertNull(r.config);
            assertEquals(DesyncSettingsForm.ERROR_CHUNK, r.error);
        }
        // The chunk field is ignored when the Chunk radio is not selected.
        DesyncSettingsForm.Result r = DesyncSettingsForm.build("split", "sni", "999", "www.google.com", "3", "9.9.9.9");
        assertTrue(r.isValid());
        assertEquals("sni", r.config.splitMode);
    }

    @Test
    public void ttlRules() {
        assertEquals(Integer.valueOf(3), DesyncSettingsForm.parseTtl(""));
        assertEquals(Integer.valueOf(1), DesyncSettingsForm.parseTtl("1"));
        assertEquals(Integer.valueOf(255), DesyncSettingsForm.parseTtl("255"));
        assertNull(DesyncSettingsForm.parseTtl("0"));
        assertNull(DesyncSettingsForm.parseTtl("256"));
        assertNull(DesyncSettingsForm.parseTtl("abc"));
        assertNull(DesyncSettingsForm.parseTtl("1.5"));
        assertNull(DesyncSettingsForm.parseTtl("-1"));
        assertNull(DesyncSettingsForm.parseTtl("1000"));
        DesyncSettingsForm.Result r = DesyncSettingsForm.build("auto", "sni", "", "www.google.com", "0", "9.9.9.9");
        assertFalse(r.isValid());
        assertEquals(DesyncSettingsForm.ERROR_TTL, r.error);
    }

    @Test
    public void chunkSizeRules() {
        assertEquals(Integer.valueOf(1), DesyncSettingsForm.parseChunkSize("1"));
        assertEquals(Integer.valueOf(255), DesyncSettingsForm.parseChunkSize("255"));
        assertNull(DesyncSettingsForm.parseChunkSize(""));
        assertNull(DesyncSettingsForm.parseChunkSize("0"));
        assertNull(DesyncSettingsForm.parseChunkSize("256"));
        assertNull(DesyncSettingsForm.parseChunkSize("x"));
    }

    @Test
    public void dnsAndFakeSniErrorsComeFromValidation() {
        DesyncSettingsForm.Result dns = DesyncSettingsForm.build("auto", "sni", "", "www.google.com", "3", "dns.google");
        assertFalse(dns.isValid());
        assertEquals(DesyncConfig.ERROR_DNS, dns.error);
        DesyncSettingsForm.Result sni = DesyncSettingsForm.build("fake", "sni", "", "9.9.9.9", "3", "9.9.9.9");
        assertFalse(sni.isValid());
        assertEquals(DesyncConfig.ERROR_FAKE_SNI, sni.error);
        DesyncSettingsForm.Result mode = DesyncSettingsForm.build("turbo", "sni", "", "www.google.com", "3", "9.9.9.9");
        assertFalse(mode.isValid());
        assertEquals(DesyncConfig.ERROR_MODE, mode.error);
    }

    @Test
    public void offModeIsAccepted() {
        DesyncSettingsForm.Result r = DesyncSettingsForm.build("off", "sni", "", "", "3", "8.8.8.8");
        assertTrue(r.isValid());
        assertEquals("off", r.config.mode);
        assertEquals("8.8.8.8", r.config.dns);
    }

    @Test
    public void splitChoiceAndChunkSizeMapBackToTheRadios() {
        assertEquals("sni", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "sni", "www.google.com", 3, "9.9.9.9")));
        assertEquals("random", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "random", "www.google.com", 3, "9.9.9.9")));
        assertEquals("first-byte", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "first-byte", "www.google.com", 3, "9.9.9.9")));
        assertEquals("none", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "none", "www.google.com", 3, "9.9.9.9")));
        assertEquals("chunk", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "chunk", "www.google.com", 3, "9.9.9.9")));
        assertEquals("chunk", DesyncSettingsForm.splitChoiceOf(new DesyncConfig("auto", "chunk:48", "www.google.com", 3, "9.9.9.9")));
        assertEquals("sni", DesyncSettingsForm.splitChoiceOf(null));

        assertEquals(35, DesyncSettingsForm.chunkSizeOf(new DesyncConfig("auto", "chunk", "www.google.com", 3, "9.9.9.9")));
        assertEquals(48, DesyncSettingsForm.chunkSizeOf(new DesyncConfig("auto", "chunk:48", "www.google.com", 3, "9.9.9.9")));
        assertEquals(35, DesyncSettingsForm.chunkSizeOf(new DesyncConfig("auto", "sni", "www.google.com", 3, "9.9.9.9")));
        assertEquals(35, DesyncSettingsForm.chunkSizeOf(null));
    }

    @Test
    public void formRoundTripsAStoredConfig() {
        DesyncConfig stored = new DesyncConfig("fake", "chunk:48", "cdn.example.com", 9, "1.1.1.1");
        DesyncSettingsForm.Result r = DesyncSettingsForm.build(
                stored.mode,
                DesyncSettingsForm.splitChoiceOf(stored),
                String.valueOf(DesyncSettingsForm.chunkSizeOf(stored)),
                stored.fakeSni,
                String.valueOf(stored.ttl),
                stored.dns);
        assertTrue(r.isValid());
        assertEquals(stored.toJson(), r.config.toJson());
        assertNotNull(r.config);
    }
}
