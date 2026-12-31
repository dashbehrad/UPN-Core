package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class TunnelSettingsFormTest {

    @Test
    public void emptyMtuMeansAutoFromServer() {
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("", false, "");
        assertTrue(r.isValid());
        assertEquals(0, r.mtu);
        assertEquals("", r.mtuText());
        assertEquals("", r.endpointLock);
    }

    @Test
    public void mtuInsideTheRangeIsAccepted() {
        assertEquals(Integer.valueOf(1100), TunnelSettingsForm.parseMtu("1100"));
        assertEquals(Integer.valueOf(1280), TunnelSettingsForm.parseMtu("1280"));
        assertEquals(Integer.valueOf(1380), TunnelSettingsForm.parseMtu("1380"));
        assertEquals(Integer.valueOf(1500), TunnelSettingsForm.parseMtu("1500"));
        assertEquals(Integer.valueOf(1200), TunnelSettingsForm.parseMtu(" 1200 "));
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("1100", true, "8443");
        assertTrue(r.isValid());
        assertEquals(1100, r.mtu);
        assertEquals("1100", r.mtuText());
        assertTrue(r.bypassLan);
        assertEquals("8443", r.endpointLock);
    }

    @Test
    public void mtuOutsideTheRangeIsRejectedWithAClearMessage() {
        assertNull(TunnelSettingsForm.parseMtu("1099"));
        assertNull(TunnelSettingsForm.parseMtu("1501"));
        assertNull(TunnelSettingsForm.parseMtu("2000"));
        assertNull(TunnelSettingsForm.parseMtu("0"));
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("1600", false, "8443");
        assertFalse(r.isValid());
        assertEquals(TunnelSettingsForm.ERROR_MTU, r.error);
        // Nothing from an invalid form is carried forward for saving.
        assertEquals(0, r.mtu);
        assertEquals("", r.endpointLock);
    }

    @Test
    public void mtuMustBeDigitsOnly() {
        assertNull(TunnelSettingsForm.parseMtu("12a0"));
        assertNull(TunnelSettingsForm.parseMtu("+1200"));
        assertNull(TunnelSettingsForm.parseMtu("-1200"));
        assertNull(TunnelSettingsForm.parseMtu("1200.0"));
        assertNull(TunnelSettingsForm.parseMtu("12000"));
        assertFalse(TunnelSettingsForm.validate("abc", false, "").isValid());
    }

    @Test
    public void endpointLockIsNormalisedLikeTheGoCore() {
        assertNull(TunnelSettingsForm.validateLock(""));
        assertNull(TunnelSettingsForm.validateLock("   "));
        assertNull(TunnelSettingsForm.validateLock("auto"));
        assertNull(TunnelSettingsForm.validateLock("None"));
        assertNull(TunnelSettingsForm.validateLock(" 8443 "));
        assertNull(TunnelSettingsForm.validateLock("203.0.113.5:8443"));
        assertEquals("", TunnelSettingsForm.validate("", false, "auto").endpointLock);
        assertEquals("", TunnelSettingsForm.validate("", false, " none ").endpointLock);
        assertEquals("8443", TunnelSettingsForm.validate("", false, " 8443 ").endpointLock);
    }

    @Test
    public void invalidEndpointLockIsReportedInsteadOfSilentlyCleared() {
        assertEquals(TunnelSettingsForm.ERROR_ENDPOINT_LOCK,
                TunnelSettingsForm.validateLock("8443 2053"));
        assertEquals(TunnelSettingsForm.ERROR_ENDPOINT_LOCK,
                TunnelSettingsForm.validateLock("8443\t2053"));
        StringBuilder longLock = new StringBuilder();
        for (int i = 0; i < NetworkKeys.MAX_LOCK_LENGTH + 1; i++) {
            longLock.append('a');
        }
        assertEquals(TunnelSettingsForm.ERROR_ENDPOINT_LOCK,
                TunnelSettingsForm.validateLock(longLock.toString()));
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("1200", false, "8443 2053");
        assertFalse(r.isValid());
        assertEquals(TunnelSettingsForm.ERROR_ENDPOINT_LOCK, r.error);
        assertEquals(1200, r.mtu);
        assertEquals("", r.endpointLock);
    }

    @Test
    public void mtuErrorTakesPrecedenceOverTheEndpointLockError() {
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("1600", false, "8443 2053");
        assertFalse(r.isValid());
        assertEquals(TunnelSettingsForm.ERROR_MTU, r.error);
    }

    @Test
    public void unchangedFormIsDetected() {
        TunnelSettingsForm.Result same = TunnelSettingsForm.validate("1200", true, " 8443 ");
        assertFalse(same.differsFrom(1200, true, "8443"));
        assertTrue(same.differsFrom(0, true, "8443"));
        assertTrue(same.differsFrom(1200, false, "8443"));
        assertTrue(same.differsFrom(1200, true, ""));
        TunnelSettingsForm.Result auto = TunnelSettingsForm.validate("", false, "auto");
        assertFalse(auto.differsFrom(0, false, ""));
    }

    @Test
    public void clientHelloProfileIsNormalisedLikeTheGoCore() {
        assertEquals("auto", TunnelSettingsForm.normalizeClientHello(""));
        assertEquals("auto", TunnelSettingsForm.normalizeClientHello(null));
        assertEquals("auto", TunnelSettingsForm.normalizeClientHello(" random "));
        assertEquals("chrome", TunnelSettingsForm.normalizeClientHello("Chromium"));
        assertEquals("firefox", TunnelSettingsForm.normalizeClientHello("mozilla"));
        assertEquals("off", TunnelSettingsForm.normalizeClientHello("OFF"));
        assertNull(TunnelSettingsForm.normalizeClientHello("safari"));
        TunnelSettingsForm.Result r = TunnelSettingsForm.validate("1200", false, "", "Firefox");
        assertTrue(r.isValid());
        assertEquals("firefox", r.clientHello);
        assertEquals("auto", TunnelSettingsForm.validate("", false, "").clientHello);
    }

    @Test
    public void unknownClientHelloProfileIsReportedInsteadOfSaved() {
        TunnelSettingsForm.Result r =
                TunnelSettingsForm.validate("1200", false, "443", "safari");
        assertFalse(r.isValid());
        assertEquals(TunnelSettingsForm.ERROR_CLIENTHELLO, r.error);
        assertEquals("auto", r.clientHello);
        assertEquals("", r.endpointLock);
        assertEquals(TunnelSettingsForm.ERROR_MTU,
                TunnelSettingsForm.validate("1600", false, "", "safari").error);
        assertEquals(TunnelSettingsForm.ERROR_ENDPOINT_LOCK,
                TunnelSettingsForm.validate("", false, "8443 2053", "safari").error);
    }

    @Test
    public void clientHelloChangeIsDetected() {
        TunnelSettingsForm.Result r =
                TunnelSettingsForm.validate("1200", true, "8443", "chrome");
        assertFalse(r.differsFrom(1200, true, "8443", "chrome"));
        assertTrue(r.differsFrom(1200, true, "8443", "auto"));
        assertFalse(TunnelSettingsForm.validate("", false, "", "auto")
                .differsFrom(0, false, "", ""));
    }
}
