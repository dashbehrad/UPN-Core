package network.upn.android;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

public class NetworkKeysTest {
    @Test
    public void interfaceAndGatewayNameTheNetwork() {
        assertEquals("wlan0:192.168.1.1", NetworkKeys.of("wlan0", "192.168.1.1", "192.168.1.20"));
        assertEquals("rmnet0:10.1.2.1", NetworkKeys.of("rmnet0", "10.1.2.1", ""));
        // The gateway wins over the local address, so a DHCP renewal inside
        // the same network keeps the same bucket.
        assertEquals("wlan0:192.168.1.1", NetworkKeys.of("wlan0", "192.168.1.1", "192.168.1.99"));
        // Spaces around the values are ignored, as on the Go side.
        assertEquals("wlan0:192.168.1.1", NetworkKeys.of(" wlan0 ", " 192.168.1.1 ", ""));
    }

    @Test
    public void gatewayOnlyAndInterfaceOnlyForms() {
        assertEquals("gw:192.168.1.1", NetworkKeys.of("", "192.168.1.1", "192.168.1.20"));
        assertEquals("wlan0", NetworkKeys.of("wlan0", "", ""));
        assertEquals("wlan0", NetworkKeys.of("wlan0", null, null));
        assertEquals(NetworkKeys.DEFAULT_KEY, NetworkKeys.of("", "", ""));
        assertEquals("default", NetworkKeys.of(null, "not-an-ip", "also-not-an-ip"));
        // An invalid gateway falls through to the local subnet.
        assertEquals("wlan0.192.168.1.0/24", NetworkKeys.of("wlan0", "192.168.1.300", "192.168.1.20"));
    }

    @Test
    public void zeroGatewayFallsBackToLocalSubnet() {
        assertEquals("wlan0.192.168.1.0/24", NetworkKeys.of("wlan0", "0.0.0.0", "192.168.1.20"));
        assertEquals("wlan0.10.20.30.0/24", NetworkKeys.of("wlan0", "", "10.20.30.40"));
        assertEquals("wlan0.10.20.30.0/24", NetworkKeys.of("wlan0", "", "10.20.30.40%wlan0"));
        // A zero local address does not produce a subnet.
        assertEquals("wlan0", NetworkKeys.of("wlan0", "", "0.0.0.0"));
        assertEquals("wlan0", NetworkKeys.of("wlan0", "", "10.20.30"));
    }

    @Test
    public void endpointLockNormalization() {
        assertEquals("", NetworkKeys.normalizeLock(null));
        assertEquals("", NetworkKeys.normalizeLock(""));
        assertEquals("", NetworkKeys.normalizeLock("   "));
        assertEquals("", NetworkKeys.normalizeLock("auto"));
        assertEquals("", NetworkKeys.normalizeLock("AUTO"));
        assertEquals("", NetworkKeys.normalizeLock(" None "));
        assertEquals("8443", NetworkKeys.normalizeLock(" 8443 "));
        assertEquals("203.0.113.5:8443", NetworkKeys.normalizeLock("203.0.113.5:8443"));
        assertEquals("vpn.example.com", NetworkKeys.normalizeLock("vpn.example.com"));
        // Whitespace inside a lock is invalid -> automatic ordering.
        assertEquals("", NetworkKeys.normalizeLock("8443 8443"));
        assertEquals("", NetworkKeys.normalizeLock("8443\t2053"));
        // Length: 64 characters are accepted, 65 are not.
        String max = repeat('a', NetworkKeys.MAX_LOCK_LENGTH);
        assertEquals(max, NetworkKeys.normalizeLock(max));
        assertEquals("", NetworkKeys.normalizeLock(repeat('a', NetworkKeys.MAX_LOCK_LENGTH + 1)));
        assertEquals(64, NetworkKeys.MAX_LOCK_LENGTH);
    }

    private static String repeat(char c, int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(c);
        }
        return sb.toString();
    }
}
