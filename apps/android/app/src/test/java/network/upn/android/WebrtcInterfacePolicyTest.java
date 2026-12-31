package network.upn.android;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.util.Arrays;

public class WebrtcInterfacePolicyTest {

    @Test
    public void mtuIsClampedToTheWebRtcRange() {
        // 1280 (the IPv6 minimum link MTU) is the default for zero/unset.
        assertEquals(1280, WebrtcInterfacePolicy.clampMtu(0));
        assertEquals(1280, WebrtcInterfacePolicy.clampMtu(-5));
        assertEquals(1100, WebrtcInterfacePolicy.clampMtu(1000));
        assertEquals(1100, WebrtcInterfacePolicy.clampMtu(1100));
        assertEquals(1120, WebrtcInterfacePolicy.clampMtu(1120));
        assertEquals(1150, WebrtcInterfacePolicy.clampMtu(1150));
        assertEquals(1151, WebrtcInterfacePolicy.clampMtu(1151));
        assertEquals(1279, WebrtcInterfacePolicy.clampMtu(1279));
        assertEquals(1280, WebrtcInterfacePolicy.clampMtu(1280));
        assertEquals(1281, WebrtcInterfacePolicy.clampMtu(1281));
        assertEquals(1380, WebrtcInterfacePolicy.clampMtu(1380));
        assertEquals(1500, WebrtcInterfacePolicy.clampMtu(1500));
        assertEquals(1500, WebrtcInterfacePolicy.clampMtu(1501));
        assertEquals(1500, WebrtcInterfacePolicy.clampMtu(9000));
        assertEquals(1280, WebrtcInterfacePolicy.DEFAULT_MTU);
        assertEquals(1100, WebrtcInterfacePolicy.MIN_MTU);
        assertEquals(1500, WebrtcInterfacePolicy.MAX_MTU);
    }

    @Test
    public void userOverrideOnlyAppliesInsideTheWebRtcRange() {
        // No override: the server MTU (already in range) wins.
        assertEquals(1120, WebrtcInterfacePolicy.effectiveMtu(1120, 0));
        // Overrides above the 1500 maximum are outside the v2 range and ignored.
        assertEquals(1120, WebrtcInterfacePolicy.effectiveMtu(1120, 1501));
        assertEquals(1120, WebrtcInterfacePolicy.effectiveMtu(1120, 1600));
        assertEquals(1120, WebrtcInterfacePolicy.effectiveMtu(1120, 9000));
        // Overrides inside 1100..1500 are honoured.
        assertEquals(1100, WebrtcInterfacePolicy.effectiveMtu(1120, 1100));
        assertEquals(1150, WebrtcInterfacePolicy.effectiveMtu(1120, 1150));
        assertEquals(1280, WebrtcInterfacePolicy.effectiveMtu(1120, 1280));
        assertEquals(1281, WebrtcInterfacePolicy.effectiveMtu(1120, 1281));
        assertEquals(1380, WebrtcInterfacePolicy.effectiveMtu(1120, 1380));
        assertEquals(1500, WebrtcInterfacePolicy.effectiveMtu(1120, 1500));
        // A 1280 server MTU is kept as-is and is the value a 0 MTU defaults to.
        assertEquals(1280, WebrtcInterfacePolicy.effectiveMtu(1280, 0));
        assertEquals(1280, WebrtcInterfacePolicy.effectiveMtu(0, 0));
        // Out-of-range server values are clamped first.
        assertEquals(1380, WebrtcInterfacePolicy.effectiveMtu(1380, 0));
        assertEquals(1500, WebrtcInterfacePolicy.effectiveMtu(1600, 0));
        assertEquals(1100, WebrtcInterfacePolicy.effectiveMtu(576, 0));
    }

    @Test
    public void routesAreIpv4Only() {
        String[] routed = {"0.0.0.0/5", "8.0.0.0/7"};
        assertArrayEquals(routed, WebrtcInterfacePolicy.routes(true, routed));
        assertArrayEquals(new String[]{"0.0.0.0/0"}, WebrtcInterfacePolicy.routes(false, routed));
        assertArrayEquals(new String[]{"0.0.0.0/0"}, WebrtcInterfacePolicy.routes(true, new String[0]));
        assertArrayEquals(new String[]{"0.0.0.0/0"}, WebrtcInterfacePolicy.routes(true, null));
        // The returned array is a copy: callers cannot mutate the shared list.
        String[] copy = WebrtcInterfacePolicy.routes(true, routed);
        copy[0] = "::/0";
        assertEquals("0.0.0.0/5", routed[0]);
        for (String cidr : WebrtcInterfacePolicy.routes(true, routed)) {
            assertFalse("IPv6 route leaked into the v2 interface: " + cidr, cidr.contains(":"));
        }
        assertFalse(WebrtcInterfacePolicy.allowsIpv6());
    }

    @Test
    public void dnsServersKeepOnlyUniqueIpv4() {
        String[] servers = WebrtcInterfacePolicy.dnsServers(Arrays.asList(
                "10.88.0.1", " 10.88.0.1 ", "1.1.1.1", "fd00::1", "not-an-ip", "", null, "8.8.8.8"));
        assertArrayEquals(new String[]{"10.88.0.1", "1.1.1.1", "8.8.8.8"}, servers);
        assertEquals(0, WebrtcInterfacePolicy.dnsServers(null).length);
        assertEquals(0, WebrtcInterfacePolicy.dnsServers(Arrays.asList("fd00::1", "garbage")).length);
        assertTrue(DnsConfig.isValidIpv4("10.88.0.1"));
    }
}
