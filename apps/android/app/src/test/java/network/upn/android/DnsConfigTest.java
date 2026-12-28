package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;

public class DnsConfigTest {

    @Test
    public void ipv4ValidationAcceptsOnlyLiteralAddresses() {
        assertTrue(DnsConfig.isValidIpv4("1.1.1.1"));
        assertTrue(DnsConfig.isValidIpv4("9.9.9.9"));
        assertTrue(DnsConfig.isValidIpv4("255.255.255.0"));
        assertTrue(DnsConfig.isValidIpv4(" 8.8.4.4 "));
        assertFalse(DnsConfig.isValidIpv4("256.1.1.1"));
        assertFalse(DnsConfig.isValidIpv4("1.1.1"));
        assertFalse(DnsConfig.isValidIpv4("1.1.1.1.1"));
        assertFalse(DnsConfig.isValidIpv4("01.2.3.4"));
        assertFalse(DnsConfig.isValidIpv4("1.1.1.-1"));
        assertFalse(DnsConfig.isValidIpv4("dns.google"));
        assertFalse(DnsConfig.isValidIpv4("one.one.one.one"));
        assertFalse(DnsConfig.isValidIpv4(""));
    }

    @Test
    public void ipv6ValidationAcceptsOnlyLiteralAddresses() {
        assertTrue(DnsConfig.isValidIpv6("2606:4700:4700::1111"));
        assertTrue(DnsConfig.isValidIpv6("2001:4860:4860::8844"));
        assertFalse(DnsConfig.isValidIpv6("1.1.1.1"));
        assertFalse(DnsConfig.isValidIpv6("dns.google"));
        assertFalse(DnsConfig.isValidIpv6("2606:4700:4700::zzzz"));
        assertFalse(DnsConfig.isValidIpv6("2606:4700::1111%wlan0"));
        assertFalse(DnsConfig.isValidIpv6(""));
    }

    @Test
    public void automaticModeRequiresNoFields() {
        assertNull(DnsConfig.validate(new DnsConfig()));
        DnsConfig auto = new DnsConfig(DnsConfig.MODE_AUTO, "bogus", "bogus", "bogus", "bogus");
        assertNull(DnsConfig.validate(auto));
    }

    @Test
    public void customModeRejectsMissingAndMalformedAddresses() {
        DnsConfig missing = new DnsConfig(DnsConfig.MODE_CUSTOM, "", "", "", "");
        String err = DnsConfig.validate(missing);
        assertNotNull(err);
        assertTrue(err.contains("Primary IPv4 DNS"));

        DnsConfig hostname = new DnsConfig(DnsConfig.MODE_CUSTOM, "dns.example.com", "", "", "");
        assertNotNull(DnsConfig.validate(hostname));

        DnsConfig v6only = new DnsConfig(DnsConfig.MODE_CUSTOM, "", "", "2606:4700:4700::1111", "");
        String v6Err = DnsConfig.validate(v6only);
        assertNotNull("IPv6-only DNS cannot work over the IPv4-only UPN2 tunnel", v6Err);
        assertTrue(v6Err.contains("Primary IPv4 DNS"));

        DnsConfig badSecondary = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "1.1.1", "", "");
        assertNotNull(DnsConfig.validate(badSecondary));

        DnsConfig badV6 = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "", "not-ipv6", "");
        assertNotNull(DnsConfig.validate(badV6));

        DnsConfig v6SecondaryWithoutPrimary = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "", "", "2606:4700:4700::1001");
        assertNotNull(DnsConfig.validate(v6SecondaryWithoutPrimary));

        DnsConfig duplicateV4 = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "1.1.1.1", "", "");
        assertNotNull(DnsConfig.validate(duplicateV4));

        DnsConfig duplicateV6 = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "", "2606:4700:4700::1111", "2606:4700:4700::1111");
        assertNotNull(DnsConfig.validate(duplicateV6));
    }

    @Test
    public void customModeRejectsNonUnicastResolvers() {
        for (String bad : new String[]{"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "239.255.255.250", "255.255.255.255"}) {
            DnsConfig cfg = new DnsConfig(DnsConfig.MODE_CUSTOM, bad, "", "", "");
            assertNotNull("resolver " + bad + " must be rejected", DnsConfig.validate(cfg));
        }
        for (String bad : new String[]{"::1", "::", "fe80::1", "ff02::1"}) {
            DnsConfig cfg = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "", bad, "");
            assertNotNull("IPv6 resolver " + bad + " must be rejected", DnsConfig.validate(cfg));
        }
    }

    @Test
    public void validCustomConfigPassesValidation() {
        DnsConfig cfg = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "1.0.0.1",
                "2606:4700:4700::1111", "2606:4700:4700::1001");
        assertNull(DnsConfig.validate(cfg));
        assertEquals(2, cfg.ipv4Servers().size());
        assertEquals(2, cfg.ipv6Servers().size());
    }

    @Test
    public void precedenceProfileThenAppThenServerThenAutomatic() {
        DnsConfig app = new DnsConfig(DnsConfig.MODE_CUSTOM, "9.9.9.9", "149.112.112.112", "", "");
        DnsConfig profile = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "", "", "");

        DnsConfig.Effective eff = DnsConfig.resolveEffective(app, profile, "8.8.8.8", "4.2.2.1");
        assertEquals("profile", eff.source);
        assertEquals("1.1.1.1", eff.serversDisplay());

        eff = DnsConfig.resolveEffective(app, DnsConfig.automatic(), "8.8.8.8", "4.2.2.1");
        assertEquals("app", eff.source);
        assertEquals("9.9.9.9, 149.112.112.112", eff.serversDisplay());

        eff = DnsConfig.resolveEffective(DnsConfig.automatic(), null, "8.8.8.8", "4.2.2.1");
        assertEquals("server", eff.source);
        assertEquals("8.8.8.8", eff.serversDisplay());

        eff = DnsConfig.resolveEffective(DnsConfig.automatic(), null, "", "4.2.2.1");
        assertEquals("automatic", eff.source);
        assertEquals("4.2.2.1", eff.serversDisplay());

        eff = DnsConfig.resolveEffective(DnsConfig.automatic(), null, "not-an-ip", "4.2.2.1");
        assertEquals("automatic", eff.source);
    }

    @Test
    public void effectiveInterfaceServersAreIpv4OnlyWithIpv6Note() {
        DnsConfig app = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "1.0.0.1",
                "2606:4700:4700::1111", "");
        DnsConfig.Effective eff = DnsConfig.resolveEffective(app, null, "8.8.8.8", "4.2.2.1");
        assertEquals(2, eff.interfaceServers.size());
        assertEquals("1.1.1.1", eff.interfaceServers.get(0));
        assertEquals("1.0.0.1", eff.interfaceServers.get(1));
        assertEquals(1, eff.ipv6.size());
        assertTrue(eff.notes.contains("IPv6 DNS"));
        assertTrue(eff.describe().contains("application custom DNS"));
    }

    @Test
    public void invalidCustomOverrideIsRejectedInsteadOfSilentlyIgnored() {
        DnsConfig broken = new DnsConfig(DnsConfig.MODE_CUSTOM, "127.0.0.1", "", "", "");
        try {
            DnsConfig.resolveEffective(DnsConfig.automatic(), broken, "8.8.8.8", "4.2.2.1");
            fail("invalid profile override must not be ignored silently");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage().contains("unicast"));
        }
    }

    @Test
    public void jsonRoundTripPreservesValues() {
        DnsConfig cfg = new DnsConfig(DnsConfig.MODE_CUSTOM, "1.1.1.1", "1.0.0.1",
                "2606:4700:4700::1111", "2606:4700:4700::1001");
        DnsConfig back = DnsConfig.fromJson(cfg.toJson());
        assertEquals(cfg.primaryV4, back.primaryV4);
        assertEquals(cfg.secondaryV4, back.secondaryV4);
        assertEquals(cfg.primaryV6, back.primaryV6);
        assertEquals(cfg.secondaryV6, back.secondaryV6);
        assertEquals(DnsConfig.MODE_CUSTOM, back.mode);
    }
}
