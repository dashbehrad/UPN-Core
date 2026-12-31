package network.upn.android;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure-Java decisions for the WebRTC (upn://v2) VPN interface, kept free of
 * Android and gomobile types so they can be unit tested on a plain JVM.
 *
 * <p>The v2 interface is IPv4 only: no IPv6 address, no IPv6 route and no
 * {@code allowFamily(AF_INET6)}. The MTU stays inside 1100..1500 (plan §6/§8);
 * 1280, the IPv6 minimum link MTU, is the default the server issues, and
 * 1500 (standard Ethernet) is the ceiling a profile or override may request.
 */
final class WebrtcInterfacePolicy {
    static final int MIN_MTU = 1100;
    static final int MAX_MTU = 1500;
    static final int DEFAULT_MTU = 1280;

    private WebrtcInterfacePolicy() {
    }

    /** Bounds the tunnel MTU to the WebRTC range; 0 or invalid values become the default. */
    static int clampMtu(int mtu) {
        if (mtu <= 0) {
            return DEFAULT_MTU;
        }
        if (mtu < MIN_MTU) {
            return MIN_MTU;
        }
        if (mtu > MAX_MTU) {
            return MAX_MTU;
        }
        return mtu;
    }

    /**
     * Applies a user MTU override only when it lies inside the WebRTC range;
     * any other value keeps the server-assigned MTU.
     */
    static int effectiveMtu(int serverMtu, int overrideMtu) {
        int base = clampMtu(serverMtu);
        if (overrideMtu >= MIN_MTU && overrideMtu <= MAX_MTU) {
            return overrideMtu;
        }
        return base;
    }

    /**
     * IPv4 routes for the v2 interface. With Bypass LAN enabled the app's
     * public-range list is used; otherwise a single default route. IPv6 is
     * never routed.
     */
    static String[] routes(boolean bypassLan, String[] routedIpv4) {
        if (bypassLan && routedIpv4 != null && routedIpv4.length > 0) {
            return routedIpv4.clone();
        }
        return new String[]{"0.0.0.0/0"};
    }

    /** The WebRTC interface never carries IPv6: no address, no route, no address family. */
    static boolean allowsIpv6() {
        return false;
    }

    /** IPv4 DNS servers for the interface, de-duplicated and in order. */
    static String[] dnsServers(List<String> effectiveIpv4) {
        if (effectiveIpv4 == null) {
            return new String[0];
        }
        List<String> out = new ArrayList<>();
        for (String raw : effectiveIpv4) {
            if (raw == null) {
                continue;
            }
            String server = raw.trim();
            if (DnsConfig.isValidIpv4(server) && !out.contains(server)) {
                out.add(server);
            }
        }
        return out.toArray(new String[0]);
    }
}
