package network.upn.android;

import java.util.Locale;

/**
 * Connection modes of UPN 2.0 on Android and the rules for choosing the
 * default one.
 *
 * <p>Both modes are the WebRTC (UDP) tunnel to the user's own UPN server
 * carried through the Android VPN interface: {@link #MODE_SMART_TUN} (default)
 * fragments and reshapes the DTLS handshake on the way in so DPI cannot block
 * it, then keeps the full-speed WebRTC data path, and {@link #MODE_TUN} sends
 * the handshake untouched. Smart TUN is the default on Android on first run; a
 * mode the user picked is stored and never overwritten by the default. The
 * stored names match the Go controller's {@code ConnectionMode} strings
 * ({@code "smart_tun"}, {@code "tun"}), and a stored legacy {@code "desync"}
 * (the removed standalone DPI bypass) reads back as Smart TUN.
 *
 * <p>Pure Java (no Android or gomobile types) so it is unit tested on the host
 * JVM.
 */
public final class ConnectionModes {
    /** Smart TUN: WebRTC tunnel to your server with the DTLS handshake fragmented/reshaped. */
    public static final String MODE_SMART_TUN = "smart_tun";
    /** WebRTC TUN: the WebRTC Direct session (upn://v2 profile) through the VPN interface, handshake untouched. */
    public static final String MODE_TUN = "tun";
    /** Android's default when the user has not saved a choice: Smart TUN. */
    public static final String DEFAULT_MODE = MODE_SMART_TUN;

    private ConnectionModes() {
    }

    /** The mode used when nothing (or nothing usable) is stored. */
    static String defaultMode() {
        return DEFAULT_MODE;
    }

    /**
     * Normalises a stored mode: the user's saved choice wins, a stored legacy
     * "desync" (the removed standalone DPI bypass) becomes Smart TUN, and
     * anything empty or unknown falls back to the Android default (Smart TUN)
     * without touching the stored value.
     */
    static String normalize(String stored) {
        if (stored == null) {
            return DEFAULT_MODE;
        }
        String s = stored.trim().toLowerCase(Locale.ROOT);
        if (MODE_SMART_TUN.equals(s) || "desync".equals(s) || "dpi".equals(s) || "spoofdpi".equals(s)) {
            return MODE_SMART_TUN;
        }
        if (MODE_TUN.equals(s) || "webrtc".equals(s) || "webrtc_tun".equals(s) || "vpn".equals(s)) {
            return MODE_TUN;
        }
        return DEFAULT_MODE;
    }

    /** True when the mode is Smart TUN. */
    static boolean isSmartTun(String mode) {
        return MODE_SMART_TUN.equals(normalize(mode));
    }

    /** Short user-facing name of a mode. */
    static String label(String mode) {
        return isSmartTun(mode) ? "Smart TUN" : "WebRTC TUN";
    }

    /** One-line description of what a mode does, shown under the selector. */
    static String description(String mode) {
        if (isSmartTun(mode)) {
            return "Smart TUN tunnels all IPv4 traffic to your UPN server over WebRTC (UDP) and splits "
                    + "and reshapes the DTLS handshake so DPI cannot block it. It needs an imported "
                    + "upn://v2 profile.";
        }
        return "WebRTC TUN sends all IPv4 traffic to your UPN server over WebRTC (UDP) with the "
                + "handshake untouched. It needs an imported upn://v2 profile.";
    }
}
