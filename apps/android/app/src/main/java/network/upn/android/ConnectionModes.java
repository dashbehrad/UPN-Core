package network.upn.android;

import java.util.Locale;

/**
 * Connection modes of UPN 2.0 on Android and the rules for choosing the
 * default one.
 *
 * <p>The app has two data planes: {@link #MODE_DESYNC} (the spoofdpi-style DPI
 * bypass, no server needed) and {@link #MODE_TUN} (the WebRTC Direct session
 * carried through the Android VPN interface). Desync is the default on Android
 * on first run; a mode the user picked is stored and never overwritten by the
 * default. The stored names match the Go controller's
 * {@code ConnectionMode} strings ({@code "desync"}, {@code "tun"}), so the
 * settings of every UPN 2.0 app use the same vocabulary.
 *
 * <p>Pure Java (no Android or gomobile types) so it is unit tested on the host
 * JVM.
 */
public final class ConnectionModes {
    /** Desync: DPI bypass on a user-space TCP/IP stack, no server involved. */
    public static final String MODE_DESYNC = "desync";
    /** WebRTC TUN: the WebRTC Direct session (upn://v2 profile) through the VPN interface. */
    public static final String MODE_TUN = "tun";

    /** Android's default when the user has not saved a choice: Desync. */
    public static final String DEFAULT_MODE = MODE_DESYNC;

    private ConnectionModes() {
    }

    /** The mode used when nothing (or nothing usable) is stored. */
    static String defaultMode() {
        return DEFAULT_MODE;
    }

    /**
     * Normalises a stored mode: the user's saved choice wins, anything empty
     * or unknown falls back to the Android default (Desync) without touching
     * the stored value.
     */
    static String normalize(String stored) {
        if (stored == null) {
            return DEFAULT_MODE;
        }
        String s = stored.trim().toLowerCase(Locale.ROOT);
        if (MODE_DESYNC.equals(s) || "dpi".equals(s) || "spoofdpi".equals(s)) {
            return MODE_DESYNC;
        }
        if (MODE_TUN.equals(s) || "webrtc".equals(s) || "webrtc_tun".equals(s) || "vpn".equals(s)) {
            return MODE_TUN;
        }
        return DEFAULT_MODE;
    }

    /** True when the mode is Desync. */
    static boolean isDesync(String mode) {
        return MODE_DESYNC.equals(normalize(mode));
    }

    /** Short user-facing name of a mode. */
    static String label(String mode) {
        return isDesync(mode) ? "Desync" : "WebRTC TUN";
    }

    /** One-line description of what a mode does, shown under the selector. */
    static String description(String mode) {
        if (isDesync(mode)) {
            return "Desync splits the TLS ClientHello so DPI cannot block the connection. "
                    + "It works without a server or a profile.";
        }
        return "WebRTC TUN sends all IPv4 traffic to your UPN server over WebRTC (UDP). "
                + "It needs an imported upn://v2 profile.";
    }
}
