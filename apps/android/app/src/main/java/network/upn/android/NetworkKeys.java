package network.upn.android;

/**
 * Pure-Java naming of the network an endpoint-memory bucket belongs to, and
 * validation of the manual endpoint lock. Mirrors the Go side
 * ({@code netmemory.MobileKey} and {@code netmemory.NormalizeLock}) so the
 * Android app, the desktop core and the stored memory file agree on keys.
 *
 * <p>A network key is built from what Android reports for the active physical
 * network: the interface name and its IPv4 default gateway, for example
 * {@code "wlan0:192.168.1.1"}. Without a gateway the interface name and local
 * /24 are used ({@code "wlan0.192.168.1.0/24"}), then the interface name alone,
 * then {@code "default"}.
 */
public final class NetworkKeys {
    /** Bucket used when nothing identifies the network. */
    public static final String DEFAULT_KEY = "default";

    /** Maximum length of a manual endpoint lock, same as the Go core. */
    public static final int MAX_LOCK_LENGTH = 64;

    private NetworkKeys() {
    }

    /**
     * Builds the endpoint-memory key of a network from the interface name,
     * its IPv4 default gateway (may be empty) and its local IPv4 address (may
     * be empty).
     */
    public static String of(String ifaceName, String gateway, String localIp) {
        String iface = trim(ifaceName);
        int[] gw = parseIpv4(gateway);
        if (gw != null && !isZero(gw)) {
            String gwText = formatIpv4(gw);
            if (iface.isEmpty()) {
                return "gw:" + gwText;
            }
            return iface + ":" + gwText;
        }
        if (iface.isEmpty()) {
            return DEFAULT_KEY;
        }
        int[] ip = parseIpv4(localIp);
        if (ip != null && !isZero(ip)) {
            return iface + "." + ip[0] + "." + ip[1] + "." + ip[2] + ".0/24";
        }
        return iface;
    }

    /**
     * Validates a manual endpoint lock: empty, "auto" and "none" (any case)
     * mean automatic ordering and return ""; a lock may not contain whitespace
     * and may not be longer than {@link #MAX_LOCK_LENGTH} characters. An
     * invalid value also returns "" (automatic ordering), matching how the Go
     * core logs and ignores an invalid lock.
     */
    public static String normalizeLock(String lock) {
        String s = trim(lock);
        if (s.isEmpty()) {
            return "";
        }
        if (s.equalsIgnoreCase("auto") || s.equalsIgnoreCase("none")) {
            return "";
        }
        if (s.length() > MAX_LOCK_LENGTH) {
            return "";
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                return "";
            }
        }
        return s;
    }

    /** Parses a dotted-quad IPv4 address; null when it is not one. */
    private static int[] parseIpv4(String text) {
        String s = trim(text);
        int zone = s.indexOf('%');
        if (zone >= 0) {
            s = s.substring(0, zone);
        }
        if (s.isEmpty()) {
            return null;
        }
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        int[] out = new int[4];
        for (int i = 0; i < 4; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            // Go's net.ParseIP rejects leading zeros ("010.0.0.1"); match it.
            if (p.length() > 1 && p.charAt(0) == '0') {
                return null;
            }
            int v = 0;
            for (int j = 0; j < p.length(); j++) {
                char c = p.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
                v = v * 10 + (c - '0');
            }
            if (v > 255) {
                return null;
            }
            out[i] = v;
        }
        return out;
    }

    private static String formatIpv4(int[] ip) {
        return ip[0] + "." + ip[1] + "." + ip[2] + "." + ip[3];
    }

    private static boolean isZero(int[] ip) {
        return ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] == 0;
    }

    private static String trim(String s) {
        if (s == null) {
            return "";
        }
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) <= ' ') {
            start++;
        }
        while (end > start && s.charAt(end - 1) <= ' ') {
            end--;
        }
        return s.substring(start, end);
    }
}
