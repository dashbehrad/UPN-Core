package network.upn.android;

import org.json.JSONException;
import org.json.JSONObject;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * DNS preferences and the DNS precedence rules:
 * profile override &gt; application custom DNS &gt; server-provided DNS &gt; automatic.
 *
 * Only IPv4 DNS servers are written to the Android VPN interface because the
 * UPN2 tunnel carries IPv4 packets only. IPv6 DNS entries are validated and
 * kept for display, and IPv6 traffic itself is routed into a black-hole route
 * so it can never leak outside the tunnel.
 */
public final class DnsConfig {
    public static final String MODE_AUTO = "auto";
    public static final String MODE_CUSTOM = "custom";

    public String mode = MODE_AUTO;
    public String primaryV4 = "";
    public String secondaryV4 = "";
    public String primaryV6 = "";
    public String secondaryV6 = "";

    public DnsConfig() {
    }

    public DnsConfig(String mode, String primaryV4, String secondaryV4, String primaryV6, String secondaryV6) {
        this.mode = mode;
        this.primaryV4 = primaryV4;
        this.secondaryV4 = secondaryV4;
        this.primaryV6 = primaryV6;
        this.secondaryV6 = secondaryV6;
    }

    public static DnsConfig automatic() {
        return new DnsConfig();
    }

    public DnsConfig normalized() {
        DnsConfig out = new DnsConfig();
        out.mode = MODE_CUSTOM.equalsIgnoreCase(trim(mode)) ? MODE_CUSTOM : MODE_AUTO;
        out.primaryV4 = trim(primaryV4);
        out.secondaryV4 = trim(secondaryV4);
        out.primaryV6 = trim(primaryV6);
        out.secondaryV6 = trim(secondaryV6);
        return out;
    }

    public boolean isCustom() {
        return MODE_CUSTOM.equalsIgnoreCase(trim(mode));
    }

    public List<String> ipv4Servers() {
        List<String> out = new ArrayList<>();
        addDistinct(out, trim(primaryV4));
        addDistinct(out, trim(secondaryV4));
        return out;
    }

    public List<String> ipv6Servers() {
        List<String> out = new ArrayList<>();
        addDistinct(out, trim(primaryV6));
        addDistinct(out, trim(secondaryV6));
        return out;
    }

    public JSONObject toJson() {
        JSONObject o = new JSONObject();
        try {
            o.put("mode", normalized().mode);
            o.put("primary_v4", trim(primaryV4));
            o.put("secondary_v4", trim(secondaryV4));
            o.put("primary_v6", trim(primaryV6));
            o.put("secondary_v6", trim(secondaryV6));
        } catch (JSONException ignored) {
        }
        return o;
    }

    public static DnsConfig fromJson(JSONObject o) {
        DnsConfig c = new DnsConfig();
        if (o == null) {
            return c;
        }
        c.mode = o.optString("mode", MODE_AUTO);
        c.primaryV4 = o.optString("primary_v4", "");
        c.secondaryV4 = o.optString("secondary_v4", "");
        c.primaryV6 = o.optString("primary_v6", "");
        c.secondaryV6 = o.optString("secondary_v6", "");
        return c.normalized();
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }

    private static void addDistinct(List<String> out, String value) {
        if (!value.isEmpty() && !out.contains(value)) {
            out.add(value);
        }
    }

    // ---- Validation ------------------------------------------------------

    /**
     * Validates the configuration and returns a user-facing error message, or
     * null when the configuration can be applied.
     */
    public static String validate(DnsConfig raw) {
        if (raw == null) {
            return "DNS configuration is missing.";
        }
        DnsConfig cfg = raw.normalized();
        if (!MODE_AUTO.equals(cfg.mode) && !MODE_CUSTOM.equals(cfg.mode)) {
            return "DNS mode must be Automatic or Custom.";
        }
        if (MODE_AUTO.equals(cfg.mode)) {
            return null;
        }
        if (cfg.primaryV4.isEmpty()) {
            return "Enter a Primary IPv4 DNS server. The UPN2 tunnel carries IPv4 traffic, so an IPv4 resolver is required.";
        }
        if (!isValidIpv4(cfg.primaryV4)) {
            return "Primary IPv4 DNS is not a valid IPv4 address.";
        }
        if (!isUsableResolverV4(cfg.primaryV4)) {
            return "Primary IPv4 DNS must be a unicast resolver address (loopback, link-local, multicast and unspecified addresses are not allowed).";
        }
        if (!cfg.secondaryV4.isEmpty()) {
            if (!isValidIpv4(cfg.secondaryV4)) {
                return "Secondary IPv4 DNS is not a valid IPv4 address.";
            }
            if (!isUsableResolverV4(cfg.secondaryV4)) {
                return "Secondary IPv4 DNS must be a unicast resolver address.";
            }
            if (cfg.secondaryV4.equals(cfg.primaryV4)) {
                return "Secondary IPv4 DNS must differ from the Primary IPv4 DNS.";
            }
        }
        if (!cfg.primaryV6.isEmpty()) {
            if (!isValidIpv6(cfg.primaryV6)) {
                return "Primary IPv6 DNS is not a valid IPv6 address.";
            }
            if (!isUsableResolverV6(cfg.primaryV6)) {
                return "Primary IPv6 DNS must be a unicast resolver address.";
            }
        }
        if (!cfg.secondaryV6.isEmpty()) {
            if (cfg.primaryV6.isEmpty()) {
                return "Enter a Primary IPv6 DNS before adding a secondary IPv6 DNS.";
            }
            if (!isValidIpv6(cfg.secondaryV6)) {
                return "Secondary IPv6 DNS is not a valid IPv6 address.";
            }
            if (!isUsableResolverV6(cfg.secondaryV6)) {
                return "Secondary IPv6 DNS must be a unicast resolver address.";
            }
            if (cfg.secondaryV6.equalsIgnoreCase(cfg.primaryV6)) {
                return "Secondary IPv6 DNS must differ from the Primary IPv6 DNS.";
            }
        }
        return null;
    }

    public static boolean isValidIpv4(String value) {
        String v = trim(value);
        if (v.isEmpty() || v.length() > 15) {
            return false;
        }
        String[] parts = v.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return false;
            }
            if (part.length() > 1 && part.charAt(0) == '0') {
                return false;
            }
            int n = 0;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return false;
                }
                n = n * 10 + (c - '0');
            }
            if (n > 255) {
                return false;
            }
        }
        return true;
    }

    public static boolean isValidIpv6(String value) {
        String v = trim(value);
        if (v.isEmpty() || v.length() > 45 || v.indexOf(':') < 0) {
            return false;
        }
        // Only hex digits and colons are accepted, so InetAddress cannot
        // perform a hostname lookup here.
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':') {
                return false;
            }
        }
        try {
            InetAddress addr = InetAddress.getByName(v);
            return addr instanceof Inet6Address;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isUsableResolverV4(String value) {
        int[] o = octets(value);
        if (o == null) {
            return false;
        }
        if (o[0] == 0 || o[0] == 127 || o[0] >= 224) {
            return false;
        }
        if (o[0] == 169 && o[1] == 254) {
            return false;
        }
        return true;
    }

    private static boolean isUsableResolverV6(String value) {
        String v = value.toLowerCase(Locale.US);
        if (v.equals("::") || v.equals("::1")) {
            return false;
        }
        if (v.startsWith("ff")) {
            return false;
        }
        if (v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb")) {
            return false;
        }
        return true;
    }

    private static int[] octets(String value) {
        if (!isValidIpv4(value)) {
            return null;
        }
        String[] parts = trim(value).split("\\.");
        int[] out = new int[4];
        for (int i = 0; i < 4; i++) {
            out[i] = Integer.parseInt(parts[i]);
        }
        return out;
    }

    // ---- Effective configuration ----------------------------------------

    public static final class Effective {
        public final List<String> interfaceServers;
        public final List<String> ipv4;
        public final List<String> ipv6;
        public final String source;
        public final String notes;

        Effective(List<String> interfaceServers, List<String> ipv4, List<String> ipv6, String source, String notes) {
            this.interfaceServers = interfaceServers;
            this.ipv4 = ipv4;
            this.ipv6 = ipv6;
            this.source = source;
            this.notes = notes;
        }

        public String serversDisplay() {
            StringBuilder sb = new StringBuilder();
            for (String s : interfaceServers) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(s);
            }
            return sb.toString();
        }

        public String sourceLabel() {
            if ("profile".equals(source)) {
                return "profile override";
            }
            if ("app".equals(source)) {
                return "application custom DNS";
            }
            if ("server".equals(source)) {
                return "server-provided";
            }
            return "automatic";
        }

        /** Full description shown in the UI, including IPv6 notes. */
        public String describe() {
            StringBuilder sb = new StringBuilder(serversDisplay());
            sb.append(" (").append(sourceLabel()).append(")");
            if (ipv6 != null && !ipv6.isEmpty()) {
                sb.append("\nIPv6 configured: ").append(join(ipv6));
                sb.append(" — ").append(notes);
            }
            return sb.toString();
        }
    }

    public static Effective resolveEffective(DnsConfig app, DnsConfig profileOverride, String serverDns, String fallbackDns) {
        if (profileOverride != null && profileOverride.normalized().isCustom()) {
            return customEffective(profileOverride, "profile");
        }
        if (app != null && app.normalized().isCustom()) {
            return customEffective(app, "app");
        }
        String server = trim(serverDns);
        if (isValidIpv4(server) && isUsableResolverV4(server)) {
            List<String> one = new ArrayList<>();
            one.add(server);
            return new Effective(one, one, new ArrayList<String>(), "server", "");
        }
        String fallback = trim(fallbackDns);
        if (isValidIpv4(fallback) && isUsableResolverV4(fallback)) {
            List<String> one = new ArrayList<>();
            one.add(fallback);
            return new Effective(one, one, new ArrayList<String>(), "automatic", "");
        }
        throw new IllegalArgumentException("No usable IPv4 DNS server is available.");
    }

    private static Effective customEffective(DnsConfig raw, String source) {
        String error = validate(raw);
        if (error != null) {
            throw new IllegalArgumentException(error);
        }
        DnsConfig cfg = raw.normalized();
        List<String> v4 = cfg.ipv4Servers();
        List<String> v6 = cfg.ipv6Servers();
        String notes = v6.isEmpty() ? "" : "IPv6 DNS is saved but not applied because the UPN2 tunnel carries IPv4 traffic only.";
        return new Effective(v4, v4, v6, source, notes);
    }

    public static String join(List<String> values) {
        StringBuilder sb = new StringBuilder();
        if (values != null) {
            for (String v : values) {
                if (sb.length() > 0) {
                    sb.append(", ");
                }
                sb.append(v);
            }
        }
        return sb.toString();
    }
}
