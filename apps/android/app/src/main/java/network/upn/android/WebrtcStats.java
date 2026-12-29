package network.upn.android;

import org.json.JSONObject;

/**
 * Parses the JSON returned by the Go core's {@code Session.stats()},
 * {@code Session.info()} and the {@code data_plane_operational} event detail.
 * Pure Java (org.json only) so it is unit tested on the host JVM.
 */
final class WebrtcStats {
    boolean connected;
    String vpnIp = "";
    int mtu;
    long reconnects;
    double lastProbeRttMs;
    String lastError = "";
    long ipv4TxDropped;
    long ipv4RxDropped;

    // Session block (transportiface.Stats).
    String transport = "";
    String sessionId = "";
    long sessionAgeMs;
    long tunTxFrames;
    long tunTxBytes;
    long tunTxDropped;
    long tunRxFrames;
    long tunRxBytes;
    long streamsOpened;
    long streamsFailed;
    long streamBytesUp;
    long streamBytesDown;
    long dnsQueries;
    long dnsFailures;
    long probesSent;
    long probesOk;
    long probesFailed;
    long ctrlPings;
    long ctrlPongs;
    double lastCtrlRttMs;

    private WebrtcStats() {
    }

    static WebrtcStats parse(String json) {
        WebrtcStats out = new WebrtcStats();
        if (json == null || json.trim().isEmpty()) {
            return out;
        }
        JSONObject o;
        try {
            o = new JSONObject(json);
        } catch (Exception e) {
            return out;
        }
        out.connected = o.optBoolean("connected", false);
        out.vpnIp = o.optString("vpn_ip", "");
        out.mtu = o.optInt("mtu", 0);
        out.reconnects = o.optLong("reconnects", 0L);
        out.lastProbeRttMs = o.optDouble("last_probe_rtt_ms", 0d);
        out.lastError = o.optString("last_error", "");
        out.ipv4TxDropped = o.optLong("ipv4_tx_dropped", 0L);
        out.ipv4RxDropped = o.optLong("ipv4_rx_dropped", 0L);
        JSONObject s = o.optJSONObject("session");
        if (s != null) {
            out.transport = s.optString("transport", "");
            out.sessionId = s.optString("session_id", "");
            out.sessionAgeMs = s.optLong("session_age_ms", 0L);
            out.tunTxFrames = s.optLong("tun_tx_frames", 0L);
            out.tunTxBytes = s.optLong("tun_tx_bytes", 0L);
            out.tunTxDropped = s.optLong("tun_tx_dropped", 0L);
            out.tunRxFrames = s.optLong("tun_rx_frames", 0L);
            out.tunRxBytes = s.optLong("tun_rx_bytes", 0L);
            out.streamsOpened = s.optLong("streams_opened", 0L);
            out.streamsFailed = s.optLong("streams_failed", 0L);
            out.streamBytesUp = s.optLong("stream_bytes_up", 0L);
            out.streamBytesDown = s.optLong("stream_bytes_down", 0L);
            out.dnsQueries = s.optLong("dns_queries", 0L);
            out.dnsFailures = s.optLong("dns_failures", 0L);
            out.probesSent = s.optLong("probes_sent", 0L);
            out.probesOk = s.optLong("probes_ok", 0L);
            out.probesFailed = s.optLong("probes_failed", 0L);
            out.ctrlPings = s.optLong("ctrl_pings", 0L);
            out.ctrlPongs = s.optLong("ctrl_pongs", 0L);
            out.lastCtrlRttMs = s.optDouble("last_ctrl_rtt_ms", 0d);
        }
        return out;
    }

    /** Session summary from {@code Session.info()}. */
    static final class Info {
        String sessionId = "";
        String endpoint = "";
        String vpnIp = "";
        int mtu;
        String dns = "";
        String gateway = "";

        static Info parse(String json) {
            Info out = new Info();
            if (json == null || json.trim().isEmpty()) {
                return out;
            }
            try {
                JSONObject o = new JSONObject(json);
                out.sessionId = o.optString("session_id", "");
                out.endpoint = o.optString("endpoint", "");
                out.vpnIp = o.optString("vpn_ip", "");
                out.mtu = o.optInt("mtu", 0);
                out.dns = o.optString("dns", "");
                out.gateway = o.optString("gateway", "");
            } catch (Exception ignored) {
            }
            return out;
        }
    }

    /**
     * Detail of the {@code data_plane_operational} event:
     * {@code vpn_ip=… mtu=… dns=… endpoint=… rtt_ms=… resumed=true|false}.
     */
    static final class OperationalDetail {
        String vpnIp = "";
        int mtu;
        String dns = "";
        String endpoint = "";
        double rttMs;
        boolean resumed;

        static OperationalDetail parse(String detail) {
            OperationalDetail out = new OperationalDetail();
            if (detail == null) {
                return out;
            }
            for (String token : detail.trim().split("\\s+")) {
                int eq = token.indexOf('=');
                if (eq <= 0 || eq == token.length() - 1) {
                    continue;
                }
                String key = token.substring(0, eq);
                String value = token.substring(eq + 1);
                switch (key) {
                    case "vpn_ip":
                        out.vpnIp = value;
                        break;
                    case "mtu":
                        out.mtu = parseInt(value, 0);
                        break;
                    case "dns":
                        out.dns = value;
                        break;
                    case "endpoint":
                        out.endpoint = value;
                        break;
                    case "rtt_ms":
                        try {
                            out.rttMs = Double.parseDouble(value);
                        } catch (NumberFormatException ignored) {
                        }
                        break;
                    case "resumed":
                        out.resumed = "true".equals(value) || "1".equals(value);
                        break;
                    default:
                        break;
                }
            }
            return out;
        }

        private static int parseInt(String value, int fallback) {
            try {
                return Integer.parseInt(value);
            } catch (NumberFormatException e) {
                return fallback;
            }
        }
    }
}
