package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class WebrtcStatsTest {

    private static final String STATS = "{"
            + "\"connected\":true,\"vpn_ip\":\"10.88.0.10\",\"mtu\":1100,\"reconnects\":2,"
            + "\"last_probe_rtt_ms\":18.5,\"ipv4_tx_dropped\":3,\"ipv4_rx_dropped\":4,"
            + "\"session\":{\"transport\":\"webrtc\",\"session_id\":\"sess-1\",\"vpn_ip\":\"10.88.0.10\","
            + "\"session_age_ms\":4200,\"reconnects\":2,"
            + "\"tun_tx_frames\":10,\"tun_tx_bytes\":1200,\"tun_tx_dropped\":1,"
            + "\"tun_rx_frames\":8,\"tun_rx_bytes\":900,"
            + "\"streams_opened\":2,\"streams_failed\":1,\"stream_bytes_up\":100,\"stream_bytes_down\":200,"
            + "\"dns_queries\":3,\"dns_failures\":1,"
            + "\"probes_sent\":4,\"probes_ok\":3,\"probes_failed\":1,"
            + "\"ctrl_pings\":5,\"ctrl_pongs\":4,\"last_ctrl_rtt_ms\":12.5,\"last_probe_rtt_ms\":18.5}}";

    @Test
    public void parsesSessionStats() {
        WebrtcStats st = WebrtcStats.parse(STATS);
        assertTrue(st.connected);
        assertEquals("10.88.0.10", st.vpnIp);
        assertEquals(1100, st.mtu);
        assertEquals(2, st.reconnects);
        assertEquals(18.5, st.lastProbeRttMs, 0.0001);
        assertEquals(3, st.ipv4TxDropped);
        assertEquals(4, st.ipv4RxDropped);
        assertEquals("webrtc", st.transport);
        assertEquals("sess-1", st.sessionId);
        assertEquals(4200, st.sessionAgeMs);
        assertEquals(10, st.tunTxFrames);
        assertEquals(1200, st.tunTxBytes);
        assertEquals(1, st.tunTxDropped);
        assertEquals(8, st.tunRxFrames);
        assertEquals(900, st.tunRxBytes);
        assertEquals(2, st.streamsOpened);
        assertEquals(1, st.streamsFailed);
        assertEquals(100, st.streamBytesUp);
        assertEquals(200, st.streamBytesDown);
        assertEquals(3, st.dnsQueries);
        assertEquals(1, st.dnsFailures);
        assertEquals(4, st.probesSent);
        assertEquals(3, st.probesOk);
        assertEquals(1, st.probesFailed);
        assertEquals(5, st.ctrlPings);
        assertEquals(4, st.ctrlPongs);
        assertEquals(12.5, st.lastCtrlRttMs, 0.0001);
    }

    @Test
    public void toleratesMissingOrBrokenJson() {
        WebrtcStats empty = WebrtcStats.parse(null);
        assertFalse(empty.connected);
        assertEquals(0, empty.tunTxBytes);
        assertEquals("", empty.vpnIp);
        assertFalse(WebrtcStats.parse("").connected);
        assertFalse(WebrtcStats.parse("not json").connected);
        // A disconnected session has no "session" block and no counters.
        WebrtcStats off = WebrtcStats.parse("{\"connected\":false,\"last_error\":\"auth timeout\"}");
        assertFalse(off.connected);
        assertEquals("auth timeout", off.lastError);
        assertEquals(0, off.tunRxBytes);
    }

    @Test
    public void parsesSessionInfo() {
        WebrtcStats.Info info = WebrtcStats.Info.parse("{"
                + "\"session_id\":\"sess-1\",\"endpoint\":\"203.0.113.5:3478\",\"vpn_ip\":\"10.88.0.10\","
                + "\"mtu\":1120,\"dns\":\"10.88.0.1\",\"gateway\":\"10.88.0.1\"}");
        assertEquals("sess-1", info.sessionId);
        assertEquals("203.0.113.5:3478", info.endpoint);
        assertEquals("10.88.0.10", info.vpnIp);
        assertEquals(1120, info.mtu);
        assertEquals("10.88.0.1", info.dns);
        assertEquals("10.88.0.1", info.gateway);
        WebrtcStats.Info none = WebrtcStats.Info.parse(null);
        assertEquals("", none.vpnIp);
        assertEquals(0, none.mtu);
    }

    @Test
    public void parsesOperationalDetail() {
        WebrtcStats.OperationalDetail d = WebrtcStats.OperationalDetail.parse(
                "vpn_ip=10.88.0.10 mtu=1100 dns=10.88.0.1 endpoint=203.0.113.5:3478 rtt_ms=0.21 resumed=true");
        assertEquals("10.88.0.10", d.vpnIp);
        assertEquals(1100, d.mtu);
        assertEquals("10.88.0.1", d.dns);
        assertEquals("203.0.113.5:3478", d.endpoint);
        assertEquals(0.21, d.rttMs, 0.0001);
        assertTrue(d.resumed);

        WebrtcStats.OperationalDetail first = WebrtcStats.OperationalDetail.parse(
                "vpn_ip=10.88.0.10 mtu=1120 dns=10.88.0.1 endpoint=203.0.113.5:8443 rtt_ms=12.00 resumed=false");
        assertFalse(first.resumed);
        assertEquals(1120, first.mtu);
        assertEquals(12.0, first.rttMs, 0.0001);

        WebrtcStats.OperationalDetail none = WebrtcStats.OperationalDetail.parse(null);
        assertEquals("", none.vpnIp);
        assertEquals(0, none.mtu);
        assertFalse(none.resumed);
    }
}
