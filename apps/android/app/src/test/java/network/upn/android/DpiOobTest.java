package network.upn.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class DpiOobTest {
    private static byte[] clientHello(String host) {
        byte[] sni = host.getBytes(StandardCharsets.US_ASCII);
        byte[] entry = new byte[3 + sni.length];
        entry[1] = (byte) ((sni.length >> 8) & 0xff);
        entry[2] = (byte) (sni.length & 0xff);
        System.arraycopy(sni, 0, entry, 3, sni.length);
        byte[] list = new byte[2 + entry.length];
        list[0] = (byte) ((entry.length >> 8) & 0xff);
        list[1] = (byte) (entry.length & 0xff);
        System.arraycopy(entry, 0, list, 2, entry.length);
        byte[] extSni = new byte[4 + list.length];
        extSni[2] = (byte) ((list.length >> 8) & 0xff);
        extSni[3] = (byte) (list.length & 0xff);
        System.arraycopy(list, 0, extSni, 4, list.length);

        byte[] body = new byte[2 + 32 + 1 + 4 + 2 + 2 + extSni.length];
        int p = 0;
        body[p++] = 0x03;
        body[p++] = 0x03;
        p += 32; // random
        body[p++] = 0x00; // session id length
        body[p++] = 0x00;
        body[p++] = 0x02;
        body[p++] = 0x13;
        body[p++] = 0x01;
        body[p++] = 0x01;
        body[p++] = 0x00;
        body[p++] = (byte) ((extSni.length >> 8) & 0xff);
        body[p++] = (byte) (extSni.length & 0xff);
        System.arraycopy(extSni, 0, body, p, extSni.length);

        byte[] hs = new byte[4 + body.length];
        hs[0] = 0x01;
        hs[1] = (byte) ((body.length >> 16) & 0xff);
        hs[2] = (byte) ((body.length >> 8) & 0xff);
        hs[3] = (byte) (body.length & 0xff);
        System.arraycopy(body, 0, hs, 4, body.length);
        byte[] record = new byte[5 + hs.length];
        record[0] = 0x16;
        record[1] = 0x03;
        record[2] = 0x01;
        record[3] = (byte) ((hs.length >> 8) & 0xff);
        record[4] = (byte) (hs.length & 0xff);
        System.arraycopy(hs, 0, record, 5, hs.length);
        return record;
    }

    private static byte[] ipv4TcpPacket(byte[] payload) {
        byte[] pkt = new byte[20 + 20 + payload.length];
        pkt[0] = 0x45;
        int total = pkt.length;
        pkt[2] = (byte) ((total >> 8) & 0xff);
        pkt[3] = (byte) (total & 0xff);
        pkt[9] = 6; // TCP
        pkt[12] = 10;
        pkt[13] = (byte) 88;
        pkt[15] = 2;
        pkt[16] = 1;
        pkt[17] = 1;
        pkt[18] = 1;
        pkt[19] = 1;
        pkt[20 + 12] = 0x50; // data offset 5
        System.arraycopy(payload, 0, pkt, 40, payload.length);
        return pkt;
    }

    @Test
    public void splitOffsetFallsInsideSniHost() {
        byte[] hello = clientHello("example.com");
        byte[] pkt = ipv4TcpPacket(hello);
        int cut = DpiOob.clientHelloSplitOffset(pkt, pkt.length);
        int hostStart = new String(pkt, StandardCharsets.ISO_8859_1).indexOf("example.com");
        assertTrue("split offset must lie inside SNI", cut >= hostStart && cut < hostStart + "example.com".length());
    }

    @Test
    public void nonTlsPacketIsIgnored() {
        byte[] http = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] pkt = ipv4TcpPacket(http);
        assertEquals(-1, DpiOob.clientHelloSplitOffset(pkt, pkt.length));
        assertEquals(-1, DpiOob.clientHelloSplitOffset(new byte[10], 10));
        assertEquals(-1, DpiOob.clientHelloSplitOffset(null, 0));
        assertEquals(0, DpiOob.plan(pkt, pkt.length, "auto").cuts.length);
    }

    @Test
    public void vectorPlansProduceExpectedCuts() {
        byte[] pkt = ipv4TcpPacket(clientHello("example.com"));
        DpiOob.Plan auto = DpiOob.plan(pkt, pkt.length, "auto");
        assertTrue("auto should split into multiple segments", auto.cuts.length >= 2);
        assertTrue("auto should inject OOB", auto.oob[0]);

        DpiOob.Plan off = DpiOob.plan(pkt, pkt.length, "off");
        assertEquals(0, off.cuts.length);

        DpiOob.Plan doubleOob = DpiOob.plan(pkt, pkt.length, "double-oob");
        assertEquals(2, doubleOob.cuts.length);
        assertTrue(doubleOob.oob[0] && doubleOob.oob[1]);

        DpiOob.Plan micro = DpiOob.plan(pkt, pkt.length, "micro-fragments");
        assertTrue("micro fragments should create many cuts", micro.cuts.length > 3);
        for (boolean oob : micro.oob) {
            assertEquals(false, oob);
        }
        assertEquals("auto", DpiOob.normalize("unknown-vector"));
        assertEquals("sni-oob", DpiOob.nextVector("off"));
        assertEquals("auto", DpiOob.nextVector("preamble-burst"));
    }
}
