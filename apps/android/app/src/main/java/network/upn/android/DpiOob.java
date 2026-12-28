package network.upn.android;

/**
 * Client-side OOB-injection DPI evasion (the technique popularised by
 * Alan-RIP-Dpi-Windows). A TCP urgent byte is sent between fragments of the
 * first TLS ClientHello so DPI SNI parsers desynchronise, while the server's
 * TCP stack discards the urgent byte and receives an intact stream.
 */
final class DpiOob {
    private DpiOob() {
    }

    /**
     * Returns the offset within pkt at which to split an IPv4 packet whose TCP
     * payload begins with a TLS ClientHello, preferring the middle of the SNI
     * host name. Returns -1 when the packet is not a TLS ClientHello.
     */
    static int clientHelloSplitOffset(byte[] pkt, int len) {
        if (pkt == null || len < 40) {
            return -1;
        }
        if (((pkt[0] >> 4) & 0x0f) != 4) {
            return -1;
        }
        int ihl = (pkt[0] & 0x0f) * 4;
        if (ihl < 20 || len < ihl + 20) {
            return -1;
        }
        if ((pkt[9] & 0xff) != 6) {
            return -1;
        }
        int totalLen = ((pkt[2] & 0xff) << 8) | (pkt[3] & 0xff);
        if (totalLen <= 0 || totalLen > len) {
            totalLen = len;
        }
        int tcp = ihl;
        int dataOff = ((pkt[tcp + 12] & 0xf0) >> 4) * 4;
        if (dataOff < 20 || tcp + dataOff >= totalLen) {
            return -1;
        }
        int payload = tcp + dataOff;
        int payloadLen = totalLen - payload;
        if (payloadLen < 6) {
            return -1;
        }
        if ((pkt[payload] & 0xff) != 0x16 || (pkt[payload + 1] & 0xff) != 0x03) {
            return -1;
        }
        int recordLen = ((pkt[payload + 3] & 0xff) << 8) | (pkt[payload + 4] & 0xff);
        int recEnd = payload + 5 + recordLen;
        if (recEnd > totalLen) {
            recEnd = totalLen;
        }
        int pos = payload + 5;
        if (pos + 4 > recEnd || (pkt[pos] & 0xff) != 0x01) {
            return -1;
        }
        int hsLen = ((pkt[pos + 1] & 0xff) << 16)
                | ((pkt[pos + 2] & 0xff) << 8)
                | (pkt[pos + 3] & 0xff);
        int hsEnd = pos + 4 + hsLen;
        if (hsEnd > recEnd) {
            hsEnd = recEnd;
        }
        int p = pos + 4 + 34;
        if (p >= hsEnd) {
            return -1;
        }
        int sidLen = pkt[p] & 0xff;
        p += 1 + sidLen;
        if (p + 2 > hsEnd) {
            return -1;
        }
        int csLen = ((pkt[p] & 0xff) << 8) | (pkt[p + 1] & 0xff);
        p += 2 + csLen;
        if (p + 1 > hsEnd) {
            return -1;
        }
        int compLen = pkt[p] & 0xff;
        p += 1 + compLen;
        if (p + 2 > hsEnd) {
            return -1;
        }
        int extTotal = ((pkt[p] & 0xff) << 8) | (pkt[p + 1] & 0xff);
        p += 2;
        int extEnd = p + extTotal;
        if (extEnd > hsEnd) {
            extEnd = hsEnd;
        }
        while (p + 4 <= extEnd) {
            int extType = ((pkt[p] & 0xff) << 8) | (pkt[p + 1] & 0xff);
            int extLen = ((pkt[p + 2] & 0xff) << 8) | (pkt[p + 3] & 0xff);
            int eStart = p + 4;
            int eEnd = eStart + extLen;
            if (eEnd > extEnd) {
                break;
            }
            if (extType == 0 && eStart + 5 <= eEnd) {
                int nameLen = ((pkt[eStart + 3] & 0xff) << 8) | (pkt[eStart + 4] & 0xff);
                int hostStart = eStart + 5;
                int hostEnd = hostStart + nameLen;
                if (hostEnd > eEnd) {
                    hostEnd = eEnd;
                }
                if (hostEnd > hostStart) {
                    return hostStart + (hostEnd - hostStart) / 2;
                }
            }
            p = eEnd;
        }
        int mid = payload + 5 + (recEnd - payload - 5) / 2;
        if (mid > payload + 5 && mid < recEnd) {
            return mid;
        }
        return -1;
    }
}
