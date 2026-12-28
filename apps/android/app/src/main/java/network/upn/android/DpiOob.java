package network.upn.android;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Random;

/**
 * Client-side DPI-evasion planning for the Android raw IPv4 tunnel. Implements
 * the OOB (TCP urgent byte) injection and TLS ClientHello split strategies
 * inspired by Alan-RIP-Dpi-Windows, adapted to per-packet TUN writes (no packet
 * length changes so IPv4/TCP lengths and checksums stay valid).
 */
final class DpiOob {
    static final String AUTO = "auto";
    static final String OFF = "off";

    static final String[] VECTORS = {
            "auto", "off", "sni-oob", "sni-tag-oob", "cipher-oob", "double-oob",
            "triple-records", "fibonacci-records", "micro-fragments", "preamble-burst"
    };
    static final String[] LABELS = {
            "Auto", "Off", "SNI split + OOB", "SNI tag split + OOB", "Cipher pivot split + OOB",
            "Double split + dual OOB", "Triple split + OOB", "Fibonacci split + OOB",
            "Micro fragments", "Preamble burst + OOB"
    };

    private static final Random RANDOM = new Random();

    private DpiOob() {
    }

    /** Splits to apply to one outbound packet and where to inject urgent bytes. */
    static final class Plan {
        final int[] cuts;
        final boolean[] oob;

        Plan(int[] cuts, boolean[] oob) {
            this.cuts = cuts;
            this.oob = oob;
        }
    }

    static String normalize(String name) {
        String n = name == null ? "" : name.trim().toLowerCase(Locale.US);
        for (String v : VECTORS) {
            if (v.equals(n)) {
                return v;
            }
        }
        return AUTO;
    }

    static String nextVector(String current) {
        String norm = normalize(current);
        for (int i = 0; i < VECTORS.length; i++) {
            if (VECTORS[i].equals(norm)) {
                return VECTORS[(i + 1) % VECTORS.length];
            }
        }
        return AUTO;
    }

    static String label(String name) {
        String norm = normalize(name);
        for (int i = 0; i < VECTORS.length; i++) {
            if (VECTORS[i].equals(norm)) {
                return LABELS[i];
            }
        }
        return LABELS[0];
    }

    /**
     * Returns the offset within pkt at which to split an IPv4 packet whose TCP
     * payload begins with a TLS ClientHello, preferring the middle of the SNI
     * host name. Returns -1 when the packet is not a TLS ClientHello.
     */
    static int clientHelloSplitOffset(byte[] pkt, int len) {
        int[] info = parse(pkt, len);
        if (info == null) {
            return -1;
        }
        int hostStart = info[2];
        int hostEnd = info[3];
        if (hostEnd <= hostStart) {
            return -1;
        }
        return hostStart + (hostEnd - hostStart) / 2;
    }

    /**
     * Builds the split plan for the given vector. Cuts are byte offsets inside
     * pkt (0..len); oob[i] means send an urgent byte after the segment ending
     * at cuts[i].
     */
    static Plan plan(byte[] pkt, int len, String vector) {
        String vec = normalize(vector);
        if (OFF.equals(vec)) {
            return new Plan(new int[0], new boolean[0]);
        }
        int[] info = parse(pkt, len);
        if (info == null) {
            return new Plan(new int[0], new boolean[0]);
        }
        int extPos = info[0];
        int lenPos = info[1];
        int hostStart = info[2];
        int hostEnd = info[3];
        int payloadStart = info[4];
        int recEnd = info[5];

        List<Integer> cuts = new ArrayList<>();
        List<Boolean> oobs = new ArrayList<>();
        int stride = 120 + RANDOM.nextInt(241);

        if ("micro-fragments".equals(vec)) {
            int recordLen = recEnd - payloadStart;
            int step = Math.max(8, recordLen / 48);
            if (step > 24) {
                step = 24;
            }
            int pos = payloadStart + step;
            while (pos < recEnd - 4 && cuts.size() < 64) {
                cuts.add(pos);
                oobs.add(false);
                pos += Math.max(6, step - 3 + RANDOM.nextInt(7));
            }
            return build(cuts, oobs, payloadStart, len);
        }

        if ("sni-tag-oob".equals(vec)) {
            add(cuts, oobs, extPos + 2, true, payloadStart, len);
        } else if ("cipher-oob".equals(vec)) {
            add(cuts, oobs, Math.min(len - 8, payloadStart + 47), true, payloadStart, len);
        } else if ("double-oob".equals(vec)) {
            int first = hostStart + 1;
            int second = first + stride;
            if (second >= recEnd - 2) {
                second = first + Math.max(8, (recEnd - first) / 2);
            }
            add(cuts, oobs, first, true, payloadStart, len);
            add(cuts, oobs, second, true, payloadStart, len);
        } else if ("sni-oob".equals(vec)) {
            add(cuts, oobs, (hostStart + hostEnd) / 2, true, payloadStart, len);
        } else {
            // auto, triple-records, fibonacci-records, preamble-burst: split
            // around the SNI into three parts with urgent bytes between them.
            int pre = clamp(hostStart - 4, payloadStart + 1, len - 2);
            int mid = clamp((hostStart + hostEnd) / 2, pre + 1, len - 1);
            add(cuts, oobs, pre, true, payloadStart, len);
            add(cuts, oobs, mid, true, payloadStart, len);
        }
        return build(cuts, oobs, payloadStart, len);
    }

    private static int clamp(int value, int lo, int hi) {
        if (value < lo) {
            return lo;
        }
        if (value > hi) {
            return hi;
        }
        return value;
    }

    private static void add(List<Integer> cuts, List<Boolean> oobs, int cut, boolean oob, int min, int max) {
        if (cut > min && cut < max) {
            cuts.add(cut);
            oobs.add(oob);
        }
    }

    private static Plan build(List<Integer> cuts, List<Boolean> oobs, int min, int max) {
        List<Integer> sortedCuts = new ArrayList<>();
        List<Boolean> sortedOobs = new ArrayList<>();
        int last = min;
        for (int i = 0; i < cuts.size(); i++) {
            int c = cuts.get(i);
            if (c <= last || c >= max) {
                continue;
            }
            sortedCuts.add(c);
            sortedOobs.add(oobs.get(i));
            last = c;
        }
        int[] cutArr = new int[sortedCuts.size()];
        boolean[] oobArr = new boolean[sortedOobs.size()];
        for (int i = 0; i < cutArr.length; i++) {
            cutArr[i] = sortedCuts.get(i);
            oobArr[i] = sortedOobs.get(i);
        }
        return new Plan(cutArr, oobArr);
    }

    /**
     * Parses an IPv4/TCP packet carrying a TLS ClientHello.
     * Returns {extPos, lenPos, hostStart, hostEnd, payloadStart, recEnd}.
     */
    private static int[] parse(byte[] pkt, int len) {
        if (pkt == null || len < 40) {
            return null;
        }
        if (((pkt[0] >> 4) & 0x0f) != 4) {
            return null;
        }
        int ihl = (pkt[0] & 0x0f) * 4;
        if (ihl < 20 || len < ihl + 20) {
            return null;
        }
        if ((pkt[9] & 0xff) != 6) {
            return null;
        }
        int totalLen = ((pkt[2] & 0xff) << 8) | (pkt[3] & 0xff);
        if (totalLen <= 0 || totalLen > len) {
            totalLen = len;
        }
        int tcp = ihl;
        int dataOff = ((pkt[tcp + 12] & 0xf0) >> 4) * 4;
        if (dataOff < 20 || tcp + dataOff >= totalLen) {
            return null;
        }
        int payload = tcp + dataOff;
        if (totalLen - payload < 6) {
            return null;
        }
        if ((pkt[payload] & 0xff) != 0x16 || (pkt[payload + 1] & 0xff) != 0x03) {
            return null;
        }
        int recordLen = ((pkt[payload + 3] & 0xff) << 8) | (pkt[payload + 4] & 0xff);
        int recEnd = payload + 5 + recordLen;
        if (recEnd > totalLen) {
            recEnd = totalLen;
        }
        int pos = payload + 5;
        if (pos + 4 > recEnd || (pkt[pos] & 0xff) != 0x01) {
            return null;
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
            return null;
        }
        int sidLen = pkt[p] & 0xff;
        p += 1 + sidLen;
        if (p + 2 > hsEnd) {
            return null;
        }
        int csLen = ((pkt[p] & 0xff) << 8) | (pkt[p + 1] & 0xff);
        p += 2 + csLen;
        if (p + 1 > hsEnd) {
            return null;
        }
        int compLen = pkt[p] & 0xff;
        p += 1 + compLen;
        if (p + 2 > hsEnd) {
            return null;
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
                    return new int[]{p, p + 2, hostStart, hostEnd, payload, recEnd};
                }
            }
            p = eEnd;
        }
        return null;
    }
}
