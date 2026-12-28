package network.upn.android;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;

/**
 * Minimal client-side WebSocket (RFC 6455) implementation over an already
 * connected, VPN-protected socket. Binary frames carry the same byte stream as
 * the TCP transport, so the server can reuse its normal UPN2 tunnel handler.
 */
final class WebSocketStream {
    private static final String GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private final BufferedInputStream in;
    private final FrameOutputStream out;

    private WebSocketStream(BufferedInputStream in, FrameOutputStream out) {
        this.in = in;
        this.out = out;
    }

    static WebSocketStream connect(Socket socket, String host, int port, String path) throws IOException {
        BufferedInputStream in = new BufferedInputStream(socket.getInputStream());
        OutputStream rawOut = socket.getOutputStream();
        byte[] keyBytes = new byte[16];
        new SecureRandom().nextBytes(keyBytes);
        String key = Base64.getEncoder().encodeToString(keyBytes);
        String request = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + host + ":" + port + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + key + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n\r\n";
        rawOut.write(request.getBytes(StandardCharsets.US_ASCII));
        rawOut.flush();

        String status = readHttpLine(in);
        if (status == null || !status.contains(" 101")) {
            throw new IOException("Server rejected the WebSocket upgrade: "
                    + (status == null ? "no response" : status));
        }
        String accept = null;
        String header;
        while ((header = readHttpLine(in)) != null && !header.isEmpty()) {
            int idx = header.indexOf(':');
            if (idx > 0) {
                String name = header.substring(0, idx).trim().toLowerCase(Locale.US);
                if (name.equals("sec-websocket-accept")) {
                    accept = header.substring(idx + 1).trim();
                }
            }
        }
        if (accept == null || !accept.equals(expectedAccept(key))) {
            throw new IOException("Server sent an invalid WebSocket handshake.");
        }
        return new WebSocketStream(in, new FrameOutputStream(rawOut));
    }

    private static String expectedAccept(String key) throws IOException {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            byte[] digest = sha1.digest((key + GUID).getBytes(StandardCharsets.US_ASCII));
            return Base64.getEncoder().encodeToString(digest);
        } catch (Exception e) {
            throw new IOException("WebSocket handshake hash unavailable");
        }
    }

    private static String readHttpLine(InputStream in) throws IOException {
        StringBuilder sb = new StringBuilder();
        while (true) {
            int b = in.read();
            if (b < 0) {
                return sb.length() == 0 ? null : sb.toString();
            }
            if (b == '\n') {
                int len = sb.length();
                if (len > 0 && sb.charAt(len - 1) == '\r') {
                    sb.setLength(len - 1);
                }
                return sb.toString();
            }
            if (sb.length() > 8192) {
                throw new IOException("WebSocket handshake response too large.");
            }
            sb.append((char) b);
        }
    }

    InputStream getInputStream() {
        return new FrameInputStream();
    }

    OutputStream getOutputStream() {
        return out;
    }

    private final class FrameInputStream extends InputStream {
        private int remaining = 0;
        private boolean masked = false;
        private byte[] mask;
        private int maskPos = 0;

        @Override
        public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : (one[0] & 0xff);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            while (remaining == 0) {
                if (!nextFrame()) {
                    return -1;
                }
            }
            int toRead = Math.min(len, remaining);
            int n = in.read(b, off, toRead);
            if (n < 0) {
                throw new IOException("WebSocket stream closed unexpectedly.");
            }
            if (masked) {
                for (int i = 0; i < n; i++) {
                    b[off + i] = (byte) (b[off + i] ^ mask[(maskPos + i) & 3]);
                }
                maskPos = (maskPos + n) & 3;
            }
            remaining -= n;
            return n;
        }

        private boolean nextFrame() throws IOException {
            int b0 = in.read();
            if (b0 < 0) {
                return false;
            }
            int b1 = in.read();
            if (b1 < 0) {
                throw new IOException("WebSocket frame truncated.");
            }
            int opcode = b0 & 0x0f;
            boolean isMasked = (b1 & 0x80) != 0;
            long length = b1 & 0x7f;
            if (length == 126) {
                length = ((long) readByte() << 8) | readByte();
            } else if (length == 127) {
                length = 0;
                for (int i = 0; i < 8; i++) {
                    length = (length << 8) | readByte();
                }
            }
            if (length > 0x7fffffffL) {
                throw new IOException("WebSocket frame too large.");
            }
            byte[] frameMask = null;
            if (isMasked) {
                frameMask = new byte[4];
                readFully(frameMask);
            }
            if (opcode == 0x8) {
                throw new IOException("Server closed the WebSocket connection.");
            }
            if (opcode == 0x9) {
                byte[] payload = new byte[(int) length];
                readFully(payload);
                out.writeControl(0xA, payload);
                return nextFrame();
            }
            if (opcode == 0xA) {
                skipFully(length);
                return nextFrame();
            }
            if (opcode != 0x0 && opcode != 0x1 && opcode != 0x2) {
                skipFully(length);
                return nextFrame();
            }
            if (length == 0) {
                if (opcode == 0x1 || opcode == 0x2) {
                    // Empty binary message marks a peer write half-close.
                    return false;
                }
                return nextFrame();
            }
            remaining = (int) length;
            masked = isMasked;
            mask = frameMask;
            maskPos = 0;
            return true;
        }

        private int readByte() throws IOException {
            int b = in.read();
            if (b < 0) {
                throw new IOException("WebSocket frame truncated.");
            }
            return b;
        }

        private void readFully(byte[] buf) throws IOException {
            int off = 0;
            while (off < buf.length) {
                int n = in.read(buf, off, buf.length - off);
                if (n < 0) {
                    throw new IOException("WebSocket frame truncated.");
                }
                off += n;
            }
        }

        private void skipFully(long n) throws IOException {
            while (n > 0) {
                long skipped = in.skip(n);
                if (skipped <= 0) {
                    if (in.read() < 0) {
                        return;
                    }
                    skipped = 1;
                }
                n -= skipped;
            }
        }
    }

    private static final class FrameOutputStream extends OutputStream {
        private final OutputStream out;
        private final SecureRandom random = new SecureRandom();

        FrameOutputStream(OutputStream out) {
            this.out = out;
        }

        @Override
        public void write(int b) throws IOException {
            write(new byte[]{(byte) b}, 0, 1);
        }

        @Override
        public synchronized void write(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return;
            }
            out.write(0x82); // FIN + binary
            if (len < 126) {
                out.write(0x80 | len);
            } else if (len <= 0xffff) {
                out.write(0x80 | 126);
                out.write((len >> 8) & 0xff);
                out.write(len & 0xff);
            } else {
                out.write(0x80 | 127);
                long value = len;
                for (int i = 7; i >= 0; i--) {
                    out.write((int) ((value >> (8 * i)) & 0xff));
                }
            }
            byte[] mask = new byte[4];
            random.nextBytes(mask);
            out.write(mask);
            byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) {
                masked[i] = (byte) (b[off + i] ^ mask[i & 3]);
            }
            out.write(masked);
            out.flush();
        }

        synchronized void writeControl(int opcode, byte[] payload) throws IOException {
            out.write(0x80 | opcode);
            out.write(0x80 | payload.length);
            byte[] mask = new byte[4];
            random.nextBytes(mask);
            out.write(mask);
            for (int i = 0; i < payload.length; i++) {
                out.write(payload[i] ^ mask[i & 3]);
            }
            out.flush();
        }
    }
}
