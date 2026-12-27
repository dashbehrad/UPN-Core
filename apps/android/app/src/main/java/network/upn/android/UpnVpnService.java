package network.upn.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLConnection;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

public class UpnVpnService extends VpnService {
    private static final String TAG = "UpnVpnService";
    public static final String ACTION_CONNECT = "network.upn.android.action.CONNECT";
    public static final String ACTION_DISCONNECT = "network.upn.android.action.DISCONNECT";

    private static final int NOTIFICATION_ID = 1001;
    private static final String CHANNEL_ID = "upn_tunnel";
    private static final int DEFAULT_MTU = 1380;
    private static final int FALLBACK_MTU = 1400;
    private static final String FALLBACK_DNS = "1.1.1.1";
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");

    private final Object lock = new Object();
    private final Object writeLock = new Object();
    private volatile boolean active = false;
    private volatile boolean stopping = false;
    private volatile long generation = 0;
    private Socket socket;
    private ParcelFileDescriptor tunPfd;

    private static final class Endpoint {
        final String host;
        final int port;

        Endpoint(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_DISCONNECT.equals(action)) {
            stopTunnel("Disconnected");
            return START_NOT_STICKY;
        }
        if (!ACTION_CONNECT.equals(action)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        Profile profile = new ProfileStore(this).active();
        if (profile == null) {
            startForegroundNotification("UPN");
            TunnelState.update(s -> {
                s.status = TunnelState.Status.ERROR;
                s.message = "No profile configured. Import a configuration first.";
            });
            stopForegroundCompat();
            stopSelf();
            return START_NOT_STICKY;
        }
        startTunnel(profile);
        return START_NOT_STICKY;
    }

    private void startTunnel(final Profile profile) {
        startForegroundNotification(profile.name);
        synchronized (lock) {
            if (active) {
                return;
            }
            active = true;
            stopping = false;
            generation++;
        }

        TunnelState.update(s -> {
            s.status = TunnelState.Status.CONNECTING;
            s.message = "";
            s.profileName = profile.name;
            s.vpnIp = "";
            s.publicIp = "";
            s.mtu = 0;
            s.dns = "";
            s.rttMs = -1;
            s.rxBytes = 0;
            s.txBytes = 0;
            s.rxSpeed = 0;
            s.txSpeed = 0;
            s.connectedAt = 0;
        });

        Thread thread = new Thread(() -> runConnect(profile), "upn-connect");
        thread.start();
    }

    private void runConnect(Profile profile) {
        long startNs = System.nanoTime();
        Socket sock = new Socket();
        ParcelFileDescriptor pfd = null;
        try {
            synchronized (lock) {
                socket = sock;
            }
            Endpoint endpoint = parseEndpoint(profile.endpoint);
            InetSocketAddress address = new InetSocketAddress(endpoint.host, endpoint.port);
            if (address.isUnresolved()) {
                throw new UnknownHostException("Cannot resolve server host " + endpoint.host);
            }
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            boolean protectedOk = protectSocket(sock);
            sock.connect(address, 10000);
            if (!protectedOk) {
                protectedOk = protectSocket(sock);
            }
            if (!protectedOk) {
                throw new IOException("Could not protect the tunnel socket from the VPN.");
            }
            int rttMs = (int) Math.max(1, (System.nanoTime() - startNs) / 1_000_000L);
            sock.setSoTimeout(10000);

            String header = "UPN2 " + profile.peerId.trim() + " " + profile.clientId.trim() + "\n";
            OutputStream netOut = sock.getOutputStream();
            netOut.write(header.getBytes(StandardCharsets.UTF_8));
            netOut.flush();

            String reply = readLine(sock.getInputStream(), 256);
            if (reply == null) {
                throw new IOException("Server closed the connection during the handshake.");
            }
            if (!reply.startsWith("OK ")) {
                String code = reply.startsWith("ERR ") ? reply.substring(4).trim() : reply.trim();
                throw new IOException(describeServerError(code));
            }
            String[] parts = reply.split("\\s+");
            if (parts.length < 2) {
                throw new IOException("Malformed handshake reply from the server.");
            }
            String vpnIp = parts[1];
            int mtu = DEFAULT_MTU;
            if (parts.length >= 3) {
                try {
                    mtu = Integer.parseInt(parts[2]);
                } catch (NumberFormatException ignored) {
                }
            }
            if (mtu < 1280 || mtu > 1500) {
                mtu = FALLBACK_MTU;
            }
            String dns = FALLBACK_DNS;
            if (parts.length >= 4 && IPV4_PATTERN.matcher(parts[3]).matches()) {
                dns = parts[3];
            }
            sock.setSoTimeout(0);

            Builder builder = new Builder();
            builder.setSession("UPN");
            builder.setMtu(mtu);
            builder.addAddress(vpnIp, 32);
            builder.addRoute("0.0.0.0", 0);
            builder.addDnsServer(dns);
            builder.setBlocking(false);
            builder.setConfigureIntent(configureIntent());
            pfd = builder.establish();
            if (pfd == null) {
                throw new IOException("Android did not grant the VPN interface. Connect again and accept the VPN request.");
            }
            synchronized (lock) {
                if (stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                tunPfd = pfd;
            }

            final int finalMtu = mtu;
            final String finalDns = dns;
            final long connectedAt = System.currentTimeMillis();
            final long gen = generation;
            TunnelState.update(s -> {
                s.status = TunnelState.Status.CONNECTED;
                s.message = "";
                s.profileName = profile.name;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.mtu = finalMtu;
                s.dns = finalDns;
                s.rttMs = rttMs;
                s.rxBytes = 0;
                s.txBytes = 0;
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = connectedAt;
            });
            updateNotification(profile.name + " • " + vpnIp);
            startIoThreads(sock, pfd, mtu, gen);
        } catch (Exception e) {
            closeQuietly(pfd);
            synchronized (lock) {
                if (socket == sock) {
                    socket = null;
                }
            }
            closeQuietly(sock);
            if (!stopping) {
                failTunnel(friendlyError(e));
            }
        }
    }

    private void startIoThreads(final Socket sock, final ParcelFileDescriptor pfd, int mtu, final long gen) {
        final FileDescriptor tunFd = pfd.getFileDescriptor();
        final InputStream netIn;
        final OutputStream netOut;
        try {
            netIn = sock.getInputStream();
            netOut = sock.getOutputStream();
        } catch (IOException e) {
            failTunnel("Could not open tunnel streams: " + e.getMessage());
            return;
        }

        Thread tunRx = new Thread(() -> {
            byte[] buf = new byte[32768];
            byte[] frame = new byte[32768 + 2];
            StructPollfd[] pollFds = new StructPollfd[]{new StructPollfd()};
            pollFds[0].fd = tunFd;
            pollFds[0].events = (short) OsConstants.POLLIN;
            try {
                while (!stopping && gen == generation) {
                    pollFds[0].revents = 0;
                    int ready;
                    try {
                        ready = Os.poll(pollFds, 500);
                    } catch (ErrnoException e) {
                        if (e.errno == OsConstants.EINTR) {
                            continue;
                        }
                        throw e;
                    }
                    if (ready <= 0) {
                        continue;
                    }
                    short revents = pollFds[0].revents;
                    if ((revents & OsConstants.POLLIN) == 0) {
                        if ((revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) {
                            break;
                        }
                        continue;
                    }
                    int n;
                    try {
                        n = Os.read(tunFd, buf, 0, buf.length);
                    } catch (ErrnoException e) {
                        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) {
                            continue;
                        }
                        throw e;
                    }
                    if (n < 20 || ((buf[0] >> 4) & 0x0f) != 4) {
                        continue;
                    }
                    frame[0] = (byte) ((n >> 8) & 0xff);
                    frame[1] = (byte) (n & 0xff);
                    System.arraycopy(buf, 0, frame, 2, n);
                    synchronized (writeLock) {
                        netOut.write(frame, 0, n + 2);
                        netOut.flush();
                    }
                    txBytesAdd(n);
                }
                if (!stopping && gen == generation) {
                    failTunnel("The VPN interface closed unexpectedly.");
                }
            } catch (ErrnoException | IOException e) {
                if (!stopping && gen == generation) {
                    failTunnel("Tunnel connection lost while sending: " + safeMessage(e));
                }
            }
        }, "upn-tun-rx");

        Thread netRx = new Thread(() -> {
            try {
                DataInputStream din = new DataInputStream(new BufferedInputStream(netIn, 65536));
                while (!stopping && gen == generation) {
                    int len;
                    try {
                        len = din.readUnsignedShort();
                    } catch (EOFException eof) {
                        break;
                    }
                    if (len < 20) {
                        throw new IOException("server sent an invalid packet frame");
                    }
                    byte[] packet = new byte[len];
                    din.readFully(packet);
                    if (((packet[0] >> 4) & 0x0f) != 4) {
                        continue;
                    }
                    writeTunPacket(tunFd, packet);
                    rxBytesAdd(len);
                }
                if (!stopping && gen == generation) {
                    failTunnel("The server closed the tunnel connection.");
                }
            } catch (ErrnoException | IOException e) {
                if (!stopping && gen == generation) {
                    failTunnel("Tunnel connection lost while receiving: " + safeMessage(e));
                }
            }
        }, "upn-net-rx");

        Thread sampler = new Thread(() -> {
            long lastRx = TunnelState.get().rxBytes;
            long lastTx = TunnelState.get().txBytes;
            while (!stopping && gen == generation) {
                try {
                    Thread.sleep(1000);
                } catch (InterruptedException e) {
                    return;
                }
                if (stopping || gen != generation) {
                    return;
                }
                final long rx = rxBytes;
                final long tx = txBytes;
                final long rxSpeed = Math.max(0, rx - lastRx);
                final long txSpeed = Math.max(0, tx - lastTx);
                lastRx = rx;
                lastTx = tx;
                TunnelState.update(s -> {
                    if (s.status != TunnelState.Status.CONNECTED) {
                        return;
                    }
                    s.rxBytes = rx;
                    s.txBytes = tx;
                    s.rxSpeed = rxSpeed;
                    s.txSpeed = txSpeed;
                });
            }
        }, "upn-sampler");

        Thread publicIp = new Thread(() -> {
            try {
                Thread.sleep(1500);
            } catch (InterruptedException e) {
                return;
            }
            while (!stopping && gen == generation) {
                final String ip = fetchPublicIp();
                if (ip != null) {
                    TunnelState.update(s -> {
                        if (s.status == TunnelState.Status.CONNECTED) {
                            s.publicIp = ip;
                        }
                    });
                }
                try {
                    Thread.sleep(15000);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "upn-public-ip");

        tunRx.start();
        netRx.start();
        sampler.start();
        publicIp.start();
    }

    private static void writeTunPacket(FileDescriptor fd, byte[] packet) throws ErrnoException, InterruptedIOException {
        long deadline = System.currentTimeMillis() + 1000L;
        while (true) {
            try {
                int written = Os.write(fd, packet, 0, packet.length);
                if (written == packet.length || written <= 0) {
                    return;
                }
                return;
            } catch (ErrnoException e) {
                if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) {
                    if (System.currentTimeMillis() >= deadline) {
                        return;
                    }
                    try {
                        Thread.sleep(2);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    continue;
                }
                throw e;
            }
        }
    }

    private volatile long rxBytes = 0;
    private volatile long txBytes = 0;

    private void rxBytesAdd(int n) {
        rxBytes += n;
    }

    private void txBytesAdd(int n) {
        txBytes += n;
    }

    private void stopTunnel(String reason) {
        boolean wasActive;
        synchronized (lock) {
            wasActive = active;
            active = false;
            stopping = true;
            generation++;
        }
        closeTunnelResources();
        if (wasActive) {
            TunnelState.update(s -> {
                s.status = TunnelState.Status.DISCONNECTED;
                s.message = reason;
                s.vpnIp = "";
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = 0;
            });
        }
        stopForegroundCompat();
        stopSelf();
    }

    private void failTunnel(String message) {
        synchronized (lock) {
            if (stopping) {
                return;
            }
            stopping = true;
            active = false;
        }
        closeTunnelResources();
        TunnelState.update(s -> {
            s.status = TunnelState.Status.ERROR;
            s.message = message;
            s.vpnIp = "";
            s.rxSpeed = 0;
            s.txSpeed = 0;
            s.connectedAt = 0;
        });
        stopForegroundCompat();
        stopSelf();
    }

    private void closeTunnelResources() {
        ParcelFileDescriptor pfd;
        Socket sock;
        synchronized (lock) {
            pfd = tunPfd;
            tunPfd = null;
            sock = socket;
            socket = null;
        }
        closeQuietly(pfd);
        closeQuietly(sock);
    }

    @Override
    public void onRevoke() {
        stopTunnel("VPN permission was revoked");
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        synchronized (lock) {
            stopping = true;
            active = false;
            generation++;
        }
        closeTunnelResources();
        super.onDestroy();
    }

    private Endpoint parseEndpoint(String raw) throws IOException {
        String value = raw == null ? "" : raw.trim();
        if (value.isEmpty()) {
            throw new IOException("Server endpoint is empty. Add a profile with host:port.");
        }
        String host;
        String portPart;
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            if (end < 0 || end + 1 >= value.length() || value.charAt(end + 1) != ':') {
                throw new IOException("Invalid server endpoint format. Use host:port.");
            }
            host = value.substring(1, end);
            portPart = value.substring(end + 2);
        } else {
            int idx = value.lastIndexOf(':');
            if (idx <= 0 || idx == value.length() - 1) {
                throw new IOException("Invalid server endpoint format. Use host:port.");
            }
            host = value.substring(0, idx).trim();
            portPart = value.substring(idx + 1).trim();
        }
        int port;
        try {
            port = Integer.parseInt(portPart);
        } catch (NumberFormatException e) {
            throw new IOException("Invalid server port in endpoint.");
        }
        if (port < 1 || port > 65535) {
            throw new IOException("Server port is out of range.");
        }
        if (host.isEmpty()) {
            throw new IOException("Server endpoint has no host.");
        }
        return new Endpoint(host, port);
    }

    private boolean protectSocket(Socket sock) {
        try {
            if (protect(sock)) {
                return true;
            }
        } catch (Exception e) {
            Log.w(TAG, "protect(Socket) failed: " + e.getMessage());
        }
        ParcelFileDescriptor dup = null;
        try {
            dup = ParcelFileDescriptor.fromSocket(sock);
            if (dup != null && protect(dup.getFd())) {
                return true;
            }
        } catch (Exception e) {
            Log.w(TAG, "protect(int) failed: " + e.getMessage());
        } finally {
            if (dup != null) {
                try {
                    dup.close();
                } catch (Exception ignored) {
                }
            }
        }
        return false;
    }

    private static String readLine(InputStream in, int maxLength) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (out.size() <= maxLength) {
            int b = in.read();
            if (b == -1) {
                return out.size() == 0 ? null : out.toString("UTF-8");
            }
            if (b == '\n') {
                String line = out.toString("UTF-8");
                return line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            }
            out.write(b);
        }
        throw new IOException("Server handshake reply is too long.");
    }

    private static String describeServerError(String code) {
        if ("invalid_peer".equals(code)) {
            return "Server rejected the peer ID. Check that the Peer ID matches your server.";
        }
        if ("unauthorized_client".equals(code)) {
            return "Client ID is not authorized on the server. Import your configuration URI again or add it to clients.json.";
        }
        if ("tunnel_unavailable".equals(code) || "unsupported".equals(code)) {
            return "Server tunnel is unavailable. Update upnd on your server (v1.0.0+) and restart the UPN service.";
        }
        if ("pool_exhausted".equals(code)) {
            return "Server has no free VPN addresses right now. Try again later.";
        }
        if ("invalid_header".equals(code)) {
            return "Server rejected the tunnel request. Update upnd on your server and try again.";
        }
        return "Server rejected the connection: " + code;
    }

    private static String friendlyError(Exception e) {
        if (e instanceof SocketTimeoutException) {
            return "Connection timed out. Check the server endpoint and firewall.";
        }
        if (e instanceof UnknownHostException) {
            return "Cannot resolve the server host. Check the server endpoint.";
        }
        return safeMessage(e);
    }

    private static String safeMessage(Exception e) {
        String message = e.getMessage();
        if (message == null || message.trim().isEmpty()) {
            return e.getClass().getSimpleName();
        }
        return message;
    }

    private static String fetchPublicIp() {
        InputStream in = null;
        try {
            URLConnection conn = new URL("https://api.ipify.org").openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestProperty("User-Agent", "UPN-Android/1.0.0");
            in = conn.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[64];
            int n;
            while ((n = in.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > 64) {
                    break;
                }
            }
            String ip = new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            if (ip.isEmpty() || ip.length() > 64) {
                return null;
            }
            return ip;
        } catch (Exception e) {
            Log.d(TAG, "public IP lookup failed: " + e.getMessage());
            return null;
        } finally {
            closeQuietly(in);
        }
    }

    private PendingIntent configureIntent() {
        Intent intent = new Intent(this, MainActivity.class);
        return PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private void startForegroundNotification(String profileName) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            NotificationChannel channel = new NotificationChannel(CHANNEL_ID,
                    getString(R.string.vpn_channel_name), NotificationManager.IMPORTANCE_LOW);
            channel.setDescription(getString(R.string.vpn_channel_description));
            channel.setShowBadge(false);
            nm.createNotificationChannel(channel);
        }
        Notification notification = buildNotification(profileName, "Connecting…");
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) {
            return;
        }
        try {
            nm.notify(NOTIFICATION_ID, buildNotification(getString(R.string.vpn_notification_title), text));
        } catch (SecurityException e) {
            Log.d(TAG, "notification update skipped: " + e.getMessage());
        }
    }

    private Notification buildNotification(String title, String text) {
        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent contentIntent = PendingIntent.getActivity(this, 0, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Intent disconnectIntent = new Intent(this, UpnVpnService.class).setAction(ACTION_DISCONNECT);
        PendingIntent disconnectPi = PendingIntent.getService(this, 1, disconnectIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification.Action disconnectAction = new Notification.Action.Builder(
                Icon.createWithResource(this, R.drawable.ic_stat_vpn), "Disconnect", disconnectPi).build();
        return new Notification.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_stat_vpn)
                .setContentTitle(title)
                .setContentText(text)
                .setContentIntent(contentIntent)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(disconnectAction)
                .build();
    }

    private void stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    private static void closeQuietly(ParcelFileDescriptor pfd) {
        if (pfd != null) {
            try {
                pfd.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void closeQuietly(Socket sock) {
        if (sock != null) {
            try {
                sock.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }
}
