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
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLConnection;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.regex.Pattern;

public class UpnVpnService extends VpnService {
    private static final String TAG = "UpnVpnService";
    public static final String ACTION_CONNECT = "network.upn.android.action.CONNECT";
    public static final String ACTION_DISCONNECT = "network.upn.android.action.DISCONNECT";
    public static final String ACTION_APPLY_DNS = "network.upn.android.action.APPLY_DNS";

    public static final String EXTRA_DNS_SCOPE = "dns_scope";
    public static final String EXTRA_DNS_PROFILE_ID = "dns_profile_id";
    public static final String EXTRA_DNS_MODE = "dns_mode";
    public static final String EXTRA_DNS_PRIMARY_V4 = "dns_primary_v4";
    public static final String EXTRA_DNS_SECONDARY_V4 = "dns_secondary_v4";
    public static final String EXTRA_DNS_PRIMARY_V6 = "dns_primary_v6";
    public static final String EXTRA_DNS_SECONDARY_V6 = "dns_secondary_v6";

    private static final int NOTIFICATION_ID = 1001;
    private static final String CHANNEL_ID = "upn_tunnel";
    private static final int DEFAULT_MTU = 1380;
    private static final int FALLBACK_MTU = 1400;
    private static final String FALLBACK_DNS = "1.1.1.1";
    private static final Pattern IPV4_PATTERN = Pattern.compile("\\d{1,3}(\\.\\d{1,3}){3}");
    // IPv6 traffic is captured into the VPN with a black-hole route: UPN2 only
    // carries IPv4, so this stops IPv6 traffic and IPv6 DNS from leaking out of
    // the physical network while the tunnel is connected.
    private static final String IPV6_SINK_ADDRESS = "fd00:7570:6e::2";
    private static final int DNS_PROBE_TIMEOUT_MS = 2500;
    private static final String DNS_PROBE_HOST = "example.com";

    private final Object lock = new Object();
    private final Object writeLock = new Object();
    private volatile boolean active = false;
    private volatile boolean stopping = false;
    private volatile long generation = 0;
    private volatile long ifaceGen = 0;
    private volatile FileDescriptor currentTunFd;
    private volatile List<String> activeDnsServers = Collections.emptyList();
    private volatile String activeDnsSource = "";
    private volatile String activeVpnIp = "";
    private volatile int activeMtu = DEFAULT_MTU;
    private volatile String activeServerDns = FALLBACK_DNS;
    private volatile String activeProfileId = "";
    private volatile OutputStream tunnelOut;
    private volatile DatagramSocket activeUdpSocket;
    private final Random dnsRandom = new Random();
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
    public void onCreate() {
        super.onCreate();
        // A live DNS update interrupted by a crash never advanced the stored
        // preferences, so clearing the transaction marker restores a
        // consistent previous configuration.
        new DnsPrefs(this).recoverInterruptedTransaction();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_DISCONNECT.equals(action)) {
            stopTunnel("Disconnected");
            return START_NOT_STICKY;
        }
        if (ACTION_APPLY_DNS.equals(action)) {
            final DnsConfig requested = new DnsConfig(
                    intent.getStringExtra(EXTRA_DNS_MODE),
                    intent.getStringExtra(EXTRA_DNS_PRIMARY_V4),
                    intent.getStringExtra(EXTRA_DNS_SECONDARY_V4),
                    intent.getStringExtra(EXTRA_DNS_PRIMARY_V6),
                    intent.getStringExtra(EXTRA_DNS_SECONDARY_V6)
            ).normalized();
            final String scope = intent.getStringExtra(EXTRA_DNS_SCOPE);
            final String profileId = intent.getStringExtra(EXTRA_DNS_PROFILE_ID);
            Thread worker = new Thread(() -> applyDnsConfig(requested, scope, profileId), "upn-dns-apply");
            worker.start();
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

        final String selectedTransport = new TransportPrefs(this).get();
        TunnelState.update(s -> {
            s.status = TunnelState.Status.CONNECTING;
            s.message = "";
            s.transport = selectedTransport;
            s.profileName = profile.name;
            s.vpnIp = "";
            s.publicIp = "";
            s.mtu = 0;
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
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
        if (TransportPrefs.UDP.equals(new TransportPrefs(this).get())) {
            runUdpConnect(profile);
            return;
        }
        TunnelState.update(s -> s.transport = TransportPrefs.TCP);
        long startNs = System.nanoTime();
        Socket sock = null;
        ParcelFileDescriptor pfd = null;
        try {
            Endpoint endpoint = parseEndpoint(profile.endpoint);
            InetSocketAddress address = new InetSocketAddress(endpoint.host, endpoint.port);
            if (address.isUnresolved()) {
                throw new UnknownHostException("Cannot resolve server host " + endpoint.host);
            }
            boolean useToken = profile.hasAuthToken();
            String reply = null;
            int rttMs = 1;
            for (int attempt = 0; attempt < 2; attempt++) {
                sock = new Socket();
                synchronized (lock) {
                    if (stopping || !active) {
                        throw new IOException("Connection cancelled.");
                    }
                    socket = sock;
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
                if (attempt == 0) {
                    rttMs = (int) Math.max(1, (System.nanoTime() - startNs) / 1_000_000L);
                }
                sock.setSoTimeout(10000);

                StringBuilder header = new StringBuilder("UPN2 ")
                        .append(profile.peerId.trim())
                        .append(' ')
                        .append(profile.clientId.trim());
                if (useToken) {
                    header.append(' ').append(profile.authToken.trim());
                }
                header.append('\n');
                OutputStream netOut = sock.getOutputStream();
                netOut.write(header.toString().getBytes(StandardCharsets.UTF_8));
                netOut.flush();

                reply = readLine(sock.getInputStream(), 256);
                if (reply == null) {
                    throw new IOException("Server closed the connection during the handshake.");
                }
                if (reply.startsWith("ERR invalid_header") && useToken) {
                    // Transitional compatibility: upnd versions before token
                    // binding reject the extra header field. Retry once with
                    // the legacy header instead of failing the connection.
                    useToken = false;
                    synchronized (lock) {
                        if (socket == sock) {
                            socket = null;
                        }
                    }
                    closeQuietly(sock);
                    sock = null;
                    continue;
                }
                break;
            }
            if (reply == null || sock == null) {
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
            String serverDns = FALLBACK_DNS;
            if (parts.length >= 4 && DnsConfig.isValidIpv4(parts[3])) {
                serverDns = parts[3];
            } else if (DnsConfig.isValidIpv4(profile.dnsPrimaryV4)) {
                serverDns = profile.dnsPrimaryV4;
            }
            sock.setSoTimeout(0);

            DnsPrefs dnsPrefs = new DnsPrefs(this);
            final DnsConfig.Effective effective;
            try {
                effective = DnsConfig.resolveEffective(
                        dnsPrefs.getAppConfig(),
                        dnsPrefs.getProfileOverride(profile.id),
                        serverDns,
                        FALLBACK_DNS);
            } catch (IllegalArgumentException e) {
                throw new IOException(e.getMessage());
            }
            if (effective.interfaceServers.isEmpty()) {
                throw new IOException("No IPv4 DNS server is available for the VPN interface.");
            }

            pfd = establishInterface(vpnIp, mtu, effective.interfaceServers);
            if (pfd == null) {
                throw new IOException("Android did not grant the VPN interface. Connect again and accept the VPN request.");
            }
            final long gen = generation;
            long myIfaceGen;
            synchronized (lock) {
                if (stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                tunPfd = pfd;
                currentTunFd = pfd.getFileDescriptor();
                ifaceGen++;
                myIfaceGen = ifaceGen;
            }
            activeDnsServers = Collections.unmodifiableList(new ArrayList<>(effective.interfaceServers));
            activeDnsSource = effective.source;
            activeVpnIp = vpnIp;
            activeMtu = mtu;
            activeServerDns = serverDns;
            activeProfileId = profile.id;

            final int finalMtu = mtu;
            final int finalRttMs = rttMs;
            final String activeDns = effective.serversDisplay();
            final String activeSource = effective.source;
            final long connectedAt = System.currentTimeMillis();
            TunnelState.update(s -> {
                s.status = TunnelState.Status.CONNECTED;
                s.message = "";
                s.profileName = profile.name;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.mtu = finalMtu;
                s.dns = activeDns;
                s.dnsSource = activeSource;
                s.dnsError = "";
                s.rttMs = finalRttMs;
                s.rxBytes = 0;
                s.txBytes = 0;
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = connectedAt;
            });
            updateNotification(profile.name + " • " + vpnIp);
            startIoThreads(sock, mtu, gen, myIfaceGen);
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

    private ParcelFileDescriptor establishInterface(String vpnIp, int mtu, List<String> dnsServers) throws IOException {
        Builder builder = new Builder();
        builder.setSession("UPN");
        builder.setMtu(mtu);
        builder.addAddress(vpnIp, 32);
        builder.addRoute("0.0.0.0", 0);
        try {
            // Capture IPv6 into the tunnel so IPv6 traffic and IPv6 DNS cannot
            // escape through the physical network. UPN2 only carries IPv4, so
            // captured IPv6 packets are dropped by the tun reader.
            builder.addAddress(IPV6_SINK_ADDRESS, 128);
            builder.addRoute("::", 0);
        } catch (Exception e) {
            Log.w(TAG, "IPv6 leak protection route could not be added: " + e.getMessage());
        }
        for (String server : dnsServers) {
            builder.addDnsServer(server);
        }
        builder.setBlocking(false);
        builder.setConfigureIntent(configureIntent());
        return builder.establish();
    }

    private void startIoThreads(final Socket sock, int mtu, final long gen, final long myIfaceGen) {
        final InputStream netIn;
        final OutputStream netOut;
        try {
            netIn = sock.getInputStream();
            netOut = sock.getOutputStream();
        } catch (IOException e) {
            failTunnel("Could not open tunnel streams: " + e.getMessage());
            return;
        }

        tunnelOut = netOut;
        startTunReader(gen, myIfaceGen);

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
                    FileDescriptor fd = currentTunFd;
                    if (fd == null) {
                        continue;
                    }
                    try {
                        writeTunPacket(fd, packet);
                    } catch (ErrnoException e) {
                        // The interface may be replaced during a live DNS update.
                        if (e.errno == OsConstants.EBADF || e.errno == OsConstants.ENODEV || e.errno == OsConstants.EINVAL) {
                            continue;
                        }
                        throw e;
                    }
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

        netRx.start();
        startSampler(gen);
        startPublicIpLookup(gen);
    }

    private void startSampler(final long gen) {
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
        sampler.start();
    }

    private void startPublicIpLookup(final long gen) {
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
        publicIp.start();
    }

    /**
     * Connects using the UDP datagram tunnel: the handshake and raw IPv4
     * packets are exchanged as UDP datagrams with the server's UDP tunnel port
     * (the same port the profile endpoint uses for TCP).
     */
    private void runUdpConnect(Profile profile) {
        TunnelState.update(s -> s.transport = TransportPrefs.UDP);
        DatagramSocket udp = null;
        ParcelFileDescriptor pfd = null;
        try {
            Endpoint endpoint = parseEndpoint(profile.endpoint);
            InetAddress address = InetAddress.getByName(endpoint.host);
            udp = new DatagramSocket();
            boolean protectedOk = protect(udp);
            udp.connect(address, endpoint.port);
            if (!protectedOk) {
                protectedOk = protect(udp);
            }
            if (!protectedOk) {
                throw new IOException("Could not protect the UDP tunnel socket from the VPN.");
            }
            synchronized (lock) {
                if (stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                activeUdpSocket = udp;
            }

            String reply = null;
            byte[] handshake = buildUdpHandshake(profile).getBytes(StandardCharsets.UTF_8);
            udp.setSoTimeout(1000);
            for (int attempt = 0; attempt < 6 && reply == null; attempt++) {
                udp.send(new DatagramPacket(handshake, handshake.length));
                byte[] rx = new byte[512];
                DatagramPacket packet = new DatagramPacket(rx, rx.length);
                try {
                    udp.receive(packet);
                    String text = new String(rx, 0, packet.getLength(), StandardCharsets.UTF_8).trim();
                    if (text.startsWith("OK ") || text.startsWith("ERR ")) {
                        reply = text;
                    }
                } catch (SocketTimeoutException ignored) {
                }
            }
            if (reply == null) {
                throw new IOException("Server did not answer the UDP handshake. Check the endpoint and UDP port.");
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
            String serverDns = FALLBACK_DNS;
            if (parts.length >= 4 && DnsConfig.isValidIpv4(parts[3])) {
                serverDns = parts[3];
            } else if (DnsConfig.isValidIpv4(profile.dnsPrimaryV4)) {
                serverDns = profile.dnsPrimaryV4;
            }
            udp.setSoTimeout(0);

            DnsPrefs dnsPrefs = new DnsPrefs(this);
            final DnsConfig.Effective effective;
            try {
                effective = DnsConfig.resolveEffective(
                        dnsPrefs.getAppConfig(),
                        dnsPrefs.getProfileOverride(profile.id),
                        serverDns,
                        FALLBACK_DNS);
            } catch (IllegalArgumentException e) {
                throw new IOException(e.getMessage());
            }
            if (effective.interfaceServers.isEmpty()) {
                throw new IOException("No IPv4 DNS server is available for the VPN interface.");
            }

            pfd = establishInterface(vpnIp, mtu, effective.interfaceServers);
            if (pfd == null) {
                throw new IOException("Android did not grant the VPN interface. Connect again and accept the VPN request.");
            }
            final long gen = generation;
            long myIfaceGen;
            synchronized (lock) {
                if (stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                tunPfd = pfd;
                currentTunFd = pfd.getFileDescriptor();
                ifaceGen++;
                myIfaceGen = ifaceGen;
            }
            activeDnsServers = Collections.unmodifiableList(new ArrayList<>(effective.interfaceServers));
            activeDnsSource = effective.source;
            activeVpnIp = vpnIp;
            activeMtu = mtu;
            activeServerDns = serverDns;
            activeProfileId = profile.id;

            final int finalMtu = mtu;
            final String activeDns = effective.serversDisplay();
            final String activeSource = effective.source;
            final long connectedAt = System.currentTimeMillis();
            TunnelState.update(s -> {
                s.status = TunnelState.Status.CONNECTED;
                s.message = "";
                s.profileName = profile.name;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.mtu = finalMtu;
                s.dns = activeDns;
                s.dnsSource = activeSource;
                s.dnsError = "";
                s.rttMs = 1;
                s.rxBytes = 0;
                s.txBytes = 0;
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = connectedAt;
                s.transport = TransportPrefs.UDP;
            });
            updateNotification(profile.name + " • " + vpnIp + " • UDP");
            startUdpIoThreads(udp, mtu, gen, myIfaceGen);
        } catch (Exception e) {
            closeQuietly(pfd);
            synchronized (lock) {
                if (activeUdpSocket == udp) {
                    activeUdpSocket = null;
                }
            }
            closeQuietly(udp);
            if (!stopping) {
                failTunnel(friendlyError(e));
            }
        }
    }

    private static String buildUdpHandshake(Profile profile) {
        StringBuilder sb = new StringBuilder("UPN2U ")
                .append(profile.peerId.trim())
                .append(' ')
                .append(profile.clientId.trim());
        if (profile.hasAuthToken()) {
            sb.append(' ').append(profile.authToken.trim());
        }
        return sb.toString();
    }

    private void startUdpIoThreads(final DatagramSocket udp, int mtu, final long gen, final long myIfaceGen) {
        startTunReader(gen, myIfaceGen);

        Thread netRx = new Thread(() -> {
            byte[] buf = new byte[65535];
            DatagramPacket packet = new DatagramPacket(buf, buf.length);
            try {
                while (!stopping && gen == generation) {
                    packet.setLength(buf.length);
                    udp.receive(packet);
                    int len = packet.getLength();
                    if (len < 21 || buf[0] != 'R') {
                        continue;
                    }
                    if (((buf[1] >> 4) & 0x0f) != 4) {
                        continue;
                    }
                    FileDescriptor fd = currentTunFd;
                    if (fd == null) {
                        continue;
                    }
                    byte[] ipPacket = new byte[len - 1];
                    System.arraycopy(buf, 1, ipPacket, 0, ipPacket.length);
                    try {
                        writeTunPacket(fd, ipPacket);
                    } catch (ErrnoException e) {
                        if (e.errno == OsConstants.EBADF || e.errno == OsConstants.ENODEV || e.errno == OsConstants.EINVAL) {
                            continue;
                        }
                        throw e;
                    }
                    rxBytesAdd(ipPacket.length);
                }
                if (!stopping && gen == generation) {
                    failTunnel("The UDP tunnel stopped receiving.");
                }
            } catch (ErrnoException | IOException e) {
                if (!stopping && gen == generation) {
                    failTunnel("Tunnel connection lost while receiving: " + safeMessage(e));
                }
            }
        }, "upn-udp-net-rx");

        Thread keepalive = new Thread(() -> {
            byte[] beat = new byte[]{0x00};
            while (!stopping && gen == generation) {
                try {
                    Thread.sleep(10000);
                } catch (InterruptedException e) {
                    return;
                }
                if (stopping || gen != generation) {
                    return;
                }
                try {
                    udp.send(new DatagramPacket(beat, beat.length));
                } catch (IOException e) {
                    return;
                }
            }
        }, "upn-udp-keepalive");

        netRx.start();
        keepalive.start();
        startSampler(gen);
        startPublicIpLookup(gen);
    }

    /** Starts a reader for the given interface generation and packet tunnel generation. */
    private void startTunReader(final long tunnelGen, final long myIfaceGen) {
        final FileDescriptor tunFd = currentTunFd;
        if (tunFd == null) {
            return;
        }
        Thread tunRx = new Thread(() -> {
            byte[] buf = new byte[32768];
            byte[] frame = new byte[32768 + 2];
            StructPollfd[] pollFds = new StructPollfd[]{new StructPollfd()};
            pollFds[0].fd = tunFd;
            pollFds[0].events = (short) OsConstants.POLLIN;
            try {
                while (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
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
                        // IPv6 (captured for leak protection) and malformed
                        // packets are dropped; UPN2 carries IPv4 only.
                        continue;
                    }
                    DatagramSocket udp = activeUdpSocket;
                    if (udp != null) {
                        byte[] datagram = new byte[n + 1];
                        datagram[0] = 'R';
                        System.arraycopy(buf, 0, datagram, 1, n);
                        synchronized (writeLock) {
                            udp.send(new DatagramPacket(datagram, datagram.length));
                        }
                        txBytesAdd(n);
                        continue;
                    }
                    OutputStream out = tunnelOut;
                    if (out == null) {
                        continue;
                    }
                    frame[0] = (byte) ((n >> 8) & 0xff);
                    frame[1] = (byte) (n & 0xff);
                    System.arraycopy(buf, 0, frame, 2, n);
                    synchronized (writeLock) {
                        out.write(frame, 0, n + 2);
                        out.flush();
                    }
                    txBytesAdd(n);
                }
                if (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
                    failTunnel("The VPN interface closed unexpectedly.");
                }
            } catch (ErrnoException | IOException e) {
                if (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
                    failTunnel("Tunnel connection lost while sending: " + safeMessage(e));
                }
            }
        }, "upn-tun-rx");
        tunRx.start();
    }

    /**
     * Applies a DNS preference change. While connected, the VPN interface is
     * re-established with the new DNS servers on the existing tunnel socket,
     * resolution is verified through the tunnel, and the previous interface
     * configuration is restored if either step fails. Preferences are only
     * persisted after the change was actually applied and verified.
     */
    private void applyDnsConfig(DnsConfig requested, String scope, String profileId) {
        DnsConfig cfg = requested == null ? DnsConfig.automatic() : requested.normalized();
        String validationError = DnsConfig.validate(cfg);
        if (validationError != null) {
            setDnsError(validationError);
            return;
        }
        DnsPrefs prefs = new DnsPrefs(this);
        boolean editingActiveProfile = "profile".equals(scope) && profileId != null && !profileId.isEmpty();
        boolean activeNow;
        synchronized (lock) {
            activeNow = active && !stopping && tunPfd != null;
        }
        if (!activeNow || (editingActiveProfile && !profileId.equals(activeProfileId))) {
            if (editingActiveProfile) {
                prefs.setProfileOverride(profileId, cfg);
            } else {
                prefs.setAppConfig(cfg);
            }
            TunnelState.update(s -> {
                s.dnsError = "";
                s.message = "";
            });
            if (!activeNow) {
                stopSelf();
            }
            return;
        }

        final String vpnIp = activeVpnIp;
        final int mtu = activeMtu;
        final List<String> prevServers = new ArrayList<>(activeDnsServers);
        final String prevServersDisplay = DnsConfig.join(prevServers);
        final String prevSource = activeDnsSource;

        DnsConfig appCfg = editingActiveProfile ? prefs.getAppConfig() : cfg;
        DnsConfig overrideCfg = editingActiveProfile ? cfg : prefs.getProfileOverride(activeProfileId);
        final DnsConfig.Effective effective;
        try {
            effective = DnsConfig.resolveEffective(appCfg, overrideCfg, activeServerDns, FALLBACK_DNS);
        } catch (IllegalArgumentException e) {
            setDnsError(e.getMessage());
            return;
        }
        if (effective.interfaceServers.isEmpty()) {
            setDnsError("No IPv4 DNS server is available for the VPN interface.");
            return;
        }

        if (effective.interfaceServers.equals(prevServers) && effective.source.equals(prevSource)) {
            persistDns(prefs, cfg, editingActiveProfile, profileId);
            final String display = effective.serversDisplay();
            final String source = effective.source;
            TunnelState.update(s -> {
                s.dns = display;
                s.dnsSource = source;
                s.dnsError = "";
                s.dnsRevision++;
            });
            return;
        }

        prefs.beginTransaction(prevServersDisplay, prevSource, activeProfileId);

        ParcelFileDescriptor newPfd;
        try {
            newPfd = establishInterface(vpnIp, mtu, effective.interfaceServers);
        } catch (Exception e) {
            newPfd = null;
        }
        if (newPfd == null) {
            prefs.clearTransaction();
            setDnsError("Could not apply DNS: Android did not grant the updated VPN interface. Previous DNS kept (" + prevServersDisplay + ").");
            return;
        }
        if (!swapInterface(newPfd, mtu)) {
            closeQuietly(newPfd);
            prefs.clearTransaction();
            setDnsError("Could not apply DNS because the tunnel is shutting down.");
            return;
        }

        boolean verified = verifyDnsResolution(effective.interfaceServers.get(0));
        if (!verified) {
            ParcelFileDescriptor rollbackPfd = null;
            try {
                rollbackPfd = establishInterface(vpnIp, mtu, prevServers);
            } catch (Exception e) {
                Log.w(TAG, "DNS rollback interface establishment failed: " + safeMessage(e));
            }
            if (rollbackPfd != null) {
                if (!swapInterface(rollbackPfd, mtu)) {
                    closeQuietly(rollbackPfd);
                }
            }
            prefs.clearTransaction();
            setDnsError("DNS server " + effective.interfaceServers.get(0)
                    + " did not answer through the tunnel. Previous DNS restored (" + prevServersDisplay + ").");
            return;
        }

        persistDns(prefs, cfg, editingActiveProfile, profileId);
        prefs.clearTransaction();
        activeDnsServers = Collections.unmodifiableList(new ArrayList<>(effective.interfaceServers));
        activeDnsSource = effective.source;
        final String display = effective.serversDisplay();
        final String source = effective.source;
        TunnelState.update(s -> {
            s.dns = display;
            s.dnsSource = source;
            s.dnsError = "";
            s.dnsRevision++;
        });
        updateNotification(TunnelState.get().profileName + " • " + vpnIp);
    }

    private void persistDns(DnsPrefs prefs, DnsConfig cfg, boolean profileScope, String profileId) {
        if (profileScope) {
            prefs.setProfileOverride(profileId, cfg);
        } else {
            prefs.setAppConfig(cfg);
        }
    }

    private boolean swapInterface(ParcelFileDescriptor newPfd, int mtu) {
        ParcelFileDescriptor old;
        final long tunnelGen;
        final long newIfaceGen;
        synchronized (lock) {
            if (stopping || !active) {
                return false;
            }
            old = tunPfd;
            tunPfd = newPfd;
            currentTunFd = newPfd.getFileDescriptor();
            ifaceGen++;
            newIfaceGen = ifaceGen;
            tunnelGen = generation;
        }
        closeQuietly(old);
        activeMtu = mtu;
        startTunReader(tunnelGen, newIfaceGen);
        return true;
    }

    private void setDnsError(String message) {
        Log.w(TAG, "DNS update failed: " + message);
        TunnelState.update(s -> s.dnsError = message);
    }

    /**
     * Sends a real DNS query through the VPN interface to the configured
     * resolver. The socket is not protected, so it follows the VPN path and
     * proves that both the interface DNS setting and the tunnel forwarding
     * work end to end.
     */
    private boolean verifyDnsResolution(String serverIp) {
        if (!DnsConfig.isValidIpv4(serverIp)) {
            return false;
        }
        byte[] query = buildDnsQuery(DNS_PROBE_HOST, dnsRandom.nextInt(0x10000) & 0xffff);
        InetAddress resolver;
        try {
            resolver = InetAddress.getByName(serverIp);
        } catch (Exception e) {
            return false;
        }
        for (int attempt = 0; attempt < 2; attempt++) {
            DatagramSocket socket = null;
            try {
                socket = new DatagramSocket();
                socket.setSoTimeout(DNS_PROBE_TIMEOUT_MS);
                socket.send(new DatagramPacket(query, query.length, resolver, 53));
                byte[] buf = new byte[512];
                DatagramPacket response = new DatagramPacket(buf, buf.length);
                socket.receive(response);
                if (response.getLength() >= 12
                        && (buf[0] & 0xff) == (query[0] & 0xff)
                        && (buf[1] & 0xff) == (query[1] & 0xff)
                        && (buf[2] & 0x80) != 0) {
                    return true;
                }
            } catch (Exception e) {
                Log.d(TAG, "DNS probe to " + serverIp + " attempt " + (attempt + 1) + " failed: " + safeMessage(e));
            } finally {
                if (socket != null) {
                    socket.close();
                }
            }
        }
        return false;
    }

    private static byte[] buildDnsQuery(String host, int txid) {
        byte[] labels = host.getBytes(StandardCharsets.US_ASCII);
        int size = 12 + 1 + labels.length + 1 + 4;
        byte[] q = new byte[size];
        q[0] = (byte) ((txid >> 8) & 0xff);
        q[1] = (byte) (txid & 0xff);
        q[2] = 0x01; // standard query, recursion desired
        q[3] = 0x00;
        q[5] = 0x01; // one question
        int pos = 12;
        int labelStart = 0;
        for (int i = 0; i <= labels.length; i++) {
            if (i == labels.length || labels[i] == '.') {
                int len = i - labelStart;
                q[pos++] = (byte) len;
                System.arraycopy(labels, labelStart, q, pos, len);
                pos += len;
                labelStart = i + 1;
            }
        }
        q[pos++] = 0x00; // root label
        q[pos++] = 0x00;
        q[pos++] = 0x01; // QTYPE A
        q[pos++] = 0x00;
        q[pos++] = 0x01; // QCLASS IN
        return q;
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
        clearActiveDns();
        if (wasActive) {
            TunnelState.update(s -> {
                s.status = TunnelState.Status.DISCONNECTED;
                s.message = reason;
                s.vpnIp = "";
                s.dns = "";
                s.dnsSource = "";
                s.dnsError = "";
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
        clearActiveDns();
        TunnelState.update(s -> {
            s.status = TunnelState.Status.ERROR;
            s.message = message;
            s.vpnIp = "";
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
            s.rxSpeed = 0;
            s.txSpeed = 0;
            s.connectedAt = 0;
        });
        stopForegroundCompat();
        stopSelf();
    }

    /** DNS state is per VPN session; nothing remains applied after disconnect. */
    private void clearActiveDns() {
        activeDnsServers = Collections.emptyList();
        activeDnsSource = "";
        activeVpnIp = "";
        activeProfileId = "";
        new DnsPrefs(this).clearTransaction();
    }

    private void closeTunnelResources() {
        ParcelFileDescriptor pfd;
        Socket sock;
        DatagramSocket udp;
        synchronized (lock) {
            pfd = tunPfd;
            tunPfd = null;
            currentTunFd = null;
            tunnelOut = null;
            ifaceGen++;
            sock = socket;
            socket = null;
            udp = activeUdpSocket;
            activeUdpSocket = null;
        }
        closeQuietly(pfd);
        closeQuietly(sock);
        closeQuietly(udp);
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
        if (!active) {
            // The OS tore down the VPN interface (process death or revocation):
            // no DNS configuration remains active on the device.
            TunnelState.update(s -> {
                if (s.status == TunnelState.Status.CONNECTED) {
                    s.status = TunnelState.Status.DISCONNECTED;
                    s.vpnIp = "";
                    s.dns = "";
                    s.dnsSource = "";
                    s.dnsError = "";
                    s.rxSpeed = 0;
                    s.txSpeed = 0;
                    s.connectedAt = 0;
                }
            });
        }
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

    private static void closeQuietly(DatagramSocket sock) {
        if (sock != null) {
            try {
                sock.close();
            } catch (Exception ignored) {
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
