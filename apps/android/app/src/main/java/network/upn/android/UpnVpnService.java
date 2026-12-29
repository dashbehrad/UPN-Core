package network.upn.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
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
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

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
    private static final byte[] IPV6_SINK_BYTES = {
            (byte) 0xfd, 0x00, 0x75, 0x70, 0x00, 0x6e, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    };
    // Public IPv4 ranges used when "Bypass LAN" is enabled. Adopted from
    // v2rayNG's routed IP list so private/local destinations stay outside the
    // VPN while all public IPv4 traffic is captured.
    private static final String[] ROUTED_IPV4 = {
            "0.0.0.0/5", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3",
            "64.0.0.0/2", "128.0.0.0/3", "160.0.0.0/5", "168.0.0.0/6", "172.0.0.0/12",
            "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9", "173.0.0.0/8", "174.0.0.0/7",
            "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11", "192.160.0.0/13",
            "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14", "192.176.0.0/12",
            "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6", "200.0.0.0/5",
            "208.0.0.0/4", "240.0.0.0/4",
    };
    private static final int DNS_PROBE_TIMEOUT_MS = 2500;
    private static final String DNS_PROBE_HOST = "example.com";
    private static final String USER_AGENT = "UPN-Android/1.0";
    // Data path verification: wait for netd to bind the VPN network to this
    // UID before the first probe, then retry with backoff. A single filtered
    // probe domain or a hijacked DNS answer (10.10.34.36) must not leave the
    // UI stuck on "Handshake only".
    private static final long DATA_PATH_INITIAL_DELAY_MS = 1200L;
    private static final long DATA_PATH_RETRY_BASE_MS = 3000L;
    private static final long DATA_PATH_RETRY_MAX_MS = 15000L;
    private static final int DATA_PATH_FAST_ATTEMPTS = 3;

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
    private volatile String dpiVector = DpiOob.AUTO;
    private volatile boolean firstTxLogged = false;
    private volatile boolean firstRxLogged = false;
    private volatile boolean ipv6FastFailLogged = false;
    private volatile boolean noTrafficGuardDone = false;
    private final Random dnsRandom = new Random();
    private Socket socket;
    private volatile Socket tlsSocket;
    private volatile Thread publicIpThread;
    private ParcelFileDescriptor tunPfd;

    // WebRTC (upn://v2) tunnel state. When ipv4Only is true the active tunnel
    // is a WebRTC session owned by WebrtcBridge: the TUN interface carries only
    // IPv4, and packets flow TUN <-> bridge.sendTun / bridge TunSink.
    static final String TRANSPORT_WEBRTC = "webrtc";
    private volatile boolean ipv4Only = false;
    private volatile WebrtcBridge bridge;
    private volatile boolean webrtcEstablished = false;
    private volatile String webrtcLocalIp = "";
    private volatile String webrtcIfaceName = "";
    private volatile int webrtcIfaceIndex = 0;
    private volatile int webrtcIfaceMtu = 0;
    private volatile long rttMs = -1;
    private volatile long webrtcReconnects = 0;
    private volatile ConnectivityManager.NetworkCallback networkCallback;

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
        // Android always-on VPN restarts the service with a null intent or the
        // VpnService.SERVICE_INTERFACE action (like v2rayNG handles).
        boolean systemStart = intent == null || VpnService.SERVICE_INTERFACE.equals(action);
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
            Thread worker = new Thread(() -> {
                try {
                    applyDnsConfig(requested, scope, profileId);
                } catch (Throwable t) {
                    // An uncaught throwable in a worker thread kills the whole
                    // process; keep DNS updates contained.
                    Log.e(TAG, "DNS apply failed", t);
                }
            }, "upn-dns-apply");
            worker.start();
            return START_STICKY;
        }
        if (!ACTION_CONNECT.equals(action) && !systemStart) {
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
        return START_STICKY;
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
        final boolean v2 = profile.isV2();
        ipv4Only = v2;
        webrtcEstablished = false;
        webrtcLocalIp = "";
        webrtcIfaceName = "";
        webrtcIfaceIndex = 0;
        webrtcIfaceMtu = 0;
        rttMs = -1;
        webrtcReconnects = 0;
        // Both transports now use TLS; urgent-byte DPI splitting must not alter TLS record framing.
        dpiVector = DpiOob.OFF;
        firstTxLogged = false;
        firstRxLogged = false;
        ipv6FastFailLogged = false;
        noTrafficGuardDone = false;
        rxBytes = 0;
        txBytes = 0;
        tunPacketsRead = 0;
        socketBytesWritten = 0;
        socketBytesRead = 0;
        tunPacketsWritten = 0;
        TunnelState.update(s -> {
            s.status = TunnelState.Status.CONNECTING;
            s.message = "";
            s.stage = "";
            s.transport = v2 ? TRANSPORT_WEBRTC : selectedTransport;
            s.profileName = profile.name;
            s.vpnIp = "";
            s.publicIp = "";
            s.dataPathState = TunnelState.DATA_PATH_CHECKING;
            s.mtu = 0;
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
            s.rttMs = -1;
            s.rxBytes = 0;
            s.txBytes = 0;
            s.tunPacketsRead = 0;
            s.socketBytesWritten = 0;
            s.socketBytesRead = 0;
            s.tunPacketsWritten = 0;
            s.rxSpeed = 0;
            s.txSpeed = 0;
            s.connectedAt = 0;
        });

        Thread thread = new Thread(() -> {
            try {
                runConnect(profile);
            } catch (Throwable t) {
                // Never let an uncaught throwable from the connect worker kill
                // the process; surface it as a normal tunnel error instead.
                Log.e(TAG, "connect worker crashed", t);
                try {
                    failTunnel("Connection failed: " + t);
                } catch (Throwable ignored) {
                }
            }
        }, "upn-connect");
        thread.start();
    }

    private Socket wrapTls(Socket raw, String host, int port, String pin) throws IOException {
        if (pin == null || pin.trim().isEmpty()) {
            throw new IOException("This profile has no server key pin. Re-export the profile from the server with `upn server add-client`.");
        }
        final byte[] expectedPin;
        try {
            expectedPin = android.util.Base64.decode(pin.trim(), android.util.Base64.DEFAULT);
        } catch (IllegalArgumentException e) {
            throw new IOException("This profile has an invalid server key pin. Re-export the profile from the server with `upn server add-client`.", e);
        }
        if (expectedPin.length != 32) {
            throw new IOException("This profile has an invalid server key pin. Re-export the profile from the server with `upn server add-client`.");
        }
        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[]{new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    throw new CertificateException("Client authentication is not used by the UPN server.");
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                    if (chain == null || chain.length == 0 || chain[0] == null) {
                        throw new CertificateException("Server presented no certificate.");
                    }
                    for (X509Certificate certificate : chain) {
                        if (certificate == null) {
                            throw new CertificateException("Server presented an invalid certificate chain.");
                        }
                        certificate.checkValidity();
                    }
                    X509Certificate leaf = chain[0];
                    final byte[] actualPin;
                    try {
                        actualPin = MessageDigest.getInstance("SHA-256").digest(leaf.getPublicKey().getEncoded());
                    } catch (GeneralSecurityException e) {
                        throw new CertificateException("Could not calculate the server key pin.", e);
                    }
                    if (!MessageDigest.isEqual(expectedPin, actualPin)) {
                        throw new CertificateException("Server key pin mismatch — possible man-in-the-middle or the server was reinstalled.");
                    }
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }}, new SecureRandom());
            SSLSocket ssl = (SSLSocket) ctx.getSocketFactory().createSocket(raw, host, port, true);
            ssl.setUseClientMode(true);
            try {
                SSLParameters params = ssl.getSSLParameters();
                // The server uses a self-signed certificate and may be pinned to an IP; identity comes from the pin, not the hostname.
                params.setEndpointIdentificationAlgorithm(null);
                ssl.setSSLParameters(params);
            } catch (Exception ignored) {
            }
            ssl.setSoTimeout(10000);
            ssl.startHandshake();
            return ssl;
        } catch (GeneralSecurityException e) {
            throw new IOException("TLS handshake failed: " + e.getMessage(), e);
        }
    }

    private List<String> endpointCandidates(Profile profile, boolean preferTls443) {
        List<String> out = new ArrayList<>();
        if (profile.endpoints != null && !profile.endpoints.trim().isEmpty()) {
            for (String part : profile.endpoints.split(",")) {
                String ep = part.trim();
                if (!ep.isEmpty() && !out.contains(ep)) {
                    out.add(ep);
                }
            }
        }
        String primary = profile.endpoint == null ? "" : profile.endpoint.trim();
        if (!primary.isEmpty() && !out.contains(primary)) {
            out.add(0, primary);
        }
        if (preferTls443 && out.size() > 1) {
            List<String> preferred = new ArrayList<>();
            List<String> rest = new ArrayList<>();
            for (String ep : out) {
                if (ep.endsWith(":443")) {
                    preferred.add(ep);
                } else {
                    rest.add(ep);
                }
            }
            preferred.addAll(rest);
            return preferred;
        }
        return out;
    }

    private void runConnect(Profile profile) {
        if (profile.isV2()) {
            // upn://v2 profiles use the WebRTC (gomobile) core; the legacy
            // TCP/WSS path below stays untouched for upn://v1 profiles.
            runConnectWebrtc(profile);
            return;
        }
        String configured = new TransportPrefs(this).get();
        final String selectedTransport = TransportPrefs.TCP.equals(configured) ? TransportPrefs.TCP : TransportPrefs.WSS;
        boolean wssMode = TransportPrefs.WSS.equals(selectedTransport);
        TunnelState.update(s -> s.transport = selectedTransport);
        long startNs = System.nanoTime();
        Socket sock = null;
        Socket tlsSock = null;
        InputStream netIn = null;
        OutputStream netOut = null;
        ParcelFileDescriptor pfd = null;
        try {
            List<String> candidates = endpointCandidates(profile, wssMode);
            if (candidates.isEmpty()) {
                throw new IOException("No server endpoint configured.");
            }
            boolean useTokenDefault = profile.hasAuthToken();
            String reply = null;
            int rttMs = 1;
            IOException lastError = null;
            for (String candidate : candidates) {
                Endpoint endpoint;
                try {
                    endpoint = parseEndpoint(candidate);
                } catch (Exception e) {
                    lastError = new IOException("Invalid server endpoint " + candidate + ": " + e.getMessage());
                    continue;
                }
                InetSocketAddress address = new InetSocketAddress(endpoint.host, endpoint.port);
                if (address.isUnresolved()) {
                    lastError = new UnknownHostException("Cannot resolve server host " + endpoint.host);
                    continue;
                }
                boolean useToken = useTokenDefault;
                reply = null;
                for (int attempt = 0; attempt < 1; attempt++) {
                    sock = new Socket();
                    tlsSock = null;
                    synchronized (lock) {
                        if (stopping || !active) {
                            throw new IOException("Connection cancelled.");
                        }
                        socket = sock;
                    }
                    try {
                        sock.setTcpNoDelay(true);
                        sock.setKeepAlive(true);
                        try {
                            sock.setSendBufferSize(96 * 1024);
                            sock.setReceiveBufferSize(256 * 1024);
                        } catch (Exception ignored) {
                        }
                        boolean protectedBefore = protectSocket(sock);
                        sock.connect(address, 10000);
                        // Always protect after connect as well: on some Android
                        // builds protecting an unconnected socket is a no-op.
                        boolean protectedOk = protectSocket(sock) || protectedBefore;
                        if (!protectedOk) {
                            throw new IOException("Could not protect the tunnel socket from the VPN.");
                        }
                        if (attempt == 0) {
                            rttMs = (int) Math.max(1, (System.nanoTime() - startNs) / 1_000_000L);
                        }
                        sock.setSoTimeout(10000);
                        tlsSock = wrapTls(sock, endpoint.host, endpoint.port, profile.serverPin);
                        tlsSocket = tlsSock;
                        tlsSock.setSoTimeout(10000);
                        if (wssMode) {
                            WebSocketStream ws = WebSocketStream.connect(tlsSock, endpoint.host, endpoint.port, "/upn");
                            netIn = ws.getInputStream();
                            netOut = ws.getOutputStream();
                        } else {
                            // Direct UPN2 transport also runs over the authenticated TLS stream, never plaintext TCP.
                            netIn = tlsSock.getInputStream();
                            netOut = tlsSock.getOutputStream();
                        }

                        StringBuilder header = new StringBuilder("UPN2 ")
                                .append(profile.peerId.trim())
                                .append(' ')
                                .append(profile.clientId.trim());
                        if (useToken) {
                            header.append(' ').append(profile.authToken.trim());
                        }
                        header.append('\n');
                        netOut.write(header.toString().getBytes(StandardCharsets.UTF_8));
                        netOut.flush();

                        reply = readLine(netIn, 256);
                        if (reply == null) {
                            throw new IOException("Server closed the connection during the handshake.");
                        }
                    } catch (IOException e) {
                        if (stopping || !active) {
                            throw e;
                        }
                        Log.w(TAG, "Connect attempt failed for " + candidate + ": " + safeMessage(e));
                        lastError = e;
                        closeQuietly(tlsSock);
                        tlsSock = null;
                        tlsSocket = null;
                        synchronized (lock) {
                            if (socket == sock) {
                                socket = null;
                            }
                        }
                        closeQuietly(sock);
                        sock = null;
                        netIn = null;
                        netOut = null;
                        reply = null;
                        break;
                    }
                    break;
                }
                if (reply != null && sock != null && netIn != null && netOut != null) {
                    break;
                }
                closeQuietly(tlsSock);
                tlsSock = null;
                tlsSocket = null;
                synchronized (lock) {
                    if (socket == sock) {
                        socket = null;
                    }
                }
                closeQuietly(sock);
                sock = null;
                netIn = null;
                netOut = null;
            }
            if (reply == null || sock == null || netIn == null || netOut == null) {
                if (lastError != null && lastError.getMessage() != null) {
                    throw new IOException(lastError.getMessage());
                }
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
            if (tlsSock != null) {
                tlsSock.setSoTimeout(0);
            } else {
                sock.setSoTimeout(0);
            }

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
            Log.i(TAG, "Handshake OK: ip=" + vpnIp + " mtu=" + mtu + " dns=" + effective.serversDisplay()
                    + " transport=" + selectedTransport + " endpoint=" + sock.getInetAddress().getHostAddress()
                    + ":" + sock.getPort() + " dpi=" + dpiVector);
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
                s.message = "Handshake OK — verifying data path…";
                s.profileName = profile.name;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                s.mtu = finalMtu;
                s.dns = activeDns;
                s.dnsSource = activeSource;
                s.dnsError = "";
                s.rttMs = finalRttMs;
                s.rxBytes = 0;
                s.txBytes = 0;
                s.tunPacketsRead = 0;
                s.socketBytesWritten = 0;
                s.socketBytesRead = 0;
                s.tunPacketsWritten = 0;
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = connectedAt;
            });
            updateNotification(profile.name + " • " + vpnIp);
            startIoThreads(netIn, netOut, mtu, gen, myIfaceGen);
        } catch (Throwable t) {
            closeQuietly(pfd);
            closeQuietly(tlsSock);
            tlsSocket = null;
            synchronized (lock) {
                if (socket == sock) {
                    socket = null;
                }
            }
            closeQuietly(sock);
            if (!stopping) {
                if (t instanceof Exception) {
                    failTunnel(friendlyError((Exception) t));
                } else {
                    Log.e(TAG, "connect failed with " + t, t);
                    failTunnel("Connection failed: " + t);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // WebRTC (upn://v2) data path
    // ------------------------------------------------------------------

    /** IPv4 address, interface name/index and MTU of the physical network under the VPN. */
    private static final class UnderlyingNet {
        String localIp = "";
        String ifaceName = "";
        int ifaceIndex = 0;
        int ifaceMtu = 0;
    }

    /**
     * Connects a upn://v2 profile through the gomobile Go core. The Go core
     * opens the outer UDP socket (protected through {@link VpnService#protect}),
     * runs the WebRTC Direct handshake, authenticates on ctrl and proves the
     * data plane with an in-tunnel probe before this method returns.
     */
    private void runConnectWebrtc(final Profile profile) {
        final long gen = generation;
        ipv4Only = true;
        final WebrtcBridge b = new WebrtcBridge(this, new WebrtcBridge.Listener() {
            @Override
            public void onWebrtcState(String state, String stage, String detail) {
                onWebrtcStateEvent(gen, state, stage, detail);
            }

            @Override
            public void onTunPacket(byte[] packet) {
                onWebrtcTunPacket(gen, packet);
            }
        });
        bridge = b;
        ParcelFileDescriptor pfd = null;
        try {
            if (stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
            UnderlyingNet net = currentUnderlyingNetwork();
            if (net != null) {
                webrtcLocalIp = net.localIp;
                webrtcIfaceName = net.ifaceName;
                webrtcIfaceIndex = net.ifaceIndex;
                webrtcIfaceMtu = net.ifaceMtu;
            } else {
                Log.w(TAG, "No physical IPv4 network found; the OS will choose the outer socket address");
            }
            Log.i(TAG, "WebRTC connect: core=" + WebrtcBridge.coreVersion() + " local=" + webrtcLocalIp
                    + " iface=" + webrtcIfaceName + " index=" + webrtcIfaceIndex + " ifaceMtu=" + webrtcIfaceMtu);
            b.connect(profile.webrtcProfileJson, webrtcLocalIp, webrtcIfaceName, webrtcIfaceIndex, webrtcIfaceMtu, 0);

            WebrtcStats.Info info = b.info();
            String vpnIp = info.vpnIp == null ? "" : info.vpnIp.trim();
            if (!DnsConfig.isValidIpv4(vpnIp)) {
                throw new IOException("The WebRTC session did not receive an IPv4 tunnel address.");
            }
            int mtu = WebrtcInterfacePolicy.clampMtu(info.mtu > 0 ? info.mtu : profile.mtu);
            String serverDns = FALLBACK_DNS;
            if (DnsConfig.isValidIpv4(info.dns)) {
                serverDns = info.dns.trim();
            } else if (DnsConfig.isValidIpv4(info.gateway)) {
                serverDns = info.gateway.trim();
            }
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
            final long myIfaceGen;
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
            webrtcEstablished = true;

            WebrtcStats stats = b.stats();
            final long probeRttMs = stats.lastProbeRttMs > 0 ? Math.round(stats.lastProbeRttMs) : -1L;
            rttMs = probeRttMs;
            webrtcReconnects = stats.reconnects;
            final String activeDns = effective.serversDisplay();
            final String activeSource = effective.source;
            final long connectedAt = System.currentTimeMillis();
            TunnelState.update(s -> {
                s.status = TunnelState.Status.DATA_PLANE_OPERATIONAL;
                s.message = WebrtcState.statusMessage(WebrtcState.STATE_DATA_PLANE_OPERATIONAL);
                s.stage = "";
                s.profileName = profile.name;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                s.mtu = mtu;
                s.dns = activeDns;
                s.dnsSource = activeSource;
                s.dnsError = "";
                s.rttMs = probeRttMs;
                s.rxBytes = 0;
                s.txBytes = 0;
                s.tunPacketsRead = 0;
                s.socketBytesWritten = 0;
                s.socketBytesRead = 0;
                s.tunPacketsWritten = 0;
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = connectedAt;
            });
            updateNotification(profile.name + " • " + vpnIp);
            Log.i(TAG, "WebRTC session operational: ip=" + vpnIp + " mtu=" + mtu + " dns=" + activeDns
                    + " endpoint=" + info.endpoint + " dnsSource=" + activeSource);
            registerNetworkCallback();
            startTunReader(gen, myIfaceGen);
            startSampler(gen);
            startPublicIpLookup(gen);
        } catch (Throwable t) {
            closeQuietly(pfd);
            if (!stopping) {
                String message;
                if (t instanceof Exception) {
                    message = safeMessage((Exception) t);
                } else {
                    Log.e(TAG, "WebRTC connect failed with " + t, t);
                    message = "Connection failed: " + t;
                }
                failTunnel(message);
            }
        }
    }

    /** Handles a state event from the Go core. Runs on a Go goroutine, never the main thread. */
    private void onWebrtcStateEvent(long gen, String state, String stage, String detail) {
        if (stopping || gen != generation || !active) {
            return;
        }
        TunnelState.Status status = WebrtcState.statusFor(state);
        if (status == null) {
            return;
        }
        switch (status) {
            case ENDPOINT_REACHABLE:
            case SESSION_ESTABLISHING:
            case AUTHENTICATED: {
                TunnelState.Snapshot snap = TunnelState.get();
                if (TunnelState.isConnecting(snap.status) || snap.status == TunnelState.Status.RECONNECTING) {
                    final String message = WebrtcState.statusMessage(state);
                    TunnelState.update(s -> {
                        s.status = status;
                        s.stage = "";
                        s.message = message;
                    });
                    updateNotification(message);
                }
                break;
            }
            case RECONNECTING: {
                final String message = WebrtcState.statusMessage(state);
                final String reconnectStage = stage == null ? "" : stage;
                TunnelState.update(s -> {
                    s.status = TunnelState.Status.RECONNECTING;
                    s.stage = reconnectStage;
                    s.message = message;
                    s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                    s.publicIp = "";
                    s.rxSpeed = 0;
                    s.txSpeed = 0;
                });
                updateNotification(message);
                break;
            }
            case DATA_PLANE_OPERATIONAL:
                onWebrtcOperational(gen, WebrtcStats.OperationalDetail.parse(detail));
                break;
            case DISCONNECTED:
                if (!stopping) {
                    failTunnel("The WebRTC session ended unexpectedly.");
                }
                break;
            case ERROR:
                failTunnel(WebrtcState.errorMessage(stage, detail));
                break;
            default:
                break;
        }
    }

    /**
     * The Go core reports the data plane operational either for the initial
     * connect (before {@code bridge.connect} returns; the interface is set up
     * by {@link #runConnectWebrtc} right after) or after a reconnect on a new
     * network with the same tunnel address (resumed=true).
     */
    private void onWebrtcOperational(long gen, WebrtcStats.OperationalDetail d) {
        if (stopping || gen != generation || !active || !webrtcEstablished) {
            return;
        }
        String newIp = d.vpnIp == null ? "" : d.vpnIp.trim();
        if (newIp.isEmpty()) {
            newIp = activeVpnIp;
        }
        int newMtu = WebrtcInterfacePolicy.clampMtu(d.mtu > 0 ? d.mtu : activeMtu);
        if (!newIp.equals(activeVpnIp) || newMtu != activeMtu) {
            // The server assigned a different address or MTU after the
            // reconnect: re-establish the interface before declaring it up.
            if (!reestablishWebrtcInterface(newIp, newMtu)) {
                return;
            }
        }
        final boolean resumed = d.resumed;
        final String vpnIp = newIp;
        final int mtu = newMtu;
        final double rtt = d.rttMs;
        TunnelState.update(s -> {
            s.status = TunnelState.Status.DATA_PLANE_OPERATIONAL;
            s.stage = "";
            s.vpnIp = vpnIp;
            s.mtu = mtu;
            if (rtt > 0) {
                s.rttMs = Math.round(rtt);
            }
            if (resumed) {
                s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                s.publicIp = "";
                s.message = "Connected — session resumed after network change";
            } else {
                s.message = WebrtcState.statusMessage(WebrtcState.STATE_DATA_PLANE_OPERATIONAL);
            }
        });
        updateNotification(TunnelState.get().profileName + " • " + vpnIp);
        Log.i(TAG, "WebRTC session operational (resumed=" + resumed + "): ip=" + vpnIp + " mtu=" + mtu);
        if (resumed) {
            // The tunnel path changed: verify the data path again.
            cancelPublicIpLookup();
            startPublicIpLookup(gen);
        }
    }

    /** Replaces the VPN interface with one carrying the given address and MTU (v2 only). */
    private boolean reestablishWebrtcInterface(String vpnIp, int mtu) {
        List<String> servers = new ArrayList<>(activeDnsServers);
        if (servers.isEmpty()) {
            servers.add(FALLBACK_DNS);
        }
        ParcelFileDescriptor newPfd;
        try {
            newPfd = establishInterface(vpnIp, mtu, servers);
        } catch (Exception e) {
            newPfd = null;
        }
        if (newPfd == null) {
            Log.w(TAG, "Could not re-establish the VPN interface for " + vpnIp);
            return false;
        }
        if (!swapInterface(newPfd, mtu)) {
            closeQuietly(newPfd);
            return false;
        }
        activeVpnIp = vpnIp;
        activeMtu = mtu;
        return true;
    }

    /** Writes one IPv4 packet received from the tun data channel to the TUN fd. */
    private void onWebrtcTunPacket(long gen, byte[] packet) {
        if (stopping || gen != generation || !active) {
            return;
        }
        if (packet == null || packet.length < 20 || ((packet[0] >> 4) & 0x0f) != 4) {
            return;
        }
        FileDescriptor fd = currentTunFd;
        if (fd == null) {
            return;
        }
        try {
            writeTunPacket(fd, packet);
        } catch (ErrnoException e) {
            // The interface may be replaced during a live DNS update or reconnect.
            if (e.errno == OsConstants.EBADF || e.errno == OsConstants.ENODEV || e.errno == OsConstants.EINVAL) {
                return;
            }
            Log.w(TAG, "write to tun failed: " + safeMessage(e));
            return;
        } catch (Exception e) {
            return;
        }
        tunPacketsWritten++;
        if (!firstRxLogged) {
            firstRxLogged = true;
            Log.i(TAG, "First packet received from server (" + packet.length + " bytes)");
        }
        rxBytesAdd(packet.length);
    }

    /** Pulls the Go core's session counters into the fields the sampler reports. */
    private void refreshWebrtcCounters() {
        WebrtcBridge b = bridge;
        if (b == null) {
            return;
        }
        WebrtcStats st = b.stats();
        if (!st.connected) {
            return;
        }
        socketBytesWritten = st.tunTxBytes;
        socketBytesRead = st.tunRxBytes;
        if (st.lastProbeRttMs > 0) {
            rttMs = Math.round(st.lastProbeRttMs);
        }
        webrtcReconnects = st.reconnects;
    }

    private void registerNetworkCallback() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return;
            }
            // NET_CAPABILITY_NOT_VPN restricts the callback to the physical
            // network under our VPN: the default network of this app is the VPN
            // itself once the TUN interface is up.
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    handleUnderlyingNetworkChanged(network);
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                    handleUnderlyingNetworkChanged(network);
                }
            };
            cm.registerNetworkCallback(request, cb);
            networkCallback = cb;
        } catch (Throwable t) {
            Log.w(TAG, "network callback registration failed: " + t.getMessage());
        }
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager.NetworkCallback cb = networkCallback;
        networkCallback = null;
        if (cb == null) {
            return;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                cm.unregisterNetworkCallback(cb);
            }
        } catch (Throwable t) {
            Log.w(TAG, "network callback unregister failed: " + t.getMessage());
        }
    }

    /**
     * Wi-Fi <-> LTE handover: the physical address changes, so the outer UDP
     * socket must be rebound. The Go core dials a fresh PeerConnection and
     * resumes the same tunnel address with its resume token.
     */
    private void handleUnderlyingNetworkChanged(Network network) {
        if (!ipv4Only || stopping || !active || !webrtcEstablished) {
            return;
        }
        WebrtcBridge b = bridge;
        if (b == null) {
            return;
        }
        UnderlyingNet info = describeNetwork(network);
        if (info == null) {
            return;
        }
        if (info.localIp.equals(webrtcLocalIp) && info.ifaceIndex == webrtcIfaceIndex
                && info.ifaceName.equals(webrtcIfaceName)) {
            return;
        }
        webrtcLocalIp = info.localIp;
        webrtcIfaceName = info.ifaceName;
        webrtcIfaceIndex = info.ifaceIndex;
        webrtcIfaceMtu = info.ifaceMtu;
        Log.i(TAG, "Underlying network changed: local=" + info.localIp + " iface=" + info.ifaceName
                + " index=" + info.ifaceIndex + " mtu=" + info.ifaceMtu + "; redialing WebRTC session");
        try {
            b.redial(info.localIp, info.ifaceName, info.ifaceIndex, info.ifaceMtu);
        } catch (Exception e) {
            Log.w(TAG, "WebRTC redial failed: " + safeMessage(e));
        }
    }

    /** IPv4 address/interface/MTU of a physical network, or null when it has no IPv4 address. */
    private UnderlyingNet describeNetwork(Network network) {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return null;
            }
            LinkProperties lp = cm.getLinkProperties(network);
            if (lp == null) {
                return null;
            }
            String name = lp.getInterfaceName();
            if (name == null || name.isEmpty()) {
                return null;
            }
            InetAddress v4 = null;
            for (LinkAddress la : lp.getLinkAddresses()) {
                InetAddress a = la.getAddress();
                if (a instanceof Inet4Address && !a.isLoopbackAddress() && !a.isLinkLocalAddress()) {
                    v4 = a;
                    break;
                }
            }
            if (v4 == null) {
                return null;
            }
            UnderlyingNet out = new UnderlyingNet();
            out.localIp = v4.getHostAddress();
            out.ifaceName = name;
            out.ifaceMtu = lp.getMtu() > 0 ? lp.getMtu() : 1500;
            try {
                NetworkInterface ni = NetworkInterface.getByName(name);
                if (ni != null) {
                    out.ifaceIndex = ni.getIndex();
                }
            } catch (Exception ignored) {
            }
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    /** The physical network that carries the outer WebRTC UDP socket. */
    private UnderlyingNet currentUnderlyingNetwork() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return null;
            }
            UnderlyingNet best = null;
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue;
                }
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue;
                }
                UnderlyingNet info = describeNetwork(n);
                if (info == null) {
                    continue;
                }
                boolean preferred = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
                if (best == null || preferred) {
                    best = info;
                }
                if (preferred) {
                    break;
                }
            }
            return best;
        } catch (Throwable t) {
            Log.w(TAG, "could not enumerate physical networks: " + t.getMessage());
            return null;
        }
    }

    private static void addRouteCidr(Builder builder, String cidr) {
        try {
            int slash = cidr.indexOf('/');
            builder.addRoute(cidr.substring(0, slash), Integer.parseInt(cidr.substring(slash + 1)));
        } catch (Exception e) {
            Log.w(TAG, "Skipping invalid route " + cidr + ": " + e.getMessage());
        }
    }

    private ParcelFileDescriptor establishInterface(String vpnIp, int mtu, List<String> dnsServers) throws IOException {
        TunnelPrefs tunnelPrefs = new TunnelPrefs(this);
        boolean bypassLan = tunnelPrefs.isBypassLan();
        if (ipv4Only) {
            // WebRTC (upn://v2): IPv4-only interface. MTU stays in 1100..1150,
            // there is no IPv6 address, no IPv6 route and no allowFamily(AF_INET6),
            // so the kernel assigns no IPv6 address and apps use IPv4 through the
            // tunnel. DNS servers go through the tunnel (server gateway / :53 proxy).
            Builder builder = new Builder();
            builder.setSession("UPN");
            builder.setMtu(WebrtcInterfacePolicy.effectiveMtu(mtu, tunnelPrefs.getMtu()));
            builder.addAddress(vpnIp, 32);
            for (String cidr : WebrtcInterfacePolicy.routes(bypassLan, ROUTED_IPV4)) {
                addRouteCidr(builder, cidr);
            }
            for (String server : WebrtcInterfacePolicy.dnsServers(dnsServers)) {
                builder.addDnsServer(server);
            }
            applySplitTunnel(builder);
            builder.setMetered(false);
            builder.setBlocking(false);
            builder.setConfigureIntent(configureIntent());
            return builder.establish();
        }
        int effectiveMtu = mtu;
        int overrideMtu = tunnelPrefs.getMtu();
        if (overrideMtu >= 1280 && overrideMtu <= 1500 && overrideMtu < effectiveMtu) {
            effectiveMtu = overrideMtu;
        }
        Builder builder = new Builder();
        builder.setSession("UPN");
        builder.setMtu(effectiveMtu);
        builder.addAddress(vpnIp, 32);
        if (bypassLan) {
            // v2rayNG-style Bypass LAN: only public ranges are routed to the
            // VPN; private LAN destinations keep using the physical network.
            for (String cidr : ROUTED_IPV4) {
                addRouteCidr(builder, cidr);
            }
        } else {
            builder.addRoute("0.0.0.0", 0);
        }
        try {
            // Capture global IPv6 into the tunnel so IPv6 traffic cannot leak;
            // the tun reader rejects it with ICMPv6 unreachable so apps fall
            // back to IPv4 immediately. With Bypass LAN enabled, local IPv6
            // (link-local/ULA) stays on the physical network.
            builder.addAddress(IPV6_SINK_ADDRESS, 128);
            if (bypassLan) {
                builder.addRoute("2000::", 3);
            } else {
                builder.addRoute("::", 0);
            }
        } catch (Exception e) {
            Log.w(TAG, "IPv6 leak protection route could not be added: " + e.getMessage());
        }
        for (String server : dnsServers) {
            builder.addDnsServer(server);
        }
        applySplitTunnel(builder);
        builder.setMetered(false);
        builder.setBlocking(false);
        builder.setConfigureIntent(configureIntent());
        return builder.establish();
    }

    private void applySplitTunnel(Builder builder) {
        final String selfPkg = getPackageName();
        SplitPrefs prefs = new SplitPrefs(this);
        String mode = prefs.getMode();
        if (SplitPrefs.MODE_SELECTED.equals(mode)) {
            java.util.Set<String> selected = prefs.getSelectedPackages();
            boolean bypassSelected = prefs.isBypassSelected();
            // In selected-only mode include UPN itself so its HTTPS data-path check uses the tunnel.
            if (!bypassSelected && !selected.isEmpty()) {
                try {
                    builder.addAllowedApplication(selfPkg);
                } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
                }
            }
            for (String pkg : selected) {
                if (selfPkg.equals(pkg)) {
                    continue;
                }
                try {
                    if (bypassSelected) {
                        builder.addDisallowedApplication(pkg);
                    } else {
                        builder.addAllowedApplication(pkg);
                    }
                } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
                }
            }
            if (selected.isEmpty()) {
                Log.i(TAG, "Split tunneling: selected mode with no installed apps selected; all apps will be tunneled");
            }
            return;
        }
        if (SplitPrefs.MODE_SMART.equals(mode)) {
            for (String pkg : IranianApps.PACKAGES) {
                try {
                    builder.addDisallowedApplication(pkg);
                } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
                }
            }
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                for (android.net.IpPrefix prefix : iranIpPrefixes()) {
                    try {
                        builder.excludeRoute(prefix);
                    } catch (Exception ignored) {
                    }
                }
            }
        }
    }

    private static volatile java.util.List<android.net.IpPrefix> cachedIranPrefixes;

    private java.util.List<android.net.IpPrefix> iranIpPrefixes() {
        java.util.List<android.net.IpPrefix> cached = cachedIranPrefixes;
        if (cached != null) {
            return cached;
        }
        java.util.List<android.net.IpPrefix> list = new java.util.ArrayList<>();
        try (java.io.InputStream in = getResources().openRawResource(R.raw.iran_cidrs);
             java.io.BufferedReader reader = new java.io.BufferedReader(
                     new java.io.InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                int slash = line.indexOf('/');
                if (slash <= 0) {
                    continue;
                }
                try {
                    InetAddress addr = InetAddress.getByName(line.substring(0, slash));
                    int len = Integer.parseInt(line.substring(slash + 1));
                    list.add(new android.net.IpPrefix(addr, len));
                } catch (Exception ignored) {
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "Unable to load Iranian IP ranges for smart tunneling: " + e.getMessage());
        }
        cachedIranPrefixes = list;
        return list;
    }

    private void startIoThreads(final InputStream netIn, final OutputStream netOut, int mtu, final long gen, final long myIfaceGen) {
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
                    socketBytesRead += 2;
                    if (len < 20) {
                        throw new IOException("server sent an invalid packet frame");
                    }
                    byte[] packet = new byte[len];
                    din.readFully(packet);
                    socketBytesRead += len;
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
                    tunPacketsWritten++;
                    if (!firstRxLogged) {
                        firstRxLogged = true;
                        Log.i(TAG, "First packet received from server (" + len + " bytes)");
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
            } catch (Throwable t) {
                if (!stopping && gen == generation) {
                    Log.e(TAG, "net reader crashed", t);
                    failTunnel("Tunnel receive loop failed: " + t);
                }
            }
        }, "upn-net-rx");

        netRx.start();
        startSampler(gen);
        startPublicIpLookup(gen);
    }

    private void startSampler(final long gen) {
        Thread sampler = new Thread(() -> {
            try {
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
                if (ipv4Only) {
                    // WebRTC: socket counters come from the Go core's session stats.
                    refreshWebrtcCounters();
                }
                final long rx = rxBytes;
                final long tx = txBytes;
                final long packetsRead = tunPacketsRead;
                final long socketWritten = socketBytesWritten;
                final long socketRead = socketBytesRead;
                final long packetsWritten = tunPacketsWritten;
                final long rxSpeed = Math.max(0, rx - lastRx);
                final long txSpeed = Math.max(0, tx - lastTx);
                lastRx = rx;
                lastTx = tx;
                TunnelState.Snapshot snap = TunnelState.get();
                if (!noTrafficGuardDone
                        && TunnelState.isOperational(snap.status)
                        && snap.connectedAt > 0
                        && tx > 0
                        && rx == 0
                        && System.currentTimeMillis() - snap.connectedAt > 10_000L) {
                    noTrafficGuardDone = true;
                    Log.w(TAG, "Outbound traffic sent but nothing received from server after 10s; failing tunnel");
                    failTunnel(ipv4Only
                            ? "Connected, but the server is not returning any traffic through the WebRTC tunnel. "
                            + "Reconnect; if it persists the server may be dropping tun packets."
                            : "Connected, but the server is not returning any traffic. "
                            + "Update the server daemon (upnd) to the latest release and restart upn-server, then reconnect.");
                    return;
                }
                TunnelState.update(s -> {
                    if (!TunnelState.isOperational(s.status)) {
                        return;
                    }
                    s.rxBytes = rx;
                    s.txBytes = tx;
                    s.tunPacketsRead = packetsRead;
                    s.socketBytesWritten = socketWritten;
                    s.socketBytesRead = socketRead;
                    s.tunPacketsWritten = packetsWritten;
                    s.rxSpeed = rxSpeed;
                    s.txSpeed = txSpeed;
                    if (ipv4Only) {
                        s.rttMs = rttMs;
                    }
                });
                if (System.currentTimeMillis() / 1000L % 5L == 0L) {
                    Log.i("upn-stats", "tun_packets_read=" + packetsRead
                            + " socket_bytes_written=" + socketWritten
                            + " socket_bytes_read=" + socketRead
                            + " tun_packets_written=" + packetsWritten);
                }
            }
            } catch (Throwable t) {
                Log.e(TAG, "sampler crashed", t);
            }
        }, "upn-sampler");
        sampler.start();
    }

    /**
     * Verifies the data path after the handshake by asking independent
     * public-IP services which address they see (ipwho.is, ipv8.net and
     * plain-text fallbacks). Runs on its own thread; the previous version
     * probed a single host (api.ipify.org) once with no delay, so a filtered
     * domain or a carrier-hijacked DNS answer (10.10.34.36) was reported as
     * "data path not verified" even when the tunnel worked.
     */
    private void startPublicIpLookup(final long gen) {
        final String prefix = ipv4Only ? "Connected" : "Handshake OK";
        Thread worker = new Thread(() -> {
            try {
                // Let netd bind the freshly established VPN network to this UID
                // first; DNS queries sent before that leave over the carrier
                // and can be answered with a hijacked address.
                if (!sleepWhileActive(gen, DATA_PATH_INITIAL_DELAY_MS)) {
                    return;
                }
                String lastError = "no probe endpoint reachable";
                int attempt = 0;
                while (isTunnelGenerationActive(gen)) {
                    DataPathProbe.Result result = DataPathProbe.lookup(USER_AGENT);
                    if (result.ok()) {
                        final String ip = result.ip;
                        if (isTunnelGenerationActive(gen)) {
                            TunnelState.update(s -> {
                                if (TunnelState.isOperational(s.status)) {
                                    s.publicIp = ip;
                                    s.dataPathState = TunnelState.DATA_PATH_VERIFIED;
                                    s.message = prefix + " — data path verified";
                                }
                            });
                        }
                        return;
                    }
                    lastError = result.error == null || result.error.isEmpty() ? "probe failed" : result.error;
                    // Return traffic proves the tunnel works even when every
                    // public-IP service is unreachable or filtered.
                    if (dataPathHasTraffic()) {
                        if (isTunnelGenerationActive(gen)) {
                            TunnelState.update(s -> {
                                if (TunnelState.isOperational(s.status)) {
                                    s.dataPathState = TunnelState.DATA_PATH_ACTIVE;
                                    s.message = prefix + " — data path active (traffic flowing)";
                                }
                            });
                        }
                        return;
                    }
                    attempt++;
                    if (attempt <= DATA_PATH_FAST_ATTEMPTS) {
                        if (attempt == DATA_PATH_FAST_ATTEMPTS) {
                            final String reason = lastError;
                            if (isTunnelGenerationActive(gen)) {
                                TunnelState.update(s -> {
                                    if (TunnelState.isOperational(s.status)
                                            && s.dataPathState == TunnelState.DATA_PATH_CHECKING) {
                                        s.dataPathState = TunnelState.DATA_PATH_FAILED;
                                        s.publicIp = "";
                                        s.message = prefix + " — data path not verified (" + reason + ")";
                                    }
                                });
                            }
                        }
                        long delay = Math.min(DATA_PATH_RETRY_MAX_MS, DATA_PATH_RETRY_BASE_MS * attempt);
                        if (!sleepWhileActive(gen, delay)) {
                            return;
                        }
                    } else {
                        // Keep retrying quietly in the background: a late probe
                        // success or return traffic still upgrades the state.
                        if (!sleepWhileActive(gen, DATA_PATH_RETRY_MAX_MS)) {
                            return;
                        }
                    }
                }
            } catch (Throwable t) {
                // Interrupting the worker during disconnect must never take
                // the process down (an uncaught throwable in a non-main thread
                // kills the whole app).
                Log.w(TAG, "data path probe stopped: " + t);
            } finally {
                if (publicIpThread == Thread.currentThread()) {
                    publicIpThread = null;
                }
            }
        }, "upn-public-ip");
        publicIpThread = worker;
        worker.start();
    }

    /** Sleeps in short slices so disconnect stops the probe promptly. */
    private boolean sleepWhileActive(long gen, long ms) {
        long deadline = System.currentTimeMillis() + ms;
        while (isTunnelGenerationActive(gen)) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) {
                return true;
            }
            try {
                Thread.sleep(Math.min(remaining, 250L));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    /** True when the tunnel is carrying traffic in both directions. */
    private boolean dataPathHasTraffic() {
        return rxBytes > 0 && tunPacketsWritten > 0 && socketBytesRead > 0;
    }

    private boolean isTunnelGenerationActive(long gen) {
        return active && !stopping && gen == generation;
    }


    /** Starts a reader for the given interface generation and packet tunnel generation. */
    private void startTunReader(final long tunnelGen, final long myIfaceGen) {
        if (ipv4Only) {
            startWebrtcTunReader(tunnelGen, myIfaceGen);
            return;
        }
        final FileDescriptor tunFd = currentTunFd;
        if (tunFd == null) {
            return;
        }
        Thread tunRx = new Thread(() -> {
            try {
            byte[] buf = new byte[32768];
            byte[] frame = new byte[32768 + 2];
            StructPollfd[] pollFds = new StructPollfd[]{new StructPollfd()};
            pollFds[0].fd = tunFd;
            pollFds[0].events = (short) OsConstants.POLLIN;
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
                    if (n > 0) {
                        tunPacketsRead++;
                    }
                    int ipVersion = (buf[0] >> 4) & 0x0f;
                    if (ipVersion == 6) {
                        // IPv6 is black-holed for leak protection, but rejecting
                        // it silently makes apps hang on AAAA addresses. Send
                        // ICMPv6 unreachable so they fall back to IPv4 at once.
                        sendIcmpv6Unreachable(tunFd, buf, n);
                        continue;
                    }
                    if (n < 20 || ipVersion != 4) {
                        continue;
                    }
                    OutputStream out = tunnelOut;
                    if (out == null) {
                        continue;
                    }
                    frame[0] = (byte) ((n >> 8) & 0xff);
                    frame[1] = (byte) (n & 0xff);
                    System.arraycopy(buf, 0, frame, 2, n);
                    DpiOob.Plan dpiPlan = DpiOob.plan(buf, n, dpiVector);
                    Socket tunnelSocket = socket;
                    boolean dpiWritten = false;
                    if (dpiPlan.cuts.length > 0 && tunnelSocket != null) {
                        synchronized (writeLock) {
                            int total = n + 2;
                            int prev = 0;
                            boolean wrote = false;
                            for (int i = 0; i < dpiPlan.cuts.length; i++) {
                                int pos = dpiPlan.cuts[i] + 2;
                                if (pos <= prev || pos >= total) {
                                    continue;
                                }
                                out.write(frame, prev, pos - prev);
                                prev = pos;
                                wrote = true;
                                if (i < dpiPlan.oob.length && dpiPlan.oob[i]) {
                                    try {
                                        tunnelSocket.sendUrgentData(0x41 + ((i + n) % 26));
                                    } catch (IOException ignored) {
                                    }
                                }
                            }
                            if (wrote) {
                                out.write(frame, prev, total - prev);
                                out.flush();
                                dpiWritten = true;
                            }
                        }
                    }
                    if (!dpiWritten) {
                        synchronized (writeLock) {
                            out.write(frame, 0, n + 2);
                            out.flush();
                        }
                    }
                    socketBytesWritten += n + 2;
                    if (!firstTxLogged) {
                        firstTxLogged = true;
                        Log.i(TAG, "First IPv4 packet sent through tunnel (" + n + " bytes)");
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
            } catch (Throwable t) {
                if (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
                    Log.e(TAG, "tun reader crashed", t);
                    failTunnel("Tunnel send loop failed: " + t);
                }
            }
        }, "upn-tun-rx");
        tunRx.start();
    }

    /**
     * WebRTC (v2) TUN reader: every IPv4 packet read from the TUN fd is handed
     * to the Go core's tun data channel. IPv6 packets are dropped: the v2
     * interface has no IPv6 address or route, so none should arrive.
     */
    private void startWebrtcTunReader(final long tunnelGen, final long myIfaceGen) {
        final FileDescriptor tunFd = currentTunFd;
        if (tunFd == null) {
            return;
        }
        Thread tunRx = new Thread(() -> {
            try {
                byte[] buf = new byte[32768];
                StructPollfd[] pollFds = new StructPollfd[]{new StructPollfd()};
                pollFds[0].fd = tunFd;
                pollFds[0].events = (short) OsConstants.POLLIN;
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
                    if (n <= 0) {
                        continue;
                    }
                    int ipVersion = (buf[0] >> 4) & 0x0f;
                    if (ipVersion != 4 || n < 20) {
                        continue;
                    }
                    tunPacketsRead++;
                    WebrtcBridge b = bridge;
                    if (b == null) {
                        continue;
                    }
                    byte[] packet = Arrays.copyOf(buf, n);
                    try {
                        b.sendTun(packet);
                    } catch (Exception e) {
                        if (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
                            Log.w(TAG, "sendTun failed: " + safeMessage(e));
                        }
                        continue;
                    }
                    socketBytesWritten += n;
                    if (!firstTxLogged) {
                        firstTxLogged = true;
                        Log.i(TAG, "First IPv4 packet sent through WebRTC tunnel (" + n + " bytes)");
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
            } catch (Throwable t) {
                if (!stopping && tunnelGen == generation && myIfaceGen == ifaceGen) {
                    Log.e(TAG, "tun reader crashed", t);
                    failTunnel("Tunnel send loop failed: " + t);
                }
            }
        }, "upn-tun-rx-webrtc");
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

    private final Object icmpv6Lock = new Object();
    private long lastIcmpv6Ns = 0L;
    private volatile long icmpv6Dropped = 0L;

    /**
     * Rejects an IPv6 packet captured by the black-hole route with an ICMPv6
     * Destination Unreachable (no route) so the kernel fails the connection
     * immediately and apps fall back to IPv4 instead of waiting for timeouts.
     */
    private void sendIcmpv6Unreachable(FileDescriptor fd, byte[] orig, int len) {
        if (fd == null || len < 40 || ((orig[0] >> 4) & 0x0f) != 6) {
            return;
        }
        byte srcFirst = orig[8];
        boolean srcIsZero = true;
        for (int i = 8; i < 24; i++) {
            if (orig[i] != 0) {
                srcIsZero = false;
                break;
            }
        }
        if (srcIsZero || (srcFirst & 0xff) == 0xff) {
            return;
        }
        synchronized (icmpv6Lock) {
            long now = System.nanoTime();
            if (now - lastIcmpv6Ns < 5_000_000L) {
                icmpv6Dropped++;
                return;
            }
            lastIcmpv6Ns = now;
        }
        int embedded = Math.min(len, 1232);
        int icmpLen = 8 + embedded;
        byte[] pkt = new byte[40 + icmpLen];
        pkt[0] = 0x60;
        pkt[4] = (byte) ((icmpLen >> 8) & 0xff);
        pkt[5] = (byte) (icmpLen & 0xff);
        pkt[6] = 58; // ICMPv6
        pkt[7] = 64;
        System.arraycopy(IPV6_SINK_BYTES, 0, pkt, 8, 16);
        System.arraycopy(orig, 8, pkt, 24, 16);
        int icmp = 40;
        pkt[icmp] = 1; // Destination Unreachable
        pkt[icmp + 1] = 0; // No route to destination
        System.arraycopy(orig, 0, pkt, icmp + 8, embedded);
        int sum = 0;
        sum = checksumAdd(sum, pkt, 8, 16);
        sum = checksumAdd(sum, pkt, 24, 16);
        sum += (icmpLen >>> 16) & 0xffff;
        sum += icmpLen & 0xffff;
        sum += 58;
        sum = checksumAdd(sum, pkt, icmp, icmpLen);
        int check = (~checksumFold(sum)) & 0xffff;
        pkt[icmp + 2] = (byte) ((check >> 8) & 0xff);
        pkt[icmp + 3] = (byte) (check & 0xff);
        try {
            writeTunPacket(fd, pkt);
            if (!ipv6FastFailLogged) {
                ipv6FastFailLogged = true;
                Log.i(TAG, "IPv6 traffic rejected with ICMPv6 unreachable for fast IPv4 fallback");
            }
        } catch (Exception ignored) {
        }
    }

    private static int checksumAdd(int sum, byte[] buf, int off, int len) {
        int i = off;
        int end = off + len;
        while (i + 1 < end) {
            sum += ((buf[i] & 0xff) << 8) | (buf[i + 1] & 0xff);
            i += 2;
        }
        if (i < end) {
            sum += (buf[i] & 0xff) << 8;
        }
        return sum;
    }

    private static int checksumFold(int sum) {
        while ((sum >> 16) != 0) {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        return sum;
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
    private volatile long tunPacketsRead = 0;
    private volatile long socketBytesWritten = 0;
    private volatile long socketBytesRead = 0;
    private volatile long tunPacketsWritten = 0;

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
        // Disconnect runs on the main thread; every teardown step is guarded so
        // a failure while closing sockets or stopping the data path probe can
        // never crash the app.
        try {
            closeTunnelResources();
        } catch (Throwable t) {
            Log.e(TAG, "failed to close tunnel resources", t);
        }
        try {
            clearActiveDns();
        } catch (Throwable t) {
            Log.e(TAG, "failed to clear DNS state", t);
        }
        if (wasActive) {
            TunnelState.update(s -> {
                s.status = TunnelState.Status.DISCONNECTED;
                s.message = reason;
                s.stage = "";
                s.vpnIp = "";
                s.publicIp = "";
                s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                s.dns = "";
                s.dnsSource = "";
                s.dnsError = "";
                s.rxSpeed = 0;
                s.txSpeed = 0;
                s.connectedAt = 0;
            });
        }
        try {
            stopForegroundCompat();
            stopSelf();
        } catch (Throwable t) {
            Log.e(TAG, "failed to stop foreground service", t);
        }
    }

    private void failTunnel(String message) {
        synchronized (lock) {
            if (stopping) {
                return;
            }
            stopping = true;
            active = false;
        }
        try {
            closeTunnelResources();
        } catch (Throwable t) {
            Log.e(TAG, "failed to close tunnel resources after error", t);
        }
        try {
            clearActiveDns();
        } catch (Throwable t) {
            Log.e(TAG, "failed to clear DNS state after error", t);
        }
        TunnelState.update(s -> {
            s.status = TunnelState.Status.ERROR;
            s.message = message;
            s.stage = "";
            s.vpnIp = "";
            s.publicIp = "";
            s.dataPathState = TunnelState.DATA_PATH_CHECKING;
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
            s.rxSpeed = 0;
            s.txSpeed = 0;
            s.connectedAt = 0;
        });
        try {
            stopForegroundCompat();
            stopSelf();
        } catch (Throwable t) {
            Log.e(TAG, "failed to stop foreground service after error", t);
        }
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
        try {
            cancelPublicIpLookup();
        } catch (Throwable t) {
            Log.e(TAG, "failed to cancel data path probe", t);
        }
        try {
            unregisterNetworkCallback();
        } catch (Throwable t) {
            Log.e(TAG, "failed to unregister network callback", t);
        }
        WebrtcBridge b = bridge;
        bridge = null;
        webrtcEstablished = false;
        if (b != null) {
            try {
                b.close();
            } catch (Throwable t) {
                Log.e(TAG, "failed to close WebRTC session", t);
            }
        }
        ParcelFileDescriptor pfd;
        Socket sock;
        synchronized (lock) {
            pfd = tunPfd;
            tunPfd = null;
            currentTunFd = null;
            tunnelOut = null;
            ifaceGen++;
            sock = socket;
            socket = null;
        }
        closeQuietly(pfd);
        Socket tls = tlsSocket;
        tlsSocket = null;
        closeQuietly(tls);
        closeQuietly(sock);
    }

    /**
     * Stops the data path probe. Only interrupts the worker thread: the probe
     * owns its HTTP connections and closes them itself, so nothing calls
     * HttpURLConnection.disconnect() across threads while the worker may be
     * blocked in a read (that could throw an unchecked exception from the main
     * thread during Disconnect and close the app).
     */
    private void cancelPublicIpLookup() {
        Thread worker = publicIpThread;
        publicIpThread = null;
        if (worker != null) {
            try {
                worker.interrupt();
            } catch (Throwable t) {
                Log.w(TAG, "failed to interrupt data path probe", t);
            }
        }
    }

    @Override
    public void onRevoke() {
        try {
            stopTunnel("VPN permission was revoked");
        } catch (Throwable t) {
            Log.e(TAG, "onRevoke failed", t);
        }
        try {
            super.onRevoke();
        } catch (Throwable t) {
            Log.e(TAG, "super.onRevoke failed", t);
        }
    }

    @Override
    public void onDestroy() {
        try {
            synchronized (lock) {
                stopping = true;
                active = false;
                generation++;
            }
            try {
                closeTunnelResources();
            } catch (Throwable t) {
                Log.e(TAG, "failed to close tunnel resources in onDestroy", t);
            }
            if (!active) {
                // The OS tore down the VPN interface (process death or revocation):
                // no DNS configuration remains active on the device.
                TunnelState.update(s -> {
                    if (TunnelState.isOperational(s.status)) {
                        s.status = TunnelState.Status.DISCONNECTED;
                        s.stage = "";
                        s.vpnIp = "";
                        s.publicIp = "";
                        s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                        s.dns = "";
                        s.dnsSource = "";
                        s.dnsError = "";
                        s.rxSpeed = 0;
                        s.txSpeed = 0;
                        s.connectedAt = 0;
                    }
                });
            }
        } catch (Throwable t) {
            Log.e(TAG, "onDestroy failed", t);
        } finally {
            try {
                super.onDestroy();
            } catch (Throwable t) {
                Log.e(TAG, "super.onDestroy failed", t);
            }
        }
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
            return "Server tunnel is unavailable. Update upnd on your server (v1.0+) and restart the UPN service.";
        }
        if ("pool_exhausted".equals(code)) {
            return "Server has no free VPN addresses right now. Try again later.";
        }
        if ("invalid_header".equals(code)) {
            return "Server rejected the authenticated tunnel header. Legacy tokenless retry is disabled; update the server and re-export the profile.";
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
            } catch (Throwable ignored) {
            }
        }
    }

    private static void closeQuietly(Socket sock) {
        if (sock != null) {
            try {
                sock.close();
            } catch (Throwable ignored) {
            }
        }
    }



    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
