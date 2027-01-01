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
import android.net.RouteInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Proxy;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.regex.Pattern;


public class UpnVpnService extends VpnService {
    private static final String TAG = "UpnVpnService";
    public static final String ACTION_CONNECT = "network.upn.android.action.CONNECT";
    public static final String ACTION_DISCONNECT = "network.upn.android.action.DISCONNECT";
    public static final String ACTION_APPLY_DNS = "network.upn.android.action.APPLY_DNS";
    /** Runs one in-tunnel ping on demand (the "Ping" button on the home screen). */
    public static final String ACTION_PING = "network.upn.android.action.PING";
    /** How long a ping waits for its reply before reporting a timeout. */
    public static final long PING_TIMEOUT_MS = PingResult.TIMEOUT_MS;

    public static final String EXTRA_DNS_SCOPE = "dns_scope";
    public static final String EXTRA_DNS_PROFILE_ID = "dns_profile_id";
    public static final String EXTRA_DNS_MODE = "dns_mode";
    public static final String EXTRA_DNS_PRIMARY_V4 = "dns_primary_v4";
    public static final String EXTRA_DNS_SECONDARY_V4 = "dns_secondary_v4";
    public static final String EXTRA_DNS_PRIMARY_V6 = "dns_primary_v6";
    public static final String EXTRA_DNS_SECONDARY_V6 = "dns_secondary_v6";

    private static final int NOTIFICATION_ID = 1001;
    private static final String CHANNEL_ID = "upn_tunnel";
    private static final int DEFAULT_MTU = WebrtcInterfacePolicy.DEFAULT_MTU;
    private static final String FALLBACK_DNS = "9.9.9.9";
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

    /**
     * Appended to every fatal tunnel error (review M10). UPN cannot block
     * traffic itself once the TUN interface is gone, so the user is pointed at
     * Android's own always-on kill switch.
     */
    private static final String KILL_SWITCH_HINT =
            " To stop traffic from bypassing UPN while it is disconnected, enable \"Block connections without VPN\" in Android Settings > Network & internet > VPN.";
    private final Object lock = new Object();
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
    private volatile boolean firstTxLogged = false;
    private volatile boolean firstRxLogged = false;
    private volatile boolean ipv6FastFailLogged = false;
    private volatile boolean noTrafficGuardDone = false;
    private final Random dnsRandom = new Random();
    private volatile Thread publicIpThread;
    private ParcelFileDescriptor tunPfd;

    // WebRTC (upn://v2) tunnel state. When ipv4Only is true the active tunnel
    // is a WebRTC session owned by WebrtcBridge: the TUN interface carries only
    // IPv4, and packets flow TUN <-> bridge.sendTun / bridge TunSink.
    static final String TRANSPORT_WEBRTC = "webrtc";
    /** Transport name reported while a Desync (UPN 2.0 DPI bypass) session is up. */
    static final String TRANSPORT_DESYNC = "desync";
    /**
     * IPv4 address of the VPN interface in Desync mode. The Go core's
     * user-space stack answers for every destination (the adapter is the
     * machine's default route), so the address only has to be a private,
     * non-routable one; 198.18.0.1 is the benchmark range the desktop
     * adapter of Desync mode also uses (198.18.0.1/30 there).
     */
    private static final String DESYNC_VPN_IP = "198.18.0.1";
    /** Name shown for a Desync session in the UI and the notification. */
    static final String DESYNC_PROFILE_NAME = "Desync (DPI bypass)";
    private volatile boolean ipv4Only = false;
    private volatile WebrtcBridge bridge;
    private volatile boolean webrtcEstablished = false;
    /** True while the active tunnel is a Desync session (UPN 2.0 DPI bypass). */
    private volatile boolean desyncMode = false;
    private volatile String webrtcLocalIp = "";
    private volatile String webrtcIfaceName = "";
    private volatile int webrtcIfaceIndex = 0;
    private volatile int webrtcIfaceMtu = 0;
    /** Endpoint-memory key of the physical network the session is bound to. */
    private volatile String webrtcNetworkKey = "";
    private volatile long rttMs = -1;
    private volatile long webrtcReconnects = 0;
    private volatile ConnectivityManager.NetworkCallback networkCallback;
    /**
     * Non-VPN internet networks currently reported by the platform callback
     * (review H14). The best one is chosen explicitly; a network that is lost
     * is removed so a handover to an already-reported network is noticed.
     */
    private final Set<Network> underlyingNetworks = Collections.synchronizedSet(new HashSet<>());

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
        if (ACTION_PING.equals(action)) {
            // Ping runs off the main thread so a slow reply never blocks the UI.
            // The result is published to TunnelState and the UI renders it there.
            Thread pingWorker = new Thread(() -> {
                try {
                    runPing();
                } catch (Throwable t) {
                    Log.e(TAG, "ping failed", t);
                }
            }, "upn-ping");
            pingWorker.start();
            return active ? START_STICKY : START_NOT_STICKY;
        }
        if (!ACTION_CONNECT.equals(action) && !systemStart) {
            stopSelf();
            return START_NOT_STICKY;
        }
        // Connection mode: Desync (UPN 2.0 DPI bypass, the Android default)
        // works without a server and therefore without a profile; WebRTC TUN
        // needs an imported upn://v2 profile.
        final String mode = new TunnelPrefs(this).getConnectionMode();
        Profile profile = new ProfileStore(this).active();
        if (!ConnectionModes.isDesync(mode) && profile == null) {
            startForegroundNotification("UPN");
            TunnelState.update(s -> {
                s.status = TunnelState.Status.ERROR;
                s.message = "No profile configured. Import a configuration first.";
            });
            stopForegroundCompat();
            stopSelf();
            return START_NOT_STICKY;
        }
        startTunnel(profile, mode);
        return START_STICKY;
    }

    /**
     * One in-tunnel ping, started by {@link #ACTION_PING} on the "upn-ping"
     * worker. The Go core sends the ping through the established WebRTC
     * session and returns the round-trip time in milliseconds; the outcome is
     * published to {@link TunnelState} so the home screen can show it.
     *
     * <p>This replaces the old diagnostics probe, which opened a plain TCP
     * connection to the public endpoint from outside the tunnel and therefore
     * reported "Unavailable" even while the tunnel was connected.
     */
    private void runPing() {
        WebrtcBridge b = bridge;
        boolean running;
        boolean established;
        boolean desync;
        synchronized (lock) {
            running = active && !stopping;
            established = webrtcEstablished;
            desync = desyncMode;
        }
        if (!running || b == null) {
            publishPingFailure(PingResult.NOT_CONNECTED);
            stopIfIdle();
            return;
        }
        if (desync) {
            // Desync has no UPN server and no tunnel session to ping: the ping
            // travels inside the WebRTC session only.
            publishPingFailure(PingResult.NOT_AVAILABLE_DESYNC);
            return;
        }
        if (!established) {
            publishPingFailure(PingResult.CONNECTING);
            return;
        }
        try {
            long rtt = b.ping(PING_TIMEOUT_MS);
            if (rtt < 0) {
                publishPingFailure(PingResult.FAILED);
            } else {
                publishPingSuccess(rtt);
            }
        } catch (Throwable t) {
            Log.w(TAG, "ping failed: " + t.getMessage());
            publishPingFailure(PingResult.describeError(t.getMessage()));
        }
        stopIfIdle();
    }

    private void publishPingSuccess(long rttMs) {
        TunnelState.update(s -> {
            s.pingPending = false;
            s.pingOk = true;
            s.pingRttMs = rttMs;
            s.pingMessage = "";
            s.pingRevision++;
        });
    }

    private void publishPingFailure(String message) {
        final String text = (message == null || message.trim().isEmpty()) ? PingResult.FAILED : message;
        TunnelState.update(s -> {
            s.pingPending = false;
            s.pingOk = false;
            s.pingRttMs = -1;
            s.pingMessage = text;
            s.pingRevision++;
        });
    }

    /** A ping started the service when no tunnel was up; stop it again once the ping is done. */
    private void stopIfIdle() {
        if (active) {
            return;
        }
        try {
            stopSelf();
        } catch (Throwable t) {
            Log.w(TAG, "stopSelf after ping failed: " + t.getMessage());
        }
    }

    private void startTunnel(final Profile profile, final String mode) {
        final boolean desync = ConnectionModes.isDesync(mode);
        final String profileName = desync ? DESYNC_PROFILE_NAME : (profile == null ? "UPN" : profile.name);
        startForegroundNotification(profileName);
        final long gen;
        synchronized (lock) {
            if (active) {
                return;
            }
            active = true;
            stopping = false;
            generation++;
            gen = generation;
        }

        ipv4Only = true;
        desyncMode = desync;
        webrtcEstablished = false;
        webrtcLocalIp = "";
        webrtcIfaceName = "";
        webrtcIfaceIndex = 0;
        webrtcIfaceMtu = 0;
        webrtcNetworkKey = "";
        rttMs = -1;
        webrtcReconnects = 0;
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
            s.transport = desync ? TRANSPORT_DESYNC : TRANSPORT_WEBRTC;
            s.profileName = profileName;
            s.vpnIp = "";
            s.publicIp = "";
            s.dataPathState = TunnelState.DATA_PATH_CHECKING;
            s.mtu = 0;
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
            s.rttMs = -1;
            s.pingPending = false;
            s.pingOk = false;
            s.pingRttMs = -1;
            s.pingMessage = "";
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
                runConnect(profile, mode);
            } catch (Throwable t) {
                // Never let an uncaught throwable from the connect worker kill
                // the process; surface it as a normal tunnel error instead.
                Log.e(TAG, "connect worker crashed", t);
                try {
                    // Review M17: an attempt that was already cancelled or
                    // replaced by a newer connect must not fail the tunnel.
                    synchronized (lock) {
                        if (gen != generation || stopping) {
                            return;
                        }
                    }
                    failTunnel("Connection failed: " + t);
                } catch (Throwable ignored) {
                }
            }
        }, "upn-connect");
        thread.start();
    }

    private void runConnect(Profile profile, String mode) {
        if (ConnectionModes.isDesync(mode)) {
            runConnectDesync(profile);
            return;
        }
        if (profile == null) {
            failTunnel("No profile configured. Import a configuration first.");
            return;
        }
        if (!profile.isV2()) {
            // Only signed upn://v2 (WebRTC) profiles exist since M8. A stored
            // upn://v1 profile is refused with the reissue instructions.
            failTunnel("This is an old upn://v1 profile, which is no longer supported. "
                    + "Reissue a upn://v2 profile from the server (run `upnd -add-client <name>` on the server) and import it again.");
            return;
        }
        runConnectWebrtc(profile);
    }

    // ------------------------------------------------------------------

    /** IPv4 address, interface name/index and MTU of the physical network under the VPN. */
    private static final class UnderlyingNet {
        String localIp = "";
        String ifaceName = "";
        int ifaceIndex = 0;
        int ifaceMtu = 0;
        /** IPv4 default gateway of the network, empty when it has none. */
        String gateway = "";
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
        synchronized (lock) {
            if (gen != generation || stopping || !active) {
                // A newer connect or a disconnect replaced this attempt (review M17).
                return;
            }
            bridge = b;
        }
        ParcelFileDescriptor pfd = null;
        try {
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
            UnderlyingNet net = currentUnderlyingNetwork();
            if (net != null) {
                webrtcLocalIp = net.localIp;
                webrtcIfaceName = net.ifaceName;
                webrtcIfaceIndex = net.ifaceIndex;
                webrtcIfaceMtu = net.ifaceMtu;
                // Endpoint memory bucket: the network the session starts on.
                webrtcNetworkKey = NetworkKeys.of(net.ifaceName, net.gateway, net.localIp);
                b.setNetworkKey(webrtcNetworkKey);
            } else {
                Log.w(TAG, "No physical IPv4 network found; the OS will choose the outer socket address");
            }
            Log.i(TAG, "WebRTC connect: core=" + WebrtcBridge.coreVersion() + " local=" + webrtcLocalIp
                    + " iface=" + webrtcIfaceName + " index=" + webrtcIfaceIndex + " ifaceMtu=" + webrtcIfaceMtu);
            b.connect(profile.webrtcProfileJson, webrtcLocalIp, webrtcIfaceName, webrtcIfaceIndex, webrtcIfaceMtu, 0);
            // Review M17: the dial may have been cancelled (Disconnect) or
            // superseded by a newer connect while it was blocked in the Go core.
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }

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
                if (gen != generation || stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                tunPfd = pfd;
                currentTunFd = pfd.getFileDescriptor();
                ifaceGen++;
                myIfaceGen = ifaceGen;
                activeDnsServers = Collections.unmodifiableList(new ArrayList<>(effective.interfaceServers));
                activeDnsSource = effective.source;
                activeVpnIp = vpnIp;
                activeMtu = mtu;
                activeServerDns = serverDns;
                activeProfileId = profile.id;
                webrtcEstablished = true;
                // tunPfd owns the descriptor now; a later failure must not close it.
                pfd = null;
            }

            WebrtcStats stats = b.stats();
            final long probeRttMs = stats.lastProbeRttMs > 0 ? Math.round(stats.lastProbeRttMs) : -1L;
            rttMs = probeRttMs;
            webrtcReconnects = stats.reconnects;
            final String activeDns = effective.serversDisplay();
            final String activeSource = effective.source;
            final long connectedAt = System.currentTimeMillis();
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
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
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
            registerNetworkCallback();
            startTunReader(gen, myIfaceGen);
            startSampler(gen);
            startPublicIpLookup(gen);
        } catch (Throwable t) {
            closeQuietly(pfd);
            if (gen != generation) {
                // Review M17: this attempt was cancelled or replaced by a newer
                // connect. Its failure must not touch the newer attempt's state.
                try {
                    b.close();
                } catch (Throwable ignored) {
                }
                return;
            }
            if (!stopping) {
                String message;
                if (t instanceof Exception) {
                    message = safeMessage((Exception) t);
                } else {
                    Log.e(TAG, "WebRTC connect failed with " + t, t);
                    message = "Connection failed: " + t;
                }
                failTunnel(message);
            } else {
                try {
                    b.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * Connects in Desync mode (UPN 2.0): the spoofdpi-style DPI bypass. There
     * is no UPN server and no profile: the app brings up the IPv4-only VPN
     * interface (same builder path as WebRTC TUN, so no IPv6 address or route
     * can leak), with the MTU from the tunnel defaults (1100..1500, default
     * 1280) and the DNS server of the Desync settings, and hands the interface
     * to the Go core's user-space TCP/IP stack ({@code Mobile.connectDesync}).
     * Every TCP and UDP socket of that stack is protected with
     * {@code VpnService.protect} through the bridge, so the outer connections
     * leave the device outside the VPN interface.
     *
     * <p>Data path: the TUN reader hands every IPv4 packet read from the fd to
     * {@code DesyncSession.sendTun}, and the core's {@code TunSink} writes its
     * downstream packets back to the fd ({@link #onWebrtcTunPacket}).
     */
    private void runConnectDesync(final Profile profile) {
        final long gen = generation;
        ipv4Only = true;
        final DesyncPrefs desyncPrefs = new DesyncPrefs(this);
        final DesyncConfig dcfg = desyncPrefs.getConfig();
        // Enabled: the configured strategy; disabled: the same settings with
        // mode "off" (ClientHello written untouched).
        final String configJson = desyncPrefs.connectConfigJson();
        final String vpnIp = DESYNC_VPN_IP;
        final int mtu = WebrtcInterfacePolicy.clampMtu(new TunnelPrefs(this).getMtu());
        final String dns = DnsConfig.isValidIpv4(dcfg.dns) ? dcfg.dns.trim() : FALLBACK_DNS;
        final String profileName = DESYNC_PROFILE_NAME;
        final String profileId = profile == null ? "" : profile.id;
        final WebrtcBridge b = new WebrtcBridge(this, new WebrtcBridge.Listener() {
            @Override
            public void onWebrtcState(String state, String stage, String detail) {
                onDesyncStateEvent(gen, state, stage, detail);
            }

            @Override
            public void onTunPacket(byte[] packet) {
                onWebrtcTunPacket(gen, packet);
            }
        });
        synchronized (lock) {
            if (gen != generation || stopping || !active) {
                // A newer connect or a disconnect replaced this attempt (review M17).
                return;
            }
            bridge = b;
        }
        ParcelFileDescriptor pfd = null;
        try {
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
            // Interface first: the Go stack starts writing to the TUN fd as soon
            // as ConnectDesync returns, and the TUN reader starts right after.
            pfd = establishInterface(vpnIp, mtu, Collections.singletonList(dns));
            if (pfd == null) {
                throw new IOException("Android did not grant the VPN interface. Connect again and accept the VPN request.");
            }
            final long myIfaceGen;
            synchronized (lock) {
                if (gen != generation || stopping || !active) {
                    throw new IOException("Connection cancelled.");
                }
                tunPfd = pfd;
                currentTunFd = pfd.getFileDescriptor();
                ifaceGen++;
                myIfaceGen = ifaceGen;
                activeDnsServers = Collections.unmodifiableList(new ArrayList<>(Collections.singletonList(dns)));
                activeDnsSource = "desync";
                activeVpnIp = vpnIp;
                activeMtu = mtu;
                activeServerDns = dns;
                activeProfileId = profileId;
                // tunPfd owns the descriptor now; a later failure must not close it.
                pfd = null;
            }
            Log.i(TAG, "Desync connect: core=" + WebrtcBridge.coreVersion() + " mtu=" + mtu + " dns=" + dns
                    + " enabled=" + desyncPrefs.isEnabled() + " config=" + configJson);
            b.connectDesync(configJson, mtu);
            if (gen != generation || stopping || !active) {
                throw new IOException("Connection cancelled.");
            }
            final long connectedAt = System.currentTimeMillis();
            TunnelState.update(s -> {
                s.status = TunnelState.Status.DATA_PLANE_OPERATIONAL;
                s.message = "Connected — Desync DPI bypass active";
                s.stage = "";
                s.profileName = profileName;
                s.vpnIp = vpnIp;
                s.publicIp = "";
                s.dataPathState = TunnelState.DATA_PATH_CHECKING;
                s.transport = TRANSPORT_DESYNC;
                s.mtu = mtu;
                s.dns = dns;
                s.dnsSource = "desync";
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
                s.connectedAt = connectedAt;
            });
            updateNotification(profileName + " • " + vpnIp);
            Log.i(TAG, "Desync session operational: ip=" + vpnIp + " mtu=" + mtu + " dns=" + dns
                    + " config=" + configJson);
            startTunReader(gen, myIfaceGen);
            startSampler(gen);
            startPublicIpLookup(gen);
        } catch (Throwable t) {
            closeQuietly(pfd);
            if (gen != generation) {
                // Review M17: this attempt was cancelled or replaced by a newer
                // connect. Its failure must not touch the newer attempt's state.
                try {
                    b.close();
                } catch (Throwable ignored) {
                }
                return;
            }
            if (!stopping) {
                String message;
                if (t instanceof Exception) {
                    message = safeMessage((Exception) t);
                } else {
                    Log.e(TAG, "Desync connect failed with " + t, t);
                    message = "Connection failed: " + t;
                }
                failTunnel(message);
            } else {
                try {
                    b.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /**
     * Handles a state event of the Desync session. Runs on a Go goroutine,
     * never the main thread. The Go core reports data_plane_operational with
     * stage "desync" once the stack is running, error with stage
     * "connect_failed" when it could not start, and disconnected when the
     * session is closed.
     */
    private void onDesyncStateEvent(long gen, String state, String stage, String detail) {
        if (stopping || gen != generation || !active || !desyncMode) {
            return;
        }
        String st = state == null ? "" : state.trim();
        if (WebrtcState.STATE_ERROR.equals(st)) {
            String d = detail == null ? "" : detail.trim();
            failTunnel(d.isEmpty() ? "Desync could not start the DPI bypass." : "Desync failed: " + d + ".");
        } else if (WebrtcState.STATE_DISCONNECTED.equals(st)) {
            if (!stopping) {
                failTunnel("The Desync session ended unexpectedly.");
            }
        } else if (WebrtcState.STATE_DATA_PLANE_OPERATIONAL.equals(st)) {
            // Connected: runConnectDesync publishes the operational state once
            // the VPN interface and the TUN reader are in place.
            Log.i(TAG, "Desync stack operational: " + (detail == null ? "" : detail));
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
                // Review M18: the server now sends to the new address while the
                // old interface is still up, so every packet would be dropped.
                // Fail loudly instead of leaving a dead tunnel behind.
                Log.w(TAG, "WebRTC reconnect assigned " + newIp + " but the VPN interface could not be rebuilt");
                failTunnel("Reconnect assigned a new tunnel address (" + newIp
                        + ") but Android could not rebuild the VPN interface. Reconnect to try again.");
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
            underlyingNetworks.clear();
            ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    if (network == null) {
                        return;
                    }
                    underlyingNetworks.add(network);
                    handleBestUnderlyingNetworkChanged();
                }
                @Override
                public void onLost(Network network) {
                    if (network == null) {
                        return;
                    }
                    underlyingNetworks.remove(network);
                    handleBestUnderlyingNetworkChanged();
                }
                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    if (network != null) {
                        underlyingNetworks.add(network);
                    }
                    handleBestUnderlyingNetworkChanged();
                }
                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                    if (network != null) {
                        underlyingNetworks.add(network);
                    }
                    handleBestUnderlyingNetworkChanged();
                }
                @Override
                public void onUnavailable() {
                    handleBestUnderlyingNetworkChanged();
                }
            };
            Handler handler = new Handler(Looper.getMainLooper());
            if (Build.VERSION.SDK_INT >= 31) {
                // Review H14: only the single best network is reported, so the
                // tunnel is never moved to a secondary network while the best
                // one is up, and a handover arrives as onLost + onAvailable.
                cm.registerBestMatchingNetworkCallback(request, cb, handler);
            } else {
                cm.registerNetworkCallback(request, cb, handler);
            }
            networkCallback = cb;
        } catch (Throwable t) {
            Log.w(TAG, "network callback registration failed: " + t.getMessage());
        }
    }

    private void unregisterNetworkCallback() {
        ConnectivityManager.NetworkCallback cb = networkCallback;
        networkCallback = null;
        underlyingNetworks.clear();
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
     *
     * <p>Review H14: the candidate networks come from the callback's tracked
     * set (onAvailable / onLost / onCapabilitiesChanged) and the best one is
     * chosen explicitly, so a secondary network that is merely reported never
     * steals the session, and losing the network we are bound to is noticed
     * even when another network was already known.
     */
    private void handleBestUnderlyingNetworkChanged() {
        if (!ipv4Only || stopping || !active || !webrtcEstablished) {
            return;
        }
        WebrtcBridge b = bridge;
        if (b == null) {
            return;
        }
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return;
        }
        Network[] snapshot;
        synchronized (underlyingNetworks) {
            snapshot = underlyingNetworks.toArray(new Network[0]);
        }
        int[] scores = new int[snapshot.length];
        for (int i = 0; i < snapshot.length; i++) {
            NetworkCapabilities caps;
            try {
                caps = cm.getNetworkCapabilities(snapshot[i]);
            } catch (Throwable t) {
                caps = null;
            }
            if (caps == null || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                scores[i] = UnderlyingNetworkPolicy.UNUSABLE;
                continue;
            }
            scores[i] = UnderlyingNetworkPolicy.score(
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR));
        }
        UnderlyingNet info = null;
        for (int attempt = 0; attempt < snapshot.length; attempt++) {
            int idx = UnderlyingNetworkPolicy.bestIndex(scores);
            if (idx < 0) {
                break;
            }
            UnderlyingNet candidate = describeNetwork(snapshot[idx]);
            if (candidate != null) {
                info = candidate;
                break;
            }
            // The best-scored network has no IPv4 address yet; try the next one.
            scores[idx] = UnderlyingNetworkPolicy.UNUSABLE;
        }
        if (info == null) {
            // No usable physical IPv4 network right now (e.g. between Wi-Fi and
            // mobile data). Keep the current session; onAvailable redials when
            // a network returns.
            Log.i(TAG, "No usable physical IPv4 network right now; keeping the current session");
            return;
        }
        String newNetworkKey = NetworkKeys.of(info.ifaceName, info.gateway, info.localIp);
        if (info.localIp.equals(webrtcLocalIp) && info.ifaceIndex == webrtcIfaceIndex
                && info.ifaceName.equals(webrtcIfaceName) && newNetworkKey.equals(webrtcNetworkKey)) {
            return;
        }
        webrtcLocalIp = info.localIp;
        webrtcIfaceName = info.ifaceName;
        webrtcIfaceIndex = info.ifaceIndex;
        webrtcIfaceMtu = info.ifaceMtu;
        webrtcNetworkKey = newNetworkKey;
        Log.i(TAG, "Underlying network changed: local=" + info.localIp + " iface=" + info.ifaceName
                + " index=" + info.ifaceIndex + " mtu=" + info.ifaceMtu + " network=" + newNetworkKey
                + "; redialing WebRTC session");
        try {
            b.redialOnNetwork(info.localIp, info.ifaceName, info.ifaceIndex, info.ifaceMtu, newNetworkKey);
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
            out.gateway = defaultIpv4Gateway(lp);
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

    /**
     * The IPv4 default gateway of a network from its LinkProperties routes, or
     * "" when the network has no IPv4 default route (or the route is directly
     * connected with no gateway). Used only for the endpoint-memory network
     * key; it never affects routing.
     */
    private static String defaultIpv4Gateway(LinkProperties lp) {
        if (lp == null) {
            return "";
        }
        try {
            for (RouteInfo route : lp.getRoutes()) {
                if (route == null || !route.isDefaultRoute()) {
                    continue;
                }
                InetAddress gw = route.getGateway();
                if (gw instanceof Inet4Address && !gw.isAnyLocalAddress()) {
                    return gw.getHostAddress();
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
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
            // WebRTC (upn://v2): IPv4-only interface. MTU stays in 1100..1500
            // (1280 default),
            // there is no IPv6 address, no IPv6 route and no allowFamily(AF_INET6),
            // so the kernel assigns no IPv6 address and apps use IPv4 through the
            // tunnel. DNS servers go through the tunnel (server gateway / :53 proxy).
            //
            // Desync: the core's user-space stack is IPv4-only as well, but the
            // interface additionally captures IPv6 into a black-hole sink
            // address (fd00:7570:6e::2, ::/0 or 2000::/3 with Bypass LAN) and
            // the TUN reader drops it, so IPv6 traffic on mobile networks with
            // native IPv6 cannot bypass Desync through the physical network.
            final boolean desync = desyncMode;
            Builder builder = new Builder();
            builder.setSession(desync ? "UPN Desync" : "UPN");
            builder.setMtu(WebrtcInterfacePolicy.effectiveMtu(mtu, tunnelPrefs.getMtu()));
            builder.addAddress(vpnIp, 32);
            for (String cidr : WebrtcInterfacePolicy.routes(bypassLan, ROUTED_IPV4)) {
                addRouteCidr(builder, cidr);
            }
            if (desync) {
                try {
                    builder.addAddress(IPV6_SINK_ADDRESS, 128);
                    if (bypassLan) {
                        builder.addRoute("2000::", 3);
                    } else {
                        builder.addRoute("::", 0);
                    }
                } catch (Exception e) {
                    Log.w(TAG, "Desync IPv6 leak protection route could not be added: " + e.getMessage());
                }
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
        if (overrideMtu >= WebrtcInterfacePolicy.MIN_MTU && overrideMtu <= WebrtcInterfacePolicy.MAX_MTU
                && overrideMtu < effectiveMtu) {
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
                // WebRTC: socket counters come from the Go core's session stats.
                refreshWebrtcCounters();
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
                    // Review M10: closing the TUN interface here would hand every
                    // app back to the direct connection without notice. Keep the
                    // interface (so nothing leaks while the core retries) and
                    // report the data path as failed instead of disconnecting.
                    Log.w(TAG, "Outbound traffic sent but nothing received from server after 10s; "
                            + "keeping the interface up and reporting the data path as failed");
                    final String stalled = desyncMode
                            ? "Connected, but no traffic is coming back through the Desync stack. "
                                    + "The tunnel stays up; if it persists, check the Desync settings."
                            : "Connected, but the server is not returning any traffic through the WebRTC tunnel. "
                                    + "The tunnel stays up while it retries; if it persists the server may be dropping tun packets.";
                    TunnelState.update(s -> {
                        if (!TunnelState.isOperational(s.status)) {
                            return;
                        }
                        s.message = stalled;
                        s.dataPathState = TunnelState.DATA_PATH_FAILED;
                    });
                    updateNotification("UPN: no traffic from the server");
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
                    s.rttMs = rttMs;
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
     * Verifies the data path after the handshake by asking
     * https://api.ip.sb/geoip which address it sees (JSON "ip" field, no
     * success flag). Runs on its own thread and retries with backoff, because
     * the freshly established VPN network may not be bound to this UID yet and
     * a carrier can answer DNS with a hijacked address (10.10.34.36), which
     * the probe rejects as non-public.
     */
    private void startPublicIpLookup(final long gen) {
        final String prefix = "Connected";
        Thread worker = new Thread(() -> {
            try {
                // Let netd bind the freshly established VPN network to this UID
                // first; DNS queries sent before that leave over the carrier
                // and can be answered with a hijacked address.
                if (!sleepWhileActive(gen, DATA_PATH_INITIAL_DELAY_MS)) {
                    return;
                }
                String lastError = "public-IP service not reachable";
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
                    // Return traffic proves the tunnel works even when the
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


    /** Starts the TUN reader for the given interface and tunnel generations. */
    private void startTunReader(final long tunnelGen, final long myIfaceGen) {
        startWebrtcTunReader(tunnelGen, myIfaceGen);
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
        // Review M17: abort a connect that is still waiting for the server so
        // its worker exits promptly instead of holding the Go core.
        WebrtcBridge.cancelConnect();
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
                s.pingPending = false;
                s.pingOk = false;
                s.pingRttMs = -1;
                s.pingMessage = "";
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
            s.message = message + KILL_SWITCH_HINT;
            s.stage = "";
            s.vpnIp = "";
            s.publicIp = "";
            s.dataPathState = TunnelState.DATA_PATH_CHECKING;
            s.dns = "";
            s.dnsSource = "";
            s.dnsError = "";
            s.pingPending = false;
            s.pingOk = false;
            s.pingRttMs = -1;
            s.pingMessage = "";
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
        desyncMode = false;
        if (b != null) {
            try {
                b.close();
            } catch (Throwable t) {
                Log.e(TAG, "failed to close WebRTC session", t);
            }
        }
        ParcelFileDescriptor pfd;
        synchronized (lock) {
            pfd = tunPfd;
            tunPfd = null;
            currentTunFd = null;
            ifaceGen++;
        }
        closeQuietly(pfd);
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

}
