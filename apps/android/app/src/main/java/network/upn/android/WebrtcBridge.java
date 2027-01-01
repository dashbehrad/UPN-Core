package network.upn.android;

import android.net.VpnService;
import android.util.Log;

import java.io.File;
import java.io.IOException;

import mobile.Config;
import mobile.Events;
import mobile.Mobile;
import mobile.Protector;
import mobile.Session;
import mobile.Stream;
import mobile.TunSink;

/**
 * Thin Java wrapper around the gomobile-bound Go core ({@code mobile.aar},
 * package {@code mobile}, built from core/go/mobile).
 *
 * <p>Every outer socket the Go core opens is passed to
 * {@link VpnService#protect(int)} through the {@link Protector} callback, so
 * the WebRTC UDP traffic never loops back into our own TUN interface.
 *
 * <p>No policy lives here: MTU bounds, state names and JSON parsing are in the
 * pure-Java helpers ({@link WebrtcInterfacePolicy}, {@link WebrtcState},
 * {@link WebrtcStats}, {@link WebrtcImporter}) so they can be unit tested
 * without the native library.
 */
final class WebrtcBridge {
    private static final String TAG = "WebrtcBridge";

    /** File the Go core learns the per-network endpoint memory in (app filesDir). */
    static final String ENDPOINT_MEMORY_FILE = "endpoint-memory.json";

    /** Callbacks from the Go core. Invoked on Go goroutines, never the main thread. */
    interface Listener {
        /** One of the {@code WebrtcState.STATE_*} names with its stage and detail. */
        void onWebrtcState(String state, String stage, String detail);

        /** An IPv4 packet decapsulated from the tun channel, ready for the TUN fd. */
        void onTunPacket(byte[] packet);
    }

    private final VpnService service;
    private final Listener listener;
    private volatile Session session;
    private volatile boolean closed;
    /** Network key of the active physical network (NetworkKeys.of(...)); empty lets Go derive it. */
    private volatile String networkKey = "";

    WebrtcBridge(VpnService service, Listener listener) {
        this.service = service;
        this.listener = listener;
    }

    /**
     * Aborts a {@link #connect} that is still waiting for the server (review
     * M17). Called on Disconnect so the old dial stops promptly instead of
     * holding the Go core until the AUTH timeout; the cancelled call throws
     * "mobile: connect cancelled".
     */
    static void cancelConnect() {
        try {
            Mobile.cancelConnect();
        } catch (Throwable t) {
            Log.w(TAG, "cancelConnect failed: " + t.getMessage());
        }
    }
    /** Product core version reported by the Go library (expected "1.0"). */
    static String coreVersion() {
        try {
            return Mobile.version();
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * Default Smart TUN settings JSON of the Go core, the Android defaults:
     * {"strategy":"disorder","handshake_mtu":64,"fake_ttl":4,"junk_count":0}.
     */
    static String defaultSmartTunConfigJson() {
        try {
            return Mobile.defaultSmartTunConfigJSON();
        } catch (Throwable t) {
            Log.w(TAG, "defaultSmartTunConfigJSON failed: " + t.getMessage());
            return "";
        }
    }

    /**
     * Validates and normalises Smart TUN settings JSON through the Go core:
     * unset fields take their defaults, the strategy is trimmed and
     * lower-cased, numbers are clamped. Empty input returns the Android
     * defaults. Throws when the settings are invalid (malformed JSON or an
     * unknown strategy); the exception message names the offending field.
     */
    static String normalizeSmartTunConfigJson(String configJson) throws Exception {
        return Mobile.normalizeSmartTunConfigJSON(configJson == null ? "" : configJson);
    }

    /**
     * Runs the "Test" button of the Smart TUN settings: opens a real WebRTC
     * session to the server of {@code profileJson} with the given Smart TUN
     * settings, proves the data plane with the in-tunnel probe and closes the
     * test session again. Returns the Go core's JSON
     * {"ok":bool,"rtt_ms":int,"stage":string,"detail":string}; every failure is
     * reported as ok=false, never as an exception. The test's outer UDP socket
     * is not protected, so call it only while the VPN interface is down.
     */
    static String testSmartTun(String profileJson, String configJson, long timeoutMs) {
        return Mobile.testSmartTun(profileJson == null ? "" : profileJson,
                configJson == null ? "" : configJson, (int) timeoutMs);
    }

    /**
     * Imports a upn://v2 configuration through the Go core (signature check,
     * decryption, validation) and returns the JSON import summary.
     */
    static String importProfileJson(String uri, String password) throws Exception {
        return Mobile.importProfile(uri, password);
    }

    /**
     * Names the active physical network for the endpoint memory, e.g.
     * {@code "wlan0:192.168.1.1"} (see {@link NetworkKeys#of}). The Go core
     * learns which server endpoint works on each network under this key.
     */
    void setNetworkKey(String key) {
        networkKey = key == null ? "" : key.trim();
    }

    /**
     * Opens a WebRTC session: dials the server, authenticates on ctrl, proves
     * the data plane with an in-tunnel probe and returns once the session is
     * operational. Progress is reported through the listener.
     *
     * @param localIP    IPv4 address of the physical interface the outer UDP socket must use
     * @param ifaceName  name of that interface (e.g. "wlan0"); empty lets the OS choose
     * @param ifaceIndex index of that interface (0 = unknown)
     * @param ifaceMtu   MTU of that interface (0 = unknown)
     * @param mtu        tunnel MTU override (0 = profile MTU, clamped to 1100..1500)
     * @param smartTunConfigJson Smart TUN settings JSON ({"strategy","handshake_mtu","fake_ttl","junk_count"}).
     *                   Non-empty runs Smart TUN: the DTLS handshake is fragmented and reshaped on
     *                   the way to the server (strategy "off" sends it untouched). Empty is plain
     *                   WebRTC TUN.
     */
    void connect(String profileJson, String localIP, String ifaceName, int ifaceIndex, int ifaceMtu, int mtu,
            String smartTunConfigJson) throws Exception {
        Config cfg = baseConfig();
        cfg.setLocalIP(localIP == null ? "" : localIP);
        cfg.setInterfaceName(ifaceName == null ? "" : ifaceName);
        cfg.setInterfaceIndex(ifaceIndex);
        cfg.setInterfaceMTU(ifaceMtu);
        cfg.setMTU(mtu);
        // Endpoint memory: learned per network in the app's private files dir,
        // with the user's manual endpoint lock from the settings screen.
        cfg.setMemoryPath(new File(service.getFilesDir(), ENDPOINT_MEMORY_FILE).getAbsolutePath());
        cfg.setNetworkKey(networkKey);
        cfg.setEndpointLock(new TunnelPrefs(service).getEndpointLock());
        cfg.setClientHelloProfile(new TunnelPrefs(service).getClientHelloProfile());
        String smartTun = smartTunConfigJson == null ? "" : smartTunConfigJson.trim();
        if (!smartTun.isEmpty()) {
            cfg.setSmartTunConfig(smartTun);
        }
        Session s = Mobile.connect(profileJson, cfg);
        session = s;
        if (closed) {
            closeSession(s);
            throw new IOException("WebRTC session closed while connecting.");
        }
    }

    /** The shared callbacks of a session: VpnService.protect, state events and the TUN sink. */
    private Config baseConfig() {
        Config cfg = new Config();
        cfg.setProtector(new Protector() {
            @Override
            public boolean protect(long fd) {
                return protectFd(fd);
            }
        });
        cfg.setEvents(new Events() {
            @Override
            public void onState(String state, String stage, String detail) {
                if (!closed) {
                    try {
                        listener.onWebrtcState(state, stage, detail);
                    } catch (Throwable t) {
                        Log.e(TAG, "state listener failed", t);
                    }
                }
            }
        });
        cfg.setTunSink(new TunSink() {
            @Override
            public void onTunPacket(byte[] packet) {
                if (!closed) {
                    try {
                        listener.onTunPacket(packet);
                    } catch (Throwable t) {
                        Log.e(TAG, "tun sink failed", t);
                    }
                }
            }
        });
        return cfg;
    }

    private boolean protectFd(long fd) {
        if (fd < 0 || fd > Integer.MAX_VALUE) {
            return false;
        }
        try {
            return service.protect((int) fd);
        } catch (Throwable t) {
            Log.w(TAG, "VpnService.protect failed for fd " + fd + ": " + t.getMessage());
            return false;
        }
    }

    /** Session summary (vpn_ip, mtu, dns, gateway, endpoint); empty when not connected. */
    WebrtcStats.Info info() {
        Session s = session;
        if (s == null) {
            return new WebrtcStats.Info();
        }
        try {
            return WebrtcStats.Info.parse(s.info());
        } catch (Exception e) {
            Log.w(TAG, "info failed: " + e.getMessage());
            return new WebrtcStats.Info();
        }
    }

    /** Session counters parsed from the Go core's stats JSON. */
    WebrtcStats stats() {
        Session s = session;
        if (s == null) {
            return WebrtcStats.parse("{}");
        }
        try {
            return WebrtcStats.parse(s.stats());
        } catch (Exception e) {
            Log.w(TAG, "stats failed: " + e.getMessage());
            return WebrtcStats.parse("{}");
        }
    }

    /**
     * Sends one IPv4 packet read from the TUN interface to the active WebRTC
     * session (Smart TUN and plain WebRTC TUN share the same tunnel; only the
     * DTLS handshake differs).
     */
    void sendTun(byte[] packet) throws Exception {
        Session s = session;
        if (s == null) {
            throw new IOException("WebRTC session is not connected.");
        }
        s.sendTun(packet);
    }

    /**
     * Tells the Go core that the device's active network changed: the outer
     * socket is rebound to the new local address/interface and the session is
     * resumed with the same tunnel address. Progress arrives through the
     * listener (reconnecting → … → data_plane_operational with resumed=true).
     */
    void redial(String localIP, String ifaceName, int ifaceIndex, int ifaceMtu) throws Exception {
        Session s = session;
        if (s == null) {
            return;
        }
        s.redial(localIP == null ? "" : localIP, ifaceName == null ? "" : ifaceName, ifaceIndex, ifaceMtu);
    }

    /**
     * Like {@link #redial} but also switches the endpoint-memory bucket to the
     * new network (Wi-Fi to mobile data and back): the endpoints that worked on
     * the new network are tried first when the session resumes.
     */
    void redialOnNetwork(String localIP, String ifaceName, int ifaceIndex, int ifaceMtu, String newNetworkKey)
            throws Exception {
        if (newNetworkKey != null && !newNetworkKey.trim().isEmpty()) {
            networkKey = newNetworkKey.trim();
        }
        Session s = session;
        if (s == null) {
            return;
        }
        s.redialOnNetwork(localIP == null ? "" : localIP, ifaceName == null ? "" : ifaceName, ifaceIndex, ifaceMtu,
                networkKey);
    }

    /** Resolves an IPv4 address through the tunnel's dns channel; returns the JSON array string. */
    String resolve(String name) throws Exception {
        Session s = session;
        if (s == null) {
            throw new IOException("WebRTC session is not connected.");
        }
        return s.resolve(name, 1);
    }

    /**
     * Runs one in-tunnel ping through the Go core's data-plane ping and
     * returns the measured round-trip time in milliseconds.
     *
     * <p>Unlike the old diagnostics probe (which only tried a TCP connect to
     * the public endpoint), this travels inside the established WebRTC session,
     * so it succeeds whenever the tunnel is actually carrying traffic.
     *
     * @param timeoutMs how long the core waits for the reply before failing
     */
    long ping(long timeoutMs) throws Exception {
        Session s = session;
        if (s == null) {
            throw new IOException("WebRTC session is not connected.");
        }
        return s.ping(timeoutMs);
    }

    /** Opens an s-N stream to target ("host:port"); used by the local proxy mode, not the TUN path. */
    Stream openStream(String target) throws Exception {
        Session s = session;
        if (s == null) {
            throw new IOException("WebRTC session is not connected.");
        }
        return s.openStream(target);
    }

    /** Closes the session and releases the Go core's sockets. Safe to call more than once. */
    void close() {
        closed = true;
        Session s = session;
        session = null;
        closeSession(s);
    }

    private static void closeSession(Session s) {
        if (s == null) {
            return;
        }
        try {
            s.close();
        } catch (Throwable t) {
            Log.w(TAG, "session close failed: " + t.getMessage());
        }
    }
}
