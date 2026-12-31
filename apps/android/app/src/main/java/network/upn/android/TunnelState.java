package network.upn.android;

import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public final class TunnelState {
    private static final String TAG = "TunnelState";

    public enum Status {
        DISCONNECTED,
        /** Legacy (v1 TCP/WSS) connect in progress. */
        CONNECTING,
        /** Legacy (v1) tunnel up. */
        CONNECTED,
        /** WebRTC (v2): the server answered a STUN check on the derived ICE ufrag. */
        ENDPOINT_REACHABLE,
        /** WebRTC (v2): DTLS/SCTP is up and AUTH is in flight. */
        SESSION_ESTABLISHING,
        /** WebRTC (v2): ctrl AUTH_OK received, data channels opening. */
        AUTHENTICATED,
        /** WebRTC (v2): TUN interface established and the data plane is operational. */
        DATA_PLANE_OPERATIONAL,
        /** WebRTC (v2): a network change or ICE failure triggered a redial; the session resumes. */
        RECONNECTING,
        ERROR
    }

    /** True while a connect attempt is still in progress (either transport). */
    public static boolean isConnecting(Status s) {
        return s == Status.CONNECTING
                || s == Status.ENDPOINT_REACHABLE
                || s == Status.SESSION_ESTABLISHING
                || s == Status.AUTHENTICATED;
    }

    /** True when the tunnel is up (legacy CONNECTED or WebRTC DATA_PLANE_OPERATIONAL). */
    public static boolean isOperational(Status s) {
        return s == Status.CONNECTED || s == Status.DATA_PLANE_OPERATIONAL;
    }

    /** True when the WebRTC session is redialing after a network change. */
    public static boolean isReconnecting(Status s) {
        return s == Status.RECONNECTING;
    }

    /** True when the service holds a session: connecting, operational or reconnecting. */
    public static boolean isActive(Status s) {
        return isConnecting(s) || isOperational(s) || isReconnecting(s);
    }

    /** The data path check has not finished yet. */
    public static final int DATA_PATH_CHECKING = 0;
    /** A public-IP probe confirmed traffic leaves through the tunnel. */
    public static final int DATA_PATH_VERIFIED = 1;
    /** Probes were inconclusive but return traffic is flowing through the tunnel. */
    public static final int DATA_PATH_ACTIVE = 2;
    /** Every probe failed and no return traffic was seen. */
    public static final int DATA_PATH_FAILED = 3;

    public static final class Snapshot {
        public Status status = Status.DISCONNECTED;
        public String message = "";
        /** WebRTC stage of the last failure ("" unless status == ERROR from the WebRTC core). */
        public String stage = "";
        public String profileName = "";
        public String vpnIp = "";
        public String publicIp = "";
        public int dataPathState = DATA_PATH_CHECKING;
        public int mtu = 0;
        public String dns = "";
        public String dnsSource = "";
        public String transport = "tcp";
        public String dnsError = "";
        public long dnsRevision = 0;
        public long rttMs = -1;
        /** A ping started from the Ping button is in flight. */
        public boolean pingPending = false;
        /** True when the last ping succeeded (its round-trip time is in {@link #pingRttMs}). */
        public boolean pingOk = false;
        /** Round-trip time of the last successful ping, or -1. */
        public long pingRttMs = -1;
        /** Last ping failure text ("Not connected", "Ping timed out", …); empty after a success. */
        public String pingMessage = "";
        /** Bumped on every ping result so the UI can tell results apart. */
        public long pingRevision = 0;
        public long rxBytes = 0;
        public long txBytes = 0;
        public long tunPacketsRead = 0;
        public long socketBytesWritten = 0;
        public long socketBytesRead = 0;
        public long tunPacketsWritten = 0;
        public long rxSpeed = 0;
        public long txSpeed = 0;
        public long connectedAt = 0;

        Snapshot copy() {
            Snapshot s = new Snapshot();
            s.status = status;
            s.message = message;
            s.stage = stage;
            s.profileName = profileName;
            s.vpnIp = vpnIp;
            s.publicIp = publicIp;
            s.dataPathState = dataPathState;
            s.mtu = mtu;
            s.dns = dns;
            s.dnsSource = dnsSource;
            s.transport = transport;
            s.dnsError = dnsError;
            s.dnsRevision = dnsRevision;
            s.rttMs = rttMs;
            s.pingPending = pingPending;
            s.pingOk = pingOk;
            s.pingRttMs = pingRttMs;
            s.pingMessage = pingMessage;
            s.pingRevision = pingRevision;
            s.rxBytes = rxBytes;
            s.txBytes = txBytes;
            s.tunPacketsRead = tunPacketsRead;
            s.socketBytesWritten = socketBytesWritten;
            s.socketBytesRead = socketBytesRead;
            s.tunPacketsWritten = tunPacketsWritten;
            s.rxSpeed = rxSpeed;
            s.txSpeed = txSpeed;
            s.connectedAt = connectedAt;
            return s;
        }
    }

    public interface Listener {
        void onTunnelStateChanged(Snapshot snapshot);
    }

    interface Mutator {
        void apply(Snapshot snapshot);
    }

    private static final Object LOCK = new Object();
    private static final List<Listener> LISTENERS = new CopyOnWriteArrayList<>();
    private static volatile Handler mainHandler;
    private static Snapshot current = new Snapshot();

    private TunnelState() {
    }

    /**
     * The main-looper handler is created lazily so the state enum and helpers can be used
     * from plain JVM unit tests, where no Android looper exists.
     */
    private static Handler main() {
        Handler h = mainHandler;
        if (h == null) {
            synchronized (TunnelState.class) {
                h = mainHandler;
                if (h == null) {
                    h = new Handler(Looper.getMainLooper());
                    mainHandler = h;
                }
            }
        }
        return h;
    }

    public static Snapshot get() {
        synchronized (LOCK) {
            return current.copy();
        }
    }

    static void update(Mutator mutator) {
        final Snapshot copy;
        synchronized (LOCK) {
            mutator.apply(current);
            copy = current.copy();
        }
        main().post(() -> {
            for (Listener listener : LISTENERS) {
                try {
                    listener.onTunnelStateChanged(copy);
                } catch (Throwable t) {
                    // A UI callback must never take the process down with it.
                    Log.e(TAG, "tunnel state listener failed", t);
                }
            }
        });
    }

    public static void addListener(Listener listener) {
        LISTENERS.add(listener);
        try {
            listener.onTunnelStateChanged(get());
        } catch (Throwable t) {
            Log.e(TAG, "tunnel state listener failed on registration", t);
        }
    }

    public static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }
}
