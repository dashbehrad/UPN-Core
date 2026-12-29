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
        CONNECTING,
        CONNECTED,
        ERROR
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
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static Snapshot current = new Snapshot();

    private TunnelState() {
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
        MAIN.post(() -> {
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
