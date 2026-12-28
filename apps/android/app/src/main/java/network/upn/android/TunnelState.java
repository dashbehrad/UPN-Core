package network.upn.android;

import android.os.Handler;
import android.os.Looper;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public final class TunnelState {
    public enum Status {
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
        ERROR
    }

    public static final class Snapshot {
        public Status status = Status.DISCONNECTED;
        public String message = "";
        public String profileName = "";
        public String vpnIp = "";
        public String publicIp = "";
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
                listener.onTunnelStateChanged(copy);
            }
        });
    }

    public static void addListener(Listener listener) {
        LISTENERS.add(listener);
        listener.onTunnelStateChanged(get());
    }

    public static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }
}
