package network.upn.android;

import java.util.Locale;

/**
 * Pure-Java formatting and error classification for the tunnel ping
 * (the "Ping" button on the home screen).
 *
 * <p>Kept free of Android types so it can be unit tested on the JVM. The
 * service runs the real ping through the Go core and publishes the outcome in
 * {@link TunnelState.Snapshot} ({@code pingPending}, {@code pingMessage},
 * {@code pingRttMs}); the activity only renders it through this helper.
 */
final class PingResult {
    /** Nothing has been pinged yet (or the tunnel went down and the result was reset). */
    static final String IDLE = "—";
    /** The ping button was pressed while no tunnel session is up. */
    static final String NOT_CONNECTED = "Not connected";
    /** The ping button was pressed while the tunnel is still connecting. */
    static final String CONNECTING = "Still connecting…";
    /** The ping button was pressed in Desync mode, which has no tunnel session to ping. */
    static final String NOT_AVAILABLE_DESYNC = "Ping is only available in WebRTC TUN mode";
    /** The ping did not complete within {@link #TIMEOUT_MS}. */
    static final String TIMEOUT = "Ping timed out";
    /** The ping failed for another reason. */
    static final String FAILED = "Ping failed";
    /** A ping is in flight. */
    static final String PENDING = "Pinging…";
    /** No round-trip time measured. */
    static final long NO_RTT = -1L;

    /** How long a single ping waits for its reply before reporting {@link #TIMEOUT}. */
    static final long TIMEOUT_MS = 4000L;

    /** Row colour states, mapped to colours by the activity. */
    static final int STATE_IDLE = 0;
    static final int STATE_PENDING = 1;
    static final int STATE_OK = 2;
    static final int STATE_ERROR = 3;

    private PingResult() {
    }

    /** Formats a measured round-trip time; {@link #NO_RTT} or less renders as {@link #IDLE}. */
    static String formatRtt(long rttMs) {
        if (rttMs < 0) {
            return IDLE;
        }
        if (rttMs == 0) {
            return "<1 ms";
        }
        return rttMs + " ms";
    }

    /**
     * Turns a raw failure message from the Go core (or a bridge exception) into
     * a short, user-facing ping result. Never returns an empty string.
     */
    static String describeError(String raw) {
        String text = raw == null ? "" : raw.trim();
        if (text.isEmpty()) {
            return FAILED;
        }
        String lower = text.toLowerCase(Locale.ROOT);
        if (lower.contains("not connected") || lower.contains("no session") || lower.contains("closed")
                || lower.contains("not active")) {
            return NOT_CONNECTED;
        }
        if (lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline")) {
            return TIMEOUT;
        }
        if (lower.contains("cancel")) {
            return "Ping cancelled";
        }
        // Keep the row readable: one line, no "Exception:" prefixes.
        int colon = text.lastIndexOf(": ");
        if (colon >= 0 && colon + 2 < text.length()) {
            text = text.substring(colon + 2).trim();
        }
        text = text.replace('\n', ' ').replace('\r', ' ').trim();
        if (text.isEmpty()) {
            return FAILED;
        }
        return FAILED + ": " + text;
    }

    /**
     * Text shown in the ping row: the in-flight state, then the last ping
     * result, then the last button-ping round-trip time, then the live
     * connect-time probe RTT the service keeps updating.
     */
    static String rowText(boolean pending, String message, long pingRttMs, long connectRttMs) {
        if (pending) {
            return PENDING;
        }
        String msg = message == null ? "" : message.trim();
        if (!msg.isEmpty()) {
            return msg;
        }
        if (pingRttMs >= 0) {
            return formatRtt(pingRttMs);
        }
        return formatRtt(connectRttMs);
    }

    /** Colour state for the ping row. */
    static int stateOf(boolean pending, String message, long pingRttMs, long connectRttMs) {
        if (pending) {
            return STATE_PENDING;
        }
        String msg = message == null ? "" : message.trim();
        if (!msg.isEmpty()) {
            return STATE_ERROR;
        }
        if (pingRttMs >= 0 || connectRttMs >= 0) {
            return STATE_OK;
        }
        return STATE_IDLE;
    }
}
