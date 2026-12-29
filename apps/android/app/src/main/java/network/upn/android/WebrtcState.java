package network.upn.android;

/**
 * Maps the state names emitted by the Go core ({@code mobile.Mobile.State*})
 * onto {@link TunnelState.Status} and onto text the UI and notification can
 * show. Pure Java so it is unit tested on the host JVM.
 */
final class WebrtcState {
    // State names, identical to the constants in core/go/mobile/mobile.go.
    static final String STATE_ENDPOINT_REACHABLE = "endpoint_reachable";
    static final String STATE_SESSION_ESTABLISHING = "session_establishing";
    static final String STATE_AUTHENTICATED = "authenticated";
    static final String STATE_DATA_PLANE_OPERATIONAL = "data_plane_operational";
    static final String STATE_RECONNECTING = "reconnecting";
    static final String STATE_DISCONNECTED = "disconnected";
    static final String STATE_ERROR = "error";

    // Failure stages carried by the "error" event and by reconnecting events.
    static final String STAGE_CONNECT_FAILED = "connect_failed";
    static final String STAGE_AUTH_FAILED = "auth_failed";
    static final String STAGE_PROBE_FAILED = "probe_failed";

    private WebrtcState() {
    }

    /** Returns the tunnel status for a Go state name, or null for an unknown name. */
    static TunnelState.Status statusFor(String goState) {
        if (goState == null) {
            return null;
        }
        switch (goState.trim()) {
            case STATE_ENDPOINT_REACHABLE:
                return TunnelState.Status.ENDPOINT_REACHABLE;
            case STATE_SESSION_ESTABLISHING:
                return TunnelState.Status.SESSION_ESTABLISHING;
            case STATE_AUTHENTICATED:
                return TunnelState.Status.AUTHENTICATED;
            case STATE_DATA_PLANE_OPERATIONAL:
                return TunnelState.Status.DATA_PLANE_OPERATIONAL;
            case STATE_RECONNECTING:
                return TunnelState.Status.RECONNECTING;
            case STATE_DISCONNECTED:
                return TunnelState.Status.DISCONNECTED;
            case STATE_ERROR:
                return TunnelState.Status.ERROR;
            default:
                return null;
        }
    }

    /** Short progress text for a Go state name ("" when there is nothing to show). */
    static String statusMessage(String goState) {
        if (goState == null) {
            return "";
        }
        switch (goState.trim()) {
            case STATE_ENDPOINT_REACHABLE:
                return "Server reachable — establishing session…";
            case STATE_SESSION_ESTABLISHING:
                return "Establishing secure session…";
            case STATE_AUTHENTICATED:
                return "Authenticated — bringing up the tunnel…";
            case STATE_DATA_PLANE_OPERATIONAL:
                return "Connected — WebRTC session operational";
            case STATE_RECONNECTING:
                return "Network changed — reconnecting…";
            case STATE_DISCONNECTED:
                return "Disconnected";
            case STATE_ERROR:
                return "WebRTC session failed";
            default:
                return "";
        }
    }

    /** Human text for a failure stage. */
    static String stageLabel(String stage) {
        if (stage == null) {
            return "";
        }
        switch (stage.trim()) {
            case STAGE_CONNECT_FAILED:
                return "could not reach the server";
            case STAGE_AUTH_FAILED:
                return "authentication failed";
            case STAGE_PROBE_FAILED:
                return "data path probe failed";
            default:
                return stage.trim();
        }
    }

    /** Message shown when the Go core reports the "error" state. */
    static String errorMessage(String stage, String detail) {
        String label = stageLabel(stage);
        String d = detail == null ? "" : detail.trim();
        if (label.isEmpty()) {
            return d.isEmpty() ? "WebRTC session failed." : "WebRTC session failed: " + d;
        }
        if (d.isEmpty()) {
            return "WebRTC session failed: " + label + ".";
        }
        return "WebRTC session failed: " + label + " (" + d + ").";
    }
}
