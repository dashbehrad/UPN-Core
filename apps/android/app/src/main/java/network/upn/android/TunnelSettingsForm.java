package network.upn.android;

/**
 * Pure-Java validation of the Android "Tunnel Defaults" form (MTU override,
 * Bypass LAN, Endpoint lock), kept free of Android types so it can be unit
 * tested on a plain JVM.
 *
 * <p>Before this existed the three fields were saved silently on every
 * keystroke and an MTU outside 1100..1280 was dropped without a message. The
 * form now validates first and reports one clear error at a time; nothing is
 * stored unless every field is valid.
 */
final class TunnelSettingsForm {
    static final String ERROR_MTU =
            "MTU must be a whole number between 1100 and 1280, or empty to use the server's value.";
    static final String ERROR_CLIENTHELLO =
            "ClientHello profile must be auto, chrome, firefox or off.";
    static final String ERROR_ENDPOINT_LOCK =
            "Endpoint lock must be a port (8443), a host, or host:port, with no spaces and at most "
                    + NetworkKeys.MAX_LOCK_LENGTH + " characters. Leave it empty or type auto for automatic.";

    /** Outcome of validating the form; {@link #error} is null when the input can be saved. */
    static final class Result {
        /** User-facing error, or null when the form is valid. */
        final String error;
        /** MTU override in 1100..1280, or 0 for "Auto (server)". */
        final int mtu;
        final boolean bypassLan;
        /** Normalised endpoint lock: "" for automatic, otherwise port/host/host:port. */
        final String endpointLock;
        /** Normalised DTLS ClientHello profile: auto, chrome, firefox or off. */
        final String clientHello;

        private Result(String error, int mtu, boolean bypassLan, String endpointLock,
                String clientHello) {
            this.error = error;
            this.mtu = mtu;
            this.bypassLan = bypassLan;
            this.endpointLock = endpointLock;
            this.clientHello = clientHello;
        }

        boolean isValid() {
            return error == null;
        }

        /** Text to show back in the MTU field after a successful save ("" for Auto). */
        String mtuText() {
            return mtu > 0 ? String.valueOf(mtu) : "";
        }

        /** True when the valid result differs from the values already stored. */
        boolean differsFrom(int savedMtu, boolean savedBypassLan, String savedLock) {
            return differsFrom(savedMtu, savedBypassLan, savedLock, TunnelPrefs.CLIENTHELLO_AUTO);
        }

        /** True when the valid result differs from the values already stored. */
        boolean differsFrom(int savedMtu, boolean savedBypassLan, String savedLock,
                String savedClientHello) {
            return mtu != savedMtu
                    || bypassLan != savedBypassLan
                    || !endpointLock.equals(NetworkKeys.normalizeLock(savedLock))
                    || !clientHello.equals(TunnelPrefs.normalizeClientHello(savedClientHello));
        }
    }

    private TunnelSettingsForm() {
    }

    /**
     * Validates the three fields. The first problem found is returned in
     * {@link Result#error}; a valid result carries the normalised values.
     */
    static Result validate(String mtuText, boolean bypassLan, String endpointLockText) {
        return validate(mtuText, bypassLan, endpointLockText, TunnelPrefs.CLIENTHELLO_AUTO);
    }

    /**
     * Validates the four fields (MTU, Bypass LAN, endpoint lock, ClientHello
     * profile). The first problem found is returned in {@link Result#error}; a
     * valid result carries the normalised values.
     */
    static Result validate(String mtuText, boolean bypassLan, String endpointLockText,
            String clientHelloText) {
        String mtuError = null;
        int mtu = 0;
        String rawMtu = trim(mtuText);
        if (!rawMtu.isEmpty()) {
            Integer parsed = parseMtu(rawMtu);
            if (parsed == null) {
                mtuError = ERROR_MTU;
            } else {
                mtu = parsed;
            }
        }
        String lockError = validateLock(endpointLockText);
        String hello = normalizeClientHello(clientHelloText);
        String helloError = hello == null ? ERROR_CLIENTHELLO : null;
        if (mtuError != null) {
            return new Result(mtuError, 0, bypassLan, "", TunnelPrefs.CLIENTHELLO_AUTO);
        }
        if (lockError != null) {
            return new Result(lockError, mtu, bypassLan, "", TunnelPrefs.CLIENTHELLO_AUTO);
        }
        if (helloError != null) {
            return new Result(helloError, mtu, bypassLan, "", TunnelPrefs.CLIENTHELLO_AUTO);
        }
        return new Result(null, mtu, bypassLan, NetworkKeys.normalizeLock(endpointLockText), hello);
    }

    /**
     * Returns the normalised profile (auto, chrome, firefox or off), or null
     * when the text is not one of them. Empty means auto.
     */
    static String normalizeClientHello(String text) {
        String s = trim(text).toLowerCase(java.util.Locale.ROOT);
        if (s.isEmpty() || s.equals("auto") || s.equals("random") || s.equals("default")
                || s.equals("both")) {
            return TunnelPrefs.CLIENTHELLO_AUTO;
        }
        if (s.equals("chrome") || s.equals("chromium")) {
            return TunnelPrefs.CLIENTHELLO_CHROME;
        }
        if (s.equals("firefox") || s.equals("mozilla")) {
            return TunnelPrefs.CLIENTHELLO_FIREFOX;
        }
        if (s.equals("off") || s.equals("none") || s.equals("plain") || s.equals("pion")
                || s.equals("disabled")) {
            return TunnelPrefs.CLIENTHELLO_OFF;
        }
        return null;
    }

    /** Returns the MTU value, or null when the text is not a whole number in 1100..1280. */
    static Integer parseMtu(String text) {
        String s = trim(text);
        if (s.isEmpty() || s.length() > 4) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return null;
            }
        }
        int value = Integer.parseInt(s);
        if (value < WebrtcInterfacePolicy.MIN_MTU || value > WebrtcInterfacePolicy.MAX_MTU) {
            return null;
        }
        return value;
    }

    /**
     * Returns an error message when the endpoint lock cannot be stored, or
     * null when it is valid (empty, auto/none, or a whitespace-free value of
     * at most {@link NetworkKeys#MAX_LOCK_LENGTH} characters).
     */
    static String validateLock(String text) {
        String s = trim(text);
        if (s.isEmpty() || s.equalsIgnoreCase("auto") || s.equalsIgnoreCase("none")) {
            return null;
        }
        if (s.length() > NetworkKeys.MAX_LOCK_LENGTH) {
            return ERROR_ENDPOINT_LOCK;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                return ERROR_ENDPOINT_LOCK;
            }
        }
        return null;
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }
}
