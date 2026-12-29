package network.upn.android;

/**
 * Imports a UPN configuration URI.
 *
 * Since M8 only signed {@code upn://v2/} (WebRTC) profiles exist: the payload
 * is decrypted and verified by the Go core through {@link WebrtcImporter}. The
 * old {@code upn://v1/} format (Argon2id + XChaCha20-Poly1305 over TCP/WSS) and
 * its crypto were removed; a v1 link fails with instructions to reissue it.
 */
final class ProfileImporter {
    private static final String URI_PREFIX_V2 = "upn://v2/";
    private static final int MAX_URI_LENGTH = 1048576;

    static final String LEGACY_PROFILE_MESSAGE =
            "This is an old upn://v1 profile, which is no longer supported. "
                    + "Reissue a upn://v2 profile from the server (run `upnd -add-client <name>` on the server) and import it again.";

    static final class ImportException extends Exception {
        ImportException(String message) {
            super(message);
        }
    }

    private ProfileImporter() {
    }

    static Profile importUri(String uriInput, String password) throws ImportException {
        String uri = uriInput == null ? "" : uriInput.trim();
        if (uri.isEmpty()) {
            throw new ImportException("Paste your upn://v2/... configuration URI first.");
        }
        if (uri.length() > MAX_URI_LENGTH) {
            throw new ImportException("Configuration URI is too long.");
        }
        if (!uri.startsWith("upn://")) {
            throw new ImportException("Configuration must start with upn://");
        }
        if (!uri.startsWith(URI_PREFIX_V2)) {
            throw new ImportException(LEGACY_PROFILE_MESSAGE);
        }
        if (password == null || password.isEmpty()) {
            throw new ImportException("Enter the export password you chose for this configuration.");
        }
        return WebrtcImporter.importV2(uri, password);
    }
}
