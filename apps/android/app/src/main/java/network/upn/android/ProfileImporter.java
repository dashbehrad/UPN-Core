package network.upn.android;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

final class ProfileImporter {
    private static final String URI_PREFIX = "upn://v1/";
    private static final String URI_PREFIX_V2 = "upn://v2/";
    private static final int MAX_URI_LENGTH = 1048576;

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
            throw new ImportException("Paste your upn://v1/... or upn://v2/... configuration URI first.");
        }
        if (uri.length() > MAX_URI_LENGTH) {
            throw new ImportException("Configuration URI is too long.");
        }
        if (!uri.startsWith("upn://")) {
            throw new ImportException("Configuration must start with upn://");
        }
        if (uri.startsWith(URI_PREFIX_V2)) {
            // WebRTC (v2) profiles: decryption, signature check and validation
            // happen in the Go core; the legacy v1 path below is unchanged.
            if (password == null || password.isEmpty()) {
                throw new ImportException("Enter the export password you chose for this configuration.");
            }
            return WebrtcImporter.importV2(uri, password);
        }
        if (!uri.startsWith(URI_PREFIX)) {
            throw new ImportException("Unsupported configuration version. Expected a upn://v1/ or upn://v2/ URI.");
        }
        if (password == null || password.isEmpty()) {
            throw new ImportException("Enter the export password you chose for this configuration.");
        }
        String payload = uri.substring(URI_PREFIX.length());
        if (payload.isEmpty()) {
            throw new ImportException("Configuration URI is empty.");
        }

        JSONObject env;
        try {
            byte[] envBytes = Base64.getUrlDecoder().decode(payload);
            env = new JSONObject(new String(envBytes, StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new ImportException("Configuration URI is malformed.");
        }

        try {
            if (env.optInt("version", -1) != 1) {
                throw new ImportException("Unsupported configuration envelope version.");
            }
            if (!"argon2id".equals(env.optString("kdf", ""))) {
                throw new ImportException("Unsupported key derivation function.");
            }
            if (!"xchacha20-poly1305".equals(env.optString("aead", ""))) {
                throw new ImportException("Unsupported configuration cipher.");
            }
            JSONObject argon = env.optJSONObject("argon2");
            if (argon == null) {
                throw new ImportException("Configuration is missing KDF parameters.");
            }
            int memoryKiB = argon.optInt("memory_kib", -1);
            int iterations = argon.optInt("iterations", -1);
            int parallelism = argon.optInt("parallelism", -1);
            if (memoryKiB < 16384 || memoryKiB > 262144
                    || iterations < 1 || iterations > 10
                    || parallelism < 1 || parallelism > 4) {
                throw new ImportException("Configuration KDF parameters are out of bounds.");
            }
            String saltB64 = argon.optString("salt_b64", "");
            String nonceB64 = env.optString("nonce_b64", "");
            String ciphertextB64 = env.optString("ciphertext_b64", "");
            byte[] salt;
            byte[] nonce;
            byte[] ciphertext;
            try {
                salt = Base64.getUrlDecoder().decode(saltB64);
                nonce = Base64.getUrlDecoder().decode(nonceB64);
                ciphertext = Base64.getUrlDecoder().decode(ciphertextB64);
            } catch (IllegalArgumentException e) {
                throw new ImportException("Configuration envelope encoding is invalid.");
            }
            if (salt.length < 16 || salt.length > 32) {
                throw new ImportException("Configuration salt is invalid.");
            }
            if (nonce.length != 24) {
                throw new ImportException("Configuration nonce is invalid.");
            }
            if (ciphertext.length < 16) {
                throw new ImportException("Configuration ciphertext is invalid.");
            }

            String aad = "upn-config-v1|argon2id|" + memoryKiB + "|" + iterations + "|" + parallelism
                    + "|" + saltB64 + "|xchacha20-poly1305|" + nonceB64;
            byte[] key = UpnCrypto.deriveKey(password, salt, memoryKiB, iterations, parallelism);
            byte[] plaintext;
            try {
                plaintext = UpnCrypto.xChaCha20Poly1305Decrypt(
                        key, nonce, ciphertext, aad.getBytes(StandardCharsets.UTF_8));
            } catch (Exception e) {
                throw new ImportException("Could not decrypt configuration. Check the password and try again.");
            }

            JSONObject p = new JSONObject(new String(plaintext, StandardCharsets.UTF_8));
            Profile profile = new Profile();
            profile.id = p.optString("profile_id", "");
            if (profile.id.isEmpty()) {
                profile.id = UUID.randomUUID().toString();
            }
            profile.name = p.optString("profile_name", "").trim();
            if (profile.name.isEmpty()) {
                throw new ImportException("Configuration profile has no name.");
            }
            profile.peerId = p.optString("peer_identity", "").trim();
            if (profile.peerId.isEmpty()) {
                throw new ImportException("Configuration profile has no peer identity.");
            }
            JSONObject creds = p.optJSONObject("client_credentials");
            profile.clientId = creds == null ? "" : creds.optString("client_id", "").trim();
            if (profile.clientId.isEmpty()) {
                throw new ImportException("Configuration profile has no client credentials.");
            }
            profile.authToken = creds.optString("auth_token", "").trim();
            profile.serverPin = p.optString("server_pin", "").trim();

            String endpoint = firstEndpoint(p.optJSONArray("server_endpoints"));
            if (endpoint.isEmpty()) {
                endpoint = firstEndpoint(p.optJSONArray("relay_endpoints"));
            }
            if (endpoint.isEmpty()) {
                throw new ImportException("Configuration profile has no server endpoint.");
            }
            profile.endpoint = endpoint;
            profile.endpoints = allEndpoints(p.optJSONArray("server_endpoints"));
            if (profile.endpoints.isEmpty()) {
                profile.endpoints = allEndpoints(p.optJSONArray("relay_endpoints"));
            }

            JSONObject dnsDefaults = p.optJSONObject("dns_defaults");
            if (dnsDefaults != null) {
                DnsConfig dns = new DnsConfig(
                        dnsDefaults.optString("mode", "auto"),
                        dnsDefaults.optString("primary_v4", ""),
                        dnsDefaults.optString("secondary_v4", ""),
                        dnsDefaults.optString("primary_v6", ""),
                        dnsDefaults.optString("secondary_v6", "")
                ).normalized();
                profile.dnsMode = dns.isCustom() && DnsConfig.validate(dns) == null ? dns.mode : "auto";
                profile.dnsPrimaryV4 = DnsConfig.isValidIpv4(dns.primaryV4) ? dns.primaryV4 : "";
                profile.dnsSecondaryV4 = DnsConfig.isValidIpv4(dns.secondaryV4) ? dns.secondaryV4 : "";
                profile.dnsPrimaryV6 = DnsConfig.isValidIpv6(dns.primaryV6) ? dns.primaryV6 : "";
                profile.dnsSecondaryV6 = DnsConfig.isValidIpv6(dns.secondaryV6) ? dns.secondaryV6 : "";
            }
            int mtu = p.optInt("mtu", 1380);
            if (mtu < 576 || mtu > 9000) {
                throw new ImportException("Configuration profile has an invalid MTU.");
            }
            profile.mtu = mtu;
            long expiresAt = p.optLong("expires_at", 0L);
            if (expiresAt > 0 && expiresAt < System.currentTimeMillis() / 1000L) {
                throw new ImportException("This configuration has expired.");
            }
            JSONObject metadata = p.optJSONObject("metadata");
            if (metadata != null) {
                profile.fingerprint = metadata.optString("fingerprint_sha256", "");
            }
            profile.createdAt = System.currentTimeMillis();
            return profile;
        } catch (ImportException e) {
            throw e;
        } catch (Exception e) {
            throw new ImportException("Could not read configuration profile: " + e.getMessage());
        }
    }

    private static String allEndpoints(JSONArray array) {
        if (array == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < array.length(); i++) {
            String ep = array.optString(i, "").trim();
            if (ep.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(ep);
        }
        return sb.toString();
    }

    private static String firstEndpoint(JSONArray array) {
        if (array == null) {
            return "";
        }
        for (int i = 0; i < array.length(); i++) {
            String ep = array.optString(i, "").trim();
            if (!ep.isEmpty()) {
                return ep;
            }
        }
        return "";
    }
}
