use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{Result, UpnError};
use crate::models::CanonicalProfile;

pub const URI_PREFIX: &str = "upn://v1/";
pub const MAX_URI_LENGTH: usize = 1_048_576;
pub const FORMAT_VERSION: u32 = 1;
pub const PROTOCOL_VERSION: u32 = 1;

pub const DEFAULT_MEMORY_KIB: u32 = 65536;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 1;

pub const MIN_MEMORY_KIB: u32 = 16384;
pub const MAX_MEMORY_KIB: u32 = 262144;
pub const MIN_ITERATIONS: u32 = 1;
pub const MAX_ITERATIONS: u32 = 10;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u8,
    pub salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub version: u32,
    pub kdf: String,
    pub argon2: Argon2Params,
    pub aead: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn canonical_bytes(profile: &CanonicalProfile) -> Result<Vec<u8>> {
    let mut cloned = profile.clone();
    cloned.metadata.fingerprint_sha256.clear();
    serde_json::to_vec(&cloned).map_err(|e| UpnError::InvalidConfiguration(e.to_string()))
}

pub fn compute_fingerprint(profile: &CanonicalProfile) -> Result<String> {
    let bytes = canonical_bytes(profile)?;
    let digest = Sha256::digest(&bytes);
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn build_aad(env: &EncryptedEnvelope) -> Vec<u8> {
    format!(
        "upn-config-v1|{}|{}|{}|{}|{}|{}|{}",
        env.kdf,
        env.argon2.memory_kib,
        env.argon2.iterations,
        env.argon2.parallelism,
        env.argon2.salt_b64,
        env.aead,
        env.nonce_b64
    )
    .into_bytes()
}

fn derive_key(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; 32]> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| UpnError::InvalidConfiguration(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|_| UpnError::ConfigurationDecryptionFailed)?;
    Ok(key)
}

pub fn encrypt_profile(profile: &CanonicalProfile, password: &str) -> Result<String> {
    if password.is_empty() {
        return Err(UpnError::InvalidConfiguration(
            "export password must not be empty".into(),
        ));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce);

    encrypt_profile_with_params(
        profile,
        password,
        DEFAULT_MEMORY_KIB,
        DEFAULT_ITERATIONS,
        DEFAULT_PARALLELISM as u8,
        &salt,
        &nonce,
    )
}

pub fn encrypt_profile_with_params(
    profile: &CanonicalProfile,
    password: &str,
    memory_kib: u32,
    iterations: u32,
    parallelism: u8,
    salt: &[u8],
    nonce: &[u8],
) -> Result<String> {
    crate::configuration::validate_profile(profile)?;
    if nonce.len() != 24 {
        return Err(UpnError::InvalidConfiguration(
            "nonce must be 24 bytes".into(),
        ));
    }
    let fp = compute_fingerprint(profile)?;
    let mut with_fp = profile.clone();
    with_fp.metadata.fingerprint_sha256 = fp;

    let mut plaintext =
        serde_json::to_vec(&with_fp).map_err(|e| UpnError::InvalidConfiguration(e.to_string()))?;

    let mut env = EncryptedEnvelope {
        version: FORMAT_VERSION,
        kdf: "argon2id".into(),
        argon2: Argon2Params {
            memory_kib,
            iterations,
            parallelism,
            salt_b64: URL_SAFE_NO_PAD.encode(salt),
        },
        aead: "xchacha20-poly1305".into(),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        ciphertext_b64: String::new(),
    };

    let mut key = derive_key(password, salt, memory_kib, iterations, parallelism as u32)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| UpnError::ConfigurationDecryptionFailed)?;
    let aad = build_aad(&env);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| UpnError::InvalidConfiguration("encryption failed".into()))?;

    key.zeroize();
    plaintext.zeroize();

    env.ciphertext_b64 = URL_SAFE_NO_PAD.encode(ciphertext);
    let env_json =
        serde_json::to_vec(&env).map_err(|e| UpnError::InvalidConfiguration(e.to_string()))?;
    Ok(format!("{URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(env_json)))
}

pub fn decrypt_uri(uri: &str, password: &str) -> Result<CanonicalProfile> {
    let trimmed = uri.trim();
    if trimmed.len() > MAX_URI_LENGTH {
        return Err(UpnError::InvalidConfiguration(
            "URI exceeds maximum length".into(),
        ));
    }
    if !trimmed.starts_with("upn://") {
        return Err(UpnError::InvalidConfiguration(
            "missing upn:// prefix".into(),
        ));
    }
    let b64_payload = trimmed
        .strip_prefix(URI_PREFIX)
        .ok_or_else(|| UpnError::UnsupportedConfigurationVersion("expected upn://v1/".into()))?;

    if b64_payload.is_empty() {
        return Err(UpnError::InvalidConfiguration("empty payload".into()));
    }

    let env_bytes = URL_SAFE_NO_PAD
        .decode(b64_payload)
        .map_err(|_| UpnError::InvalidConfiguration("invalid base64url envelope".into()))?;

    let env: EncryptedEnvelope = serde_json::from_slice(&env_bytes)
        .map_err(|_| UpnError::InvalidConfiguration("malformed envelope JSON".into()))?;

    if env.version != FORMAT_VERSION {
        return Err(UpnError::UnsupportedConfigurationVersion(format!(
            "envelope version {}",
            env.version
        )));
    }
    if env.kdf != "argon2id" || env.aead != "xchacha20-poly1305" {
        return Err(UpnError::InvalidConfiguration(
            "unsupported kdf or aead".into(),
        ));
    }
    if env.argon2.memory_kib < MIN_MEMORY_KIB
        || env.argon2.memory_kib > MAX_MEMORY_KIB
        || env.argon2.iterations < MIN_ITERATIONS
        || env.argon2.iterations > MAX_ITERATIONS
        || (env.argon2.parallelism as u32) < MIN_PARALLELISM
        || (env.argon2.parallelism as u32) > MAX_PARALLELISM
    {
        return Err(UpnError::InvalidConfiguration(
            "argon2 parameters out of safe bounds".into(),
        ));
    }

    let salt = URL_SAFE_NO_PAD
        .decode(&env.argon2.salt_b64)
        .map_err(|_| UpnError::InvalidConfiguration("invalid salt".into()))?;
    if salt.len() < 16 || salt.len() > 32 {
        return Err(UpnError::InvalidConfiguration("invalid salt length".into()));
    }

    let nonce = URL_SAFE_NO_PAD
        .decode(&env.nonce_b64)
        .map_err(|_| UpnError::InvalidConfiguration("invalid nonce".into()))?;
    if nonce.len() != 24 {
        return Err(UpnError::InvalidConfiguration(
            "invalid nonce length".into(),
        ));
    }

    let ciphertext = URL_SAFE_NO_PAD
        .decode(&env.ciphertext_b64)
        .map_err(|_| UpnError::InvalidConfiguration("invalid ciphertext".into()))?;
    if ciphertext.len() < 16 {
        return Err(UpnError::InvalidConfiguration(
            "truncated ciphertext".into(),
        ));
    }

    let mut key = derive_key(
        password,
        &salt,
        env.argon2.memory_kib,
        env.argon2.iterations,
        env.argon2.parallelism as u32,
    )?;

    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| UpnError::ConfigurationDecryptionFailed)?;
    let aad = build_aad(&env);
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| UpnError::ConfigurationDecryptionFailed)?;

    key.zeroize();

    let mut profile: CanonicalProfile = serde_json::from_slice(&plaintext)
        .map_err(|e| UpnError::InvalidConfiguration(format!("invalid plaintext profile: {e}")))?;
    plaintext.zeroize();

    crate::configuration::validate_profile(&profile)?;
    let computed_fp = compute_fingerprint(&profile)?;
    if !profile.metadata.fingerprint_sha256.is_empty()
        && profile.metadata.fingerprint_sha256 != computed_fp
    {
        return Err(UpnError::InvalidConfiguration(
            "SHA-256 fingerprint mismatch".into(),
        ));
    }
    profile.metadata.fingerprint_sha256 = computed_fp;
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        ClientCredentials, DnsConfig, ProfileMetadata, RoutingPolicy, VpnAddresses,
    };

    fn sample_profile() -> CanonicalProfile {
        CanonicalProfile {
            allowed_transports: vec!["quic".into(), "tcp_tls".into()],
            client_credentials: ClientCredentials {
                client_id: "client-test-01".into(),
                public_key: "pk-test-01".into(),
                auth_token: "tok-test-01".into(),
            },
            dns_defaults: DnsConfig {
                mode: "custom".into(),
                primary_v4: "1.1.1.1".into(),
                secondary_v4: "9.9.9.9".into(),
                primary_v6: "2606:4700:4700::1111".into(),
                secondary_v6: String::new(),
            },
            exit_node_allowed: true,
            expires_at: 0,
            issued_at: 1735689600,
            metadata: ProfileMetadata {
                fingerprint_sha256: String::new(),
                issuer: "upn-test-server".into(),
                notes: "cross-lang-vector".into(),
            },
            mtu: 1380,
            peer_identity: "peer-gateway-01".into(),
            profile_id: "11111111-2222-3333-4444-555555555555".into(),
            profile_name: "Tehran Gateway".into(),
            protocol_version: 1,
            relay_endpoints: vec!["relay.upn.example:443".into()],
            routing_policy: RoutingPolicy {
                full_tunnel: true,
                include_cidrs: vec!["0.0.0.0/0".into()],
                exclude_cidrs: vec!["192.168.0.0/16".into()],
            },
            server_endpoints: vec!["vpn.upn.example:8443".into()],
            server_pin: String::new(),
            vpn_addresses: VpnAddresses {
                ipv4_cidr: "10.88.0.2/24".into(),
                ipv6_cidr: "fd88::2/64".into(),
            },
        }
    }

    #[test]
    fn canonical_bytes_preserve_html_characters() {
        let mut profile = sample_profile();
        profile.metadata.notes = "<b>&".into();
        let bytes = canonical_bytes(&profile).unwrap();
        assert!(bytes.windows(4).any(|window| window == b"<b>&"));
        assert!(!bytes.windows(6).any(|window| window == b"\\u003c"));
    }

    #[test]
    fn server_pin_roundtrips() {
        let mut profile = sample_profile();
        profile.server_pin = "YWJjZA==".into();
        let encoded = serde_json::to_vec(&profile).unwrap();
        let decoded: CanonicalProfile = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.server_pin, "YWJjZA==");
    }

    #[test]
    fn roundtrip_and_tamper_detection() {
        let p = sample_profile();
        let uri = encrypt_profile(&p, "strong-pass").expect("encrypt");
        assert!(uri.starts_with(URI_PREFIX));

        let dec = decrypt_uri(&uri, "strong-pass").expect("decrypt");
        assert_eq!(dec.profile_id, p.profile_id);
        assert_eq!(dec.metadata.fingerprint_sha256.len(), 64);

        assert!(matches!(
            decrypt_uri(&uri, "wrong-pass"),
            Err(UpnError::ConfigurationDecryptionFailed)
        ));

        let mut tampered = uri.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'A' { 'B' } else { 'A' });
        assert!(decrypt_uri(&tampered, "strong-pass").is_err());
    }

    #[test]
    fn go_to_rust_cross_language_vector() {
        let go_uri = "upn://v1/eyJ2ZXJzaW9uIjoxLCJrZGYiOiJhcmdvbjJpZCIsImFyZ29uMiI6eyJtZW1vcnlfa2liIjoxNjM4NCwiaXRlcmF0aW9ucyI6MSwicGFyYWxsZWxpc20iOjEsInNhbHRfYjY0IjoiTURFeU16UTFOamM0T1dGaVkyUmxaZyJ9LCJhZWFkIjoieGNoYWNoYTIwLXBvbHkxMzA1Iiwibm9uY2VfYjY0IjoiTURFeU16UTFOamM0T1dGaVkyUmxabWRvYVdwcmJHMXUiLCJjaXBoZXJ0ZXh0X2I2NCI6Ik5SOU9sWTFaX2RnbERTbFB5VlR4Y3lqcEdnbjBPR1JBWVMxb0RMb2dHeDU4SzEzaFo4SmlNc21kTi1RMVNfRUItYnN0LWltYUg5bHBiaFBJbjJCYVdwcFFOazdrdURaOTRRM2FBaXZCalFzZVdrSFZVT2tKMTNiUjVRWXVneUtYcmM3YnVjdTFQRG9GUzJubkVZU2w3eFJrV3NvLVE1MEtTbzdNSUo5ZFd3MTBKSTVpQ0dqRGUwLW1GbVZDbDNXei1WMjBHbDNNZjJwZGVxcFowUGpmTmk2bTIxUjZVVExpRURRVkl0eUdBdGxyTnR5bm9vMXBHUmNCS2VXakpJR18tU0ZlX1p2SmM2SEt3TVEtUVRubXhsUE1Zb3Z5dzVETThDUS1XVE1obGV6YVR6MEZpRUJuQ1hZdXQxcEowUmc1UXl3c09BYm5qS2lyS250MlEyT2pJc3ZyY0ZTOFNNRE51UHgta01sd0NQeER2UDVXRTMxSnFoT2JRTC0zVkVtcGItZGZJSjU4NmVUY0YyQTFGaDhqbDJCX0c5X2NBdHREdTZIQ2ppRFdEbzV3UjgwYzNpOUs0X0c5cWRUc1ZtSzhjZXRSU2YwXzRKTXNlckNTYXdpbGgxQ1Vsb3R1bmxCY0ZTZE5nNllBOUJUZ2c2dXJnbmh0UklGNlRlUE1VemM5ZmItbEMxTU1BOTZUbzZMc0hhZkxfU3U2OGdiTVgtTGtJTS05Z3BocjFmdTlhbHlxN0MzMWZXUmdqSjVVYklNWEVIQUVrOUQ0R0treWRkdFdmQ24zUjFIS293Nm9tTGJEVF9NM0NzU1UwaXo3VEpCcmhPSWFqSDdGNTNLLTBfVlloNmVVQnBXRHJWR2RqY0FtbWNiaTEwYUllRXNFMklDY1hIc3V2NEN2andaVUlIVjNkWDd4dmJiT0ZmWmlsMmM4Z2xwU0pYWTBfUmcyRDhDTkdjeGhzVXA0RWFTcXg0S2hNd043Y2RhZjZhVmpxVkJ4dVpYZjhJSmp4V1E1UmJINGxCUG1hZ2JGZ3lhR1NqNENhSGlHcmdNaU9HeE8zV280MWkydU1Pcjl4WmUtOTFDLUxvTnptZndnaFdvUjl4aGZqck5CS3daSXhhMzJLeWVVMktRY3hBU1VFS2ZFR3I0dnZuUFRrdHRwRjJXZy00VEQ4b3ZvZzd5TmZkbkVWOFp2VlBOM09yUnBRdS1YcWVveUZNN0tEQmRTa2hpRkhOd2R5MjVyZUVfdGVqdHRzLUcyU2RhSUVjdnlDeGo1ZEpHdm9KUkJ3ajZoVDZfQktWZTNkTTZrRVhJU2t4bjZNQzJjRlNvSUswWXBvbTV6RF9IaHB6WlRPTk5MNXhmWFNjb05RQ09OamxMSDdtOEJmVVgxc0xfT2Z0Zk1vSUVKajNrSkQ2WDB6YW5vcGg0UDRfUXpzTFRDNmNDaXBRTm1ZT2QzMFBBcVk0Ny1DRGFsZFlFRnJjSWtXbXlHbUFWYVp6THNhRjMtd19LVnpQUXl3Y0NuN2pxeEtxZmJVWFpIRG52NGI4QnF6cWdUeXVMMUhVeGRfT1dyaWd0ZkhoUi1PTXRjb0hGTUtxVHBUMXA5WVQ2VkZLal9RQjA1cmVWN0dEdWJjYkxpWDdtT2dUWjBQRWpIM2dicCJ9";
        let dec = decrypt_uri(go_uri, "vector-pass")
            .expect("Rust must decrypt Go-encrypted upn://v1/ URI");
        assert_eq!(dec.profile_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(dec.profile_name, "Tehran Gateway");
        assert_eq!(
            dec.metadata.fingerprint_sha256,
            "64c7743c3cdb32b6141d5703afe1dc3a1c9ee9570d91e27e9fa3df53d6200ace"
        );
    }
}
