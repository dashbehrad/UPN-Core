//! `upn://` configuration URI helpers.
//!
//! Since M8 only `upn://v2/` (WebRTC) profiles exist. The v2 URI is a
//! password-encrypted, Ed25519-signed JSON payload that only the Go core can
//! decode and verify (`import_profile` with `uri` + `password`); the v1
//! format (Argon2id + XChaCha20-Poly1305, plain server.pin) and its Rust
//! implementation were removed.

use crate::error::{Result, UpnError};

/// Message shown when a user supplies an old `upn://v1` profile or URI.
pub const LEGACY_PROFILE_MESSAGE: &str = "this profile is an old upn://v1 profile, which is no longer supported; reissue a upn://v2 profile from the server (run `upnd -add-client <name>` on the server) and import it again";

/// The v2 URI prefix.
pub const URI_PREFIX_V2: &str = "upn://v2/";

pub fn is_upn_uri(input: &str) -> bool {
    input.trim().starts_with("upn://")
}

/// True for a WebRTC (`upn://v2/`) profile URI. These carry a signed profile
/// with the server's DTLS fingerprint and are decoded and verified by the Go
/// core (`import_profile` with `uri` + `password`), not by this crate.
pub fn is_v2_uri(input: &str) -> bool {
    input.trim().starts_with(URI_PREFIX_V2)
}

/// The error returned for any `upn://` input that is not a `upn://v2/` URI.
pub fn legacy_profile_error() -> UpnError {
    UpnError::UnsupportedConfigurationVersion(LEGACY_PROFILE_MESSAGE.into())
}

/// Accept only a `upn://v2/` URI. Anything else that starts with `upn://` is a
/// legacy v1 profile and fails with the reissue message.
pub fn validate_v2_uri(input: &str) -> Result<()> {
    let trimmed = input.trim();
    if !trimmed.starts_with("upn://") {
        return Err(UpnError::InvalidConfiguration(
            "configuration must start with upn://".into(),
        ));
    }
    if !trimmed.starts_with(URI_PREFIX_V2) {
        return Err(legacy_profile_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_uri_detection() {
        assert!(is_v2_uri("upn://v2/eyJ2ZXJzaW9uIjoy"));
        assert!(is_v2_uri("  upn://v2/abc  "));
        assert!(!is_v2_uri("upn://v1/abc"));
        assert!(!is_v2_uri("https://example.com"));
        assert!(is_upn_uri("upn://v2/abc"));
        assert!(is_upn_uri("upn://v1/abc"));
    }

    #[test]
    fn v1_uri_is_rejected_with_reissue_message() {
        for uri in ["upn://v1/abc", "upn://legacy", "upn://"] {
            let err = validate_v2_uri(uri).expect_err("v1 URI must be rejected");
            let msg = err.to_string();
            assert!(msg.contains("reissue"), "message = {msg}");
            assert!(msg.contains("upn://v2"), "message = {msg}");
            assert_eq!(err.message_key(), "error.unsupported_version");
        }
        assert!(validate_v2_uri("upn://v2/abc").is_ok());
        assert!(matches!(
            validate_v2_uri("https://example.com"),
            Err(UpnError::InvalidConfiguration(_))
        ));
    }
}
