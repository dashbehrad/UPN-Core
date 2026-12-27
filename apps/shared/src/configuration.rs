use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cryptography::{decrypt_uri, encrypt_profile, PROTOCOL_VERSION, URI_PREFIX};
use crate::error::{Result, UpnError};
use crate::models::CanonicalProfile;

pub fn is_upn_uri(input: &str) -> bool {
    input.trim().starts_with("upn://")
}

pub fn validate_uri_prefix(input: &str) -> Result<()> {
    let trimmed = input.trim();
    if !trimmed.starts_with("upn://") {
        return Err(UpnError::InvalidConfiguration(
            "configuration must start with upn://".into(),
        ));
    }
    if !trimmed.starts_with(URI_PREFIX) {
        return Err(UpnError::UnsupportedConfigurationVersion(
            "only upn://v1/ is supported".into(),
        ));
    }
    Ok(())
}

pub fn validate_profile(profile: &CanonicalProfile) -> Result<()> {
    if profile.protocol_version != PROTOCOL_VERSION {
        return Err(UpnError::UnsupportedConfigurationVersion(format!(
            "protocol_version={}",
            profile.protocol_version
        )));
    }
    if profile.profile_id.trim().is_empty() || profile.profile_name.trim().is_empty() {
        return Err(UpnError::InvalidConfiguration(
            "profile_id and profile_name are required".into(),
        ));
    }
    if profile.server_endpoints.is_empty() {
        return Err(UpnError::InvalidConfiguration(
            "at least one server_endpoint is required".into(),
        ));
    }
    if profile.allowed_transports.is_empty() {
        return Err(UpnError::InvalidConfiguration(
            "at least one allowed_transport is required".into(),
        ));
    }
    if profile.mtu < 576 || profile.mtu > 9000 {
        return Err(UpnError::InvalidConfiguration(
            "mtu must be between 576 and 9000".into(),
        ));
    }
    if profile.expires_at > 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if profile.expires_at < now {
            return Err(UpnError::InvalidConfiguration("profile has expired".into()));
        }
    }
    Ok(())
}

pub fn import_from_uri(uri: &str, password: &str) -> Result<CanonicalProfile> {
    validate_uri_prefix(uri)?;
    decrypt_uri(uri, password)
}

pub fn import_from_file(path: &Path, password: &str) -> Result<CanonicalProfile> {
    let content = std::fs::read_to_string(path).map_err(|e| UpnError::Io(e.to_string()))?;
    import_from_uri(&content, password)
}

pub fn export_to_uri(profile: &CanonicalProfile, password: &str) -> Result<String> {
    encrypt_profile(profile, password)
}
