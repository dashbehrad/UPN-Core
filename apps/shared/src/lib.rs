pub mod configuration;
pub mod error;
pub mod ipc;
pub mod localization;
pub mod models;

pub use error::{Result, UpnError};
pub use localization::{Language, Localizer, TextDirection};
pub use models::*;

/// User-facing version string shown in the clients.
///
/// Cargo requires a three-part semver in `Cargo.toml` (the packages therefore
/// declare `2.0.0`), while the product version shown to users is `2.0`. Drop a
/// single trailing `.0` patch component for display.
pub fn display_version() -> &'static str {
    const VERSION: &str = env!("CARGO_PKG_VERSION");
    match VERSION.strip_suffix(".0") {
        Some(short) => short,
        None => VERSION,
    }
}
