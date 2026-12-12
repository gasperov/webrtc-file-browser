//! A Rust WebRTC peer that talks to browsers over data channels.
//!
//! - [`signal`]: web server. Serves the page and relays one SDP offer/answer per
//!   browser between the browser and the peer. Never parses SDP.
//! - [`peer`]: takes offers from the signal server, answers them and runs one
//!   [`session`] per browser.
//! - [`session`]: one str0m `Rtc` and one UDP socket, driven by a tokio task.
//! - [`proto`]: what the `ctl`, `bulk` and `file` channels carry.
//! - [`crypto`]: AES-256-GCM over every channel message, on top of DTLS.
//! - [`file`]: received files on disk, and files read for sending.

pub mod crypto;
pub mod file;
pub mod net;
pub mod peer;
pub mod proto;
pub mod session;
pub mod signal;

pub type Error = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

/// Installs the crypto backend chosen by str0m's feature flags (rust-crypto) as
/// the process default. Safe to call more than once.
pub fn install_crypto() {
    str0m::crypto::from_feature_flags().install_process_default();
}
