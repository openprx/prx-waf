//! HTTP/3 client and server
#![deny(missing_docs, clippy::self_named_module_files)]
#![allow(clippy::derive_partial_eq_without_eq)]

pub mod client;

mod config;
//pub mod error;
pub mod ext;
pub mod quic;

pub mod server;

//pub use error::Error;

mod buf;

mod shared_state;

#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
pub use shared_state::{ConnectionState, SharedState};

pub mod error;

#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod connection;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod frame;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod proto;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod stream;
#[cfg(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes")]
#[allow(missing_docs)]
pub mod webtransport;

#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod connection;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod frame;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod proto;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod stream;
#[cfg(not(feature = "i-implement-a-third-party-backend-and-opt-into-breaking-changes"))]
mod webtransport;

#[allow(dead_code)]
mod qpack;
#[cfg(test)]
extern crate self as h3;

/// Present only in the patched copy of h3 0.0.8 vendored with prx-waf
/// (`vendor/h3/README.md`), which bounds the frames h3 holds by the
/// configured `max_field_section_size`. Its users read it at compile time, so
/// a dependency change that silently drops the patch fails the build instead.
#[doc(hidden)]
pub const VENDOR_FRAME_BOUND: u32 = 1;

/// Process-wide high-water marks of the bytes h3's frame streams hold, for
/// tests that drive a server over a real connection (vendored patch). Compiled
/// only with the `held-bytes-probe` feature, which prx-waf enables through a
/// dev-dependency alone, so no production build carries it.
#[cfg(feature = "held-bytes-probe")]
#[doc(hidden)]
pub mod held_bytes_probe {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static BEFORE_READ: AtomicUsize = AtomicUsize::new(0);
    static AFTER_READ: AtomicUsize = AtomicUsize::new(0);

    /// The most bytes a frame stream held when it read more from its QUIC
    /// stream.
    pub fn peak_before_read() -> usize {
        BEFORE_READ.load(Ordering::Relaxed)
    }

    /// The most bytes a frame stream held right after such a read.
    pub fn peak_after_read() -> usize {
        AFTER_READ.load(Ordering::Relaxed)
    }

    pub(crate) fn record(before: usize, after: usize) {
        BEFORE_READ.fetch_max(before, Ordering::Relaxed);
        AFTER_READ.fetch_max(after, Ordering::Relaxed);
    }
}
