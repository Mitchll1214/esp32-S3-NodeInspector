//! Proxy Inspector core — every piece of device-independent logic.
//!
//! Nothing here touches a socket, a filesystem or ESP-IDF. The device layer
//! owns I/O (TCP, TLS, HTTP client) and calls into this crate through
//! [`ffi`]; the tests exercise the same code on the host. That split is what
//! makes a board check reproducible: the *policy* (what a failed connect
//! means, when a line is not a proxy, in what order checks run) is unit
//! tested, and only the *transport* lives in the binary.
//!
//! ## One proxy model
//!
//! Every protocol the device speaks — HTTP, HTTPS (CONNECT over TLS), SOCKS4,
//! SOCKS4a and SOCKS5 — parses into the same [`proxy::Proxy`] value. Per
//! protocol differences live in enum fields ([`proxy::Kind`],
//! [`proxy::Credential`]), never in a separate database or struct per protocol.
//! Adding a protocol means adding an enum variant and its handshake builder
//! ([`handshake`]), not a new table, a new file format or a new web endpoint.

#![cfg_attr(not(test), no_std)]
// Safe code everywhere except the C ABI module, which dereferences caller
// pointers and is audited as a whole.
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

// Only the C ABI surface dereferences caller pointers.
#[allow(unsafe_code)]
pub mod ffi;
pub mod api;
pub mod base64;
pub mod check;
pub mod crc32;
pub mod fixed;
pub mod handshake;
pub mod json;
pub mod proxy;
pub mod sched;
pub mod store;
pub mod subparse;

/// Crate version, surfaced in `/api/version` and the boot banner.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
