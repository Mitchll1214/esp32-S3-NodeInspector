//! Node Inspector core — every piece of device-independent logic.
//!
//! Nothing here touches a socket, a filesystem or ESP-IDF. The firmware crate
//! owns I/O and calls into this crate; the tests exercise it on the host. That
//! split is what makes a board check reproducible: the *policy* (what a failed
//! connect means, when a node is invalid, in what order checks run) is unit
//! tested, and only the *transport* lives in the binary.
//!
//! ## One node model
//!
//! Every protocol (VLESS, Trojan, VMess, Hysteria2, Shadowsocks) parses into the
//! same [`node::Node`] value. Per-protocol differences live in enum fields
//! ([`node::Protocol`], [`node::Credential`], [`node::Transport`],
//! [`node::SsMethod`]), never in a separate database or struct per protocol.
//! Adding a protocol means adding an enum variant and its parser arm, not a new
//! table, a new file format or a new web endpoint.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod api;
pub mod base64;
pub mod check;
pub mod clash;
pub mod crc32;
pub mod fixed;
pub mod json;
pub mod node;
pub mod sched;
pub mod store;
pub mod subparse;

/// Crate version, surfaced in `/api/version` and the boot banner.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
