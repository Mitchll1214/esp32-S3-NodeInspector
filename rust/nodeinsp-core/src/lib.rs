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

/// Device build (`--features device`): the crate is a `staticlib` that the
/// ESP-IDF firmware links, so it must supply everything a `no_std` binary
/// normally gets from `std` — a panic handler, a global allocator, and the
/// abort-on-unwind policy. Host builds (`cargo test`, `cargo build`) leave all
/// of it to `std`, which is why this sits behind a feature rather than
/// `cfg(target_os)`.
///
/// The allocator is the C runtime's `malloc`/`free` (newlib in the firmware):
/// the device layer already owns one heap, and handing the crate the same one
/// keeps peak memory where the device accounts for it.
#[cfg(all(not(test), feature = "device"))]
mod device_rt {
    use core::alloc::{GlobalAlloc, Layout};
    use core::panic::PanicInfo;

    struct Libc;

    unsafe impl GlobalAlloc for Libc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            extern "C" {
                fn malloc(size: usize) -> *mut core::ffi::c_void;
            }
            // `malloc` has no alignment argument; over-allocate when the layout
            // asks for more than the platform's `max_align_t`.
            unsafe { malloc(layout.size()) as *mut u8 }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _: Layout) {
            extern "C" {
                fn free(ptr: *mut core::ffi::c_void);
            }
            unsafe { free(ptr as *mut core::ffi::c_void) }
        }
    }

    #[global_allocator]
    static ALLOC: Libc = Libc;

    /// A panic must never unwind across the C boundary: abort the task. Nothing
    /// here allocates or formats, so a panic inside the allocator cannot
    /// recurse.
    #[panic_handler]
    fn panic(_: &PanicInfo) -> ! {
        extern "C" {
            fn abort() -> !;
        }
        unsafe { abort() }
    }
}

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
