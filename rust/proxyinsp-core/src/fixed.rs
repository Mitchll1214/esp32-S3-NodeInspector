//! Fixed-capacity UTF-8 text, plus the byte helpers the parsers share.
//!
//! A parsed [`crate::proxy::Proxy`] never allocates: every text field is a
//! `FixedStr<N>`, so the whole struct is `Copy` and its size is known at
//! compile time. That matters on the device — thousands of rows parsed in one
//! pass must not fragment the heap, and a multi-day run must not slowly lose
//! memory to per-proxy `String`s.
//!
//! `set` truncates on a UTF-8 character boundary, so [`as_str`] can never panic
//! on a split code point even when a hostile subscription sends an absurdly
//! long name. Invalid UTF-8 is truncated at the first bad byte: a display name
//! is prose, and keeping a broken tail would only produce mojibake.
//!
//! Truncation is only acceptable for display text. A connection parameter
//! (SNI, path, Host, ALPN) or a credential that is cut would make the device
//! present a different handshake than the publisher described, so those
//! callers use [`try_set`], which refuses the value instead of storing a
//! prefix.

use core::fmt;
use core::ops::Deref;

/// A UTF-8 string with a fixed byte capacity `N` (use `N <= 255`).
///
/// `#[repr(C)]` because it is embedded in [`crate::proxy::Proxy`], which the
/// device layer builds in C (`PI_FIXEDSTR(N)` in `proxyinsp/ffi.h`): `len`
/// first, then the bytes.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct FixedStr<const N: usize> {
    len: u8,
    buf: [u8; N],
}

impl<const N: usize> FixedStr<N> {
    pub const fn new() -> Self {
        Self { len: 0, buf: [0; N] }
    }

    /// The stored text. Always valid UTF-8: `set` only ever copies whole
    /// characters and `set_bytes` stops at the first invalid byte.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Replace the contents with `s`, truncated to fit. Returns the number of
    /// bytes actually stored.
    pub fn set(&mut self, s: &str) -> usize {
        let cap = if N < 255 { N } else { 255 };
        let s = truncate(s, cap);
        self.buf[..s.len()].copy_from_slice(s.as_bytes());
        self.len = s.len() as u8;
        s.len()
    }

    /// Replace the contents from raw bytes. A sequence that is not valid UTF-8
    /// is cut at the first invalid byte; the tail is dropped rather than
    /// guessed at.
    pub fn set_bytes(&mut self, bytes: &[u8]) -> usize {
        match core::str::from_utf8(bytes) {
            Ok(s) => self.set(s),
            Err(e) => {
                let valid = e.valid_up_to();
                self.set(core::str::from_utf8(&bytes[..valid]).unwrap_or(""))
            }
        }
    }

    /// Byte capacity actually usable (`len` is a `u8`, so 255 is the ceiling).
    pub const fn capacity(&self) -> usize {
        if N < 255 {
            N
        } else {
            255
        }
    }

    /// Replace the contents with `s` only when it fits, reporting overflow
    /// instead of storing a truncated prefix. Use this for configuration that
    /// must reach the wire intact (SNI, path, Host, credential): a cut value
    /// describes a different proxy than the publisher's.
    pub fn try_set(&mut self, s: &str) -> bool {
        if s.len() > self.capacity() {
            return false;
        }
        self.buf[..s.len()].copy_from_slice(s.as_bytes());
        self.len = s.len() as u8;
        true
    }

    /// All-or-nothing raw-byte form of [`try_set`]. Invalid UTF-8 is a failure
    /// too, not a cut: the caller must decide what a non-text field means.
    pub fn try_set_bytes(&mut self, bytes: &[u8]) -> bool {
        match core::str::from_utf8(bytes) {
            Ok(s) => self.try_set(s),
            Err(_) => false,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<const N: usize> Default for FixedStr<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for FixedStr<N> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> fmt::Debug for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl<const N: usize> fmt::Display for FixedStr<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<const N: usize> PartialEq for FixedStr<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl<const N: usize> Eq for FixedStr<N> {}

impl<const N: usize> PartialEq<&str> for FixedStr<N> {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl<const N: usize> From<&str> for FixedStr<N> {
    fn from(s: &str) -> Self {
        let mut out = Self::new();
        out.set(s);
        out
    }
}

/// Longest prefix of `s` that fits in `max` bytes without splitting a char.
fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

/// ASCII case-insensitive byte comparison. Scheme names, query keys and
/// cipher names all arrive in whatever case the publisher used.
pub fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_reads() {
        let mut s = FixedStr::<8>::new();
        assert_eq!(s.set("abc"), 3);
        assert_eq!(s.as_str(), "abc");
        assert_eq!(s.len(), 3);
        assert!(!s.is_empty());
    }

    #[test]
    fn try_set_refuses_to_truncate() {
        let mut s = FixedStr::<4>::new();
        assert!(s.try_set("abcd"));
        assert!(!s.try_set("abcde"), "overflow must be reported");
        assert_eq!(s.as_str(), "abcd", "a refused try_set keeps the old value");
        assert!(!s.try_set_bytes(&[b'a', b'b', 0xFF]), "invalid utf8 fails too");
        assert_eq!(s.as_str(), "abcd");
    }

    #[test]
    fn truncates_on_char_boundary() {
        // "开源" is 6 bytes; a 7-byte cap must drop the second char, not split it.
        let mut s = FixedStr::<7>::new();
        s.set("开源项目");
        assert_eq!(s.as_str(), "开源");
        assert_eq!(s.as_bytes().len(), 6);
    }

    #[test]
    fn invalid_utf8_stops_at_first_bad_byte() {
        let mut s = FixedStr::<16>::new();
        s.set_bytes(&[b'a', b'b', 0xFF, b'c']);
        assert_eq!(s.as_str(), "ab");
    }

    #[test]
    fn compare_helpers() {
        assert!(eq_ascii_ci(b"SoCkS5", b"socks5"));
        assert!(!eq_ascii_ci(b"socks4", b"socks5"));
        assert!(!eq_ascii_ci(b"ws", b"wss"));
    }
}
