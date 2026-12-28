//! Base64 decode/encode, standard and URL-safe alphabets, padding optional.
//!
//! Subscription bodies are frequently base64 (whole-body TXT, or a `vmess://`
//! payload). Working on `&str` keeps it allocation-free for the common case and
//! lets the caller decide where the decoded bytes go.

use alloc::vec::Vec;

// One alphabet table for encoding; `decode_char` accepts both the standard
// and the URL-safe spelling (`+`/`-`, `/`/`_`), so no second table is needed.
const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[inline]
fn decode_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode into `out`, returning the number of bytes written.
///
/// Whitespace is ignored and padding is optional. Returns `None` on an invalid
/// character or when `out` is too small (nothing partial is written into the
/// caller's buffer beyond the bytes already produced).
pub fn decode_into(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut n = 0usize;
    for &c in input {
        if c.is_ascii_whitespace() || c == b'=' {
            continue;
        }
        let v = decode_char(c)?;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            let byte = ((acc >> bits) & 0xFF) as u8;
            if n >= out.len() {
                return None;
            }
            out[n] = byte;
            n += 1;
        }
    }
    Some(n)
}

/// Decode to a fresh `Vec<u8>`.
pub fn decode(input: &[u8]) -> Option<Vec<u8>> {
    // 3 bytes per 4 chars is the tightest bound; extra slack covers missing
    // padding and ignored whitespace.
    let mut out = alloc::vec![0u8; input.len() / 4 * 3 + 3];
    let n = decode_into(input, &mut out)?;
    out.truncate(n);
    Some(out)
}

/// Encode `data` with the standard alphabet, padded.
pub fn encode(data: &[u8]) -> alloc::string::String {
    use alloc::string::String;
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        s.push(STD[((triple >> 18) & 0x3F) as usize] as char);
        s.push(STD[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            s.push(STD[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            s.push('=');
        }
        if chunk.len() > 2 {
            s.push(STD[(triple & 0x3F) as usize] as char);
        } else {
            s.push('=');
        }
    }
    s
}

/// True when the whole body looks like base64 (used by the AUTO sniffer).
/// Ignores whitespace; rejects anything that is not a base64 byte.
pub fn looks_base64(body: &[u8]) -> bool {
    let mut seen = 0usize;
    for &c in body {
        if c.is_ascii_whitespace() || c == b'=' {
            continue;
        }
        if decode_char(c).is_none() {
            return false;
        }
        seen += 1;
    }
    // A handful of chars is not enough evidence to call it base64.
    seen >= 16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = encode(sample);
            let dec = decode(enc.as_bytes()).unwrap();
            assert_eq!(dec, sample.to_vec());
        }
    }

    #[test]
    fn url_safe_and_missing_padding() {
        // '-' and '_' are the URL-safe alphabet; both spellings decode to the
        // same bytes, and padding may be absent entirely.
        assert_eq!(decode(b"a-b_c").unwrap(), decode(b"a+b/c").unwrap());
        assert_eq!(decode(b"YQ").unwrap(), b"a");
        assert_eq!(decode(b"YQ==").unwrap(), b"a");
    }

    #[test]
    fn whitespace_ignored() {
        assert_eq!(decode(b"Zm9v\nYmFy").unwrap(), b"foobar");
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"not base64!!").is_none());
    }

    #[test]
    fn sniff() {
        assert!(looks_base64(b"dmxlc3M6Ly8xMjM0NTY3OC0xMjM0LTEyMzQtMTIzNC0xMjM0NTY3ODkwYWJjQGV4YW1wbGUuY29tOjQ0Mw=="));
        assert!(!looks_base64(b"vless://abc#node1\nvless://def#node2"));
    }
}
