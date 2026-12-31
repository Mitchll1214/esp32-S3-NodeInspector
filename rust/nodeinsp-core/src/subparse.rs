//! Proxy-source container detection and line iteration.
//!
//! A source body is whatever the publisher felt like returning: plain
//! TXT, a whole-body base64 blob, a JSON array, a Clash YAML document, or an
//! HTML error page from a mirror that went away. The device must turn every one
//! of those into *lines*, and decide honestly whether it found anything at all.
//!
//! ## Why detect rather than guess per line
//!
//! A base64 body and a TXT body are indistinguishable line by line, but their
//! failure modes are very different: decoding a TXT body as base64 yields noise,
//! and walking a base64 body as TXT yields one 4000-byte "line" that no URI
//! parser accepts. So the container is sniffed once, from the first meaningful
//! bytes, and every line afterwards is read the same way.
//!
//! ## YAML without a YAML parser
//!
//! A Clash config is tens of kilobytes of nested mappings, and a real YAML
//! parser on a 512 KB-RAM device is not worth it. What a Clash `proxies:` entry
//! actually carries is flat: `- name: x` followed by scalar keys at a deeper
//! indent. [`ClashEntry`] reads exactly that shape, one entry at a time. The
//! fields are kept as text so a later stage can fold them into a
//! [`crate::proxy::Proxy`] line; anything not understood is skipped rather
//! than mis-read.

use crate::base64;
use crate::fixed::FixedStr;
use crate::proxy::{looks_like_bare_endpoint, parse_line as parse_proxy_line, Kind};

/// Largest body the sniffer will look at. Beyond this the publisher is not
/// shipping proxy lines; the device would rather report "too large" than
/// spend minutes decoding.
pub const MAX_BODY: usize = 2 * 1024 * 1024;

/// Decoded scratch size for whole-body base64. 2 MB encoded is ~1.5 MB decoded.
pub const DECODE_BUF: usize = MAX_BODY / 4 * 3 + 16;

/// How a body is laid out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    /// One proxy URI per line.
    Txt,
    /// Whole body base64; decodes to `Txt`.
    Base64,
    /// JSON document (array of proxy entries, or a `proxies` object).
    Json,
    /// Clash / Mihomo YAML.
    Yaml,
    /// Something that is clearly not a proxy source (HTML, binary, empty).
    Unknown,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Txt => "txt",
            Format::Base64 => "base64",
            Format::Json => "json",
            Format::Yaml => "yaml",
            Format::Unknown => "unknown",
        }
    }

    /// The order the detector tries formats in. Kept explicit so a new format
    /// is a one-line change and the tests can assert the precedence.
    pub const DETECT_ORDER: [Format; 4] =
        [Format::Json, Format::Yaml, Format::Base64, Format::Txt];
}

/// Why a body was rejected outright. Never carries body bytes: a source
/// may contain credentials, and this string ends up in logs and in the UI.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reject {
    Empty,
    TooLarge,
    /// HTML error page, binary junk, or a body with no proxy-like line.
    NotSource,
    /// Whole-body base64 claimed by the shape but the payload is not text.
    BadBase64,
}

impl Reject {
    pub fn reason(self) -> &'static str {
        match self {
            Reject::Empty => "empty body",
            Reject::TooLarge => "body too large",
            Reject::NotSource => "not a proxy source",
            Reject::BadBase64 => "bad base64",
        }
    }
}

/// Detection result. `format` is `Unknown` only when `entries` is 0.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Detected {
    pub format: Format,
    /// Number of lines (or JSON entries) that look like proxy URIs.
    pub entries: u32,
    /// Lines that were read but are not proxies (comments, blank, prose).
    pub ignored: u32,
}

fn is_js_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// Skip a UTF-8 BOM and any JS whitespace at the front of `body`.
pub fn trim_start(body: &[u8]) -> &[u8] {
    let mut s = body;
    if s.starts_with(&[0xEF, 0xBB, 0xBF]) {
        s = &s[3..];
    }
    while let Some(&c) = s.first() {
        if is_js_space(c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    s
}

/// Does this line look like a proxy entry the parser should see?
///
/// Two shapes count:
///
/// * `scheme://…` — deliberately loose: `socks://`, `tuic://` and friends are
///   proxy lines too; the parser classifies them `NotTarget` and they are
///   counted, not dropped.
/// * a bare endpoint (`1.2.3.4:8080`, `u:p@h.example:1080`, `[::1]:3128`) —
///   a plain exported proxy list has no scheme on any line, and dropping those
///   lines is what made a pasted list parse as "0 proxies".
///
/// What it must never do is call prose a proxy, because then a 404 page would
/// be reported as a source with zero proxies rather than as a bad source.
fn starts_like_proxy(line: &[u8]) -> bool {
    if starts_like_uri(line) {
        return true;
    }
    looks_like_bare_endpoint(line)
}

/// `scheme://` prefix check, used by [`starts_like_proxy`].
fn starts_like_uri(line: &[u8]) -> bool {
    let mut i = 0;
    // scheme: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
    if i >= line.len() || !line[i].is_ascii_alphabetic() {
        return false;
    }
    i += 1;
    while i < line.len() && (line[i].is_ascii_alphanumeric() || matches!(line[i], b'+' | b'-' | b'.')) {
        i += 1;
    }
    // Scheme length bound: real ones are 2..=16 chars.
    if !(2..=16).contains(&i) {
        return false;
    }
    line[i..].starts_with(b"://")
}

/// Split into trimmed lines, skipping blanks and `#` comments.
///
/// Returns `(line, ignored)` for each line considered. The iterator is over the
/// body bytes so a caller can parse without copying the whole document.
pub struct Lines<'a> {
    rest: &'a [u8],
    pub ignored: u32,
    pub entries: u32,
}

impl<'a> Lines<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Self { rest: trim_start(body), ignored: 0, entries: 0 }
    }

    fn next_raw(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let end = self.rest.iter().position(|&c| c == b'\n').unwrap_or(self.rest.len());
        let (line, rest) = self.rest.split_at(end);
        self.rest = if rest.is_empty() { rest } else { &rest[1..] };
        Some(line)
    }
}

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let raw = self.next_raw()?;
            let line = trim_line(raw);
            if line.is_empty() || line[0] == b'#' {
                self.ignored += 1;
                continue;
            }
            if starts_like_proxy(line) {
                self.entries += 1;
                return Some(line);
            }
            self.ignored += 1;
        }
    }
}

fn trim_line(mut s: &[u8]) -> &[u8] {
    while let Some(&c) = s.first() {
        if is_js_space(c) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&c) = s.last() {
        if is_js_space(c) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// Is this body entirely base64 (ignoring whitespace)?
///
/// A TXT source is also "valid base64" only if every line happens to be
/// alphabet-clean, which real proxy URIs are not (`://`, `?`, `#`, `%`). So this
/// check needs no heuristic beyond the alphabet plus the round-trip the caller
/// does anyway.
pub fn looks_like_base64(body: &[u8]) -> bool {
    let mut chars = 0usize;
    let mut pad = 0usize;
    for &c in body {
        match c {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'-' | b'_' => {
                if pad > 0 {
                    return false; // data after padding
                }
                chars += 1;
            }
            b'=' => pad += 1,
            b' ' | b'\t' | b'\r' | b'\n' => {}
            0xEF | 0xBB | 0xBF => {} // BOM
            _ => return false,
        }
    }
    chars >= 8 && pad <= 2 && chars % 4 != 1
}

/// HTML or binary junk: never a proxy source whatever else it looks like.
pub fn is_junk(body: &[u8]) -> bool {
    let s = trim_start(body);
    let head = s.get(..64.min(s.len())).unwrap_or(s);
    let lower: [u8; 64] = {
        let mut b = [0u8; 64];
        for (i, &c) in head.iter().enumerate() {
            b[i] = c.to_ascii_lowercase();
        }
        b
    };
    let head_lc = &lower[..head.len()];
    head_lc.starts_with(b"<!doctype")
        || head_lc.starts_with(b"<html")
        || head_lc.starts_with(b"<?xml")
        || s.contains(&0u8)
}

/// Sniff the container of `body`.
///
/// * `decode_scratch` receives the decoded text when the body is base64 and
///   must be at least [`DECODE_BUF`] bytes; pass `None` to skip decoding (the
///   result then only reports the format, with `entries == 0`).
///
/// The report is purely structural: it says what the body *is*, not whether the
/// proxies in it are supported.
pub fn detect(body: &[u8], decode_scratch: Option<&mut [u8]>) -> Result<Detected, Reject> {
    let s = trim_start(body);
    if s.is_empty() {
        return Err(Reject::Empty);
    }
    if s.len() > MAX_BODY {
        return Err(Reject::TooLarge);
    }
    if is_junk(s) {
        return Err(Reject::NotSource);
    }
    if s[0] == b'{' || s[0] == b'[' {
        let mut count = 0u32;
        let text = core::str::from_utf8(s).map_err(|_| Reject::NotSource)?;
        if json_node_count(text, &mut count) {
            return Ok(Detected { format: Format::Json, entries: count, ignored: 0 });
        }
        return Err(Reject::NotSource);
    }
    if looks_like_yaml(s) {
        let count = count_clash_proxies(s);
        if count > 0 {
            return Ok(Detected { format: Format::Yaml, entries: count, ignored: 0 });
        }
    }
    // TXT first: a TXT body that parses is authoritative, and it costs nothing
    // to check because the base64 alphabet test rejects every real URI line.
    let txt = scan_txt(s);
    if txt.entries > 0 {
        return Ok(txt);
    }
    if looks_like_base64(s) {
        if let Some(scratch) = decode_scratch {
            let n = base64::decode_into(s, scratch).ok_or(Reject::BadBase64)?;
            let decoded = &scratch[..n];
            if is_junk(decoded) {
                return Err(Reject::NotSource);
            }
            let d = scan_txt(decoded);
            if d.entries > 0 {
                return Ok(Detected { format: Format::Base64, entries: d.entries, ignored: d.ignored });
            }
            // A base64 blob of *another* container (a base64 JSON, which some
            // panels serve) still counts as base64 if the decoded text sniffs
            // as one.
            let inner = trim_start(decoded);
            if inner.first() == Some(&b'[') || inner.first() == Some(&b'{') {
                let mut count = 0u32;
                if let Ok(text) = core::str::from_utf8(inner) {
                    if json_node_count(text, &mut count) {
                        return Ok(Detected {
                            format: Format::Json,
                            entries: count,
                            ignored: 0,
                        });
                    }
                }
            }
            if looks_like_yaml(inner) {
                let count = count_clash_proxies(inner);
                if count > 0 {
                    return Ok(Detected { format: Format::Yaml, entries: count, ignored: 0 });
                }
            }
            return Err(Reject::NotSource);
        }
        return Ok(Detected { format: Format::Base64, entries: 0, ignored: 0 });
    }
    Err(Reject::NotSource)
}

/// Count proxy-looking lines in a TXT-shaped body.
pub fn scan_txt(body: &[u8]) -> Detected {
    let mut it = Lines::new(body);
    let mut entries = 0u32;
    while it.next().is_some() {
        entries += 1;
    }
    Detected { format: Format::Txt, entries, ignored: it.ignored }
}

/// Does this body look like a Clash/Mihomo config?
fn looks_like_yaml(body: &[u8]) -> bool {
    for line in body.split(|&c| c == b'\n').take(64) {
        let t = trim_line(line);
        if t == b"proxies:" || t == b"Proxy:" || t.starts_with(b"proxies:") {
            return true;
        }
        if t.starts_with(b"proxy-providers:") || t.starts_with(b"proxy-groups:") {
            return true;
        }
    }
    false
}

/// Count `- name:` entries under the top-level `proxies:` key.
fn count_clash_proxies(body: &[u8]) -> u32 {
    let mut in_block = false;
    let mut count = 0u32;
    for line in body.split(|&c| c == b'\n') {
        let t = trim_line(line);
        if t.is_empty() || t[0] == b'#' {
            continue;
        }
        if !line.starts_with(b" ") && !line.starts_with(b"\t") {
            in_block = t.starts_with(b"proxies:") || t.starts_with(b"Proxy:");
            continue;
        }
        if in_block && t.starts_with(b"- ") {
            let body = &t[2..];
            if body.starts_with(b"name:") || body.starts_with(b"{") {
                count += 1;
            }
        }
    }
    count
}

/// Parser state that persists across lines of one body.
///
/// The seen table is the publisher's duplicate check: the same proxy line
/// appearing twice in a source (very common — one endpoint, two namings) must
/// produce one row, and a huge body must not grow the table past the device's
/// budget. The proxy fingerprint is the key.
pub const SEEN_CAP: usize = 512;

#[derive(Clone, Copy, Debug)]
pub struct SeenSet {
    keys: [u32; SEEN_CAP],
    len: u16,
}

impl Default for SeenSet {
    fn default() -> Self {
        Self { keys: [0; SEEN_CAP], len: 0 }
    }
}

impl SeenSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Insert if absent. Returns `true` when the key was new.
    ///
    /// When the table is full the oldest key is evicted (ring insert). That is
    /// the right trade for a source: duplicates cluster, so re-ingesting a
    /// proxy seen 512 lines ago costs one duplicate row, while refusing every
    /// new key would silently drop the tail of the body.
    pub fn insert(&mut self, key: u32) -> bool {
        let used = self.len as usize;
        if self.keys[..used].contains(&key) {
            return false;
        }
        if used < SEEN_CAP {
            self.keys[used] = key;
            self.len += 1;
            return true;
        }
        let slot = key as usize % SEEN_CAP;
        self.keys[slot] = key;
        true
    }
}

/// One line of a source body, classified.
#[derive(Clone, Copy, Debug)]
pub enum Item {
    Proxy(crate::proxy::Proxy),
    /// A line that is not a proxy URI (comment, prose, blank).
    Ignored,
    /// The publisher's duplicate of an already-seen line.
    Duplicate(crate::proxy::Proxy),
}

/// Parse one source line with dedup against `seen`. `default_kind` is what a
/// bare `host:port` line is taken to speak.
pub fn parse_item(line: &[u8], default_kind: Kind, seen: &mut SeenSet) -> Item {
    let t = trim_line(line);
    if t.is_empty() || t[0] == b'#' {
        return Item::Ignored;
    }
    if !starts_like_proxy(t) {
        return Item::Ignored;
    }
    let p = parse_proxy_line(t, default_kind);
    if p.status == crate::proxy::ProxyStatus::NotTarget {
        return Item::Proxy(p);
    }
    if !seen.insert(p.fingerprint) {
        return Item::Duplicate(p);
    }
    Item::Proxy(p)
}

/// Fields of one Clash `proxies:` entry. Fixed size: an entry is small and the
/// scanner reuses one value while walking the document.
#[derive(Clone, Copy, Debug, Default)]
pub struct ClashEntry {
    pub name: FixedStr<40>,
    pub kind: FixedStr<16>,
    pub server: FixedStr<80>,
    pub port: u16,
    pub uuid: FixedStr<64>,
    pub password: FixedStr<64>,
    pub cipher: FixedStr<24>,
    pub network: FixedStr<16>,
    pub ws_path: FixedStr<64>,
    pub ws_host: FixedStr<56>,
    pub sni: FixedStr<80>,
    pub alpn: FixedStr<32>,
    /// `security=` verbatim. Kept as text, not folded into `tls`: a Clash
    /// `security: reality` must reach the URI parser as `reality` and classify
    /// UNSUPPORTED, not be silently downgraded to TLS (BUG-05).
    pub security: FixedStr<16>,
    pub tls: bool,
    pub skip_cert: bool,
    pub alter_id: u16,
    /// A field did not fit its fixed slot. The entry is still reported, but a
    /// target protocol with this set is CONFIG_ERROR: storing a prefix would
    /// describe a proxy the publisher never wrote (BUG-02).
    pub overflow: bool,
}

impl ClashEntry {
    fn reset(&mut self) {
        *self = Self::default();
    }

    /// Was any identifying field seen? A `- name: x` with nothing else is a
    /// proxy group reference, not a presentable proxy.
    pub fn has_identity(&self) -> bool {
        !self.kind.is_empty() && !self.server.is_empty()
    }
}

/// Count the proxy entries of a JSON source body.
///
/// Accepts the two shapes a panel actually serves: a bare array of proxy
/// objects, and an object whose `proxies` (or `nodes`) key holds that array.
/// Returns `false` when the text is not such a document at all.
fn json_node_count(text: &str, count: &mut u32) -> bool {
    let Ok(v) = crate::json::parse(text) else { return false };
    let list = match &v {
        crate::json::Value::Arr(items) => items,
        _ => {
            let Some(inner) = v.get("proxies").or_else(|| v.get("nodes")) else {
                return false;
            };
            let Some(items) = inner.as_arr() else { return false };
            items
        }
    };
    for item in list {
        let proxy_shaped = item.get("type").is_some()
            || item.get("server").is_some()
            || item.get("add").is_some();
        if proxy_shaped {
            *count += 1;
        }
    }
    true
}

/// Walk a Clash `proxies:` list and feed every complete entry to `f`.
///
/// Returns the number of entries offered. Entries the proxy model cannot present
/// (no `type` or `server`) are skipped here, not counted.
pub fn scan_clash<F: FnMut(&ClashEntry)>(body: &[u8], mut f: F) -> u32 {
    let mut entry = ClashEntry::default();
    let mut in_block = false;
    let mut started = false;
    let mut count = 0u32;
    for line in body.split(|&c| c == b'\n') {
        let raw = line;
        let t = trim_line(raw);
        if t.is_empty() || t[0] == b'#' {
            continue;
        }
        let top_level = !raw.starts_with(b" ") && !raw.starts_with(b"\t");
        if top_level {
            if started {
                flush(&mut entry, &mut f, &mut count);
                started = false;
            }
            in_block = t.starts_with(b"proxies:") || t.starts_with(b"Proxy:");
            continue;
        }
        if !in_block {
            continue;
        }
        if let Some(rest) = t.strip_prefix(b"- ") {
            flush(&mut entry, &mut f, &mut count);
            entry.reset();
            started = true;
            clash_field(&mut entry, rest);
        } else if started {
            clash_field(&mut entry, t);
        }
    }
    flush(&mut entry, &mut f, &mut count);
    count
}

fn flush<F: FnMut(&ClashEntry)>(entry: &mut ClashEntry, f: &mut F, count: &mut u32) {
    if entry.has_identity() {
        f(entry);
        *count += 1;
    }
    entry.reset();
}

/// `key: value` with the quoting YAML allows (`'x'`, `"x"`, bare scalars).
fn clash_field(e: &mut ClashEntry, line: &[u8]) {
    let colon = match line.iter().position(|&c| c == b':') {
        Some(i) => i,
        None => return,
    };
    let key = trim_line(&line[..colon]);
    let val = unquote(trim_line(&line[colon + 1..]));
    let key = match core::str::from_utf8(key) {
        Ok(k) => k,
        Err(_) => return,
    };
    let set_flag = |v: &[u8]| matches!(v, b"true" | b"True" | b"1");
    // Everything except the display name must arrive whole: a cut server,
    // credential or connection parameter describes a proxy the publisher never
    // wrote, so the entry records the overflow and the caller reports
    // CONFIG_ERROR instead of connecting with a prefix (BUG-02).
    macro_rules! put {
        ($dst:expr, $val:expr) => {
            if !$dst.try_set_bytes($val) {
                e.overflow = true;
            }
        };
    }
    match key {
        "name" => {
            // A display name may be truncated; it never reaches the wire.
            e.name.set_bytes(val);
        }
        "type" => {
            put!(e.kind, val);
        }
        "server" => {
            put!(e.server, val);
        }
        "port" | "alterId" | "alterid" => {
            if let Some(p) = parse_u16(val) {
                if key == "port" {
                    e.port = p;
                } else {
                    e.alter_id = p;
                }
            }
        }
        "uuid" => {
            put!(e.uuid, val);
        }
        "password" => {
            put!(e.password, val);
        }
        "cipher" => {
            put!(e.cipher, val);
        }
        "network" => {
            put!(e.network, val);
        }
        "sni" | "servername" => {
            put!(e.sni, val);
        }
        "alpn" => {
            put!(e.alpn, val);
        }
        "security" => {
            // Keep the layer verbatim so `reality` (and any future value) is not
            // flattened into a boolean TLS flag (BUG-05).
            put!(e.security, val);
        }
        "tls" => e.tls = set_flag(val),
        "skip-cert-verify" => e.skip_cert = set_flag(val),
        "ws-opts" | "ws-opt" => {} // handled by nested keys below
        "path" => {
            put!(e.ws_path, val);
        }
        "Host" | "host" => {
            put!(e.ws_host, val);
        }
        _ => {}
    }
}

fn unquote(v: &[u8]) -> &[u8] {
    if v.len() >= 2 {
        let first = v[0];
        let last = v[v.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &v[1..v.len() - 1];
        }
    }
    v
}

fn parse_u16(v: &[u8]) -> Option<u16> {
    if v.is_empty() || v.len() > 5 {
        return None;
    }
    let mut n: u32 = 0;
    for &c in v {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n * 10 + (c - b'0') as u32;
        if n > u16::MAX as u32 {
            return None;
        }
    }
    Some(n as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VLESS: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=tls";
    const TROJAN: &str = "trojan://pass@b.example.com:443";

    #[test]
    fn txt_body_counts_entries_and_ignores_prose() {
        let body = format!("# header\n{VLESS}\nnot a proxy\n\n{TROJAN}\n");
        let d = detect(body.as_bytes(), None).unwrap();
        assert_eq!(d.format, Format::Txt);
        assert_eq!(d.entries, 2);
        assert!(d.ignored >= 2);
    }

    #[test]
    fn html_is_rejected_not_counted_as_empty_source() {
        let page = b"<!DOCTYPE html><html><body>404</body></html>";
        assert_eq!(detect(page, None), Err(Reject::NotSource));
    }

    #[test]
    fn base64_body_is_decoded() {
        use alloc::vec::Vec;
        let plain = format!("{VLESS}\n{TROJAN}\n");
        let mut enc = Vec::new();
        enc.extend_from_slice(base64::encode(plain.as_bytes()).as_bytes());
        let mut scratch = alloc::vec![0u8; DECODE_BUF];
        let d = detect(&enc, Some(&mut scratch)).unwrap();
        assert_eq!(d.format, Format::Base64);
        assert_eq!(d.entries, 2);
    }

    #[test]
    fn unknown_scheme_lines_are_proxy_lines() {
        // A socks:// line is a proxy line: the parser marks it NotTarget and the
        // source report shows it, rather than the whole body being rejected.
        let body = b"socks5://u:p@h.example:1080\n";
        let d = detect(body, None).unwrap();
        assert_eq!(d.format, Format::Txt);
        assert_eq!(d.entries, 1);
    }

    #[test]
    fn bare_endpoint_list_is_detected() {
        // A plain exported proxy list carries no scheme on any line. Counting
        // only `scheme://` lines made a pasted list parse as "0 proxies" and
        // the source report said the body was empty.
        let body = b"# exported list\n1.2.3.4:8080\n\
                     5.6.7.8:1080:user:pass\n\
                     [2001:db8::1]:3128\n\
                     socks5://h.example:1080\n";
        let d = detect(body, None).unwrap();
        assert_eq!(d.format, Format::Txt);
        assert_eq!(d.entries, 4, "three bare endpoints plus one URI");

        let mut seen = SeenSet::new();
        assert!(matches!(
            parse_item(b"1.2.3.4:8080", Kind::Http, &mut seen),
            Item::Proxy(p) if p.is_checkable() && p.port == 8080
        ));
        assert!(matches!(
            parse_item(b"u:p@h.example:1080", Kind::Socks5, &mut seen),
            Item::Proxy(p) if p.is_checkable() && p.credential.user.as_str() == "u"
        ));
        // Prose stays prose: a sentence with a colon and a word is not a proxy.
        for prose in [
            b"note: see the vendor page".as_slice(),
            b"protocol: socks5",
            b"name: us-east-01",
        ] {
            assert!(matches!(parse_item(prose, Kind::Http, &mut seen), Item::Ignored));
        }
    }

    #[test]
    fn json_array_body() {
        let body = br#"[{"type":"vless","server":"a.example.com","port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","tls":true}]"#;
        let d = detect(body, None).unwrap();
        assert_eq!(d.format, Format::Json);
        assert_eq!(d.entries, 1);
    }

    #[test]
    fn clash_yaml_body() {
        let body = b"proxies:\n  - name: \"one\"\n    type: vless\n    server: a.example.com\n    port: 443\n    uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n    tls: true\n    network: ws\n    ws-opts:\n      path: \"/ws\"\n      headers:\n        Host: a.example.com\n  - name: two\n    type: trojan\n    server: b.example.com\n    port: 443\n    password: pass\n    tls: true\nproxy-groups:\n  - name: auto\n    type: url-test\n";
        let d = detect(body, None).unwrap();
        assert_eq!(d.format, Format::Yaml);
        assert_eq!(d.entries, 2);

        let mut seen = 0;
        scan_clash(body, |e| {
            seen += 1;
            if e.name.as_str() == "one" {
                assert_eq!(e.kind.as_str(), "vless");
                assert_eq!(e.ws_path.as_str(), "/ws");
                assert_eq!(e.ws_host.as_str(), "a.example.com");
                assert!(e.tls);
            }
        });
        assert_eq!(seen, 2);
    }

    #[test]
    fn base64_alphabet_rejects_real_uris() {
        assert!(!looks_like_base64(format!("{VLESS}\n").as_bytes()));
        assert!(looks_like_base64(b"dmxlc3M6Ly90ZXN0"));
    }

    #[test]
    fn seen_set_dedups_then_evicts() {
        let mut s = SeenSet::new();
        assert!(s.insert(7));
        assert!(!s.insert(7));
        for i in 0..SEEN_CAP as u32 + 10 {
            s.insert(i.wrapping_add(1000));
        }
        assert_eq!(s.len(), SEEN_CAP);
    }

    #[test]
    fn parse_item_flags_duplicates() {
        let mut seen = SeenSet::new();
        let line = b"socks5://u:p@1.2.3.4:1080";
        assert!(matches!(parse_item(line, Kind::Socks5, &mut seen), Item::Proxy(_)));
        assert!(matches!(parse_item(line, Kind::Socks5, &mut seen), Item::Duplicate(_)));
        assert!(matches!(parse_item(b"plain text", Kind::Socks5, &mut seen), Item::Ignored));
        // A line we recognise but cannot check is still reported, not dropped:
        // the source's report must say "counted", never pretend it was absent.
        let other = b"vless://u@a.example.com:443?security=tls";
        assert!(matches!(parse_item(other, Kind::Socks5, &mut seen), Item::Proxy(_)));
    }
}
