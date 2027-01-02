//! On-flash record formats.
//!
//! The ESP-IDF layer owns the filesystem; this module owns the *bytes*. Every
//! file is line oriented (`\n` separated) with a one-line header that carries a
//! format tag and a version, so a future firmware can reject or migrate instead
//! of misreading. Records are tab separated and every string field is escaped
//! (`\\` `\t` `\n` `\r`), so a proxy note containing a tab cannot corrupt the
//! file.
//!
//! Files
//!   sources.dat   header + one line per source (all §4.3 fields)
//!   proxies.dat   header + one line per accepted proxy (statistics)
//!   seen.dat      header + one line per fingerprint ever seen (dedup memory)
//!   progress.dat  header + one line per source (resume state)
//!
//! Crash safety belongs to the filesystem layer: it writes a `.tmp` file and
//! renames it over the original, so a power cut leaves either the old or the
//! new file, never a half-written one. This module never allocates: every
//! encoder writes into a caller-provided buffer, which is what lets the same
//! code run on the device and in a host test.

use crate::check::ProxyStats;
use crate::fixed::FixedStr;
use crate::subparse::Format;

pub const TAG_SOURCES: &str = "pxisrc";
pub const TAG_PROXIES: &str = "pxinod";
pub const TAG_SEEN: &str = "pxiseen";
pub const TAG_PROGRESS: &str = "pxiprg";

/// On-flash format version for files that hold no fingerprint (`sources.dat`,
/// `progress.dat`). A row from a different version is discarded, never
/// reinterpreted: an old file must not be read as if it were this one.
pub const FORMAT_VERSION: u32 = 1;

/// On-flash format version for files that persist a proxy fingerprint
/// (`proxies.dat`, `seen.dat`). The v2 fingerprint layout hashes every
/// wire-affecting field (BUG-01), so a row written by a v1 build carries a
/// value this build never computes again: keeping it would fill the proxy table
/// with rows no lookup can hit and no eviction can clear. Those two files are
/// discarded (and rebuilt) on upgrade; the fingerprint-free files stay on
/// [`FORMAT_VERSION`] so the operator's configuration survives.
pub const FORMAT_VERSION_FP: u32 = 2;

/// The on-flash version a given file tag carries.
fn version_of(tag: &str) -> u32 {
    if tag == TAG_PROXIES || tag == TAG_SEEN {
        FORMAT_VERSION_FP
    } else {
        FORMAT_VERSION
    }
}

/// Worst-case encoded line the device budgets for. Encoding accepts any buffer
/// length; this is the size the filesystem layer allocates per row.
pub const LINE_MAX: usize = 512;

pub const SOURCE_URL_MAX: usize = 255;
pub const SOURCE_NAME_MAX: usize = 40;
pub const MAX_SOURCES: usize = 16;

/// Per-source batch bounds (PRD §4.5).
pub const BATCH_MIN: u32 = 50;
pub const BATCH_MAX: u32 = 500;

/// Synthetic `url` prefix for a local source. Never a valid http(s) URL, so a
/// row that lost its type cannot be mistaken for an online one.
pub const LOCAL_URL_PREFIX: &str = "local://";

/// Bounded ring floor: dropping the oldest seen entry is safe (a proxy is then
/// re-parsed once), so the table never grows without limit.
pub const SEEN_CAP_MIN: u32 = 256;
pub const SEEN_CAP_MAX: u32 = 65_536;

/* ------------------------------------------------------------------------- */
/* source model                                                              */
/* ------------------------------------------------------------------------- */

/// Where a source's body comes from.
///
/// Two forms only, matching `pi_src_type_t` in `proxyinsp/cache.h`: every
/// remote shape (plain HTTPS file, GitHub raw/blob/API URL, generic
/// subscription URL) is one `Online` kind because the body format is always
/// sniffed, and a pasted list is `Local`. The codes are the on-flash values
/// older builds wrote: 0 was "raw" and 4 was "local", while 1..3 were the
/// retired repo/api/http variants, so any code in 1..=4 that is not local
/// reads back as online.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum SrcType {
    /// Anything fetched over http(s).
    #[default]
    Online = 0,
    /// Proxy list pasted into the web UI. There is no address to fetch, so the
    /// collector ingests the pasted body and the scheduler skips it.
    Local = 4,
}

impl SrcType {
    /// Any non-local code is an online source: 0 is today's value, 1..3 are
    /// the retired raw/repo/api/http split, which sanitizing folds into online.
    pub fn from_raw(code: u8) -> SrcType {
        if code == SrcType::Local as u8 {
            SrcType::Local
        } else {
            SrcType::Online
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SrcType::Local => "local",
            SrcType::Online => "online",
        }
    }

    /// Parse "online"/"local"; the legacy "raw"/"repo"/"api"/"http" names all
    /// describe a remote source and map to online. Unknown -> `Online`.
    pub fn parse(s: &str) -> SrcType {
        match s {
            "local" | "paste" => SrcType::Local,
            _ => SrcType::Online,
        }
    }

    pub fn from_code(code: u8) -> Option<SrcType> {
        (code <= SrcType::Local as u8).then(|| SrcType::from_raw(code))
    }
}

/// Last fetch outcome, persisted so the UI still shows it after a reboot.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum SrcStatus {
    /// Never fetched.
    #[default]
    New = 0,
    Ok,
    NotModified,
    HttpError,
    NetworkError,
    TlsError,
    TooLarge,
    ParseError,
    Empty,
}

impl SrcStatus {
    pub fn name(self) -> &'static str {
        match self {
            SrcStatus::Ok => "ok",
            SrcStatus::NotModified => "not_modified",
            SrcStatus::HttpError => "http_error",
            SrcStatus::NetworkError => "network_error",
            SrcStatus::TlsError => "tls_error",
            SrcStatus::TooLarge => "too_large",
            SrcStatus::ParseError => "parse_error",
            SrcStatus::Empty => "empty",
            SrcStatus::New => "new",
        }
    }

    pub fn from_code(code: u8) -> Option<SrcStatus> {
        match code {
            0 => Some(SrcStatus::New),
            1 => Some(SrcStatus::Ok),
            2 => Some(SrcStatus::NotModified),
            3 => Some(SrcStatus::HttpError),
            4 => Some(SrcStatus::NetworkError),
            5 => Some(SrcStatus::TlsError),
            6 => Some(SrcStatus::TooLarge),
            7 => Some(SrcStatus::ParseError),
            8 => Some(SrcStatus::Empty),
            _ => None,
        }
    }
}

/// One data source, exactly what the web UI and the collector exchange.
///
/// `parser` is `Format + 1`: 0 means "let the sniffer decide", so the value 0
/// can never collide with a real format code.
#[derive(Clone, Copy, Debug)]
pub struct Source {
    pub source_id: u16,
    pub enabled: bool,
    /// Lower runs first.
    pub priority: u8,
    pub name: FixedStr<SOURCE_NAME_MAX>,
    pub url: FixedStr<SOURCE_URL_MAX>,
    pub kind: SrcType,
    pub parser: u8,
    pub fetch_interval_s: u32,
    /// Bytes.
    pub max_download: u32,
    /// 0 = use the device default.
    pub batch_size: u16,

    // runtime state, persisted so the UI shows the last outcome after reboot
    pub status: SrcStatus,
    /// unix seconds, 0 = never.
    pub last_fetch: u32,
    /// unix seconds from the Last-Modified header.
    pub last_modified: u32,
    /// crc32 of the last accepted body.
    pub content_hash: u32,
    pub http_status: u32,
    pub proxies_last: u32,
    pub etag: FixedStr<48>,
    /// Short, log-safe; never contains a secret.
    pub error: FixedStr<64>,

    // connectivity probe; persisted so a verdict survives a reboot (0 = never)
    pub probe_verdict: u8,
    pub probe_http_status: u16,
    pub probe_latency_ms: u16,
    pub probe_at: u32,
    pub probe_reason: FixedStr<40>,
}

impl Source {
    /// Defaults for a new source with the given id.
    pub fn defaults(id: u16) -> Self {
        Self {
            source_id: id,
            enabled: true,
            priority: 100,
            name: FixedStr::new(),
            url: FixedStr::new(),
            kind: SrcType::Online,
            parser: 0,
            fetch_interval_s: 3600,
            max_download: 512 * 1024,
            batch_size: 0,
            status: SrcStatus::New,
            last_fetch: 0,
            last_modified: 0,
            content_hash: 0,
            http_status: 0,
            proxies_last: 0,
            etag: FixedStr::new(),
            error: FixedStr::new(),
            probe_verdict: 0,
            probe_http_status: 0,
            probe_latency_ms: 0,
            probe_at: 0,
            probe_reason: FixedStr::new(),
        }
    }

    /// A local source has no address on purpose: its body is pasted in.
    pub fn is_local(&self) -> bool {
        self.kind == SrcType::Local
    }

    /// Clamp untrusted input (web form / cloud config). Returns true when
    /// anything was changed. Text fields are already bounded by [`FixedStr`],
    /// so only the numeric ranges need work here.
    pub fn sanitize(&mut self) -> bool {
        let mut changed = false;
        if self.parser > PARSER_YAML {
            self.parser = 0;
            changed = true;
        }
        // 60 s .. 7 days: a shorter interval would hammer GitHub's rate limit.
        if self.fetch_interval_s < 60 {
            self.fetch_interval_s = 60;
            changed = true;
        } else if self.fetch_interval_s > 7 * 24 * 3600 {
            self.fetch_interval_s = 7 * 24 * 3600;
            changed = true;
        }
        // 4 KB .. 4 MB: a source body larger than this does not fit the parser.
        if self.max_download < 4096 {
            self.max_download = 4096;
            changed = true;
        } else if self.max_download > 4 * 1024 * 1024 {
            self.max_download = 4 * 1024 * 1024;
            changed = true;
        }
        if self.batch_size != 0
            && (u32::from(self.batch_size) < BATCH_MIN
                || u32::from(self.batch_size) > BATCH_MAX)
        {
            self.batch_size = 0;
            changed = true;
        }
        if self.source_id == 0 {
            self.source_id = 1;
            changed = true;
        }
        changed
    }

    /// `None` when the source is usable, otherwise a short reason.
    pub fn validate(&self) -> Option<&'static str> {
        if self.source_id == 0 {
            return Some("id");
        }
        if self.is_local() {
            if self.max_download < 4096 {
                return Some("max_download too small");
            }
            return None;
        }
        if self.url.is_empty() {
            return Some("url empty");
        }
        let url = self.url.as_bytes();
        if !(url.starts_with(b"https://") || url.starts_with(b"http://")) {
            return Some("url must be http(s)");
        }
        if url.iter().any(|&b| b <= 0x20) {
            return Some("url has control chars");
        }
        if self.max_download < 4096 {
            return Some("max_download too small");
        }
        None
    }
}

/// Persisted `parser` codes. They are *not* `Format + 1`: the on-flash values
/// are the v1 C layout (`pi_sub_format_t + 1`, where AUTO = 0), so they must
/// stay fixed or every stored source row would change meaning.
pub const PARSER_AUTO: u8 = 0;
pub const PARSER_TXT: u8 = 2;
pub const PARSER_BASE64: u8 = 3;
pub const PARSER_JSON: u8 = 4;
pub const PARSER_YAML: u8 = 5;

/// Display name of a persisted `parser` code (0 = auto).
pub fn parser_name(code: u8) -> &'static str {
    match code {
        PARSER_TXT => Format::Txt.name(),
        PARSER_BASE64 => Format::Base64.name(),
        PARSER_JSON => Format::Json.name(),
        PARSER_YAML => Format::Yaml.name(),
        _ => Format::Unknown.name(),
    }
}

/// Parse "auto"/"txt"/"base64"/"json"/"yaml"; unknown -> 0 (auto).
pub fn parser_parse(s: &str) -> u8 {
    match s {
        "txt" | "list" => PARSER_TXT,
        "base64" | "b64" => PARSER_BASE64,
        "json" => PARSER_JSON,
        "yaml" | "yml" => PARSER_YAML,
        _ => PARSER_AUTO,
    }
}

/* ------------------------------------------------------------------------- */
/* escaping                                                                  */
/* ------------------------------------------------------------------------- */

/// Write the escaped form of `input` into `out`. Returns the encoded length, or
/// `None` when it does not fit.
pub fn escape(input: &str, out: &mut [u8]) -> Option<usize> {
    escape_into(input.as_bytes(), out)
}

fn escape_into(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut o = 0usize;
    for &c in input {
        let rep = match c {
            b'\\' => Some(*b"\\\\"),
            b'\t' => Some(*b"\\t"),
            b'\n' => Some(*b"\\n"),
            b'\r' => Some(*b"\\r"),
            _ => None,
        };
        match rep {
            Some(r) => {
                if o + 2 > out.len() {
                    return None;
                }
                out[o] = r[0];
                out[o + 1] = r[1];
                o += 2;
            }
            None => {
                if o + 1 > out.len() {
                    return None;
                }
                out[o] = c;
                o += 1;
            }
        }
    }
    Some(o)
}

/// Inverse of [`escape`]. An unknown escape or a dangling backslash is an
/// error: a corrupted row is rejected, never guessed at.
pub fn unescape(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut o = 0usize;
    let mut i = 0usize;
    while i < input.len() {
        let mut c = input[i];
        if c == b'\\' {
            if i + 1 >= input.len() {
                return None;
            }
            c = match input[i + 1] {
                b'\\' => b'\\',
                b't' => b'\t',
                b'n' => b'\n',
                b'r' => b'\r',
                _ => return None,
            };
            i += 2;
        } else {
            i += 1;
        }
        if o >= out.len() {
            return None;
        }
        out[o] = c;
        o += 1;
    }
    Some(o)
}

/* ------------------------------------------------------------------------- */
/* header                                                                    */
/* ------------------------------------------------------------------------- */

/// Writes `<tag> <version>[ <extra>]` into `out`; returns the length.
pub fn header(out: &mut [u8], tag: &str, extra: &str) -> Option<usize> {
    let mut w = Writer::new(out);
    w.raw(tag.as_bytes())?;
    w.raw(b" ")?;
    w.num(version_of(tag))?;
    if !extra.is_empty() {
        w.raw(b" ")?;
        w.raw(extra.as_bytes())?;
    }
    Some(w.pos)
}

/// Checks a header written by [`header`]. A missing tag, a different version or
/// garbage all return false: an old/foreign file must be discarded rather than
/// parsed as proxies.
pub fn header_ok(line: &[u8], tag: &str) -> bool {
    let tb = tag.as_bytes();
    if line.len() <= tb.len() || !line.starts_with(tb) || line[tb.len()] != b' ' {
        return false;
    }
    let mut i = tb.len() + 1;
    let mut v: u32 = 0;
    let mut digits = 0usize;
    while i < line.len() && line[i].is_ascii_digit() {
        v = v * 10 + u32::from(line[i] - b'0');
        i += 1;
        digits += 1;
        if digits > 4 {
            return false;
        }
    }
    if digits == 0 || (i < line.len() && line[i] != b' ') {
        return false;
    }
    v == version_of(tag)
}

/* ------------------------------------------------------------------------- */
/* writer / reader                                                           */
/* ------------------------------------------------------------------------- */

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn raw(&mut self, b: &[u8]) -> Option<()> {
        let end = self.pos.checked_add(b.len())?;
        if end > self.buf.len() {
            return None;
        }
        self.buf[self.pos..end].copy_from_slice(b);
        self.pos = end;
        Some(())
    }

    fn num(&mut self, v: u32) -> Option<()> {
        let (buf, n) = dec_u32(v);
        self.raw(&buf[..n])
    }

    /// Append `\t` plus the escaped field.
    fn field(&mut self, b: &[u8]) -> Option<()> {
        self.raw(b"\t")?;
        let n = escape_into(b, &mut self.buf[self.pos..])?;
        self.pos += n;
        Some(())
    }
}

/// Format a u32 in decimal without allocating.
fn dec_u32(mut v: u32) -> ([u8; 10], usize) {
    let mut buf = [0u8; 10];
    if v == 0 {
        buf[0] = b'0';
        return (buf, 1);
    }
    let mut n = 0usize;
    while v > 0 {
        buf[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    buf[..n].reverse();
    (buf, n)
}

/// Split a line on tabs, reading one field at a time.
struct Cursor<'a> {
    p: &'a [u8],
    /// A trailing separator introduces one more (empty) field. Without this a
    /// row written by a firmware that omitted a trailing block would lose its
    /// last column and be refused as truncated.
    pending_empty: bool,
}

impl<'a> Cursor<'a> {
    fn new(line: &'a [u8]) -> Self {
        Self { p: line, pending_empty: false }
    }

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.p.is_empty() {
            if self.pending_empty {
                self.pending_empty = false;
                return Some(&[]);
            }
            return None;
        }
        match self.p.iter().position(|&b| b == b'\t') {
            Some(i) => {
                let f = &self.p[..i];
                self.p = &self.p[i + 1..];
                if self.p.is_empty() {
                    self.pending_empty = true;
                }
                Some(f)
            }
            None => {
                let f = self.p;
                self.p = &[];
                Some(f)
            }
        }
    }

    fn u32(&mut self) -> Option<u32> {
        parse_u32(self.next()?)
    }

    fn u16(&mut self) -> Option<u16> {
        let v = self.u32()?;
        (v <= u32::from(u16::MAX)).then_some(v as u16)
    }

    fn u8(&mut self) -> Option<u8> {
        let v = self.u32()?;
        (v <= u32::from(u8::MAX)).then_some(v as u8)
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u32()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn text<const N: usize>(&mut self) -> Option<FixedStr<N>> {
        let mut buf = [0u8; N];
        let n = unescape(self.next()?, &mut buf)?;
        let mut out = FixedStr::new();
        out.set_bytes(&buf[..n]);
        Some(out)
    }

    fn tabs_left(&self) -> usize {
        self.p.iter().filter(|&&b| b == b'\t').count()
    }

    fn end(&self) -> bool {
        self.p.is_empty()
    }
}

fn parse_u32(f: &[u8]) -> Option<u32> {
    if f.is_empty() || f.len() > 10 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in f {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(c - b'0'))?;
    }
    Some(v)
}

/* ------------------------------------------------------------------------- */
/* sources.dat                                                                */
/* ------------------------------------------------------------------------- */
// Order: id enabled priority type parser name url fetch_interval max_download
//        batch_size status last_fetch last_modified content_hash http_status
//        proxies_last etag error
//        probe_verdict probe_http_status probe_latency_ms probe_at probe_reason
//                                                                  (23 cols)
// The probe block is the last five columns: an older firmware wrote 19, so a
// reader detects it by "separators still left" (see `decode_source`).

pub fn encode_source(s: &Source, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.num(u32::from(s.source_id))?;
    w.raw(b"\t")?;
    w.num(u32::from(s.enabled))?;
    w.raw(b"\t")?;
    w.num(u32::from(s.priority))?;
    w.raw(b"\t")?;
    w.num(s.kind as u32)?;
    w.raw(b"\t")?;
    w.num(u32::from(s.parser))?;
    w.field(s.name.as_bytes())?;
    w.field(s.url.as_bytes())?;
    for v in [
        s.fetch_interval_s,
        s.max_download,
        u32::from(s.batch_size),
        s.status as u32,
        s.last_fetch,
        s.last_modified,
        s.content_hash,
        s.http_status,
        s.proxies_last,
    ] {
        w.raw(b"\t")?;
        w.num(v)?;
    }
    w.field(s.etag.as_bytes())?;
    w.field(s.error.as_bytes())?;
    // All five probe columns are written even when never probed: omitting the
    // block would shift every later column. Only the reader treats it as
    // optional.
    for v in [
        u32::from(s.probe_verdict),
        u32::from(s.probe_http_status),
        u32::from(s.probe_latency_ms),
        s.probe_at,
    ] {
        w.raw(b"\t")?;
        w.num(v)?;
    }
    w.field(s.probe_reason.as_bytes())?;
    Some(w.pos)
}

pub fn decode_source(line: &[u8]) -> Option<Source> {
    let mut c = Cursor::new(line);
    let mut s = Source::defaults(0);
    let id = c.u16()?;
    if id == 0 {
        return None;
    }
    s.source_id = id;
    s.enabled = c.bool()?;
    s.priority = c.u8()?;
    s.kind = SrcType::from_code(c.u8()?)?;
    let parser = c.u8()?;
    if parser > PARSER_YAML {
        return None;
    }
    s.parser = parser;
    s.name = c.text()?;
    s.url = c.text()?;
    s.fetch_interval_s = c.u32()?;
    s.max_download = c.u32()?;
    let batch = c.u32()?;
    let status = c.u32()?;
    if status > SrcStatus::Empty as u32 {
        return None;
    }
    s.status = SrcStatus::from_code(status as u8)?;
    s.last_fetch = c.u32()?;
    s.last_modified = c.u32()?;
    s.content_hash = c.u32()?;
    s.http_status = c.u32()?;
    s.proxies_last = c.u32()?;
    s.etag = c.text()?;
    s.error = c.text()?;

    // Probe block. Four separators are enough to reach a non-empty
    // `probe_reason`; the fifth is only present when the reason is empty (the
    // row then ends on its separator). Anything less is an old 19-column row.
    let tabs = c.tabs_left();
    if tabs >= 4 {
        let verdict = c.u32()?;
        let http = c.u32()?;
        let lat = c.u32()?;
        let at = c.u32()?;
        if tabs > 4 {
            s.probe_reason = c.text()?;
        }
        if verdict > u32::from(u8::MAX)
            || http > u32::from(u16::MAX)
            || lat > u32::from(u16::MAX)
        {
            return None;
        }
        s.probe_verdict = verdict as u8;
        s.probe_http_status = http as u16;
        s.probe_latency_ms = lat as u16;
        s.probe_at = at;
    }
    if !c.end() {
        return None;
    }
    if batch > u32::from(u16::MAX) {
        return None;
    }
    s.batch_size = batch as u16;
    Some(s)
}

/* ------------------------------------------------------------------------- */
/* proxies.dat (tag pxinod)                                                    */
/* ------------------------------------------------------------------------- */
// Order: fingerprint endpoint kind first_seen last_seen last_check
//        latency_ms exit_ip success fail state source_id config_crc  (13 cols)
// `protocol` is the [`crate::proxy::Kind::code`] of the stored line; the field
// name is kept so a proxies.dat written by an earlier build still decodes.

pub fn encode_proxy_stats(k: &ProxyStats, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.num(k.fingerprint)?;
    for v in [
        k.endpoint,
        u32::from(k.kind),
        k.first_seen,
        k.last_seen,
        k.last_check,
        k.latency_ms,
        k.exit_ip,
        u32::from(k.success_count),
        u32::from(k.fail_count),
        u32::from(k.state.code()),
        u32::from(k.source_id),
        k.config_crc,
    ] {
        w.raw(b"\t")?;
        w.num(v)?;
    }
    Some(w.pos)
}

pub fn decode_proxy_stats(line: &[u8]) -> Option<ProxyStats> {
    let mut c = Cursor::new(line);
    let fingerprint = c.u32()?;
    if fingerprint == 0 {
        return None;
    }
    let endpoint = c.u32()?;
    let kind = c.u8()?;
    if crate::proxy::Kind::from_code(kind) == crate::proxy::Kind::Unknown && kind != 0 {
        return None;
    }
    let first_seen = c.u32()?;
    let last_seen = c.u32()?;
    let last_check = c.u32()?;
    let latency_ms = c.u32()?;
    let exit_ip = c.u32()?;
    let success_count = c.u16()?;
    let fail_count = c.u16()?;
    let state = crate::check::State::from_code(c.u8()?);
    let source_id = c.u16()?;
    let config_crc = c.u32()?;
    if !c.end() {
        return None;
    }
    Some(ProxyStats {
        fingerprint,
        endpoint,
        kind,
        first_seen,
        last_seen,
        last_check,
        latency_ms,
        exit_ip,
        success_count,
        fail_count,
        state,
        source_id,
        config_crc,
    })
}

/* ------------------------------------------------------------------------- */
/* seen.dat                                                                   */
/* ------------------------------------------------------------------------- */
// Order: fingerprint uri

pub fn encode_seen(fingerprint: u32, uri: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.num(fingerprint)?;
    w.field(uri)?;
    Some(w.pos)
}

/// Returns the fingerprint and the decoded URI (inside `buf`).
pub fn decode_seen<'a>(line: &[u8], buf: &'a mut [u8]) -> Option<(u32, &'a [u8])> {
    let tab = line.iter().position(|&b| b == b'\t')?;
    let fp = parse_u32(&line[..tab])?;
    if fp == 0 {
        return None;
    }
    let n = unescape(&line[tab + 1..], buf)?;
    Some((fp, &buf[..n]))
}

/* ------------------------------------------------------------------------- */
/* progress.dat                                                               */
/* ------------------------------------------------------------------------- */
// Order: source_id cursor lines accepted finished_at done

/// Resume state for one source's current collection pass.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Progress {
    pub source_id: u16,
    /// Bytes consumed from the body.
    pub cursor: u32,
    /// Entries seen so far.
    pub lines: u32,
    /// Proxies queued so far.
    pub accepted: u32,
    /// unix seconds of the last full pass.
    pub finished_at: u32,
    /// The last pass completed.
    pub done: bool,
}

pub fn encode_progress(p: &Progress, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.num(u32::from(p.source_id))?;
    for v in [p.cursor, p.lines, p.accepted, p.finished_at] {
        w.raw(b"\t")?;
        w.num(v)?;
    }
    w.raw(b"\t")?;
    w.num(u32::from(p.done))?;
    Some(w.pos)
}

pub fn decode_progress(line: &[u8]) -> Option<Progress> {
    let mut c = Cursor::new(line);
    let source_id = c.u16()?;
    if source_id == 0 {
        return None;
    }
    let cursor = c.u32()?;
    let lines = c.u32()?;
    let accepted = c.u32()?;
    let finished_at = c.u32()?;
    let done = c.bool()?;
    if !c.end() {
        return None;
    }
    Some(Progress { source_id, cursor, lines, accepted, finished_at, done })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_round_trips_and_rejects_dangling() {
        let mut buf = [0u8; 64];
        let n = escape("a\tb\nc\\d", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"a\\tb\\nc\\\\d");
        let mut out = [0u8; 64];
        let m = unescape(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], b"a\tb\nc\\d");

        let mut small = [0u8; 2];
        assert_eq!(escape("abc", &mut small), None);
        assert_eq!(unescape(b"abc\\", &mut buf), None);
        assert_eq!(unescape(b"a\\q", &mut buf), None);
    }

    #[test]
    fn header_round_trips_and_rejects_other_versions() {
        let mut buf = [0u8; 64];
        let n = header(&mut buf, TAG_SOURCES, "2026-01-01").unwrap();
        assert_eq!(&buf[..n], b"pxisrc 1 2026-01-01");
        assert!(header_ok(&buf[..n], TAG_SOURCES));
        assert!(!header_ok(&buf[..n], TAG_PROXIES));
        assert!(!header_ok(b"pxisrc 2", TAG_SOURCES));
        assert!(!header_ok(b"pxisrc", TAG_SOURCES));
        assert!(!header_ok(b"pxisrc x", TAG_SOURCES));
        assert!(header_ok(b"pxisrc 1", TAG_SOURCES));
    }

    #[test]
    fn fingerprint_files_use_their_own_version() {
        // proxies.dat / seen.dat persist fingerprints whose layout changed in v2
        // (BUG-01): a v1 row would name a proxy this build never computes again,
        // so it must be rejected rather than loaded into the proxy table.
        let mut buf = [0u8; 64];
        for tag in [TAG_PROXIES, TAG_SEEN] {
            let n = header(&mut buf, tag, "").unwrap();
            assert!(buf[..n].ends_with(b" 2"), "{tag} must be v2");
            assert!(header_ok(&buf[..n], tag));
            assert!(!header_ok(&[tag.as_bytes(), b" 1"].concat(), tag));
        }
        // A fingerprint-free file keeps v1 so an upgrade keeps the operator's
        // configured sources.
        let n = header(&mut buf, TAG_PROGRESS, "").unwrap();
        assert_eq!(&buf[..n], b"pxiprg 1");
        assert!(header_ok(&buf[..n], TAG_PROGRESS));
    }

    #[test]
    fn source_round_trips_with_hostile_text() {
        let mut s = Source::defaults(7);
        s.name.set("测试\tsource");
        s.url.set("https://example.com/sub?x=1");
        s.kind = SrcType::Local;
        s.parser = 3;
        s.error.set("line\nbroken");
        s.probe_verdict = 2;
        s.probe_http_status = 404;
        s.probe_latency_ms = 1234;
        s.batch_size = 100;
        let mut buf = [0u8; 1024];
        let n = encode_source(&s, &mut buf).unwrap();
        let d = decode_source(&buf[..n]).unwrap();
        assert_eq!(d.source_id, 7);
        assert_eq!(d.name.as_str(), "测试\tsource");
        assert_eq!(d.url.as_str(), "https://example.com/sub?x=1");
        assert_eq!(d.kind, SrcType::Local);
        assert_eq!(d.parser, 3);
        assert_eq!(d.error.as_str(), "line\nbroken");
        assert_eq!(d.probe_verdict, 2);
        assert_eq!(d.probe_http_status, 404);
        assert_eq!(d.batch_size, 100);
    }

    #[test]
    fn old_row_without_probe_block_still_decodes() {
        // 19 columns, exactly what firmware before ds_03 wrote.
        let line = b"3\t1\t50\t0\t0\tname\thttps://a.example/x\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t";
        let s = decode_source(line).unwrap();
        assert_eq!(s.source_id, 3);
        assert_eq!(s.kind, SrcType::Online);
        assert_eq!(s.probe_at, 0);
        assert_eq!(s.probe_verdict, 0);
    }

    #[test]
    fn bad_source_rows_are_rejected() {
        assert!(decode_source(b"0\t1\t50\t0\t0\t\t\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t").is_none());
        assert!(decode_source(b"1\t1\t50\t9\t0\t\t\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t").is_none());
        assert!(decode_source(b"1\t1\t50\t0\t0\t").is_none());
        assert!(decode_source(b"").is_none());
    }

    #[test]
    fn proxy_stats_round_trip() {
        let k = ProxyStats {
            fingerprint: 0xAABB_CCDD,
            endpoint: 42,
            kind: crate::proxy::Kind::Socks5.code(),
            first_seen: 100,
            last_seen: 200,
            last_check: 300,
            latency_ms: 120,
            exit_ip: 0x0808_0808,
            success_count: 3,
            fail_count: 1,
            state: crate::check::State::Valid,
            source_id: 5,
            config_crc: 0x1234_5678,
        };
        let mut buf = [0u8; 256];
        let n = encode_proxy_stats(&k, &mut buf).unwrap();
        let d = decode_proxy_stats(&buf[..n]).unwrap();
        assert_eq!(d, k);
        assert!(decode_proxy_stats(b"0").is_none());
        assert!(decode_proxy_stats(b"1\t2").is_none());
    }

    #[test]
    fn seen_round_trips_including_empty_uri() {
        let mut buf = [0u8; 256];
        let n = encode_seen(9, b"http://a\tb", &mut buf).unwrap();
        let mut out = [0u8; 256];
        let (fp, uri) = decode_seen(&buf[..n], &mut out).unwrap();
        assert_eq!(fp, 9);
        assert_eq!(uri, b"http://a\tb");

        let n = encode_seen(9, b"", &mut buf).unwrap();
        let (fp, uri) = decode_seen(&buf[..n], &mut out).unwrap();
        assert_eq!(fp, 9);
        assert!(uri.is_empty());
        assert!(decode_seen(b"0\tx", &mut out).is_none());
        assert!(decode_seen(b"9", &mut out).is_none());
    }

    #[test]
    fn progress_round_trip() {
        let p = Progress {
            source_id: 2,
            cursor: 1024,
            lines: 30,
            accepted: 12,
            finished_at: 1_700_000_000,
            done: true,
        };
        let mut buf = [0u8; 128];
        let n = encode_progress(&p, &mut buf).unwrap();
        assert_eq!(decode_progress(&buf[..n]).unwrap(), p);
        assert!(decode_progress(b"0\t1\t1\t1\t1\t0").is_none());
        assert!(decode_progress(b"1\t1\t1\t1\t1\t2").is_none());
    }

    #[test]
    fn sanitize_clamps_every_range() {
        let mut s = Source::defaults(0);
        s.fetch_interval_s = 1;
        s.max_download = 1;
        s.batch_size = 1;
        s.parser = 99;
        assert!(s.sanitize());
        assert_eq!(s.fetch_interval_s, 60);
        assert_eq!(s.max_download, 4096);
        assert_eq!(s.batch_size, 0);
        assert_eq!(s.parser, 0);
        assert_eq!(s.source_id, 1);

        let mut big = Source::defaults(1);
        big.fetch_interval_s = u32::MAX;
        big.max_download = u32::MAX;
        big.batch_size = 9999;
        assert!(big.sanitize());
        assert_eq!(big.fetch_interval_s, 7 * 24 * 3600);
        assert_eq!(big.max_download, 4 * 1024 * 1024);
        assert_eq!(big.batch_size, 0);
    }

    #[test]
    fn decode_source_accepts_legacy_type_codes() {
        // A row written before the kind was collapsed carries 0 (raw) or 3
        // (http). Both must decode as online instead of dropping the source.
        for code in [0u8, 1, 2, 3] {
            let line = format!(
                "3\t1\t50\t{code}\t0\tname\thttps://a.example/x\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t"
            );
            let s = decode_source(line.as_bytes()).expect("legacy row must decode");
            assert_eq!(s.kind, SrcType::Online, "code {code}");
        }
        // 4 stays local, and an unknown code is still refused.
        let local =
            b"3\t1\t50\t4\t0\tpaste\t\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t";
        assert_eq!(decode_source(local).unwrap().kind, SrcType::Local);
        assert!(decode_source(b"3\t1\t50\t5\t0\tx\thttps://a.example/x\t3600\t4096\t0\t1\t0\t0\t0\t200\t4\t\t").is_none());
    }

    #[test]
    fn local_source_needs_no_url_but_online_one_does() {
        let mut s = Source::defaults(1);
        assert_eq!(s.validate(), Some("url empty"));
        s.kind = SrcType::Local;
        assert_eq!(s.validate(), None);

        s.kind = SrcType::Online;
        s.url.set("ftp://example.com/x");
        assert_eq!(s.validate(), Some("url must be http(s)"));
        s.url.set("https://example.com/a b");
        assert_eq!(s.validate(), Some("url has control chars"));
        s.url.set("https://example.com/x");
        assert_eq!(s.validate(), None);
    }

    #[test]
    fn source_type_collapses_legacy_codes_into_online() {
        // Only "local" survives as its own kind. Codes 0..3 were the retired
        // raw/repo/api/http split: the body format is sniffed now, so reading
        // an old row back must say "online" rather than fail to decode.
        for code in 0u8..=3 {
            assert_eq!(SrcType::from_raw(code), SrcType::Online, "code {code}");
            assert_eq!(SrcType::from_code(code), Some(SrcType::Online), "code {code}");
        }
        assert_eq!(SrcType::from_raw(4), SrcType::Local);
        assert_eq!(SrcType::from_code(4), Some(SrcType::Local));
        assert_eq!(SrcType::from_code(5), None);
        // Names: the UI and the cloud payload only ever see these two.
        assert_eq!(SrcType::Online.name(), "online");
        assert_eq!(SrcType::Local.name(), "local");
        for legacy in ["raw", "repo", "api", "http", "online"] {
            assert_eq!(SrcType::parse(legacy), SrcType::Online, "{legacy}");
        }
        assert_eq!(SrcType::parse("local"), SrcType::Local);
        assert_eq!(SrcType::parse("paste"), SrcType::Local);
    }

    #[test]
    fn parser_codes_and_names_line_up() {
        assert_eq!(parser_parse("auto"), 0);
        assert_eq!(parser_parse("b64"), 3);
        assert_eq!(parser_parse("yml"), 5);
        assert_eq!(parser_parse("nope"), 0);
        assert_eq!(parser_name(0), "unknown");
        assert_eq!(parser_name(2), "txt");
        assert_eq!(parser_name(4), "json");
        assert_eq!(parser_name(5), "yaml");
    }
}
