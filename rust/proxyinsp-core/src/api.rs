//! HTTP API contract: the route table and the JSON the device emits.
//!
//! The transport (an `httpd` server on the device) owns sockets; this module
//! owns the *shape* of every endpoint. Keeping the shape here means the route
//! list and the JSON field names are asserted on the host, so a rename in one
//! place cannot silently break the web UI: `cargo test` parses each emitted
//! document with [`crate::json::parse`] and checks the fields it promised.
//!
//! Nothing here allocates beyond what [`crate::json`] already does, and nothing
//! here touches a socket: [`JsonWriter`] renders into a caller-provided buffer,
//! which is what lets the same code run on the device and in a host test.

use crate::fixed::FixedStr;

/// HTTP method, limited to what the device serves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Method {
    Get = 0,
    Post = 1,
    Delete = 2,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Delete => "DELETE",
        }
    }
}

/// One registered endpoint.
///
/// `handler` names the C function that serves it, so the table doubles as the
/// checklist a port has to satisfy: a route without a handler is a 404 the UI
/// would report as "读取失败".
#[derive(Clone, Copy, Debug)]
pub struct Route {
    pub uri: &'static str,
    pub method: Method,
    pub handler: &'static str,
    /// Whether the handler requires an admin session. `/api/version` is open on
    /// purpose: it names the burned image with one curl, before login.
    pub admin: bool,
}

const fn r(uri: &'static str, method: Method, handler: &'static str) -> Route {
    Route { uri, method, handler, admin: true }
}

/// Every endpoint the firmware serves, in registration order.
///
/// URI matching is exact (no wildcards): the ESP-IDF matcher answered the
/// built-in 404 for the wildcard `local/<id>` form on real hardware, which is
/// why the id travels in the query string of an exact URI instead.
pub const ROUTES: &[Route] = &[
    r("/", Method::Get, "index_page"),
    r("/api/login", Method::Post, "api_login"),
    r("/api/logout", Method::Post, "api_logout"),
    r("/api/state", Method::Get, "api_state"),
    r("/api/control/start", Method::Post, "api_control_start"),
    r("/api/control/stop", Method::Post, "api_control_stop"),
    r("/api/config", Method::Get, "api_config_get"),
    r("/api/config", Method::Post, "api_config_post"),
    Route {
        uri: "/api/version",
        method: Method::Get,
        handler: "api_version",
        admin: false,
    },
    r("/api/sources", Method::Get, "api_sources_get"),
    r("/api/sources", Method::Post, "api_sources_post"),
    r("/api/sources/probe", Method::Get, "api_sources_probe"),
    r("/api/sources/probe", Method::Post, "api_sources_probe_run"),
    r("/api/sources/probe", Method::Delete, "api_sources_probe_clear"),
    r("/api/sources/local/ingest", Method::Post, "api_sources_local_ingest"),
    r("/api/sources/local", Method::Get, "api_sources_local_get"),
    r("/api/sources/local", Method::Post, "api_sources_local_post"),
    r("/api/sources/local", Method::Delete, "api_sources_local_del"),
    r("/api/collect", Method::Get, "api_collect"),
    r("/api/nodes", Method::Get, "api_nodes_get"),
    r("/api/nodes", Method::Post, "api_nodes_post"),
    r("/api/checks", Method::Get, "api_checks"),
    r("/api/checks/run", Method::Post, "api_checks_run"),
    r("/api/cloud", Method::Get, "api_cloud_get"),
    r("/api/cloud/sync", Method::Post, "api_cloud_sync"),
    r("/api/wifi/scan", Method::Get, "api_wifi_scan"),
];

/// Look up an endpoint by exact URI and method.
pub fn route_for(uri: &str, method: Method) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.uri == uri && r.method == method)
}

/* ------------------------------------------------------------------------- */
/* JSON writer                                                               */
/* ------------------------------------------------------------------------- */

/// Nesting cap. The deepest document the device emits is four levels
/// (`state.device.name`), so eight leaves room without a heap.
const MAX_DEPTH: u8 = 8;

/// Renders a JSON document into a caller-provided buffer.
///
/// Every write is bounds-checked and returns `None` on overflow, so a response
/// can never be truncated into invalid JSON: the caller sees the error and
/// sends a static 500 instead of half a body.
pub struct JsonWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    /// Bit `i` is set while the object at depth `i` has no member yet.
    first: u8,
    depth: u8,
}

impl<'a> JsonWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0, first: 0, depth: 0 }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == 0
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

    pub fn begin_obj(&mut self) -> Option<()> {
        if self.depth >= MAX_DEPTH {
            return None;
        }
        self.raw(b"{")?;
        self.first |= 1u8 << self.depth;
        self.depth += 1;
        Some(())
    }

    pub fn end_obj(&mut self) -> Option<()> {
        if self.depth == 0 {
            return None;
        }
        self.depth -= 1;
        self.raw(b"}")
    }

    /// Start a member: writes the separating comma when needed, then `"key":`.
    pub fn key(&mut self, k: &str) -> Option<()> {
        if self.depth == 0 {
            return None;
        }
        let bit = 1u8 << (self.depth - 1);
        if self.first & bit == 0 {
            self.raw(b",")?;
        }
        self.first &= !bit;
        self.quote(k)?;
        self.raw(b":")
    }

    /// A JSON string, escaped.
    pub fn string(&mut self, s: &str) -> Option<()> {
        self.quote(s)
    }

    pub fn uint(&mut self, v: u32) -> Option<()> {
        let (buf, n) = dec(v);
        self.raw(&buf[..n])
    }

    pub fn int(&mut self, v: i64) -> Option<()> {
        if v < 0 {
            self.raw(b"-")?;
            let mag = v.unsigned_abs();
            if mag > u64::from(u32::MAX) {
                return None;
            }
            let (buf, n) = dec(mag as u32);
            self.raw(&buf[..n])
        } else {
            if v > i64::from(u32::MAX) {
                return None;
            }
            let (buf, n) = dec(v as u32);
            self.raw(&buf[..n])
        }
    }

    pub fn boolean(&mut self, v: bool) -> Option<()> {
        self.raw(if v { b"true" } else { b"false" })
    }

    /// Write a string with JSON escaping. Control bytes below 0x20 become
    /// `\u00XX` rather than a raw byte: the history ring separates its entries
    /// with real newlines, and a raw one turned every `/api/state` reply into
    /// invalid JSON — the browser then showed `读取失败: HTTP 200` on each poll.
    fn quote(&mut self, s: &str) -> Option<()> {
        self.raw(b"\"")?;
        for &b in s.as_bytes() {
            match b {
                b'"' => self.raw(b"\\\"")?,
                b'\\' => self.raw(b"\\\\")?,
                b'\n' => self.raw(b"\\n")?,
                b'\r' => self.raw(b"\\r")?,
                b'\t' => self.raw(b"\\t")?,
                0x00..=0x1F => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(b >> 4) as usize],
                        HEX[(b & 0x0F) as usize],
                    ];
                    self.raw(&esc)?;
                }
                _ => self.raw(&[b])?,
            }
        }
        self.raw(b"\"")
    }
}

/// Decimal digits of a u32, most significant first, without allocating.
/// Returns the buffer and how many of its leading bytes are the digits.
fn dec(mut v: u32) -> ([u8; 10], usize) {
    let mut out = [0u8; 10];
    if v == 0 {
        out[0] = b'0';
        return (out, 1);
    }
    let mut n = 0usize;
    while v > 0 {
        out[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    out[..n].reverse();
    (out, n)
}

/* ------------------------------------------------------------------------- */
/* /api/state                                                                */
/* ------------------------------------------------------------------------- */

/// The device block of `/api/state`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceBlock {
    pub name: FixedStr<32>,
    pub state: FixedStr<16>,
    pub armed: bool,
    pub transitions: u32,
    pub cycles: u32,
    pub since_ms: u32,
    pub stop_left_ms: u32,
}

/// The hardware block: sizes in bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct HardwareBlock {
    pub flash: u32,
    pub psram: u32,
    pub psram_ok: bool,
    pub free_heap: u32,
    pub largest_internal: u32,
    pub free_psram: u32,
    pub largest_psram: u32,
    pub cores: u8,
}

/// The Wi-Fi block. `rssi` is negative on a real link, so it is signed.
#[derive(Clone, Copy, Debug, Default)]
pub struct WifiBlock {
    pub state: FixedStr<16>,
    pub ip: FixedStr<24>,
    pub rssi: i32,
    pub configured: bool,
    pub ssid: FixedStr<32>,
    pub sta_ssid: FixedStr<32>,
    pub ap_ssid: FixedStr<32>,
    pub ever_connected: bool,
    pub reconnects: u32,
}

/// The firmware identity block. `slot` stays in the document for the UI even
/// though the build is single-slot: the web page renders it beside the version.
#[derive(Clone, Copy, Debug, Default)]
pub struct FirmwareBlock {
    pub version: FixedStr<32>,
    pub slot: FixedStr<16>,
    pub idf: FixedStr<32>,
}

/// Render the `/api/state` document.
///
/// `history` is the boot breadcrumb ring; it is escaped, never embedded raw.
/// Returns the byte length, or `None` when `out` is too small.
pub fn write_state(
    out: &mut [u8],
    device: &DeviceBlock,
    hardware: &HardwareBlock,
    wifi: &WifiBlock,
    fw: &FirmwareBlock,
    uptime_ms: u32,
    history: &str,
) -> Option<usize> {
    let mut w = JsonWriter::new(out);
    w.begin_obj()?;
    w.key("ok")?;
    w.boolean(true)?;

    w.key("device")?;
    w.begin_obj()?;
    w.key("name")?;
    w.string(device.name.as_str())?;
    w.key("state")?;
    w.string(device.state.as_str())?;
    w.key("armed")?;
    w.boolean(device.armed)?;
    w.key("transitions")?;
    w.uint(device.transitions)?;
    w.key("cycles")?;
    w.uint(device.cycles)?;
    w.key("since_ms")?;
    w.uint(device.since_ms)?;
    w.key("stop_left_ms")?;
    w.uint(device.stop_left_ms)?;
    w.end_obj()?;

    w.key("hardware")?;
    w.begin_obj()?;
    w.key("flash")?;
    w.uint(hardware.flash)?;
    w.key("psram")?;
    w.uint(hardware.psram)?;
    w.key("psram_ok")?;
    w.boolean(hardware.psram_ok)?;
    w.key("free_heap")?;
    w.uint(hardware.free_heap)?;
    w.key("largest_internal")?;
    w.uint(hardware.largest_internal)?;
    w.key("free_psram")?;
    w.uint(hardware.free_psram)?;
    w.key("largest_psram")?;
    w.uint(hardware.largest_psram)?;
    w.key("cores")?;
    w.uint(u32::from(hardware.cores))?;
    w.end_obj()?;

    w.key("wifi")?;
    w.begin_obj()?;
    w.key("state")?;
    w.string(wifi.state.as_str())?;
    w.key("ip")?;
    w.string(wifi.ip.as_str())?;
    w.key("rssi")?;
    w.int(i64::from(wifi.rssi))?;
    w.key("configured")?;
    w.boolean(wifi.configured)?;
    w.key("ssid")?;
    w.string(wifi.ssid.as_str())?;
    w.key("sta_ssid")?;
    w.string(wifi.sta_ssid.as_str())?;
    w.key("ap_ssid")?;
    w.string(wifi.ap_ssid.as_str())?;
    w.key("ever_connected")?;
    w.boolean(wifi.ever_connected)?;
    w.key("reconnects")?;
    w.uint(wifi.reconnects)?;
    w.end_obj()?;

    w.key("fw")?;
    w.begin_obj()?;
    w.key("version")?;
    w.string(fw.version.as_str())?;
    w.key("slot")?;
    w.string(fw.slot.as_str())?;
    w.key("idf")?;
    w.string(fw.idf.as_str())?;
    w.end_obj()?;

    w.key("uptime_ms")?;
    w.uint(uptime_ms)?;
    w.key("history")?;
    w.string(history)?;
    w.end_obj()?;
    Some(w.len())
}

/* ------------------------------------------------------------------------- */
/* /api/version                                                              */
/* ------------------------------------------------------------------------- */

/// Render the `/api/version` document.
///
/// Open (no admin session) on purpose: one curl names the burned image.
pub fn write_version(
    out: &mut [u8],
    version: &str,
    commit: &str,
    build_time: &str,
    build_date: &str,
    slot: &str,
    idf: &str,
) -> Option<usize> {
    let mut w = JsonWriter::new(out);
    w.begin_obj()?;
    w.key("ok")?;
    w.boolean(true)?;
    w.key("version")?;
    w.string(version)?;
    w.key("commit")?;
    w.string(commit)?;
    w.key("build_time")?;
    w.string(build_time)?;
    w.key("build_date")?;
    w.string(build_date)?;
    w.key("slot")?;
    w.string(slot)?;
    w.key("idf")?;
    w.string(idf)?;
    w.end_obj()?;
    Some(w.len())
}

/// Render the error envelope every failing handler returns.
///
/// `status` is the HTTP status line (`"401 Unauthorized"`); it is *not* part of
/// the body, which keeps the body shape identical on every failure.
pub fn write_error(out: &mut [u8], message: &str) -> Option<usize> {
    let mut w = JsonWriter::new(out);
    w.begin_obj()?;
    w.key("ok")?;
    w.boolean(false)?;
    w.key("error")?;
    w.string(message)?;
    w.end_obj()?;
    Some(w.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{self, Value};

    /// Parse a rendered document, the way the browser does. A writer that emits
    /// invalid JSON fails here instead of on the device.
    fn parse_ok(buf: &[u8], n: usize) -> Value {
        let text = core::str::from_utf8(&buf[..n]).expect("json is utf-8");
        json::parse(text).expect("rendered json parses")
    }

    fn num(v: &Value, key: &str) -> f64 {
        v.get(key).and_then(|x| x.as_f64()).unwrap_or_else(|| panic!("missing {key}"))
    }

    #[test]
    fn route_table_has_no_duplicates() {
        for (i, a) in ROUTES.iter().enumerate() {
            for b in &ROUTES[i + 1..] {
                assert!(
                    !(a.uri == b.uri && a.method == b.method),
                    "duplicate route {} {}",
                    a.method.name(),
                    a.uri
                );
            }
        }
    }

    #[test]
    fn route_lookup_is_exact_and_method_aware() {
        let v = route_for("/api/version", Method::Get).expect("version is registered");
        assert!(!v.admin, "version is open so a burned image can be named");
        assert_eq!(v.handler, "api_version");

        assert!(route_for("/api/version", Method::Post).is_none());
        assert!(route_for("/api/version/", Method::Get).is_none());
        assert!(route_for("/api/sources/local", Method::Delete).is_some());
        assert_eq!(
            route_for("/api/sources/local", Method::Get).unwrap().handler,
            "api_sources_local_get"
        );
    }

    #[test]
    fn every_local_route_exists_for_the_paste_feature() {
        // The paste feature broke twice on hardware; these four endpoints are
        // what the UI needs for it, so a rename must fail here first.
        for (m, h) in [
            (Method::Get, "api_sources_local_get"),
            (Method::Post, "api_sources_local_post"),
            (Method::Delete, "api_sources_local_del"),
            (Method::Post, "api_sources_local_ingest"),
        ] {
            let uri = if h.ends_with("ingest") { "/api/sources/local/ingest" } else { "/api/sources/local" };
            assert_eq!(route_for(uri, m).map(|r| r.handler), Some(h));
        }
    }

    #[test]
    fn state_document_parses_and_carries_every_block() {
        let device = DeviceBlock {
            name: FixedStr::from("proxy-inspector"),
            state: FixedStr::from("STOPPED"),
            armed: false,
            transitions: 4,
            cycles: 1,
            since_ms: 565_656,
            stop_left_ms: 0,
        };
        let hardware = HardwareBlock {
            flash: 16_777_216,
            psram: 8_388_608,
            psram_ok: true,
            free_heap: 7_632_624,
            largest_internal: 47_092,
            free_psram: 7_535_356,
            largest_psram: 7_471_092,
            cores: 2,
        };
        let wifi = WifiBlock {
            state: FixedStr::from("sta"),
            ip: FixedStr::from("192.168.4.1"),
            rssi: -58,
            configured: true,
            ssid: FixedStr::from("home"),
            sta_ssid: FixedStr::from("home"),
            ap_ssid: FixedStr::from("NI-1234"),
            ever_connected: true,
            reconnects: 2,
        };
        let fw = FirmwareBlock {
            version: FixedStr::from("v1.0-abc1234"),
            slot: FixedStr::from("factory"),
            idf: FixedStr::from("v5.5.1"),
        };
        let mut buf = [0u8; 2048];
        let n = write_state(
            &mut buf,
            &device,
            &hardware,
            &wifi,
            &fw,
            565_656,
            "boot\ncfg-loaded\n",
        )
        .expect("fits");
        let v = parse_ok(&buf, n);

        assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(true));
        let dev = v.get("device").expect("device block");
        assert_eq!(dev.get("name").and_then(|x| x.as_str()), Some("proxy-inspector"));
        assert_eq!(dev.get("state").and_then(|x| x.as_str()), Some("STOPPED"));
        assert_eq!(num(dev, "transitions"), 4.0);
        assert_eq!(num(dev, "since_ms"), 565_656.0);

        let hw = v.get("hardware").expect("hardware block");
        assert_eq!(num(hw, "flash"), 16_777_216.0);
        assert_eq!(hw.get("psram_ok").and_then(|x| x.as_bool()), Some(true));

        let w = v.get("wifi").expect("wifi block");
        assert_eq!(num(w, "rssi"), -58.0);
        assert_eq!(w.get("ip").and_then(|x| x.as_str()), Some("192.168.4.1"));

        assert_eq!(
            v.get("fw").and_then(|f| f.get("slot")).and_then(|x| x.as_str()),
            Some("factory")
        );
        // The history ring's newlines must survive as one JSON string.
        assert_eq!(
            v.get("history").and_then(|x| x.as_str()),
            Some("boot\ncfg-loaded\n")
        );
    }

    #[test]
    fn version_document_is_flat_and_parses() {
        let mut buf = [0u8; 512];
        let n = write_version(
            &mut buf,
            "v1.0-abc1234",
            "abc1234",
            "12:00:00",
            "Jan  1 2026",
            "factory",
            "v5.5.1",
        )
        .unwrap();
        let v = parse_ok(&buf, n);
        assert_eq!(v.get("version").and_then(|x| x.as_str()), Some("v1.0-abc1234"));
        assert_eq!(v.get("commit").and_then(|x| x.as_str()), Some("abc1234"));
    }

    #[test]
    fn error_envelope_matches_the_ok_shape() {
        let mut buf = [0u8; 256];
        let n = write_error(&mut buf, "admin password required").unwrap();
        let v = parse_ok(&buf, n);
        assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(false));
        assert_eq!(
            v.get("error").and_then(|x| x.as_str()),
            Some("admin password required")
        );
    }

    #[test]
    fn control_bytes_are_escaped_not_embedded() {
        let mut buf = [0u8; 256];
        let n = write_error(&mut buf, "a\nb\u{1}c\"d\\e").unwrap();
        // The raw bytes must not contain a bare newline or the 0x01 byte.
        assert!(!buf[..n].contains(&b'\n'));
        assert!(!buf[..n].contains(&0x01));
        assert_eq!(
            parse_ok(&buf, n).get("error").and_then(|x| x.as_str()),
            Some("a\nb\u{1}c\"d\\e")
        );
    }

    #[test]
    fn utf8_text_is_copied_through() {
        let mut buf = [0u8; 128];
        let n = write_error(&mut buf, "读取失败").unwrap();
        assert_eq!(
            parse_ok(&buf, n).get("error").and_then(|x| x.as_str()),
            Some("读取失败")
        );
    }

    #[test]
    fn overflow_is_reported_never_truncated() {
        let mut tiny = [0u8; 8];
        assert!(write_error(&mut tiny, "admin password required").is_none());
        // `{"ok":false,"error":"x"}` is exactly 24 bytes: one short must be
        // refused, one exact must fit. Nothing partial is left that a caller
        // could mistake for a body.
        assert_eq!(write_error(&mut [0u8; 64], "x"), Some(24));
        let mut short = [0u8; 23];
        assert!(write_error(&mut short, "x").is_none());
        let mut exact = [0u8; 24];
        assert_eq!(write_error(&mut exact, "x"), Some(24));
    }

    #[test]
    fn writer_rejects_unbalanced_objects() {
        let mut buf = [0u8; 64];
        let mut w = JsonWriter::new(&mut buf);
        assert!(w.end_obj().is_none(), "no object is open");
        assert!(w.key("a").is_none(), "a key needs an object");
    }

    #[test]
    fn depth_cap_stops_a_runaway_document() {
        let mut buf = [0u8; 64];
        let mut w = JsonWriter::new(&mut buf);
        for _ in 0..MAX_DEPTH {
            w.begin_obj().unwrap();
        }
        assert!(w.begin_obj().is_none(), "depth is capped");
    }
}
