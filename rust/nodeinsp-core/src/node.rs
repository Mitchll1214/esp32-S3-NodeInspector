//! One node model for every protocol, plus the URI/subscription-line parsers.
//!
//! This is the single place a node is described. VLESS, Trojan, VMess,
//! Hysteria2 and Shadowsocks all parse into the *same* [`Node`] value; a
//! protocol is a field ([`Node::protocol`]), not a separate struct, table or
//! file format. Per-protocol extras live in [`ProtocolParams`], so adding a
//! protocol means adding one enum variant and one parser arm — never a new
//! database, a new API endpoint or a new on-flash record.
//!
//! Classification follows the PRD's hard rule: a mode this device cannot speak
//! is [`NodeStatus::Unsupported`], which is *never* [`NodeStatus::Invalid`].
//! "Cannot check" and "this node is dead" are different answers and the rest of
//! the system depends on that distinction (the cloud gets unsupported nodes, the
//! node library never drops them).
//!
//! Everything here is allocation-free after parsing: every text field is a
//! [`FixedStr`], so a [`Node`] is `Copy`, has a compile-time size, and a
//! multi-day run cannot fragment the heap one node at a time.

use crate::base64;
use crate::crc32::crc32;
use crate::fixed::{eq_ascii_ci, FixedStr};
use crate::json;

/// Protocol family. The numeric values are part of the fingerprint tag and are
/// persisted, so they must not be renumbered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Protocol {
    #[default]
    Unknown = 0,
    Vless = 1,
    Trojan = 2,
    Vmess = 3,
    Hysteria2 = 4,
    Shadowsocks = 5,
    /// A scheme we recognise as not ours (socks, http, tuic, ...). Counted,
    /// never checked.
    Other = 6,
}

impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
            Protocol::Vmess => "vmess",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Shadowsocks => "ss",
            Protocol::Other => "other",
            Protocol::Unknown => "unknown",
        }
    }

    /// The scheme text that selects this protocol, for rebuilding a URI.
    pub fn scheme(self) -> &'static str {
        match self {
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
            Protocol::Vmess => "vmess",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Shadowsocks => "ss",
            Protocol::Other => "other",
            Protocol::Unknown => "",
        }
    }
}

/// Transport layer above the socket. Values are part of the fingerprint tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Transport {
    #[default]
    Tcp = 0,
    Ws = 1,
    Grpc = 2,
    Xhttp = 3,
    Kcp = 4,
    HttpUpgrade = 5,
    Quic = 6,
    /// A transport name this build does not speak. Never parsed as TCP: it is
    /// classified UNSUPPORTED so an unsupported node is never "checked" as one.
    Unknown = 7,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Ws => "ws",
            Transport::Grpc => "grpc",
            Transport::Xhttp => "xhttp",
            Transport::Kcp => "kcp",
            Transport::HttpUpgrade => "httpupgrade",
            Transport::Quic => "quic",
            Transport::Tcp => "tcp",
            Transport::Unknown => "unknown",
        }
    }

    /// Map a publisher's `type`/`net` value to a transport. Unknown names map
    /// to `Unknown`, never silently to TCP: a node whose transport we cannot
    /// speak must be classified UNSUPPORTED, not checked as a plain TCP node.
    /// Comparison is ASCII case-insensitive so `WS`, `Tcp` etc. are accepted.
    fn parse(s: &str) -> Transport {
        if eq_ascii_ci(s.as_bytes(), b"ws") {
            Transport::Ws
        } else if eq_ascii_ci(s.as_bytes(), b"tcp") || eq_ascii_ci(s.as_bytes(), b"raw") {
            Transport::Tcp
        } else if eq_ascii_ci(s.as_bytes(), b"grpc") || eq_ascii_ci(s.as_bytes(), b"gun") {
            Transport::Grpc
        } else if eq_ascii_ci(s.as_bytes(), b"xhttp")
            || eq_ascii_ci(s.as_bytes(), b"splithttp")
        {
            Transport::Xhttp
        } else if eq_ascii_ci(s.as_bytes(), b"kcp") || eq_ascii_ci(s.as_bytes(), b"mkcp") {
            Transport::Kcp
        } else if eq_ascii_ci(s.as_bytes(), b"httpupgrade") {
            Transport::HttpUpgrade
        } else if eq_ascii_ci(s.as_bytes(), b"quic") {
            Transport::Quic
        } else {
            Transport::Unknown
        }
    }
}

/// Security layer. Values are part of the fingerprint tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Security {
    #[default]
    None = 0,
    Tls = 1,
    Reality = 2,
    /// A `security=` value this build does not understand (e.g. a future
    /// wrapper). Never silently downgraded to `None`: an unknown layer means we
    /// cannot check the node, so it is classified UNSUPPORTED.
    Unknown = 3,
}

impl Security {
    pub fn name(self) -> &'static str {
        match self {
            Security::Tls => "tls",
            Security::Reality => "reality",
            Security::None => "none",
            Security::Unknown => "unknown",
        }
    }

    fn parse(s: &str) -> Security {
        if eq_ascii_ci(s.as_bytes(), b"tls") {
            Security::Tls
        } else if eq_ascii_ci(s.as_bytes(), b"reality") {
            Security::Reality
        } else if eq_ascii_ci(s.as_bytes(), b"none") || s.is_empty() {
            Security::None
        } else {
            Security::Unknown
        }
    }
}

/// Parse/classification status. Names are stable: the web UI and the sync queue
/// store them verbatim.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NodeStatus {
    #[default]
    Ok,
    /// Recognised, but this device cannot check the mode. Never INVALID.
    Unsupported,
    /// Target protocol, unusable URI.
    ConfigError,
    /// Not one of our protocols: counted, never checked.
    NotTarget,
    UnknownScheme,
    Duplicate,
}

impl NodeStatus {
    pub fn name(self) -> &'static str {
        match self {
            NodeStatus::Ok => "OK",
            NodeStatus::Unsupported => "UNSUPPORTED",
            NodeStatus::ConfigError => "CONFIG_ERROR",
            NodeStatus::NotTarget => "NOT_TARGET",
            NodeStatus::UnknownScheme => "UNKNOWN_SCHEME",
            NodeStatus::Duplicate => "DUPLICATE",
        }
    }

    /// True when the node is a real target the device could check.
    pub fn is_checkable(self) -> bool {
        matches!(self, NodeStatus::Ok)
    }
}

/// The secret that authenticates the node. The variant says what the protocol
/// expects, which is what lets one struct carry five protocols safely: a UUID
/// field can never be mistaken for a password.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Credential {
    #[default]
    None,
    Uuid(FixedStr<64>),
    Password(FixedStr<64>),
}

impl Credential {
    pub fn text(&self) -> &str {
        match self {
            Credential::None => "",
            Credential::Uuid(s) | Credential::Password(s) => s.as_str(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text().is_empty()
    }
}

/// VLESS `flow`. Only `None` is checkable on device; Vision needs XTLS.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum VlessFlow {
    #[default]
    None,
    Vision,
    Other,
}

/// VMess cipher. `ChaCha20` needs a software implementation this build lacks.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum VmessCipher {
    #[default]
    Auto,
    Aes128Gcm,
    ChaCha20,
    None,
}

/// Shadowsocks method. Only AEAD methods with an AES-GCM primitive are
/// checkable; everything else is UNSUPPORTED by the parser, never INVALID.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum SsMethod {
    #[default]
    Unknown,
    /// 2022-blake3-aes-128-gcm (16-byte PSK, fixed header).
    Blake3Aes128Gcm,
    /// 2022-blake3-aes-256-gcm (32-byte PSK, fixed header).
    Blake3Aes256Gcm,
    /// Classic AEAD aes-128-gcm (password -> EVP_BytesToKey).
    Aes128Gcm,
    /// Classic AEAD aes-256-gcm.
    Aes256Gcm,
}

impl SsMethod {
    fn from_name(name: &str) -> SsMethod {
        if eq_ascii_ci(name.as_bytes(), b"2022-blake3-aes-128-gcm") {
            SsMethod::Blake3Aes128Gcm
        } else if eq_ascii_ci(name.as_bytes(), b"2022-blake3-aes-256-gcm") {
            SsMethod::Blake3Aes256Gcm
        } else if eq_ascii_ci(name.as_bytes(), b"aes-128-gcm") {
            SsMethod::Aes128Gcm
        } else if eq_ascii_ci(name.as_bytes(), b"aes-256-gcm") {
            SsMethod::Aes256Gcm
        } else {
            SsMethod::Unknown
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            SsMethod::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            SsMethod::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            SsMethod::Aes128Gcm => "aes-128-gcm",
            SsMethod::Aes256Gcm => "aes-256-gcm",
            SsMethod::Unknown => "unknown",
        }
    }

    /// AEAD key length in bytes; 0 for an unknown method.
    pub fn key_len(self) -> usize {
        match self {
            SsMethod::Blake3Aes128Gcm | SsMethod::Aes128Gcm => 16,
            SsMethod::Blake3Aes256Gcm | SsMethod::Aes256Gcm => 32,
            SsMethod::Unknown => 0,
        }
    }

    /// True for the 2022 layouts (fixed request header, session id, timestamp).
    pub fn is_2022(self) -> bool {
        matches!(self, SsMethod::Blake3Aes128Gcm | SsMethod::Blake3Aes256Gcm)
    }

    pub fn is_supported(self) -> bool {
        !matches!(self, SsMethod::Unknown)
    }
}

/// Protocol-specific extras. One variant per protocol that needs any; a new
/// protocol adds a variant here instead of a parallel struct.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum ProtocolParams {
    #[default]
    None,
    Vless {
        flow: VlessFlow,
        encryption: FixedStr<8>,
    },
    Vmess {
        alter_id: u16,
        cipher: VmessCipher,
        /// `scy` as the publisher wrote it, for logs and diagnostics.
        cipher_name: FixedStr<12>,
    },
    Hysteria2 {
        /// `obfs` type; recorded, not implemented.
        obfs: FixedStr<16>,
    },
    Shadowsocks {
        method: SsMethod,
    },
}

/// One node, whatever its protocol.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub protocol: Protocol,
    pub name: FixedStr<40>,
    pub server: FixedStr<80>,
    pub port: u16,
    pub credential: Credential,
    pub transport: Transport,
    pub security: Security,
    pub sni: FixedStr<80>,
    /// WebSocket path (only meaningful when `transport == Ws`).
    pub ws_path: FixedStr<64>,
    /// WebSocket Host header override.
    pub ws_host: FixedStr<56>,
    pub alpn: FixedStr<32>,
    /// Node config asked to skip certificate validation. Recorded only; the
    /// device policy is a separate decision (DECISIONS.md D4).
    pub allow_insecure: bool,
    pub params: ProtocolParams,
    pub status: NodeStatus,
    /// Short, log-safe reason. Never contains a secret.
    pub reason: FixedStr<48>,
    /// crc32 over protocol|server|port|credential|transport|security|path.
    pub fingerprint: u32,
    /// crc32 over server|port: nodes on one endpoint group together.
    pub endpoint: u32,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            protocol: Protocol::Unknown,
            name: FixedStr::new(),
            server: FixedStr::new(),
            port: 0,
            credential: Credential::None,
            transport: Transport::Tcp,
            security: Security::None,
            sni: FixedStr::new(),
            ws_path: FixedStr::new(),
            ws_host: FixedStr::new(),
            alpn: FixedStr::new(),
            allow_insecure: false,
            params: ProtocolParams::None,
            status: NodeStatus::ConfigError,
            reason: FixedStr::new(),
            fingerprint: 0,
            endpoint: 0,
        }
    }
}

impl Node {
    fn new(protocol: Protocol) -> Self {
        Self { protocol, ..Self::default() }
    }

    /// Contribution of the protocol-specific parameters to the fingerprint.
    /// `flow`, VMess `alter_id`/cipher, Hysteria2 `obfs` and the SS method all
    /// change what goes on the wire, so two nodes that differ only here are
    /// different nodes and must not share a verdict.
    fn params_tag(&self) -> u32 {
        match self.params {
            ProtocolParams::None => 0,
            ProtocolParams::Vless { flow, encryption } => {
                crc32(encryption.as_bytes()) ^ crc32(&[flow as u8])
            }
            ProtocolParams::Vmess { alter_id, cipher, .. } => {
                crc32(&alter_id.to_le_bytes()) ^ crc32(&[cipher as u8])
            }
            ProtocolParams::Hysteria2 { obfs } => crc32(obfs.as_bytes()),
            ProtocolParams::Shadowsocks { method } => crc32(&[method as u8]),
        }
    }

    /// Stamp identity.
    ///
    /// Every field that changes what the device puts on the wire is hashed:
    /// identity (protocol/transport/security/server/port/credential) *and*
    /// behaviour (sni, WebSocket Host, ALPN, certificate policy, protocol
    /// params). Hashing the v1 subset alone let two nodes that connect
    /// differently share a fingerprint, so one inherited the other's verdict.
    /// Adding fields changes values relative to files written by an older
    /// build; the seen table only re-parses those nodes once, which is the
    /// intended cost of correct identity.
    fn finalize(&mut self) {
        let port = self.port.to_le_bytes();
        self.endpoint = crc32(self.server.as_bytes()) ^ crc32(&port);
        let tag = [self.protocol as u8, self.transport as u8, self.security as u8];
        let mut fp = crc32(self.server.as_bytes()) ^ crc32(&tag) ^ crc32(&port);
        fp ^= crc32(self.credential.text().as_bytes());
        fp ^= crc32(self.ws_path.as_bytes());
        fp ^= crc32(self.ws_host.as_bytes());
        fp ^= crc32(self.sni.as_bytes());
        fp ^= crc32(self.alpn.as_bytes());
        fp ^= crc32(&[u8::from(self.allow_insecure)]);
        fp ^= self.params_tag();
        self.fingerprint = if fp != 0 { fp } else { 1 };
    }

    /// Finish a rejected parse: set the status and reason, then stamp identity
    /// anyway so the dedup table remembers the broken line.
    pub(crate) fn reject(mut self, status: NodeStatus, why: &'static str) -> Self {
        self.status = status;
        if !why.is_empty() {
            self.reason.set(why);
        }
        self.finalize();
        self
    }

    fn accept(mut self) -> Self {
        self.status = NodeStatus::Ok;
        self.finalize();
        self
    }

    /// True when this node can be checked on the device right now.
    pub fn is_checkable(&self) -> bool {
        self.status.is_checkable()
    }

    /// A credential-masked form for logs. Never prints the secret.
    pub fn masked_credential(&self) -> FixedStr<12> {
        let s = self.credential.text();
        let keep = s.len().min(4);
        let mut out = FixedStr::new();
        let mut text = FixedStr::<12>::new();
        let mut buf = [b'*'; 12];
        for (i, b) in s.as_bytes().iter().take(keep).enumerate() {
            buf[i] = *b;
        }
        let total = (keep + 1).min(12);
        text.set_bytes(&buf[..total]);
        out.set(text.as_str());
        out
    }
}

/// Strict 8-4-4-4-12 UUID check, case-insensitive hex.
pub fn uuid_valid(s: &[u8]) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (i, &c) in s.iter().enumerate() {
        let ok = match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_hexdigit(),
        };
        if !ok {
            return false;
        }
    }
    true
}

/* ------------------------------------------------------------------------- */
/* byte helpers                                                               */
/* ------------------------------------------------------------------------- */

fn memchr(needle: u8, hay: &[u8]) -> Option<usize> {
    hay.iter().position(|&c| c == needle)
}

fn rmemchr(needle: u8, hay: &[u8]) -> Option<usize> {
    hay.iter().rposition(|&c| c == needle)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// In-place percent decoding. Never writes more than `out.len()` bytes and
/// returns the decoded length. A malformed triplet is copied literally, which
/// is what every browser does too.
fn pct_decode_into(s: &[u8], out: &mut [u8]) -> usize {
    let mut w = 0usize;
    let mut i = 0usize;
    while i < s.len() && w < out.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(h), Some(l)) = (hex_val(s[i + 1]), hex_val(s[i + 2])) {
                out[w] = (h << 4) | l;
                w += 1;
                i += 3;
                continue;
            }
        }
        out[w] = s[i];
        w += 1;
        i += 1;
    }
    w
}

/// All-or-nothing copy of `bytes` into a [`FixedStr`].
///
/// Returns `None` when the text does not fit or is not valid UTF-8. A cut
/// server, credential or connection parameter would describe a node the
/// publisher never wrote, so callers turn the failure into CONFIG_ERROR
/// rather than connecting with a silently shortened value (BUG-02).
fn checked<const N: usize>(bytes: &[u8]) -> Option<FixedStr<N>> {
    let mut s = FixedStr::new();
    if s.try_set_bytes(bytes) {
        Some(s)
    } else {
        None
    }
}

fn trim_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((&c, rest)) = s.split_first() {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n' | 0xEF | 0xBB | 0xBF) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&c, rest)) = s.split_last() {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/* ------------------------------------------------------------------------- */
/* URI fields                                                                 */
/* ------------------------------------------------------------------------- */

struct Uri<'a> {
    /// Present when an '@' appeared. May be empty (`vless://@host:443`).
    userinfo: Option<&'a [u8]>,
    host: &'a [u8],
    port: Option<&'a [u8]>,
    query: Option<&'a [u8]>,
    frag: Option<&'a [u8]>,
}

/// Split `scheme://`-stripped text into userinfo / host / port / query / frag.
///
/// The fragment is split first because a node name may contain `/` and `?`;
/// then the query, then the *last* `@` so a Trojan password may contain one.
fn parse_uri(rest: &[u8]) -> Option<Uri<'_>> {
    let (body, frag) = match memchr(b'#', rest) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let (body, query) = match memchr(b'?', body) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (userinfo, hostport) = match rmemchr(b'@', body) {
        Some(i) => (Some(&body[..i]), &body[i + 1..]),
        None => (None, body),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if hostport[0] == b'[' {
        let close = memchr(b']', hostport)?;
        let host = &hostport[1..close];
        let port = if hostport.len() > close + 1 && hostport[close + 1] == b':' {
            Some(&hostport[close + 2..])
        } else {
            None
        };
        (host, port)
    } else {
        match rmemchr(b':', hostport) {
            Some(i) => (&hostport[..i], Some(&hostport[i + 1..])),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(Uri { userinfo, host, port, query, frag })
}

impl<'a> Uri<'a> {
    /// Query parameter lookup. Case-insensitive: clients disagree on `sni` vs
    /// `SNI`, and both are the same parameter.
    fn param(&self, key: &str) -> Option<&'a [u8]> {
        let query = self.query?;
        for seg in query.split(|&c| c == b'&') {
            let (k, v) = match memchr(b'=', seg) {
                Some(i) => (&seg[..i], &seg[i + 1..]),
                None => (seg, &b""[..]),
            };
            if eq_ascii_ci(k, key.as_bytes()) {
                return Some(v);
            }
        }
        None
    }

    /// Read a string parameter into `dst`, percent-decoded. Absent clears `dst`.
    ///
    /// Returns false when the value does not fit in `dst`. A cut SNI, path,
    /// Host or ALPN would make the device present a different handshake than
    /// the publisher described, so the caller reports CONFIG_ERROR instead of
    /// connecting with a silent prefix (BUG-02).
    fn str_param<const N: usize>(&self, key: &str, dst: &mut FixedStr<N>) -> bool {
        dst.clear();
        let Some(v) = self.param(key) else {
            return true;
        };
        let mut buf = [0u8; 256];
        if v.len() > buf.len() {
            // Decoding never grows the text, so this cannot fit either.
            return false;
        }
        let n = pct_decode_into(v, &mut buf);
        dst.try_set_bytes(&buf[..n])
    }

    fn bool_param(&self, key: &str, fallback: bool) -> bool {
        match self.param(key) {
            Some(v) if !v.is_empty() => matches!(v[0], b'1' | b't' | b'T' | b'y' | b'Y'),
            _ => fallback,
        }
    }

    fn port_or(&self, default: u16) -> Option<u16> {
        parse_port(self.port, default)
    }
}

fn parse_port(raw: Option<&[u8]>, default: u16) -> Option<u16> {
    let bytes = match raw {
        None | Some(b"") => return Some(default),
        Some(b) => b,
    };
    if bytes.len() > 5 {
        return None;
    }
    let mut v: u32 = 0;
    for &c in bytes {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as u32;
    }
    if v == 0 || v > 65535 {
        return None;
    }
    Some(v as u16)
}

fn default_port(protocol: Protocol, security: Security) -> u16 {
    match protocol {
        Protocol::Trojan | Protocol::Hysteria2 => 443,
        Protocol::Vless | Protocol::Vmess => {
            if security == Security::None {
                80
            } else {
                443
            }
        }
        _ => 0,
    }
}

/* ------------------------------------------------------------------------- */
/* classification                                                             */
/* ------------------------------------------------------------------------- */

/// Decide whether what was parsed is something this device can actually check.
/// Every rejection here is UNSUPPORTED ("cannot check") or CONFIG_ERROR ("the
/// URI is broken") — never INVALID.
fn classify(n: Node) -> Node {
    if n.protocol == Protocol::Hysteria2 {
        // D7: QUIC is permanently cloud-only. The identity is still reported so
        // the node can be handed to the cloud checker.
        return n.reject(NodeStatus::Unsupported, "quic (cloud required)");
    }
    if n.security == Security::Reality {
        return n.reject(NodeStatus::Unsupported, "reality");
    }
    if n.security == Security::Unknown {
        return n.reject(NodeStatus::Unsupported, "security unknown");
    }
    match n.transport {
        Transport::Grpc | Transport::Xhttp | Transport::Kcp => {
            return n.reject(NodeStatus::Unsupported, "transport")
        }
        Transport::Quic => return n.reject(NodeStatus::Unsupported, "transport quic"),
        Transport::Unknown => return n.reject(NodeStatus::Unsupported, "transport unknown"),
        _ => {}
    }
    match n.params {
        ProtocolParams::Vless { flow, .. } if flow != VlessFlow::None => {
            return n.reject(NodeStatus::Unsupported, "vless flow")
        }
        ProtocolParams::Vmess { alter_id, cipher, .. } => {
            if alter_id != 0 {
                return n.reject(NodeStatus::Unsupported, "vmess alterId>0");
            }
            if cipher == VmessCipher::ChaCha20 {
                return n.reject(NodeStatus::Unsupported, "vmess cipher");
            }
        }
        _ => {}
    }
    if n.protocol == Protocol::Trojan && n.security != Security::Tls {
        return n.reject(NodeStatus::ConfigError, "trojan requires tls");
    }
    n.accept()
}

/* ------------------------------------------------------------------------- */
/* line parsing                                                               */
/* ------------------------------------------------------------------------- */

/// Parse one subscription entry. Tolerance is deliberate: leading/trailing
/// whitespace, a UTF-8 BOM and `\r\n` all appear in real subscription bodies.
pub fn parse_line(line: &[u8]) -> Node {
    let line = trim_bytes(line);
    if line.is_empty() || line[0] == b'#' {
        return Node::default();
    }
    let Some(colon) = memchr(b':', line) else {
        let mut n = Node::default();
        n.reason.set("no scheme");
        return n;
    };
    let scheme = &line[..colon];
    let rest = &line[colon + 1..];

    if eq_ascii_ci(scheme, b"vless") {
        return parse_vless_like(rest, false);
    }
    if eq_ascii_ci(scheme, b"trojan") {
        return parse_vless_like(rest, true);
    }
    if eq_ascii_ci(scheme, b"vmess") {
        return match rest.strip_prefix(b"//") {
            Some(payload) => parse_vmess(payload),
            None => {
                let mut n = Node::new(Protocol::Vmess);
                n.reason.set("uri");
                n
            }
        };
    }
    if eq_ascii_ci(scheme, b"hysteria2") || eq_ascii_ci(scheme, b"hy2") {
        return parse_hysteria2(rest);
    }
    if eq_ascii_ci(scheme, b"ss") {
        return parse_ss(rest);
    }
    parse_other(scheme, rest)
}

/// `scheme://` must follow the colon; every parser below gets the text after it.
fn after_scheme(rest: &[u8]) -> Option<&[u8]> {
    rest.strip_prefix(b"//")
}

fn parse_vless_like(rest: &[u8], is_trojan: bool) -> Node {
    let mut n = Node::new(if is_trojan { Protocol::Trojan } else { Protocol::Vless });
    let Some(body) = after_scheme(rest) else {
        n.reason.set("uri");
        return n;
    };
    let Some(u) = parse_uri(body) else {
        n.reason.set("uri");
        return n;
    };
    let Some(server) = checked::<80>(u.host) else {
        n.reason.set("server too long");
        return n;
    };
    n.server = server;

    let userinfo = u.userinfo.unwrap_or(&[]);
    if userinfo.is_empty() {
        n.reason.set(if is_trojan { "missing password" } else { "missing uuid" });
        return n;
    }
    // Percent-decode the credential: Trojan passwords legally contain '@', ':'
    // and '/', encoded as %40 %3A %2F.
    let mut cred = [0u8; 256];
    let cred_len = pct_decode_into(userinfo, &mut cred);
    let Some(secret) = checked::<64>(&cred[..cred_len]) else {
        n.reason.set("credential too long");
        return n;
    };
    if is_trojan {
        n.credential = Credential::Password(secret);
    } else {
        if !uuid_valid(&cred[..cred_len]) {
            n.reason.set("bad uuid");
            return n;
        }
        n.credential = Credential::Uuid(secret);
    }
    if let Some(frag) = u.frag {
        let mut name = [0u8; 256];
        let nl = pct_decode_into(frag, &mut name);
        n.name.set_bytes(&name[..nl]);
    }

    let mut sec = FixedStr::<16>::new();
    let mut kind = FixedStr::<16>::new();
    // A value too long to be any name this build knows is not the default: it
    // stays an unknown layer/transport and classifies UNSUPPORTED instead of
    // being read as plaintext TCP (BUG-02/03/05).
    n.security = if !u.str_param("security", &mut sec) {
        Security::Unknown
    } else if sec.is_empty() {
        // Trojan is TLS unless the URI says otherwise; VLESS defaults to none.
        Security::parse(if is_trojan { "tls" } else { "none" })
    } else {
        Security::parse(sec.as_str())
    };
    n.transport = if !u.str_param("type", &mut kind) {
        Transport::Unknown
    } else if kind.is_empty() {
        Transport::Tcp
    } else {
        Transport::parse(kind.as_str())
    };

    // Connection parameters must arrive whole: a cut SNI, path, Host or ALPN
    // makes the device present a handshake the publisher never described, so
    // an over-long value is CONFIG_ERROR rather than a silent prefix (BUG-02).
    if !u.str_param("sni", &mut n.sni) {
        return n.reject(NodeStatus::ConfigError, "sni too long");
    }
    if n.sni.is_empty() && !u.str_param("serverName", &mut n.sni) {
        return n.reject(NodeStatus::ConfigError, "sni too long");
    }
    if n.transport == Transport::Ws {
        if !u.str_param("path", &mut n.ws_path) {
            return n.reject(NodeStatus::ConfigError, "ws path too long");
        }
        if n.ws_path.is_empty() && !u.str_param("wspath", &mut n.ws_path) {
            return n.reject(NodeStatus::ConfigError, "ws path too long");
        }
        if !u.str_param("host", &mut n.ws_host) {
            return n.reject(NodeStatus::ConfigError, "ws host too long");
        }
    }
    if !u.str_param("alpn", &mut n.alpn) {
        return n.reject(NodeStatus::ConfigError, "alpn too long");
    }
    n.allow_insecure = u.bool_param("allowInsecure", false) || u.bool_param("insecure", false);

    if !is_trojan {
        let mut enc = FixedStr::<8>::new();
        // A value too long to be a name we know must not fall through to the
        // "absent -> none" default and be checked as plain VLESS (BUG-02/05).
        if !u.str_param("encryption", &mut enc) {
            return n.reject(NodeStatus::Unsupported, "vless encryption");
        }
        if enc.is_empty() {
            enc.set("none");
        } else if enc.as_str() != "none" {
            return n.reject(NodeStatus::Unsupported, "vless encryption");
        }
        let mut flow = FixedStr::<24>::new();
        if !u.str_param("flow", &mut flow) {
            return n.reject(NodeStatus::Unsupported, "vless flow");
        }
        let flow = match flow.as_str() {
            "" | "none" => VlessFlow::None,
            f if f.contains("vision") => VlessFlow::Vision,
            _ => VlessFlow::Other,
        };
        n.params = ProtocolParams::Vless { flow, encryption: enc };
    }

    let Some(port) = u.port_or(default_port(n.protocol, n.security)) else {
        n.reason.set("bad port");
        return n;
    };
    n.port = port;

    if is_trojan && n.security == Security::None && n.sni.is_empty() {
        n.reason.set("trojan requires tls");
        return n;
    }
    classify(n)
}

/// `vmess://BASE64(JSON)`. The payload is a JSON object with single-letter
/// keys; it is decoded and parsed as real JSON (the v1 code scanned for `"key"`
/// substrings, which mis-read a value that contained a key name).
fn parse_vmess(payload: &[u8]) -> Node {
    let mut n = Node::new(Protocol::Vmess);
    let Some(raw) = base64::decode(payload) else {
        n.reason.set("vmess base64");
        return n;
    };
    let Ok(text) = core::str::from_utf8(&raw) else {
        n.reason.set("vmess utf8");
        return n;
    };
    let Ok(v) = json::parse(text) else {
        n.reason.set("vmess json");
        return n;
    };

    if let Some(ps) = v.get("ps").and_then(|x| x.as_text()) {
        n.name.set(ps);
    }
    let Some(add) = v.get("add").and_then(|x| x.as_text()).filter(|s| !s.is_empty()) else {
        n.reason.set("vmess no add");
        return n;
    };
    let Some(server) = checked::<80>(add.as_bytes()) else {
        n.reason.set("vmess server too long");
        return n;
    };
    n.server = server;

    let Some(id) = v.get("id").and_then(|x| x.as_text()) else {
        n.reason.set("vmess bad uuid");
        return n;
    };
    if !uuid_valid(id.as_bytes()) {
        n.reason.set("vmess bad uuid");
        return n;
    }
    let Some(uuid) = checked::<64>(id.as_bytes()) else {
        n.reason.set("vmess bad uuid");
        return n;
    };
    n.credential = Credential::Uuid(uuid);

    let port = v.get("port").and_then(|x| x.as_i64()).unwrap_or(0);
    if !(1..=65535).contains(&port) {
        n.reason.set("vmess bad port");
        return n;
    }
    n.port = port as u16;

    // `aid` may arrive as a number or a string. An absent or empty value means
    // 0; anything present but out of range or not an integer is a broken
    // config, not a silent 0 (BUG-04).
    let alter_id = match v.get("aid").and_then(|x| x.as_text()) {
        None => 0,
        Some(t) if t.trim().is_empty() => 0,
        Some(t) => match t.trim().parse::<i64>() {
            Ok(n) if (0..=65535).contains(&n) => n as u16,
            _ => {
                n.reason.set("vmess bad aid");
                return n;
            }
        },
    };

    let net = v.get("net").and_then(|x| x.as_text()).unwrap_or("");
    n.transport = if net.is_empty() { Transport::Tcp } else { Transport::parse(net) };
    // `tls` is either empty, "tls" or "none"; anything else is a wrapper this
    // build does not speak and must not be read as plain TCP.
    let tls = v.get("tls").and_then(|x| x.as_text()).unwrap_or("");
    n.security = Security::parse(tls);
    // Same rule as the URI path: a connection parameter that does not fit is a
    // broken config, never a silently shortened handshake (BUG-02).
    if let Some(sni) = v.get("sni").and_then(|x| x.as_text()) {
        if !n.sni.try_set(sni) {
            return n.reject(NodeStatus::ConfigError, "sni too long");
        }
    }
    if n.transport == Transport::Ws {
        if let Some(p) = v.get("path").and_then(|x| x.as_text()) {
            if !n.ws_path.try_set(p) {
                return n.reject(NodeStatus::ConfigError, "ws path too long");
            }
        }
        if let Some(h) = v.get("host").and_then(|x| x.as_text()) {
            if !n.ws_host.try_set(h) {
                return n.reject(NodeStatus::ConfigError, "ws host too long");
            }
        }
    }
    let scy = v.get("scy").and_then(|x| x.as_text()).unwrap_or("");
    let cipher = match scy {
        "" | "auto" => VmessCipher::Auto,
        "aes-128-gcm" => VmessCipher::Aes128Gcm,
        "none" => VmessCipher::None,
        _ => VmessCipher::ChaCha20,
    };
    let mut cipher_name = FixedStr::<12>::new();
    cipher_name.set(scy);
    n.params = ProtocolParams::Vmess { alter_id, cipher, cipher_name };

    classify(n)
}

fn parse_hysteria2(rest: &[u8]) -> Node {
    let mut n = Node::new(Protocol::Hysteria2);
    let Some(body) = after_scheme(rest) else {
        n.reason.set("uri");
        return n;
    };
    let Some(u) = parse_uri(body) else {
        n.reason.set("uri");
        return n;
    };
    let Some(server) = checked::<80>(u.host) else {
        n.reason.set("server too long");
        return n;
    };
    n.server = server;
    let userinfo = u.userinfo.unwrap_or(&[]);
    if !userinfo.is_empty() {
        let mut cred = [0u8; 256];
        let len = pct_decode_into(userinfo, &mut cred);
        let Some(secret) = checked::<64>(&cred[..len]) else {
            n.reason.set("credential too long");
            return n;
        };
        n.credential = Credential::Password(secret);
    }
    if let Some(frag) = u.frag {
        let mut name = [0u8; 256];
        let nl = pct_decode_into(frag, &mut name);
        n.name.set_bytes(&name[..nl]);
    }
    if !u.str_param("sni", &mut n.sni) {
        return n.reject(NodeStatus::ConfigError, "sni too long");
    }
    if n.sni.is_empty() && !u.str_param("peer", &mut n.sni) {
        // `peer` is Hysteria2's alternative spelling of `sni`.
        return n.reject(NodeStatus::ConfigError, "sni too long");
    }
    let mut obfs = FixedStr::<16>::new();
    if !u.str_param("obfs", &mut obfs) {
        return n.reject(NodeStatus::ConfigError, "obfs too long");
    }
    n.params = ProtocolParams::Hysteria2 { obfs };
    n.security = Security::Tls;
    n.transport = Transport::Quic;

    let Some(port) = u.port_or(443) else {
        n.reason.set("bad port");
        return n;
    };
    n.port = port;
    if n.credential.is_empty() {
        n.reason.set("missing password");
        return n;
    }
    classify(n)
}

/// `ss://METHOD:password@host:port#name` plus the two SIP002 base64 forms.
fn parse_ss(rest: &[u8]) -> Node {
    let mut n = Node::new(Protocol::Shadowsocks);
    let Some(body) = after_scheme(rest) else {
        n.reason.set("ss uri");
        return n;
    };
    // Fragment first: the name may contain '@', ':' or '/'.
    let (body, frag) = match memchr(b'#', body) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (body, query) = match memchr(b'?', body) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    if let Some(frag) = frag {
        let mut name = [0u8; 256];
        let nl = pct_decode_into(frag, &mut name);
        n.name.set_bytes(&name[..nl]);
    }

    // Either `userinfo@host:port` or one base64 blob that decodes to it.
    let mut decoded = [0u8; 320];
    let decoded_len;
    let (userinfo, hostport) = match rmemchr(b'@', body) {
        Some(at) => (&body[..at], &body[at + 1..]),
        None => {
            let Some(raw) = base64::decode(body) else {
                n.reason.set("ss base64");
                return n;
            };
            let len = raw.len().min(decoded.len());
            decoded[..len].copy_from_slice(&raw[..len]);
            decoded_len = len;
            let blob = &decoded[..decoded_len];
            match rmemchr(b'@', blob) {
                Some(at) => (&blob[..at], &blob[at + 1..]),
                None => {
                    n.reason.set("ss uri");
                    return n;
                }
            }
        }
    };

    // `METHOD:credential`; SIP002 also allows the userinfo itself to be
    // base64("METHOD:password").
    let mut ub64 = [0u8; 320];
    let ub64_len;
    let (method, cred) = match memchr(b':', userinfo) {
        Some(i) => (&userinfo[..i], &userinfo[i + 1..]),
        None => {
            let Some(raw) = base64::decode(userinfo) else {
                n.reason.set("ss method");
                return n;
            };
            let len = raw.len().min(ub64.len());
            ub64[..len].copy_from_slice(&raw[..len]);
            ub64_len = len;
            match memchr(b':', &ub64[..ub64_len]) {
                Some(i) => (&ub64[..i], &ub64[i + 1..ub64_len]),
                None => {
                    n.reason.set("ss method");
                    return n;
                }
            }
        }
    };
    if method.is_empty() {
        n.reason.set("ss method");
        return n;
    }
    let method_name = core::str::from_utf8(method).unwrap_or("");
    let method_enum = SsMethod::from_name(method_name);

    // host:port, reusing the same rule parse_uri applies.
    if hostport.is_empty() {
        n.reason.set("ss host");
        return n;
    }
    let (host, port_raw) = if hostport[0] == b'[' {
        match memchr(b']', hostport) {
            Some(close) => {
                let host = &hostport[1..close];
                let port = if hostport.len() > close + 1 && hostport[close + 1] == b':' {
                    Some(&hostport[close + 2..])
                } else {
                    None
                };
                (host, port)
            }
            None => {
                n.reason.set("ss host");
                return n;
            }
        }
    } else {
        match rmemchr(b':', hostport) {
            Some(i) => (&hostport[..i], Some(&hostport[i + 1..])),
            None => (hostport, None),
        }
    };
    let Some(server) = checked::<80>(host) else {
        n.reason.set("server too long");
        return n;
    };
    n.server = server;
    let Some(port) = parse_port(port_raw, 0) else {
        n.reason.set("bad port");
        return n;
    };
    n.port = port;
    if n.server.is_empty() || n.port == 0 {
        n.reason.set("ss host");
        return n;
    }

    let mut cred_txt = [0u8; 192];
    let cred_len = pct_decode_into(cred, &mut cred_txt);
    let Some(password) = checked::<64>(&cred_txt[..cred_len]) else {
        n.reason.set("credential too long");
        return n;
    };
    n.credential = Credential::Password(password);
    n.params = ProtocolParams::Shadowsocks { method: method_enum };

    // Shadowsocks runs over plain TCP; the stream itself is already AEAD.
    n.security = Security::None;
    n.transport = Transport::Tcp;

    if let Some(q) = query {
        // A plugin is an obfuscation layer this device does not speak; record
        // and reject it rather than silently dropping the option.
        let lower = |b: &u8| b.to_ascii_lowercase();
        if q.windows(4).any(|w| w.iter().map(lower).eq(b"plug".iter().copied())) {
            return n.reject(NodeStatus::Unsupported, "ss plugin");
        }
    }
    if !method_enum.is_supported() {
        // An unknown name may be a stream cipher, chacha20 or a typo.
        // "Cannot check this cipher" is UNSUPPORTED per the PRD.
        return n.reject(NodeStatus::Unsupported, "ss method");
    }
    if !ss_key_ok(method_enum, &cred_txt[..cred_len]) {
        n.reason.set("ss key");
        return n;
    }
    classify(n)
}

/// Validate the credential against the method's key rules, so a bad PSK is a
/// config error instead of a tag failure that looks like a dead node.
fn ss_key_ok(method: SsMethod, cred: &[u8]) -> bool {
    if method.is_2022() {
        // 2022 carries base64(PSK); the decoded length must be the key length.
        match base64::decode(cred) {
            Some(raw) => raw.len() == method.key_len(),
            None => false,
        }
    } else {
        !cred.is_empty()
    }
}

fn parse_other(scheme: &[u8], rest: &[u8]) -> Node {
    let mut n = Node::new(Protocol::Other);
    n.status = NodeStatus::NotTarget;
    let mut reason = FixedStr::<48>::new();
    reason.set_bytes(&scheme[..scheme.len().min(8)]);
    n.reason = reason;
    // Server/port are still extracted when the shape allows: endpoint reuse
    // statistics are useful even for nodes we never check.
    if let Some(body) = after_scheme(rest) {
        if let Some(u) = parse_uri(body) {
            // A NOT_TARGET row is never connected, but a cut host would still
            // corrupt the endpoint statistics, so an over-long one is dropped.
            if let Some(host) = checked::<80>(u.host) {
                n.server = host;
            }
            if let Some(p) = parse_port(u.port, 0) {
                n.port = p;
            }
        }
    }
    // No fingerprint: a NOT_TARGET row is counted, never cached.
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    const UUID: &str = "12345678-1234-1234-1234-1234567890ab";

    #[test]
    fn vless_plain_tcp() {
        let line = alloc::format!("vless://{UUID}@example.com:443?security=tls&sni=example.com#n1");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.protocol, Protocol::Vless);
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.server.as_str(), "example.com");
        assert_eq!(n.port, 443);
        assert_eq!(n.security, Security::Tls);
        assert_eq!(n.transport, Transport::Tcp);
        assert_eq!(n.sni.as_str(), "example.com");
        assert_eq!(n.name.as_str(), "n1");
        assert_eq!(n.credential.text(), UUID);
        assert!(n.fingerprint != 0);
        assert!(n.endpoint != 0);
    }

    #[test]
    fn vless_ws_tls_path_host() {
        let line = alloc::format!(
            "vless://{UUID}@a.example:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example#ws"
        );
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.transport, Transport::Ws);
        assert_eq!(n.ws_path.as_str(), "/ws?ed=2048");
        assert_eq!(n.ws_host.as_str(), "cdn.example");
    }

    #[test]
    fn vless_default_port_by_security() {
        let n = parse_line(alloc::format!("vless://{UUID}@h.example").as_bytes());
        assert_eq!(n.port, 80);
        let n = parse_line(alloc::format!("vless://{UUID}@h.example?security=tls").as_bytes());
        assert_eq!(n.port, 443);
    }

    #[test]
    fn trojan_requires_tls() {
        let n = parse_line(b"trojan://pw@h.example:443?security=none#t");
        assert_eq!(n.protocol, Protocol::Trojan);
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "trojan requires tls");
    }

    #[test]
    fn trojan_password_percent_decoded() {
        let n = parse_line(b"trojan://p%40ss%3Aword@h.example:443#t");
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.credential.text(), "p@ss:word");
        assert_eq!(n.security, Security::Tls);
    }

    #[test]
    fn reality_is_unsupported_not_invalid() {
        let line = alloc::format!("vless://{UUID}@h.example:443?security=reality&pbk=x#r");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.reason.as_str(), "reality");
        assert_eq!(n.protocol, Protocol::Vless, "identity must survive");
    }

    #[test]
    fn vless_flow_is_unsupported() {
        let line = alloc::format!(
            "vless://{UUID}@h.example:443?security=tls&flow=xtls-rprx-vision"
        );
        assert_eq!(parse_line(line.as_bytes()).status, NodeStatus::Unsupported);
    }

    #[test]
    fn bad_uuid_is_config_error() {
        let n = parse_line(b"vless://not-a-uuid@h.example:443");
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "bad uuid");
    }

    #[test]
    fn unknown_transport_is_unsupported() {
        let line = alloc::format!("vless://{UUID}@h.example:443?type=quic");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Unsupported);
    }

    #[test]
    fn vmess_json_payload() {
        let payload = alloc::format!(
            "{{\"v\":\"2\",\"ps\":\"vm\",\"add\":\"1.2.3.4\",\"port\":\"443\",\"id\":\"{UUID}\",\"aid\":\"0\",\"net\":\"ws\",\"path\":\"/v\",\"host\":\"cdn\",\"tls\":\"tls\"}}"
        );
        let line = alloc::format!("vmess://{}", base64::encode(payload.as_bytes()));
        let n = parse_line(line.as_bytes());
        assert_eq!(n.protocol, Protocol::Vmess);
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.server.as_str(), "1.2.3.4");
        assert_eq!(n.port, 443);
        assert_eq!(n.transport, Transport::Ws);
        assert_eq!(n.ws_path.as_str(), "/v");
        assert_eq!(n.security, Security::Tls);
        assert_eq!(n.name.as_str(), "vm");
    }

    #[test]
    fn vmess_alter_id_unsupported() {
        let payload = alloc::format!(
            "{{\"add\":\"1.2.3.4\",\"port\":443,\"id\":\"{UUID}\",\"aid\":\"2\"}}"
        );
        let line = alloc::format!("vmess://{}", base64::encode(payload.as_bytes()));
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.reason.as_str(), "vmess alterId>0");
    }

    #[test]
    fn hysteria2_is_cloud_only() {
        let n = parse_line(b"hysteria2://pw@h.example:443?sni=h.example#hy");
        assert_eq!(n.protocol, Protocol::Hysteria2);
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.transport, Transport::Quic);
        assert_eq!(n.sni.as_str(), "h.example");
    }

    #[test]
    fn ss_plaintext_method() {
        let n = parse_line(b"ss://aes-256-gcm:password@h.example:8388#ss1");
        assert_eq!(n.protocol, Protocol::Shadowsocks);
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.port, 8388);
        assert_eq!(n.credential.text(), "password");
        match n.params {
            ProtocolParams::Shadowsocks { method } => assert_eq!(method, SsMethod::Aes256Gcm),
            _ => panic!("expected ss params"),
        }
    }

    #[test]
    fn ss_2022_needs_a_base64_psk() {
        // A 16-byte PSK in base64 -> valid for aes-128.
        let psk = base64::encode(&[7u8; 16]);
        let line = alloc::format!("ss://2022-blake3-aes-128-gcm:{psk}@h.example:8388#s");
        assert_eq!(parse_line(line.as_bytes()).status, NodeStatus::Ok);
        // A short PSK is a config error, not a dead node.
        let line = alloc::format!("ss://2022-blake3-aes-128-gcm:{psk}@h.example:8388#s");
        let short = alloc::format!("ss://2022-blake3-aes-128-gcm:{}@h.example:8388", base64::encode(&[7u8; 8]));
        assert_eq!(parse_line(line.as_bytes()).status, NodeStatus::Ok);
        assert_eq!(parse_line(short.as_bytes()).status, NodeStatus::ConfigError);
    }

    #[test]
    fn ss_unknown_method_unsupported() {
        let n = parse_line(b"ss://rc4-md5:pw@h.example:8388");
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.reason.as_str(), "ss method");
    }

    #[test]
    fn ss_plugin_unsupported() {
        let n = parse_line(b"ss://aes-128-gcm:pw@h.example:8388?plugin=obfs-local");
        assert_eq!(n.status, NodeStatus::Unsupported);
        assert_eq!(n.reason.as_str(), "ss plugin");
    }

    #[test]
    fn ss_base64_sip002_form() {
        let blob = base64::encode(b"aes-128-gcm:pw@h.example:8388");
        let line = alloc::format!("ss://{blob}#name");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.server.as_str(), "h.example");
        assert_eq!(n.port, 8388);
        assert_eq!(n.credential.text(), "pw");
    }

    #[test]
    fn other_scheme_is_not_target() {
        let n = parse_line(b"socks://user:pw@h.example:1080");
        assert_eq!(n.protocol, Protocol::Other);
        assert_eq!(n.status, NodeStatus::NotTarget);
        assert_eq!(n.server.as_str(), "h.example");
        assert_eq!(n.port, 1080);
        assert_eq!(n.fingerprint, 0, "NOT_TARGET is never cached");
    }

    #[test]
    fn ipv6_literal_host() {
        let line = alloc::format!("vless://{UUID}@[2001:db8::1]:443?security=tls");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.server.as_str(), "2001:db8::1");
        assert_eq!(n.port, 443);
    }

    #[test]
    fn whitespace_and_bom_tolerated() {
        let line = alloc::format!("\u{feff}  vless://{UUID}@h.example:443  \r\n");
        assert_eq!(parse_line(line.as_bytes()).status, NodeStatus::Ok);
    }

    #[test]
    fn fingerprint_is_stable_and_identity_sensitive() {
        let a = alloc::format!("vless://{UUID}@h.example:443?security=tls");
        let fa = parse_line(a.as_bytes()).fingerprint;
        assert_eq!(fa, parse_line(a.as_bytes()).fingerprint, "parsing twice must agree");
        // Port, server and credential are identity.
        let other = alloc::format!("vless://{UUID}@h.example:8443?security=tls");
        assert_ne!(fa, parse_line(other.as_bytes()).fingerprint);
        let other_host = alloc::format!("vless://{UUID}@g.example:443?security=tls");
        assert_ne!(fa, parse_line(other_host.as_bytes()).fingerprint);
        let other_uuid = b"vless://12345678-1234-1234-1234-1234567890ac@h.example:443?security=tls";
        assert_ne!(fa, parse_line(other_uuid).fingerprint);
    }

    #[test]
    fn fingerprint_covers_every_connection_parameter() {
        // Two nodes that differ only in a field the device puts on the wire must
        // not share a fingerprint: sharing one let a node inherit another's
        // verdict (BUG-01).
        let base = alloc::format!("vless://{UUID}@h.example:443?security=tls&type=ws&path=%2Fa");
        let fp = |q: &str| {
            let line = alloc::format!("vless://{UUID}@h.example:443?security=tls&type=ws&path=%2Fa{q}");
            parse_line(line.as_bytes()).fingerprint
        };
        let fa = parse_line(base.as_bytes()).fingerprint;
        for q in ["&sni=x", "&host=cdn", "&alpn=h2", "&allowInsecure=1"] {
            assert_ne!(fa, fp(q), "{q} must change the fingerprint");
        }
        // A transport change is already covered by the tag byte.
        let tcp = alloc::format!("vless://{UUID}@h.example:443?security=tls");
        assert_ne!(fa, parse_line(tcp.as_bytes()).fingerprint);
    }

    #[test]
    fn endpoint_groups_by_server_and_port() {
        let a = parse_line(alloc::format!("vless://{UUID}@h.example:443?security=tls").as_bytes());
        let b = parse_line(b"trojan://pw@h.example:443");
        assert_eq!(a.endpoint, b.endpoint);
    }

    #[test]
    fn uuid_validation() {
        assert!(uuid_valid(UUID.as_bytes()));
        assert!(!uuid_valid(b"1234"));
        assert!(!uuid_valid(b"12345678-1234-1234-1234-1234567890"));
        assert!(!uuid_valid(b"1234567g-1234-1234-1234-1234567890ab"));
    }

    #[test]
    fn credential_masking_never_leaks() {
        let line = alloc::format!("vless://{UUID}@h.example:443");
        let n = parse_line(line.as_bytes());
        let masked = n.masked_credential();
        assert_eq!(masked.as_str(), "1234*");
        assert!(!masked.as_str().contains(UUID));
    }

    #[test]
    fn empty_and_comment_lines() {
        assert_eq!(parse_line(b"").status, NodeStatus::ConfigError);
        assert_eq!(parse_line(b"# profile").status, NodeStatus::ConfigError);
        assert_eq!(parse_line(b"plain prose").status, NodeStatus::ConfigError);
    }

    #[test]
    fn node_is_small_and_copy() {
        // A node must stay small enough to keep thousands of them in PSRAM.
        let size = core::mem::size_of::<Node>();
        assert!(size <= 512, "Node grew to {size} bytes");
        fn takes_copy<T: Copy>(_: T) {}
        takes_copy(parse_line(b"vless://x"));
    }

    #[test]
    fn no_secret_in_reason() {
        let line = alloc::format!("vless://{UUID}@h.example:443?security=reality");
        let n = parse_line(line.as_bytes());
        let _ = String::new();
        assert!(!n.reason.as_str().contains(UUID));
    }

    #[test]
    fn over_long_connection_parameter_is_a_config_error() {
        // BUG-02: a cut SNI, path, Host or ALPN describes a handshake the
        // publisher never wrote, so the value is refused outright instead of
        // being stored as a silent prefix.
        let long_sni = "a".repeat(81);
        let line = alloc::format!("vless://{UUID}@h.example:443?security=tls&sni={long_sni}");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "sni too long");
        assert!(n.sni.is_empty(), "no prefix may be stored");

        let long_path = "p".repeat(65);
        let line = alloc::format!(
            "vless://{UUID}@h.example:443?security=tls&type=ws&path={long_path}"
        );
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "ws path too long");
        assert!(n.ws_path.is_empty(), "no prefix may be stored");
    }

    #[test]
    fn value_exactly_at_capacity_is_accepted() {
        // The bound is the real capacity, not one byte short of it.
        let sni = "a".repeat(80);
        let line = alloc::format!("vless://{UUID}@h.example:443?security=tls&sni={sni}");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::Ok, "reason={}", n.reason.as_str());
        assert_eq!(n.sni.len(), 80);
    }

    #[test]
    fn over_long_server_and_credential_are_config_errors() {
        let host = "h".repeat(81);
        let line = alloc::format!("vless://{UUID}@{host}:443?security=tls");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "server too long");

        let pw = "p".repeat(65);
        let line = alloc::format!("trojan://{pw}@h.example:443");
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "credential too long");
    }

    #[test]
    fn vmess_over_long_sni_is_rejected_not_truncated() {
        let sni = "a".repeat(81);
        let payload = alloc::format!(
            "{{\"add\":\"1.2.3.4\",\"port\":443,\"id\":\"{UUID}\",\"tls\":\"tls\",\"sni\":\"{sni}\"}}"
        );
        let line = alloc::format!("vmess://{}", base64::encode(payload.as_bytes()));
        let n = parse_line(line.as_bytes());
        assert_eq!(n.status, NodeStatus::ConfigError);
        assert_eq!(n.reason.as_str(), "sni too long");
        assert!(n.sni.is_empty());
    }
}
