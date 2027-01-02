//! The wire side of a check: handshake bytes in, step outcomes out.
//!
//! The device owns the socket; this module owns *what to send* and *what the
//! answer means*. Both halves are pure functions over byte slices, so every
//! protocol's happy path and every rejection path can be asserted on the host
//! instead of discovered on a board.
//!
//! ## One plan, one target
//!
//! A check is a [`Plan`]: it connects to the proxy endpoint, optionally wraps
//! the transport in TLS (`https://`), performs the protocol handshake, and —
//! when it succeeds — opens exactly one connection through the tunnel to a
//! fixed [`Target`]. The target is deliberately tiny (`host`, `port`, `path`):
//! it is the "exit IP" echo service. Asking one service through every proxy is
//! what makes exit IPs comparable across protocols and across checks.
//!
//! ## Authorization is not authentication
//!
//! A step success only says the peer accepted the bytes: HTTP `200` on CONNECT,
//! SOCKS4 `0x5A`, SOCKS5 `0x00`, RFC 1929 reply `0x00`. It says nothing about
//! whether the tunnel then forwards traffic — that is L3, judged by the bytes
//! that come back from the target ([`judge_http_ip`] / [`parse_exit_body`]).
//!
//! Everything here is allocation-free and never touches a credential except to
//! put it on the wire: no `Debug`-visible secret, no allocation per step.

use core::net::IpAddr;

use crate::check::Outcome;
use crate::proxy::{is_public_ip, parse_ip, Kind, Proxy};

/* ------------------------------------------------------------------------- */
/* limits                                                                     */
/* ------------------------------------------------------------------------- */

/// Longest request this module builds. HTTP CONNECT with a long host name and
/// a Basic credential fits with room to spare; anything longer is refused
/// rather than truncated (a truncated request is a different request).
pub const REQ_MAX: usize = 512;
/// Longest reply line we parse (HTTP status line, SOCKS5 greeting reply).
pub const REPLY_MAX: usize = 256;
/// PERMIT reply maximum size: 4 + 1 + (1, 16 or 262).
pub const PERMIT_MAX: usize = 262;
/// A proxy answer we would read as a body: the exit IP JSON is tiny.
pub const BODY_MAX: usize = 512;

/* ------------------------------------------------------------------------- */
/* protocol numbers                                                           */
/* ------------------------------------------------------------------------- */

/// SOCKS version byte (shared by 4, 4a and 5).
pub const SOCKS4_VERSION: u8 = 0x04;
pub const SOCKS5_VERSION: u8 = 0x05;
/// "No authentication required" (both as a SOCKS5 method and an RFC 1929
/// status).
pub const SOCKS5_NOAUTH: u8 = 0x00;
/// "Username/password" method, RFC 1929.
pub const SOCKS5_USERPASS: u8 = 0x02;
/// "No acceptable methods".
pub const SOCKS5_NO_METHOD: u8 = 0xFF;
/// SOCKS5 request command: CONNECT.
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;
/// SOCKS4 reply: request granted.
pub const SOCKS4_GRANTED: u8 = 0x5A;
/// SOCKS4 reply: request rejected (identd down or not running).
pub const SOCKS4_REJECTED: u8 = 0x5B;
/// SOCKS5 address type: IPv4.
pub const SOCKS5_ATYP_V4: u8 = 0x01;
pub const SOCKS5_ATYP_NAME: u8 = 0x03;

/* ------------------------------------------------------------------------- */
/* target                                                                     */
/* ------------------------------------------------------------------------- */

/// What a successful handshake opens a connection to.
///
/// The device fills this from configuration; the default is the public IPv4
/// echo service, so a check needs nothing deployed on our side.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target {
    pub host: [u8; 64],
    pub host_len: u8,
    pub port: u16,
    /// Path including the leading `/`; empty means `/`.
    pub path: [u8; 64],
    pub path_len: u8,
}

impl Default for Target {
    fn default() -> Self {
        let mut t = Target { host: [0; 64], host_len: 0, port: 80, path: [0; 64], path_len: 0 };
        t.set_host(b"api.ipify.org");
        t.set_path(b"/");
        t
    }
}

impl Target {
    /// Build from parts. Returns `None` when either part does not fit: a cut
    /// host or path would ask a different service than configured.
    pub fn new(host: &[u8], port: u16, path: &[u8]) -> Option<Target> {
        let mut t = Target { host: [0; 64], host_len: 0, port, path: [0; 64], path_len: 0 };
        t.set_host(host);
        t.set_path(path);
        (t.host_len as usize == host.len() && t.path_len as usize == path.len()).then_some(t)
    }

    fn set_host(&mut self, host: &[u8]) {
        let n = host.len().min(self.host.len());
        self.host[..n].copy_from_slice(&host[..n]);
        self.host_len = n as u8;
    }

    fn set_path(&mut self, path: &[u8]) {
        let path = if path.is_empty() || path[0] != b'/' { b"/" } else { path };
        let n = path.len().min(self.path.len());
        self.path[..n].copy_from_slice(&path[..n]);
        self.path_len = n as u8;
    }

    pub fn host(&self) -> &[u8] {
        &self.host[..self.host_len as usize]
    }

    pub fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    /// `host:port`, IPv6 bracketed — what HTTP's `Host` header wants.
    pub fn authority(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        let mut n = 0;
        let host = self.host();
        if parse_ip(host).is_some() && host.contains(&b':') {
            out[n] = b'[';
            n += 1;
        }
        let hn = host.len().min(72);
        out[n..n + hn].copy_from_slice(&host[..hn]);
        n += hn;
        if parse_ip(host).is_some() && host.contains(&b':') {
            out[n] = b']';
            n += 1;
        }
        out[n] = b':';
        n += 1;
        // The authority is text (`host:port`), so the port goes out as
        // decimal digits, not as two big-endian bytes: `:80`, not `:\0P`.
        let mut digits = [0u8; 5];
        let mut d = 0;
        let mut v = self.port;
        loop {
            digits[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            out[n] = digits[d];
            n += 1;
        }
        out
    }
}

/* ------------------------------------------------------------------------- */
/* plan                                                                       */
/* ------------------------------------------------------------------------- */

/// The steps of one check, derived from the proxy line alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub kind: Kind,
    /// Wrap the connection to the *proxy* in TLS (only `https://`).
    pub tls_to_proxy: bool,
    /// The CONNECT handshake needs a username/password (HTTP: Basic
    /// authorization; SOCKS5: offer method 0x02).
    pub auth: bool,
    /// SOCKS4 needs the USERID field even when empty; SOCKS4a needs the name.
    pub use_name: bool,
}

impl Plan {
    pub fn for_proxy(p: &Proxy) -> Plan {
        Plan {
            kind: p.kind,
            tls_to_proxy: p.kind.is_tls(),
            auth: p.kind.uses_password() && !p.credential.user.is_empty(),
            use_name: matches!(p.kind, Kind::Socks4a),
        }
    }
}

/* ------------------------------------------------------------------------- */
/* steps                                                                      */
/* ------------------------------------------------------------------------- */

/// One exchange in the check ladder, derived from the plan and carried back so
/// the UI can say exactly how far a proxy got and why it stopped.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Step {
    #[default]
    None = 0,
    /// The peer accepted the CONNECT/handshake.
    Opened,
    /// Credential rejected (`407`, `0x02`, SOCKS4 rejected).
    AuthFailed,
    /// The peer refused, or does not speak the protocol we configured.
    Protocol,
    /// The tunnel opened but the target's answer was not an exit IP.
    Reply,
}

/* ------------------------------------------------------------------------- */
/* HTTP CONNECT                                                               */
/* ------------------------------------------------------------------------- */

/// The bytes an HTTP proxy expects: `CONNECT host:port HTTP/1.1`, `Host`, and
/// `Proxy-Authorization: Basic ...` when a credential is present.
///
/// Returns `0` when the request does not fit in `out` (never a prefix).
pub fn http_connect(p: &Proxy, target: &Target, out: &mut [u8]) -> usize {
    let mut body = Body::new(out);
    body.put(b"CONNECT ");
    body.put(target.authority().trim_end_zero());
    body.put(b" HTTP/1.1\r\nHost: ");
    body.put(target.authority().trim_end_zero());
    body.put(b"\r\nUser-Agent: proxyinsp\r\n");
    if !p.credential.user.is_empty() {
        body.put(b"Proxy-Authorization: Basic ");
        let mut enc = [0u8; 200];
        let n = basic_credential(&p.credential, &mut enc);
        body.put(&enc[..n]);
        body.put(b"\r\n");
    }
    body.put(b"\r\n");
    body.len
}

/// `base64(user:pass)` for `Proxy-Authorization`.
fn basic_credential(c: &crate::proxy::Credential, out: &mut [u8]) -> usize {
    let mut plain = [0u8; 130];
    let mut n = 0;
    let u = c.user.as_bytes();
    let m = u.len().min(64);
    plain[..m].copy_from_slice(&u[..m]);
    n += m;
    plain[n] = b':';
    n += 1;
    let p = c.pass.as_bytes();
    let k = p.len().min(64);
    plain[n..n + k].copy_from_slice(&p[..k]);
    n += k;
    let enc = crate::base64::encode(&plain[..n]);
    let b = enc.as_bytes();
    let w = b.len().min(out.len());
    out[..w].copy_from_slice(&b[..w]);
    w
}

/// The start line of an HTTP proxy's answer: status code and the CONNECT's
/// step. A `200` only means the tunnel is open; L3 still has to prove it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HttpReply {
    pub code: u16,
    pub step: Step,
}

/// Parse a status line. `None` when the bytes are not a status line at all
/// (or an HTTP proxy answered with a body first), which is a protocol error.
pub fn parse_http_status(line: &[u8]) -> Option<HttpReply> {
    let line = trim(line);
    // `HTTP/x.y SP code SP reason` — the version digit is checked, the minor
    // is not (0 and 1 both answer CONNECT the same way).
    if line.len() < 9 || !crate::fixed::eq_ascii_ci(&line[..5], b"HTTP/") {
        return None;
    }
    if !line[5].is_ascii_digit() || line[6] != b'.' || !line[7].is_ascii_digit() || line[8] != b' ' {
        return None;
    }
    let rest = &line[9..];
    let code_end = rest.iter().position(|&c| c == b' ').unwrap_or(rest.len());
    let code_digits = &rest[..code_end];
    if code_digits.len() != 3 || !code_digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code = u16::from(code_digits[0] - b'0') * 100
        + u16::from(code_digits[1] - b'0') * 10
        + u16::from(code_digits[2] - b'0');
    let step = match code {
        200..=299 => Step::Opened,
        407 => Step::AuthFailed,
        // 403 by ACL, 502/503 by the upstream, 400/404/405 conversion rules:
        // all "the peer said no" and none of them the credential.
        _ => Step::Protocol,
    };
    Some(HttpReply { code, step })
}

/// How much of a status line we need before calling it: the line must be
/// terminated, or the peer finished and left it unterminated.
pub fn http_status_ready(buf: &[u8], eof: bool) -> Option<&[u8]> {
    let end = position(buf, b"\r\n").map(|i| i).or_else(|| position(buf, b"\n"));
    match end {
        Some(i) => Some(&buf[..i]),
        None if eof && !buf.is_empty() => Some(buf),
        None => None,
    }
}

/* ------------------------------------------------------------------------- */
/* SOCKS4 / SOCKS4a                                                           */
/* ------------------------------------------------------------------------- */

/// SOCKS4 CONNECT. The address is always IPv4 on the wire: a name goes into
/// SOCKS4a's domain field with `0.0.0.x`, and a literal IPv6 is refused
/// (SOCKS4 cannot carry it — the honest answer is `Unsupported`).
///
/// `user` is the USERID field, always NUL-terminated.
pub fn socks4_connect(p: &Proxy, target: &Target, out: &mut [u8]) -> Result<usize, Outcome> {
    let host = target.host();
    let ip = match parse_ip(host) {
        Some(IpAddr::V4(v4)) => Some(v4),
        Some(IpAddr::V6(_)) => return Err(Outcome::Unsupported),
        None => None,
    };
    let mut body = Body::new(out);
    body.put(&[SOCKS4_VERSION, SOCKS5_CMD_CONNECT]);
    body.put_u16(target.port);
    match ip {
        Some(v4) => body.put(&v4.octets()),
        None => {
            if !p.kind.is_supported() {
                return Err(Outcome::Unsupported);
            }
            // SOCKS4a: 0.0.0.x with x != 0, then the name after the USERID.
            body.put(&[0, 0, 0, 1]);
        }
    }
    body.put_credential_userid(&p.credential.user);
    // SOCKS4 has no field for a name: 0.0.0.x is the marker and the name
    // follows the NUL-terminated USERID. Without it a 4a request asks the
    // proxy for 0.0.0.1, which is not the target we configured.
    if ip.is_none() {
        body.put(host);
        body.put(&[0]);
    }
    if body.len == 0 {
        return Err(Outcome::Unsupported);
    }
    Ok(body.len)
}

/// SOCKS4 reply: version, status, then the bound address. Only `0x5A` means
/// the tunnel is open; nothing else is a success, whatever the rest says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Socks4Reply {
    pub status: u8,
    pub step: Step,
}

pub fn parse_socks4_reply(buf: &[u8]) -> Option<Socks4Reply> {
    if buf.len() < 2 || buf[0] != 0 {
        return None;
    }
    let status = buf[1];
    let step = match status {
        SOCKS4_GRANTED => Step::Opened,
        SOCKS4_REJECTED => Step::Protocol,
        // 0x5C/0x5D (identd timeout/failure) and 0x5A-family refusals: the
        // peer does not accept us, but not because of a password.
        _ => Step::Protocol,
    };
    Some(Socks4Reply { status, step })
}

/* ------------------------------------------------------------------------- */
/* SOCKS5                                                                     */
/* ------------------------------------------------------------------------- */

/// The method offer. With no credential we offer "no auth" only; with one we
/// offer "no auth" and "username/password", and accept whichever the server
/// picks — requiring method 0x02 from a server that accepts anonymous is a
/// self-inflicted failure.
pub fn socks5_greeting(auth: bool, out: &mut [u8]) -> usize {
    let mut body = Body::new(out);
    body.put(&[SOCKS5_VERSION, if auth { 2 } else { 1 }, SOCKS5_NOAUTH]);
    if auth {
        body.put(&[SOCKS5_USERPASS]);
    }
    body.len
}

/// The server's method choice: `Some((method, step))`. A method we did not
/// offer, or `0xFF`, is a protocol/auth failure depending on `auth`.
pub fn parse_socks5_method_reply(buf: &[u8], auth: bool) -> Option<(u8, Step)> {
    if buf.len() < 2 || buf[0] != SOCKS5_VERSION {
        return None;
    }
    let method = buf[1];
    let step = match method {
        SOCKS5_NOAUTH => Step::Opened,
        SOCKS5_USERPASS if auth => Step::Opened,
        SOCKS5_NO_METHOD => Step::AuthFailed,
        SOCKS5_USERPASS => Step::AuthFailed,
        // A method we never offered is a broken or hostile server.
        _ => Step::Protocol,
    };
    Some((method, step))
}

/// The RFC 1929 sub-negotiation: `0x01 | ulen | user | plen | pass`. The bytes
/// are written into `body` so a caller can glue them to a following request
/// (see [`socks5_connect_after_greeting`]).
fn put_userpass(p: &Proxy, body: &mut Body<'_>) {
    let u = p.credential.user.as_bytes();
    let pw = p.credential.pass.as_bytes();
    if u.len() > 255 || pw.len() > 255 {
        body.poison();
        return;
    }
    body.put(&[0x01, u.len() as u8]);
    body.put(u);
    body.put(&[pw.len() as u8]);
    body.put(pw);
}

/// The RFC 1929 sub-negotiation on its own.
pub fn socks5_userpass(p: &Proxy, out: &mut [u8]) -> usize {
    let mut body = Body::new(out);
    put_userpass(p, &mut body);
    body.len
}

/// Everything the server sees after it chose a method: the RFC 1929 exchange
/// (when one is needed) immediately followed by CONNECT.
///
/// The device writes the whole greeting exchange in one go, so this is what it
/// actually sends once the greeting is answered. With a credential the bytes
/// are RFC 1929 credentials *and* CONNECT; the server's auth status is still a
/// separate reply the device reads before the CONNECT reply, so the order on
/// the wire stays `greeting → method reply → credentials → auth reply →
/// CONNECT → CONNECT reply`. Without a credential it is CONNECT alone.
pub fn socks5_connect_after_greeting(p: &Proxy, target: &Target, out: &mut [u8]) -> Result<usize, Outcome> {
    let mut body = Body::new(out);
    if !p.credential.user.is_empty() {
        put_userpass(p, &mut body);
    }
    match put_socks5_connect(target, &mut body) {
        Some(()) if body.len > 0 => Ok(body.len),
        _ => Err(Outcome::Unsupported),
    }
}

/// RFC 1929 reply: `0x01 | status`; status 0 is success.
pub fn parse_socks5_userpass_reply(buf: &[u8]) -> Option<Step> {
    if buf.len() < 2 || buf[0] != 0x01 {
        return None;
    }
    Some(if buf[1] == 0x00 { Step::Opened } else { Step::AuthFailed })
}

/// SOCKS5 CONNECT to the target. A literal address is sent as IPv4/IPv6, a
/// name as ATYP 3 — never a name for a literal, which some servers reject.
pub fn socks5_connect(target: &Target, out: &mut [u8]) -> Result<usize, Outcome> {
    let mut body = Body::new(out);
    match put_socks5_connect(target, &mut body) {
        Some(()) => Ok(body.len),
        None => Err(Outcome::Unsupported),
    }
}

/// Append the CONNECT request to `body`. `None` when the target cannot be
/// expressed in SOCKS5 (a name longer than 255 bytes).
fn put_socks5_connect(target: &Target, body: &mut Body<'_>) -> Option<()> {
    let host = target.host();
    body.put(&[SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00]);
    match parse_ip(host) {
        Some(IpAddr::V4(v4)) => {
            body.put(&[SOCKS5_ATYP_V4]);
            body.put(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            body.put(&[0x04]);
            body.put(&v6.octets());
        }
        None => {
            if host.len() > 255 {
                return None;
            }
            body.put(&[SOCKS5_ATYP_NAME, host.len() as u8]);
            body.put(host);
        }
    }
    body.put_u16(target.port);
    Some(())
}

/// The CONNECT reply: `VER REP RSV ATYP [BND.ADDR] [BND.PORT]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Socks5Reply {
    pub rep: u8,
    pub step: Step,
}

/// Bytes needed for a complete CONNECT reply, given its first two bytes and
/// what follows. `None` until enough is present to know.
pub fn socks5_reply_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let addr = match buf[3] {
        SOCKS5_ATYP_V4 => 4,
        SOCKS5_ATYP_NAME => 1 + usize::from(*buf.get(4)?),
        0x04 => 16,
        _ => return Some(4), // unknown ATYP: REP is still parseable
    };
    Some(4 + addr + 2)
}

pub fn parse_socks5_reply(buf: &[u8]) -> Option<Socks5Reply> {
    if buf.len() < 2 || buf[0] != SOCKS5_VERSION {
        return None;
    }
    let rep = buf[1];
    let step = if rep == 0x00 {
        Step::Opened
    } else if rep == 0x02 {
        // "Connection not allowed by ruleset": often the server's ACL, but
        // also the answer a server gives to a user it does not like.
        Step::AuthFailed
    } else {
        Step::Protocol
    };
    Some(Socks5Reply { rep, step })
}

/* ------------------------------------------------------------------------- */
/* exit IP                                                                    */
/* ------------------------------------------------------------------------- */

/// A judged body from the target: either an exit IP or the reason it is not
/// usable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    /// A usable public exit address, packed big-endian (IPv4) or not (IPv6,
    /// which is reported but cannot be packed; see [`Exit::ip`]).
    Public(IpAddr),
    /// The target answered, but the address cannot be an exit (RFC 1918,
    /// loopback, CGNAT...): the request did not leave the carrier.
    Private(IpAddr),
    /// Not an IP at all: captcha, portal page, error JSON.
    Garbage,
}

impl Exit {
    /// How this exit maps onto the check result.
    pub fn outcome(self) -> Outcome {
        match self {
            Exit::Public(_) => Outcome::Ok,
            Exit::Private(_) | Exit::Garbage => Outcome::Proxy,
        }
    }

    /// The packed IPv4 form (`0` when the exit is IPv6, which the 32-bit
    /// result field cannot carry).
    pub fn packed(self) -> u32 {
        match self {
            Exit::Public(IpAddr::V4(v4)) | Exit::Private(IpAddr::V4(v4)) => u32::from(v4),
            _ => 0,
        }
    }

    pub fn ip(self) -> Option<IpAddr> {
        match self {
            Exit::Public(a) | Exit::Private(a) => Some(a),
            Exit::Garbage => None,
        }
    }
}

/// Read the first token of a plain-text body (`8.8.8.8`, maybe with a newline).
pub fn parse_exit_body(body: &[u8]) -> Exit {
    let body = trim(body);
    // Some echo services answer with JSON even on `/ip`; take the quoted value.
    let body = if body.first() == Some(&b'"') {
        let end = body[1..].iter().position(|&c| c == b'"').unwrap_or(body.len() - 1);
        &body[1..1 + end]
    } else {
        body
    };
    // Stop at the first whitespace or comma: `8.8.8.8\n` / `8.8.8.8, ...`.
    let end = body.iter().position(|&c| c.is_ascii_whitespace() || c == b',').unwrap_or(body.len());
    let token = &body[..end];
    match parse_ip(token) {
        Some(ip) => {
            if is_public_ip(ip) {
                Exit::Public(ip)
            } else {
                Exit::Private(ip)
            }
        }
        None => Exit::Garbage,
    }
}

/// Pick the exit IP out of an HTTP response: the status must be 2xx and the
/// body must carry a usable address. A `200` with a captcha body is not an
/// exit — which is exactly what a hijacking proxy returns.
pub fn judge_http_ip(status: u16, body: &[u8]) -> Exit {
    if !(200..=299).contains(&status) {
        return Exit::Garbage;
    }
    parse_exit_body(body)
}

/* ------------------------------------------------------------------------- */
/* tiny helpers                                                               */
/* ------------------------------------------------------------------------- */

/// Bounded append-only writer: refuses instead of truncating.
struct Body<'a> {
    out: &'a mut [u8],
    len: usize,
    /// Set once a write did not fit: from then on every write is dropped and
    /// the caller sees 0. A poisoned body never recovers, so a request is
    /// either complete or refused — never a prefix of itself.
    overflow: bool,
}

impl<'a> Body<'a> {
    fn new(out: &'a mut [u8]) -> Body<'a> {
        Body { out, len: 0, overflow: false }
    }

    fn put(&mut self, b: &[u8]) {
        if self.overflow {
            return;
        }
        if self.len + b.len() <= self.out.len() {
            self.out[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
        } else {
            // A partial request is a different request; poison it.
            self.len = 0;
            self.overflow = true;
        }
    }

    fn put_u16(&mut self, v: u16) {
        self.put(&v.to_be_bytes());
    }

    /// Refuse the whole request: a body that cannot be completed must reach
    /// the caller as `len == 0`, never as a prefix of itself.
    fn poison(&mut self) {
        self.len = 0;
        self.overflow = true;
    }

    /// USERID: NUL-terminated, never split.
    fn put_credential_userid(&mut self, user: &str) {
        let b = user.as_bytes();
        self.put(b);
        self.put(&[0]);
    }
}

trait TrimZero {
    fn trim_end_zero(&self) -> &[u8];
}

impl TrimZero for [u8; 80] {
    fn trim_end_zero(&self) -> &[u8] {
        let n = self.iter().rposition(|&c| c != 0).map(|i| i + 1).unwrap_or(0);
        &self[..n]
    }
}

fn trim(mut s: &[u8]) -> &[u8] {
    while let Some((&c, rest)) = s.split_first() {
        if c.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&c, rest)) = s.split_last() {
        if c.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn position(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;
    use crate::proxy::{parse_line, Proxy};

    fn p(line: &str) -> Proxy {
        parse_line(line.as_bytes(), Kind::Socks5)
    }

    fn target() -> Target {
        Target::new(b"api.ipify.org", 80, b"/").unwrap()
    }

    #[test]
    fn default_target_is_the_echo_service() {
        let t = Target::default();
        assert_eq!(t.host(), b"api.ipify.org");
        assert_eq!(t.port, 80);
        assert_eq!(t.path(), b"/");
        assert_eq!(t.authority().trim_end_zero(), b"api.ipify.org:80");
    }

    #[test]
    fn http_connect_has_host_and_no_credential_without_one() {
        let proxy = p("http://1.2.3.4:8080");
        let mut buf = [0u8; REQ_MAX];
        let n = http_connect(&proxy, &target(), &mut buf);
        let req = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(req.starts_with("CONNECT api.ipify.org:80 HTTP/1.1\r\n"));
        assert!(req.contains("Host: api.ipify.org:80\r\n"));
        assert!(!req.contains("Proxy-Authorization"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn http_connect_carries_basic_auth() {
        let proxy = p("http://alice:s3cret@1.2.3.4:8080");
        let mut buf = [0u8; REQ_MAX];
        let n = http_connect(&proxy, &target(), &mut buf);
        let req = core::str::from_utf8(&buf[..n]).unwrap();
        // base64("alice:s3cret")
        assert!(req.contains("Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n"));
    }

    #[test]
    fn http_status_is_judged() {
        assert_eq!(parse_http_status(b"HTTP/1.1 200 Connection established").unwrap().step, Step::Opened);
        assert_eq!(parse_http_status(b"HTTP/1.0 200 OK").unwrap().step, Step::Opened);
        assert_eq!(parse_http_status(b"HTTP/1.1 407 Proxy Authentication Required").unwrap().step, Step::AuthFailed);
        assert_eq!(parse_http_status(b"HTTP/1.1 403 Forbidden").unwrap().step, Step::Protocol);
        assert_eq!(parse_http_status(b"HTTP/1.1 502 Bad Gateway").unwrap().code, 502);
        assert!(parse_http_status(b"SSH-2.0-OpenSSH").is_none());
        assert!(parse_http_status(b"HTTP/1.1 20").is_none());
    }

    #[test]
    fn socks4_connect_has_userid_and_name_for_4a() {
        let t = Target::new(b"9.9.9.9", 443, b"/").unwrap();
        let proxy = p("socks4://user@1.2.3.4:1080");
        let mut buf = [0u8; REQ_MAX];
        let n = socks4_connect(&proxy, &t, &mut buf).unwrap();
        assert_eq!(&buf[..n], &[4, 1, 0x01, 0xBB, 9, 9, 9, 9, b'u', b's', b'e', b'r', 0]);

        let named = Target::new(b"example.com", 80, b"/").unwrap();
        let n = socks4_connect(&proxy, &named, &mut buf).unwrap();
        assert_eq!(&buf[..4], &[4, 1, 0x00, 80]);
        assert_eq!(&buf[4..8], &[0, 0, 0, 1], "SOCKS4a marker");
        // Layout: VN CD PORT | 0.0.0.1 | USERID NUL | NAME NUL.
        let wire = &buf[..n];
        let userid_end = 8 + wire[8..].iter().position(|&c| c == 0).unwrap();
        assert_eq!(&wire[8..userid_end], b"user");
        let name = &wire[userid_end + 1..];
        let name_end = name.iter().position(|&c| c == 0).unwrap();
        assert_eq!(&name[..name_end], b"example.com");
    }

    #[test]
    fn socks4_reply_only_granted_opens() {
        assert_eq!(parse_socks4_reply(&[0, 0x5A]).unwrap().step, Step::Opened);
        assert_eq!(parse_socks4_reply(&[0, 0x5B]).unwrap().step, Step::Protocol);
        assert!(parse_socks4_reply(&[0]).is_none());
    }

    #[test]
    fn socks5_greeting_follows_the_credential() {
        let mut buf = [0u8; 16];
        let n = socks5_greeting(false, &mut buf);
        assert_eq!(&buf[..n], &[5, 1, 0]);
        let n = socks5_greeting(true, &mut buf);
        assert_eq!(&buf[..n], &[5, 2, 0, 2]);
    }

    #[test]
    fn socks5_method_reply_is_judged() {
        assert_eq!(parse_socks5_method_reply(&[5, 0], false).unwrap().1, Step::Opened);
        assert_eq!(parse_socks5_method_reply(&[5, 2], true).unwrap().1, Step::Opened);
        assert_eq!(parse_socks5_method_reply(&[5, 2], false).unwrap().1, Step::AuthFailed);
        assert_eq!(parse_socks5_method_reply(&[5, 0xFF], true).unwrap().1, Step::AuthFailed);
        assert_eq!(parse_socks5_method_reply(&[5, 0x09], true).unwrap().1, Step::Protocol);
        assert!(parse_socks5_method_reply(&[4, 0], false).is_none());
    }

    #[test]
    fn socks5_userpass_round_trip() {
        let proxy = p("socks5://alice:s3cret@1.2.3.4:1080");
        let mut buf = [0u8; 64];
        let n = socks5_userpass(&proxy, &mut buf);
        assert_eq!(&buf[..n], b"\x01\x05alice\x06s3cret");
        assert_eq!(parse_socks5_userpass_reply(&[1, 0]), Some(Step::Opened));
        assert_eq!(parse_socks5_userpass_reply(&[1, 1]), Some(Step::AuthFailed));
    }

    #[test]
    fn socks5_connect_sends_a_literal_or_a_name() {
        let mut buf = [0u8; 64];
        let t = Target::new(b"9.9.9.9", 443, b"/").unwrap();
        let n = socks5_connect(&t, &mut buf).unwrap();
        assert_eq!(&buf[..n], &[5, 1, 0, 1, 9, 9, 9, 9, 0x01, 0xBB]);
        let n = socks5_connect(&target(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x05\x01\x00\x03\x0dapi.ipify.org\x00\x50");
    }

    #[test]
    fn socks5_reply_length_depends_on_atyp() {
        assert_eq!(socks5_reply_len(&[5, 0, 0, 0xFF]), Some(4));
        assert_eq!(socks5_reply_len(&[5, 0, 0, 1]), Some(4 + 4 + 2));
        assert_eq!(socks5_reply_len(&[5, 0, 0, 3, 0x0d]), Some(4 + 14 + 2));
        assert_eq!(socks5_reply_len(&[5, 0, 0, 4]), Some(4 + 16 + 2));
        assert_eq!(socks5_reply_len(&[5, 0]), None);
        assert_eq!(parse_socks5_reply(&[5, 0]).unwrap().step, Step::Opened);
        assert_eq!(parse_socks5_reply(&[5, 5]).unwrap().step, Step::Protocol);
    }

    #[test]
    fn exit_bodies_are_judged() {
        assert_eq!(parse_exit_body(b"8.8.8.8\n"), Exit::Public("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_exit_body(b"\"8.8.8.8\""), Exit::Public("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_exit_body(b"8.8.8.8\nx\n"), Exit::Public("8.8.8.8".parse().unwrap()));
        assert_eq!(parse_exit_body(b"192.168.1.9"), Exit::Private("192.168.1.9".parse().unwrap()));
        assert_eq!(parse_exit_body(b"10.0.0.1"), Exit::Private("10.0.0.1".parse().unwrap()));
        assert_eq!(parse_exit_body(b"<html>login</html>"), Exit::Garbage);
        assert_eq!(parse_exit_body(b""), Exit::Garbage);
        assert_eq!(parse_exit_body(b"2001:4860:4860::8888"), Exit::Public("2001:4860:4860::8888".parse().unwrap()));
    }

    #[test]
    fn http_exit_judgement_needs_a_2xx() {
        assert_eq!(judge_http_ip(200, b"8.8.8.8\n"), Exit::Public("8.8.8.8".parse().unwrap()));
        assert_eq!(judge_http_ip(200, b"<html>captcha</html>"), Exit::Garbage);
        assert_eq!(judge_http_ip(302, b"8.8.8.8\n"), Exit::Garbage);
        assert_eq!(judge_http_ip(204, b""), Exit::Garbage);
        assert_eq!(Exit::Public("8.8.8.8".parse().unwrap()).packed(), 0x0808_0808);
        assert_eq!(Exit::Garbage.packed(), 0);
        assert_eq!(Exit::Private(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).outcome(), Outcome::Proxy);
    }

    #[test]
    fn plan_follows_the_proxy_line() {
        let https = p("https://u:p@1.2.3.4:443");
        let plan = Plan::for_proxy(&https);
        assert!(plan.tls_to_proxy && plan.auth && !plan.use_name);
        let four = p("socks4://u@1.2.3.4:1080");
        assert!(!Plan::for_proxy(&four).auth, "SOCKS4 USERID is not a password");
        let four_a = p("socks4a://1.2.3.4:1080");
        assert!(Plan::for_proxy(&four_a).use_name);
    }

    #[test]
    fn oversize_requests_are_refused_not_truncated() {
        let proxy = p("http://u:p@1.2.3.4:8080");
        let mut small = [0u8; 24];
        assert_eq!(http_connect(&proxy, &target(), &mut small), 0);
        let long_name = [b'a'; 80];
        assert!(Target::new(&long_name, 80, b"/").is_none());
    }

    #[test]
    fn http_status_ready_needs_a_terminated_line() {
        assert_eq!(http_status_ready(b"HTTP/1.1 200 OK\r\n", false), Some(&b"HTTP/1.1 200 OK"[..]));
        assert_eq!(http_status_ready(b"HTTP/1.1 200 OK", false), None);
        assert_eq!(http_status_ready(b"HTTP/1.1 200 OK", true), Some(&b"HTTP/1.1 200 OK"[..]));
    }
}
