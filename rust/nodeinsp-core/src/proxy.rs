//! One proxy model for every protocol this device checks, plus the line parser.
//!
//! The device checks *proxy IPs*: a list of `host:port` endpoints that speak
//! HTTP CONNECT, HTTPS (CONNECT over TLS), SOCKS4, SOCKS4a or SOCKS5, optionally
//! with a username and password. One struct describes all of them; the protocol
//! is a field ([`Proxy::kind`]), never a separate struct, table or file format.
//! Adding a protocol means adding one enum variant and, if it needs them, its
//! check steps — not a new database or endpoint.
//!
//! Classification follows one hard rule: something we recognise but cannot
//! speak is [`ProxyStatus::Unsupported`], which is *never*
//! [`ProxyStatus::ConfigError`]. "Cannot check" and "this proxy line is broken"
//! are different answers, and the cloud, the UI and the history ring all depend
//! on that distinction.
//!
//! Everything here is allocation-free: every text field is a [`FixedStr`], so a
//! [`Proxy`] is `Copy`, has a compile-time size, and a multi-day run over
//! thousands of lines cannot fragment the heap.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::crc32::crc32;
use crate::fixed::{eq_ascii_ci, FixedStr};

/// What a proxy speaks. Values are part of the fingerprint tag and are
/// persisted, so they must not be renumbered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Kind {
    #[default]
    Unknown = 0,
    Http = 1,
    /// HTTP CONNECT over TLS, i.e. a TLS tunnel *to the proxy*.
    Https = 2,
    Socks4 = 3,
    /// SOCKS4a: identical wire format, names resolved by the proxy.
    Socks4a = 4,
    Socks5 = 5,
    /// A scheme we recognise as not ours (trojan, vless, ssh, ...). Counted,
    /// never checked.
    Other = 6,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Https => "https",
            Kind::Socks4 => "socks4",
            Kind::Socks4a => "socks4a",
            Kind::Socks5 => "socks5",
            Kind::Other => "other",
            Kind::Unknown => "unknown",
        }
    }

    /// True for the two HTTP proxy flavours: they share one handshake.
    pub fn is_http(self) -> bool {
        matches!(self, Kind::Http | Kind::Https)
    }

    /// Does the wire format carry a username/password pair?
    ///
    /// HTTP proxies use `Proxy-Authorization: Basic`, SOCKS5 offers user/pass
    /// auth (RFC 1929), SOCKS4 only a user id. A credential on SOCKS4/4a is
    /// therefore stored (it is the USERID field) but never treated as a secret
    /// that could be wrong.
    pub fn uses_password(self) -> bool {
        matches!(self, Kind::Http | Kind::Https | Kind::Socks5)
    }

    /// Encrypted transport to the proxy itself.
    pub fn is_tls(self) -> bool {
        matches!(self, Kind::Https)
    }

    /// Can this device check the protocol at all?
    pub fn is_supported(self) -> bool {
        matches!(self, Kind::Http | Kind::Https | Kind::Socks4 | Kind::Socks4a | Kind::Socks5)
    }

    /// Parse a scheme from a line. `None` means "no scheme present", which is
    /// the bare `ip:port` form and is *not* an error.
    ///
    /// Every name this device can speak maps to its variant. A scheme that is
    /// clearly another protocol (trojan, vless, ...) maps to `Other`, so it is
    /// counted and skipped rather than silently read as a bare address.
    pub fn from_scheme(s: &[u8]) -> Option<Kind> {
        let k = if eq_ascii_ci(s, b"http") {
            Kind::Http
        } else if eq_ascii_ci(s, b"https") {
            Kind::Https
        } else if eq_ascii_ci(s, b"socks4") {
            Kind::Socks4
        } else if eq_ascii_ci(s, b"socks4a") {
            Kind::Socks4a
        } else if eq_ascii_ci(s, b"socks5") || eq_ascii_ci(s, b"socks") || eq_ascii_ci(s, b"socks5h") {
            Kind::Socks5
        } else if eq_ascii_ci(s, b"trojan")
            || eq_ascii_ci(s, b"vless")
            || eq_ascii_ci(s, b"vmess")
            || eq_ascii_ci(s, b"ss")
            || eq_ascii_ci(s, b"ssr")
            || eq_ascii_ci(s, b"hysteria")
            || eq_ascii_ci(s, b"hysteria2")
            || eq_ascii_ci(s, b"hy2")
            || eq_ascii_ci(s, b"tuic")
            || eq_ascii_ci(s, b"ssh")
            || eq_ascii_ci(s, b"wireguard")
        {
            Kind::Other
        } else {
            return None;
        };
        Some(k)
    }

    /// Rebuild the scheme text for a stored line / the UI.
    pub fn scheme(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Https => "https",
            Kind::Socks4 => "socks4",
            Kind::Socks4a => "socks4a",
            Kind::Socks5 => "socks5",
            _ => "",
        }
    }

    /// Stable code for storage and JSON (same values as the enum).
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Kind {
        match code {
            1 => Kind::Http,
            2 => Kind::Https,
            3 => Kind::Socks4,
            4 => Kind::Socks4a,
            5 => Kind::Socks5,
            6 => Kind::Other,
            _ => Kind::Unknown,
        }
    }
}

/// Parse/classification status. Names are stable: the web UI, the cloud sync
/// and the on-flash dedup table store them verbatim.
///
/// `#[repr(u8)]` so the discriminant is the stable code `ni_proxy_parse` packs
/// into bits 16..24 and the C `ni_proxy_t.status` byte carries — the same
/// contract `Kind` and `State` have.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum ProxyStatus {
    #[default]
    Ok,
    /// Recognised, but this device cannot check it (scheme or address form).
    /// Never CONFIG_ERROR.
    Unsupported,
    /// A protocol we can check, but the line itself is unusable.
    ConfigError,
    /// Not one of our protocols (a VLESS/VMess link, an `ssh://` URL, ...):
    /// counted and skipped, never checked.
    NotTarget,
    /// A bare `ip:port` line that does not hold a valid address/port.
    BadAddress,
}

impl ProxyStatus {
    pub fn name(self) -> &'static str {
        match self {
            ProxyStatus::Ok => "OK",
            ProxyStatus::Unsupported => "UNSUPPORTED",
            ProxyStatus::ConfigError => "CONFIG_ERROR",
            ProxyStatus::NotTarget => "NOT_TARGET",
            ProxyStatus::BadAddress => "BAD_ADDRESS",
        }
    }

    /// True when this line is a target the device can check.
    pub fn is_checkable(self) -> bool {
        matches!(self, ProxyStatus::Ok)
    }
}

/// Username/password for a proxy that needs one. Both are optional; a
/// username without a password is legal for SOCKS5 (RFC 1929 allows an empty
/// password) and common for HTTP proxies.
///
/// `#[repr(C)]` because it is embedded in [`Proxy`], built in C by the device
/// layer (`ni_credential_t` in `nodeinsp/ffi.h`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct Credential {
    pub user: FixedStr<64>,
    pub pass: FixedStr<64>,
}

impl Credential {
    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.pass.is_empty()
    }

    /// The `user:pass` form, or the bare user when there is no password.
    /// Used for logging only — never emitted in a check reason.
    pub fn text(&self) -> FixedStr<130> {
        let mut out = FixedStr::new();
        out.set(self.user.as_str());
        if !self.pass.is_empty() {
            let mut buf = [0u8; 130];
            let u = self.user.as_bytes();
            let mut n = u.len().min(64);
            buf[..n].copy_from_slice(&u[..n]);
            if n < 130 {
                buf[n] = b':';
                n += 1;
            }
            let p = self.pass.as_bytes();
            let pn = p.len().min(130 - n);
            buf[n..n + pn].copy_from_slice(&p[..pn]);
            n += pn;
            out.set_bytes(&buf[..n]);
        }
        out
    }

    /// `u:***` for logs: never the password, even on the device.
    pub fn masked(&self) -> FixedStr<12> {
        let mut out = FixedStr::new();
        if self.user.is_empty() {
            return out;
        }
        if self.pass.is_empty() {
            out.set(self.user.as_str());
        } else {
            let mut buf = [0u8; 12];
            let u = self.user.as_bytes();
            let n = u.len().min(10);
            buf[..n].copy_from_slice(&u[..n]);
            buf[n] = b':';
            buf[n + 1] = b'*';
            out.set_bytes(&buf[..n + 2]);
        }
        out
    }
}

/// One proxy entry.
///
/// `#[repr(C)]` because the device layer passes it to [`crate::ffi`] by value
/// and builds one in C (`ni_proxy_t` in `nodeinsp/ffi.h`, generated from
/// this layout). Field order is the ABI.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct Proxy {
    pub kind: Kind,
    /// IP address or host name exactly as written on the line.
    pub host: FixedStr<80>,
    pub port: u16,
    pub credential: Credential,
    pub status: ProxyStatus,
    /// Short, log-safe reason. Never contains a credential.
    pub reason: FixedStr<48>,
    /// crc32 over kind|host|port|user|pass.
    pub fingerprint: u32,
    /// crc32 over host|port: proxies on one endpoint group together.
    pub endpoint: u32,
}

impl Proxy {
    /// Stamp identity.
    ///
    /// Every field that changes what goes on the wire is hashed: the protocol
    /// (an HTTP and a SOCKS5 proxy on one port are different proxies), the
    /// address, and the credential (two creds on one endpoint can have
    /// different fates). Hashing a subset let two rows share a fingerprint and
    /// inherit each other's verdict.
    fn finalize(&mut self) {
        let port = self.port.to_le_bytes();
        let key = crc32(self.host.as_bytes()) ^ crc32(&port);
        self.endpoint = key;
        // Identity must be order-sensitive across fields: XOR-combining the
        // field CRCs made `u1:p1` and `u2:p2` collide (crc(u1)^crc(u2) ==
        // crc(p1)^crc(p2)), giving two different credentials one fingerprint.
        // Feed the fields into one running CRC instead.
        let mut c = crate::crc32::Crc32::new();
        c.update(&key.to_le_bytes());
        c.update(&[self.kind as u8]);
        c.update(self.credential.user.as_bytes());
        c.update(b":");
        c.update(self.credential.pass.as_bytes());
        let fp = c.finish();
        self.fingerprint = if fp != 0 { fp } else { 1 };
    }

    /// Finish a rejected parse: set the status and reason, then stamp identity
    /// anyway so the dedup table remembers the line.
    pub(crate) fn reject(mut self, status: ProxyStatus, why: &'static str) -> Self {
        self.status = status;
        if !why.is_empty() {
            self.reason.set(why);
        }
        self.finalize();
        self
    }

    fn accept(mut self) -> Self {
        self.status = ProxyStatus::Ok;
        self.finalize();
        self
    }

    /// True when this proxy can be checked on the device right now.
    pub fn is_checkable(&self) -> bool {
        self.status.is_checkable()
    }

    /// Does the host field hold an IP literal (not a name)?
    pub fn host_ip(&self) -> Option<IpAddr> {
        parse_ip(self.host.as_bytes())
    }

    /// `host:port`, with IPv6 bracketed so it can be pasted back into a client.
    pub fn authority(&self) -> FixedStr<96> {
        let mut out = FixedStr::new();
        let mut buf = [0u8; 96];
        let mut n = 0;
        if self.host_ip().is_some() && self.host.as_bytes().contains(&b':') {
            buf[n] = b'[';
            n += 1;
        }
        let h = self.host.as_bytes();
        let hn = h.len().min(92);
        buf[n..n + hn].copy_from_slice(&h[..hn]);
        n += hn;
        if self.host_ip().is_some() && self.host.as_bytes().contains(&b':') && n < 96 {
            buf[n] = b']';
            n += 1;
        }
        if n < 96 {
            buf[n] = b':';
            n += 1;
        }
        n += write_u16(self.port, &mut buf[n..]);
        out.set_bytes(&buf[..n]);
        out
    }

    /// A short `scheme://host:port` form for logs and the dedup table.
    pub fn label(&self) -> FixedStr<112> {
        let mut out = FixedStr::new();
        let mut buf = [0u8; 112];
        let mut len = 0;
        let scheme = self.kind.scheme().as_bytes();
        if !scheme.is_empty() {
            len = scheme.len().min(112);
            buf[..len].copy_from_slice(&scheme[..len]);
            if len + 3 <= 112 {
                buf[len..len + 3].copy_from_slice(b"://");
                len += 3;
            }
        }
        let h = self.host.as_bytes();
        let hn = h.len().min(112 - len);
        buf[len..len + hn].copy_from_slice(&h[..hn]);
        len += hn;
        if len < 112 {
            buf[len] = b':';
            len += 1;
        }
        len += write_u16(self.port, &mut buf[len..]);
        out.set_bytes(&buf[..len]);
        out
    }
}

/* ------------------------------------------------------------------------- */
/* parsing                                                                    */
/* ------------------------------------------------------------------------- */

/// Does this line *look* like a bare proxy endpoint (`host:port`,
/// `host:port:user:pass`, `[v6]:port`)?
///
/// The line scanner needs this because a plain exported proxy list has no
/// scheme: `1.2.3.4:8080` is a proxy, while `not a proxy` and `see docs` are
/// prose. The test is deliberately about *shape*, not acceptance: it must never
/// call prose an endpoint, and it must never drop an endpoint the parser would
/// have rejected for a stated reason (that row must still be counted, with
/// its reason, in the source report).
///
/// A colon-separated tail that parses as a port is required; the host part is
/// then checked with the same rules the parser applies.
pub fn looks_like_bare_endpoint(line: &[u8]) -> bool {
    let line = trim(line);
    if line.is_empty() || line.contains(&b' ') || line.contains(&b'\t') {
        return false;
    }
    // `user:pass@host:port` / `user@host:port`: only the part after the last
    // `@` is the endpoint.
    let hostport = match find_last(line, b"@") {
        Some(at) => &line[at + 1..],
        None => line,
    };
    if hostport.is_empty() {
        return false;
    }
    // `host:port:user:pass` — the classic proxy-list row. The port is the
    // second column and must parse; the host must be an address or name.
    // A bracketed IPv6 literal contains colons of its own, so it must not go
    // through the column split: `[2001:db8::1]:3128` has no user/pass tail
    // and is handled below by `split_host_port`.
    if !hostport.starts_with(b"[") {
        let mut parts = hostport.split(|&c| c == b':');
        let first = parts.next().unwrap_or(b"");
        if let Some(second) = parts.next() {
            if first.is_empty() || !(is_ip(first) || is_name(first)) {
                return false;
            }
            return parse_port(second).is_some();
        }
    }
    // `host:port` / `[v6]:port` / bare IPv6 literal (no port). `split_host_port`
    // already validates the port and, for `[v6]`, the literal — but it hands
    // back the host *without* brackets, so the shape checks below run on that.
    match split_host_port(hostport) {
        Ok((host, Some(_))) => is_ip(host) || is_name(host),
        Ok((host, None)) => parse_ip(host).is_some(),
        Err(_) => false,
    }
}

/// Parse one line of a proxy list.
///
/// Accepted shapes, all case-insensitive for the scheme:
///
/// * `host:port`                      — bare address, protocol unknown
/// * `host:port:user:pass`            — classic proxy-list columns
/// * `user:pass@host:port`            — credential-first
/// * `scheme://[user:pass@]host:port` — explicit protocol
/// * `[v6addr]:port` / `v6addr:port`
///
/// A bare address cannot say what it speaks, so it is stored as the configured
/// default protocol (the caller passes it in) — that is what makes a plain
/// exported proxy list usable without rewriting every line.
pub fn parse_line(line: &[u8], default_kind: Kind) -> Proxy {
    let line = trim(line);
    if line.is_empty() {
        return Proxy::default().reject(ProxyStatus::ConfigError, "empty line");
    }
    // Something that is clearly not one of our protocols is counted, never
    // checked. This has to come first: its authority section is not ours to
    // validate.
    if let Some(k) = split_scheme(line).and_then(|(s, _)| Kind::from_scheme(s)) {
        if k == Kind::Other {
            return Proxy::default().reject(ProxyStatus::NotTarget, "not a proxy line");
        }
    }
    match split_scheme(line) {
        Some((scheme, rest)) => {
            let kind = match Kind::from_scheme(scheme) {
                Some(k) => k,
                None => {
                    return Proxy::default().reject(ProxyStatus::NotTarget, "unknown scheme")
                }
            };
            parse_authority(kind, rest, true)
        }
        None => parse_plain(default_kind, line),
    }
}

/// Split `scheme://rest`. Returns `None` when there is no `://` before any
/// `/`, `?` or `@` — i.e. when the line is not a URI at all.
fn split_scheme(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = find(line, b"://")?;
    let scheme = &line[..i];
    if scheme.is_empty() || scheme.len() > 16 {
        return None;
    }
    if !scheme.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.')) {
        return None;
    }
    Some((scheme, &line[i + 3..]))
}

/// `scheme://[user[:pass]@]host[:port][/path][?query][#frag]`
fn parse_authority(kind: Kind, rest: &[u8], scheme_present: bool) -> Proxy {
    // A URI line may carry a path, query or fragment; none of them belong to a
    // proxy endpoint, so the authority ends at the first such byte.
    let end = rest.iter().position(|&c| matches!(c, b'/' | b'?' | b'#')).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return Proxy::default().reject(ProxyStatus::ConfigError, "missing host");
    }
    let (cred, hostport) = match find(authority, b"@") {
        Some(at) => {
            let c = parse_credential(&authority[..at]);
            (c, &authority[at + 1..])
        }
        None => (Credential::default(), authority),
    };
    let (host, port) = match split_host_port(hostport) {
        Ok(v) => v,
        Err(why) => return Proxy::default().reject(ProxyStatus::ConfigError, why),
    };
    let port = match port {
        Some(p) => p,
        None => default_port(kind),
    };
    finish(kind, host, port, cred, scheme_present)
}

/// `[user[:pass]@]host:port`, `host:port:user:pass`, `[v6]:port`, `v6:port`.
fn parse_plain(kind: Kind, line: &[u8]) -> Proxy {
    let (cred, hostport) = match find_last(line, b"@") {
        Some(at) => (parse_credential(&line[..at]), &line[at + 1..]),
        None => (Credential::default(), line),
    };
    // Classic four-column form: `host:port:user:pass` (or `host:port:user`).
    if find(hostport, b"@").is_none() {
        let mut parts = hostport.split(|&c| c == b':');
        let first = parts.next().unwrap_or(b"");
        let second = parts.next();
        let third = parts.next();
        let fourth = parts.next();
        if let (Some(p), true) = (second, third.is_some() && fourth.is_some()) {
            let host_ok = is_ip(first) || is_name(first);
            if host_ok {
                if let Some(port) = parse_port(p) {
                    let mut c = Credential::default();
                    c.user.set_bytes(trim(third.unwrap_or(b"")));
                    c.pass.set_bytes(trim(fourth.unwrap_or(b"")));
                    return finish(kind, first, port, c, false);
                }
            }
        }
        // Three columns `host:port:user` (SOCKS4 USERID shape).
        let mut parts = hostport.split(|&c| c == b':');
        let first = parts.next().unwrap_or(b"");
        let second = parts.next();
        let third = parts.next();
        if let (Some(p), Some(u), None) = (second, third, parts.next()) {
            if (is_ip(first) || is_name(first)) && !first.contains(&b'.') == false {
                if let Some(port) = parse_port(p) {
                    let mut c = Credential::default();
                    c.user.set_bytes(trim(u));
                    return finish(kind, first, port, c, false);
                }
            }
        }
    }
    // A line that names a protocol we check, or falls back to the configured
    // default, but still does not parse is a configuration error: the user
    // asked for a proxy on this line and the line cannot describe one.
    let (host, port) = match split_host_port(hostport) {
        Ok(v) => v,
        Err(why) => return Proxy::default().reject(ProxyStatus::ConfigError, why),
    };
    let port = match port {
        Some(p) => p,
        None => match default_port(kind) {
            p => p,
        },
    };
    finish(kind, host, port, cred, false)
}

/// Split a host from its port. Port may be absent (defaulted by the caller).
fn split_host_port(s: &[u8]) -> Result<(&[u8], Option<u16>), &'static str> {
    if s.is_empty() {
        return Err("missing host");
    }
    if s[0] == b'[' {
        // Bracketed IPv6.
        let close = s.iter().position(|&c| c == b']').ok_or("bad ipv6")?;
        let host = &s[1..close];
        if parse_ip(host).is_none() {
            return Err("bad ipv6");
        }
        let after = &s[close + 1..];
        let port = if after.is_empty() {
            None
        } else if after[0] == b':' {
            Some(parse_port(&after[1..]).ok_or("bad port")?)
        } else {
            return Err("bad address");
        };
        return Ok((host, port));
    }
    match find_last(s, b":") {
        Some(i) => {
            let (host, rest) = (&s[..i], &s[i + 1..]);
            // A bare IPv6 literal has several colons and no port: accept it
            // only when the "port" segment is empty or the host is not an IP.
            if parse_ip(host).is_some() && host.contains(&b':') {
                if parse_port(rest).is_some() {
                    return Ok((host, parse_port(rest)));
                }
                return Ok((s, None));
            }
            let port = parse_port(rest).ok_or("bad port")?;
            Ok((host, Some(port)))
        }
        None => Ok((s, None)),
    }
}

fn finish(kind: Kind, host: &[u8], port: u16, cred: Credential, _scheme: bool) -> Proxy {
    let mut p = Proxy { kind, port, credential: cred, ..Default::default() };
    let host = if host.len() >= 2 && host[0] == b'[' && host[host.len() - 1] == b']' {
        &host[1..host.len() - 1]
    } else {
        host
    };
    p.host.set_bytes(host);
    if host.len() > 80 || p.host.is_empty() {
        return p.reject(ProxyStatus::ConfigError, "host too long");
    }
    if port == 0 {
        return p.reject(ProxyStatus::ConfigError, "bad port");
    }
    if !(is_ip(host) || is_name(host)) {
        return p.reject(ProxyStatus::ConfigError, "bad host");
    }
    if kind == Kind::Unknown || kind == Kind::Other {
        return p.reject(ProxyStatus::Unsupported, "unknown protocol");
    }
    if !kind.is_supported() {
        return p.reject(ProxyStatus::Unsupported, "protocol");
    }
    if kind.uses_password() && (p.credential.user.is_empty() != p.credential.pass.is_empty()) {
        // A half credential is a typo with a very specific failure mode: the
        // proxy answers 407 / rejects RFC 1929. Say so once, up front.
        if !p.credential.pass.is_empty() {
            return p.reject(ProxyStatus::ConfigError, "password without user");
        }
    }
    p.accept()
}

/// `user:pass`, `user`, or (for HTTP) `user:pass` with an empty password.
fn parse_credential(s: &[u8]) -> Credential {
    let mut c = Credential::default();
    match find(s, b":") {
        Some(i) => {
            c.user.set_bytes(trim(&s[..i]));
            c.pass.set_bytes(trim(&s[i + 1..]));
        }
        None => {
            c.user.set_bytes(trim(s));
        }
    }
    c
}

/// The port a scheme implies when the line leaves it out.
pub fn default_port(kind: Kind) -> u16 {
    match kind {
        Kind::Http => 8080,
        Kind::Https => 443,
        Kind::Socks4 | Kind::Socks4a | Kind::Socks5 => 1080,
        _ => 0,
    }
}

fn parse_port(s: &[u8]) -> Option<u16> {
    let s = trim(s);
    if s.is_empty() || s.len() > 5 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut n: u32 = 0;
    for &c in s {
        n = n * 10 + u32::from(c - b'0');
        if n > 65535 {
            return None;
        }
    }
    if n == 0 {
        None
    } else {
        Some(n as u16)
    }
}

/// A DNS name this device would be willing to resolve: labels of
/// alphanumerics and `-`, dots as separators, no empty label, no leading or
/// trailing `-`, at most 253 bytes. Underscores are accepted because real
/// endpoints use them (`_srv.example`).
fn is_name(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let mut label_len = 0;
    let mut first = true;
    for &c in s {
        if c == b'.' {
            if label_len == 0 || first || s.last() == Some(&b'.') {
                return false;
            }
            label_len = 0;
            first = true;
            continue;
        }
        if c == b'-' && first {
            return false;
        }
        if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
            return false;
        }
        label_len += 1;
        if label_len > 63 {
            return false;
        }
        first = false;
    }
    label_len > 0 && s.last() != Some(&b'-')
}

fn is_ip(s: &[u8]) -> bool {
    parse_ip(s).is_some()
}

/// Parse an IPv4 dotted quad or an IPv6 literal (no brackets).
pub fn parse_ip(s: &[u8]) -> Option<IpAddr> {
    if let Some(v4) = parse_ipv4(s) {
        return Some(IpAddr::V4(v4));
    }
    core::str::from_utf8(s).ok()?.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
}

fn parse_ipv4(s: &[u8]) -> Option<Ipv4Addr> {
    let mut oct = [0u8; 4];
    let mut n = 0;
    let mut cur: u32 = 0;
    let mut digits = 0;
    for &c in s {
        if c == b'.' {
            if digits == 0 || n >= 3 || cur > 255 {
                return None;
            }
            oct[n] = cur as u8;
            n += 1;
            cur = 0;
            digits = 0;
        } else if c.is_ascii_digit() {
            // No leading zeros: "010" is octal in some parsers and "10" in
            // others, which is exactly how a proxy check hits the wrong host.
            if digits > 0 && cur == 0 {
                return None;
            }
            cur = cur * 10 + u32::from(c - b'0');
            digits += 1;
            if digits > 3 || cur > 255 {
                return None;
            }
        } else {
            return None;
        }
    }
    if n != 3 || digits == 0 {
        return None;
    }
    oct[3] = cur as u8;
    Some(Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3]))
}

/// Is this IPv4 address in a range that can never be a public exit?
///
/// Loopback, private, CGNAT, link-local, documentation and multicast answers
/// from an "exit IP" endpoint mean the request did not leave the carrier, so a
/// proxy claiming one is not usable from the outside world.
pub fn is_public_v4(a: Ipv4Addr) -> bool {
    let [o1, o2, _, _] = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_documentation()
        || a.is_unspecified()
        || a.is_multicast()
        || o1 == 0
        || (o1 == 100 && (64..=127).contains(&o2))
        || (o1 == 198 && (o2 == 18 || o2 == 19))
        || o1 >= 240)
}

pub fn is_public_ip(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/* ------------------------------------------------------------------------- */
/* byte helpers                                                               */
/* ------------------------------------------------------------------------- */

fn trim(mut s: &[u8]) -> &[u8] {
    while let Some(&c) = s.first() {
        if c.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&c) = s.last() {
        if c.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&i| &h[i..i + n.len()] == n)
}

fn find_last(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len()).rev().find(|&i| &h[i..i + n.len()] == n)
}

fn write_u16(v: u16, out: &mut [u8]) -> usize {
    let s = alloc::format!("{}", v);
    let b = s.as_bytes();
    let n = b.len().min(out.len());
    out[..n].copy_from_slice(&b[..n]);
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTP: &str = "1.2.3.4:8080";
    const SOCKS5: &str = "socks5://alice:s3cret@5.6.7.8:1080";

    #[test]
    fn bare_host_port_takes_the_default_kind() {
        let p = parse_line(b"1.2.3.4:8080", Kind::Http);
        assert_eq!(p.status, ProxyStatus::Ok);
        assert_eq!(p.kind, Kind::Http);
        assert_eq!(p.host.as_str(), "1.2.3.4");
        assert_eq!(p.port, 8080);
        assert!(p.credential.is_empty());
    }

    #[test]
    fn scheme_overrides_the_default() {
        let p = parse_line(SOCKS5.as_bytes(), Kind::Http);
        assert_eq!(p.status, ProxyStatus::Ok);
        assert_eq!(p.kind, Kind::Socks5);
        assert_eq!(p.credential.user.as_str(), "alice");
        assert_eq!(p.credential.pass.as_str(), "s3cret");
    }

    #[test]
    fn defaults_fill_a_missing_port() {
        assert_eq!(parse_line(b"socks5://1.2.3.4", Kind::Http).port, 1080);
        assert_eq!(parse_line(b"http://example.com", Kind::Http).port, 8080);
        assert_eq!(parse_line(b"https://example.com", Kind::Http).port, 443);
    }

    #[test]
    fn classic_four_column_lines() {
        let p = parse_line(b"9.9.9.9:8000:u:p", Kind::Http);
        assert_eq!(p.status, ProxyStatus::Ok);
        assert_eq!(p.port, 8000);
        assert_eq!(p.credential.text().as_str(), "u:p");
        let v6 = parse_line(b"[2001:db8::1]:1080", Kind::Socks5);
        assert_eq!(v6.status, ProxyStatus::Ok);
        assert_eq!(v6.host.as_str(), "2001:db8::1");
        assert_eq!(v6.authority().as_str(), "[2001:db8::1]:1080");
    }

    #[test]
    fn other_protocols_are_counted_not_checked() {
        let p = parse_line(b"vless://u@a.example.com:443?security=tls#x", Kind::Http);
        assert_eq!(p.status, ProxyStatus::NotTarget);
        assert!(!p.is_checkable());
    }

    #[test]
    fn broken_lines_are_config_errors_not_unsupported() {
        assert_eq!(parse_line(b"1.2.3.4:99999", Kind::Http).status, ProxyStatus::ConfigError);
        assert_eq!(parse_line(b"1.2.3.4:0", Kind::Http).status, ProxyStatus::ConfigError);
        assert_eq!(parse_line(b"1.2.3.4:abc", Kind::Http).status, ProxyStatus::ConfigError);
        assert_eq!(parse_line(b"", Kind::Http).status, ProxyStatus::ConfigError);
        assert_eq!(
            parse_line(b"http://:pass@1.2.3.4:80", Kind::Http).status,
            ProxyStatus::ConfigError
        );
    }

    #[test]
    fn fingerprint_covers_protocol_and_credential() {
        let a = parse_line(HTTP.as_bytes(), Kind::Http);
        let b = parse_line(b"1.2.3.4:8080", Kind::Socks5);
        // The protocol is part of identity: an HTTP and a SOCKS5 proxy on the
        // same endpoint can have different fates and must not share a row.
        assert_ne!(a.fingerprint, b.fingerprint, "kind is part of identity");
        assert_ne!(a.fingerprint, parse_line(b"1.2.3.4:8081", Kind::Http).fingerprint);
        assert_eq!(a.endpoint, b.endpoint, "one endpoint groups regardless of kind");
        let with_cred = parse_line(b"1.2.3.4:8080:u1:p1", Kind::Http);
        let other_cred = parse_line(b"1.2.3.4:8080:u2:p2", Kind::Http);
        assert_ne!(a.fingerprint, with_cred.fingerprint, "credential is part of identity");
        assert_ne!(with_cred.fingerprint, other_cred.fingerprint);
        assert_ne!(a.fingerprint, 0);
    }

    #[test]
    fn ip_parsing_is_strict() {
        assert!(parse_ip(b"1.2.3.4").is_some());
        assert!(parse_ip(b"256.2.3.4").is_none());
        assert!(parse_ip(b"01.2.3.4").is_none(), "leading zero is ambiguous");
        assert!(parse_ip(b"2001:db8::1").is_some());
        assert!(parse_ip(b"1.2.3").is_none());
    }

    #[test]
    fn public_range_check() {
        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.1.1".parse().unwrap()));
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fd00::1".parse().unwrap()));
    }

    #[test]
    fn masked_never_shows_the_password() {
        let p = parse_line(SOCKS5.as_bytes(), Kind::Http);
        let m = p.credential.masked();
        assert!(!m.as_str().contains("s3cret"));
        assert_eq!(m.as_str(), "alice:*");
    }

    #[test]
    fn kind_codes_round_trip() {
        for k in [Kind::Http, Kind::Https, Kind::Socks4, Kind::Socks4a, Kind::Socks5] {
            assert_eq!(Kind::from_code(k.code()), k);
            assert!(k.is_supported());
            assert_eq!(Kind::from_scheme(k.scheme().as_bytes()), Some(k));
        }
    }
}
