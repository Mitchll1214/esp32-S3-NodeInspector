//! C ABI for the device layer.
//!
//! The firmware is C/C++; every decision it needs comes from here so that the
//! policy is tested once on the host. The header the device includes is
//! generated from this crate (`tools/gen_ffi_header.mjs`) — adding an export
//! means adding it here, not hand-editing a .h that can drift.
//!
//! Conventions, applied without exception:
//!
//! * no `panic` crosses the boundary: the crate is built with `panic=abort`
//!   for the device, and every function here has a total, panic-free body
//! * out-parameters are written only on success; failure returns `0`/`false`
//!   and leaves the caller's buffer untouched
//! * no allocation unless the caller passes the buffer it goes into
//! * text is `(ptr, len)` UTF-8, never NUL-terminated assumptions

use core::slice;

use crate::check::{apply_outcome, CheckResult, Outcome, State, Via};
use crate::handshake::{
    http_connect, judge_http_ip, parse_exit_body, parse_http_status, parse_socks4_reply,
    parse_socks5_method_reply, parse_socks5_reply, parse_socks5_userpass_reply, socks4_connect,
    socks5_connect_after_greeting, socks5_greeting, socks5_reply_len, Exit, HttpReply, Plan, Step,
    Target,
};
use crate::proxy::{parse_line, Kind, Proxy};

/// Safety note: every `unsafe` block in this module dereferences a caller
/// buffer whose length the caller promised. Each is a single `from_raw_parts`
/// over `(ptr, len)` with `len == 0` short-circuited.

unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { slice::from_raw_parts(ptr, len) })
}

unsafe fn out<'a>(ptr: *mut u8, len: usize) -> Option<&'a mut [u8]> {
    if ptr.is_null() || len == 0 {
        return None;
    }
    Some(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

/* ------------------------------------------------------------------------- */
/* parsing                                                                    */
/* ------------------------------------------------------------------------- */

/// Parse one proxy line (`host:port`, four columns, or a URI). `default_kind`
/// is a [`Kind`] code used when the line carries no scheme.
///
/// Returns 0 when the line could not even be read (NULL pointer). The result
/// is three words: fingerprint, endpoint, and `kind|status|port` packed.
#[no_mangle]
pub unsafe extern "C" fn pi_proxy_parse(
    line: *const u8,
    len: usize,
    default_kind: u8,
    fingerprint: *mut u32,
    endpoint: *mut u32,
    packed: *mut u32,
) -> bool {
    let Some(l) = (unsafe { bytes(line, len) }) else { return false };
    if fingerprint.is_null() || endpoint.is_null() || packed.is_null() {
        return false;
    }
    let p = parse_line(l, Kind::from_code(default_kind));
    unsafe {
        *fingerprint = p.fingerprint;
        *endpoint = p.endpoint;
        *packed = (u32::from(p.kind.code()) << 24)
            | (u32::from(p.status_code()) << 16)
            | u32::from(p.port);
    }
    true
}

/// `true` when a parsed line is checkable (a status code of OK).
#[no_mangle]
pub extern "C" fn pi_proxy_status_ok(status_code: u8) -> bool {
    status_code == 0
}

/// Parse one proxy line into `*out`: the full [`Proxy`], so the device sees
/// the host and credential it must connect with, not just a hash.
///
/// `*out` is written on success — including for a line that parsed but is
/// unusable (`out.status` says why, `out.host` stays empty). Returns `false`
/// only when the text itself could not be read (`NULL` pointer / NULL `out`).
#[no_mangle]
pub unsafe extern "C" fn pi_proxy_load(
    line: *const u8,
    len: usize,
    default_kind: u8,
    out: *mut Proxy,
) -> bool {
    let Some(l) = (unsafe { bytes(line, len) }) else { return false };
    let Some(o) = (unsafe { out.as_mut() }) else { return false };
    *o = parse_line(l, Kind::from_code(default_kind));
    true
}

impl Proxy {
    /// The [`crate::proxy::ProxyStatus`] as a stable code for the C side.
    pub fn status_code(&self) -> u8 {
        self.status as u8
    }
}

/* ------------------------------------------------------------------------- */
/* handshake                                                                  */
/* ------------------------------------------------------------------------- */

/// Build the bytes that open a tunnel to `target` through `proxy`.
///
/// Returns the number of bytes written; every refusal is `0` with `*step` set.
/// The caller's state machine owns the sequencing — this module owns the bytes.
///
/// `stage`:
///   0  first bytes on the wire (HTTP CONNECT, SOCKS4/4a request, or the
///      SOCKS5 greeting — nothing else for HTTP/SOCKS4)
///   1  SOCKS5 only, after the method reply: the RFC 1929 credentials (when
///      there are any) immediately followed by CONNECT, in one buffer, so the
///      device sends a client-auth proxy in two writes instead of three
#[no_mangle]
pub unsafe extern "C" fn pi_handshake_build(
    proxy: Proxy,
    host: *const u8,
    host_len: usize,
    port: u16,
    path: *const u8,
    path_len: usize,
    stage: u8,
    out_ptr: *mut u8,
    out_cap: usize,
    step: *mut u8,
) -> usize {
    let Some(h) = (unsafe { bytes(host, host_len) }) else { return 0 };
    let path = match unsafe { bytes(path, path_len) } {
        Some(p) => p,
        None => b"/",
    };
    let Some(buf) = (unsafe { out(out_ptr, out_cap) }) else { return 0 };
    unsafe { *step = Step::None as u8 };
    let Some(t) = Target::new(h, port, path) else {
        unsafe { *step = Step::Protocol as u8 };
        return 0;
    };
    let n = match stage {
        // First bytes on the wire. SOCKS5 and HTTP send a request that already
        // embeds the target, so stage 0 is the whole handshake for them; only
        // SOCKS4* and the SOCKS5 greeting stop here and wait for a reply.
        0 => match proxy.kind {
            k if k.is_http() => http_connect(&proxy, &t, buf),
            Kind::Socks4 | Kind::Socks4a => match socks4_connect(&proxy, &t, buf) {
                Ok(n) => n,
                Err(o) => {
                    unsafe { *step = step_of(o) };
                    0
                }
            },
            Kind::Socks5 => socks5_greeting(!proxy.credential.user.is_empty(), buf),
            _ => {
                unsafe { *step = Step::Protocol as u8 };
                0
            }
        },
        // SOCKS5 after the method reply: credentials (when the server chose
        // RFC 1929) immediately followed by CONNECT. Written in one call so
        // the device sends both in one go. The auth reply in between is read
        // but does not change what follows, so one buffer covers both.
        1 => match socks5_connect_after_greeting(&proxy, &t, buf) {
            Ok(n) => n,
            Err(o) => {
                unsafe { *step = step_of(o) };
                0
            }
        },
        _ => 0,
    };
    n
}

fn step_of(o: Outcome) -> u8 {
    match o {
        Outcome::Unsupported | Outcome::ConfigError => Step::Protocol as u8,
        _ => Step::Protocol as u8,
    }
}

/// What a reply means: `step` is a [`Step`], `code` the HTTP status or SOCKS
/// reply byte (0 when none). `stage` matches [`pi_handshake_build`].
///
/// Returns `false` when more bytes are needed: the caller keeps reading and
/// calls again. `true` when the reply is complete and `step` is final.
#[no_mangle]
pub unsafe extern "C" fn pi_handshake_judge(
    kind: u8,
    stage: u8,
    auth: bool,
    buf: *const u8,
    len: usize,
    eof: bool,
    step: *mut u8,
    code: *mut u8,
) -> bool {
    let Some(b) = (unsafe { bytes(buf, len) }) else { return false };
    if step.is_null() || code.is_null() {
        return false;
    }
    let k = Kind::from_code(kind);
    let mut s = Step::None;
    let mut c = 0u16;
    let done = match (k, stage) {
        (k, 0) if k.is_http() => {
            let Some(line) = crate::handshake::http_status_ready(b, eof) else {
                // No complete status line yet and the peer has not closed; a
                // peer that floods without terminating one is not a proxy.
                if b.len() >= crate::handshake::REPLY_MAX {
                    s = Step::Protocol;
                }
                // Not settled: the caller reads on.
                return finish_reply(Some((s, c)), step, code).unwrap_or(false);
            };
            match parse_http_status(line) {
                Some(HttpReply { code, step: st }) => {
                    s = st;
                    c = u16::from(code);
                }
                None => s = Step::Protocol,
            }
            true
        }
        (Kind::Socks4, 0) | (Kind::Socks4a, 0) => {
            if b.len() < 2 && !eof {
                return false;
            }
            match parse_socks4_reply(b) {
                Some(r) => {
                    s = r.step;
                    c = u16::from(r.status);
                }
                None => s = Step::Protocol,
            }
            true
        }
        (Kind::Socks5, 0) => {
            if b.len() < 2 && !eof {
                return false;
            }
            match parse_socks5_method_reply(b, auth) {
                Some((m, st)) => {
                    s = st;
                    c = u16::from(m);
                }
                None => s = Step::Protocol,
            }
            true
        }
        (Kind::Socks5, 1) => {
            if b.len() < 2 && !eof {
                return false;
            }
            match parse_socks5_userpass_reply(b) {
                Some(st) => {
                    s = st;
                    c = u16::from(*b.get(1).unwrap_or(&0xFF));
                }
                None => s = Step::Protocol,
            }
            true
        }
        (Kind::Socks5, 2) => {
            let enough = socks5_reply_len(b).is_some();
            if !enough && !eof {
                return false;
            }
            // REP alone settles the step; the BND.ADDR/PORT tail is not needed.
            match parse_socks5_reply(b) {
                Some(r) => {
                    s = r.step;
                    c = u16::from(r.rep);
                }
                None => s = Step::Protocol,
            }
            true
        }
        _ => {
            s = Step::Protocol;
            true
        }
    };
    if done {
        unsafe {
            *step = s as u8;
            *code = c.min(255) as u8;
        }
    }
    done
}

/// Write a settled reply; `None` means "not settled, keep reading".
fn finish_reply(v: Option<(Step, u16)>, step: *mut u8, code: *mut u8) -> Option<bool> {
    if step.is_null() || code.is_null() {
        return None;
    }
    match v {
        None => Some(false),
        Some((s, c)) => {
            if s != Step::None {
                unsafe {
                    *step = s as u8;
                    *code = c.min(255) as u8;
                }
            }
            Some(false)
        }
    }
}

/// `Kind` as text for a device log ("socks5", "https").
#[no_mangle]
pub extern "C" fn pi_kind_name(kind: u8) -> *const core::ffi::c_char {
    Kind::from_code(kind).name().as_ptr() as *const core::ffi::c_char
}

/// `ProxyStatus` as text for a device log ("OK", "CONFIG_ERROR", ...).
#[no_mangle]
pub extern "C" fn pi_proxy_status_name(
    status: u8,
    len: *mut usize,
) -> *const core::ffi::c_char {
    let name = match status {
        0 => "OK",
        1 => "UNSUPPORTED",
        2 => "CONFIG_ERROR",
        3 => "NOT_TARGET",
        4 => "BAD_ADDRESS",
        _ => "UNKNOWN",
    };
    if !len.is_null() {
        unsafe { *len = name.len() };
    }
    name.as_ptr() as *const core::ffi::c_char
}

/// Judge an exit-IP echo reply. Returns the [`Exit`] code; writes the packed
/// IPv4 into `packed` (0 for IPv6/garbage).
#[no_mangle]
pub unsafe extern "C" fn pi_exit_judge(
    http_status: u16,
    body: *const u8,
    len: usize,
    packed: *mut u32,
) -> u8 {
    let b = unsafe { bytes(body, len) }.unwrap_or(b"");
    let e = if http_status == 0 { parse_exit_body(b) } else { judge_http_ip(http_status, b) };
    if !packed.is_null() {
        unsafe { *packed = e.packed() };
    }
    match e {
        Exit::Public(_) => 0,
        Exit::Private(_) => 1,
        Exit::Garbage => 2,
    }
}

/// Level-1 step to outcome: `Step` → [`Outcome`] (`0` = `Ok`).
#[no_mangle]
pub extern "C" fn pi_step_outcome(step: u8) -> u8 {
    let o = match step {
        s if s == Step::Opened as u8 => Outcome::Ok,
        s if s == Step::AuthFailed as u8 => Outcome::AuthFailed,
        s if s == Step::Protocol as u8 => Outcome::Protocol,
        s if s == Step::Reply as u8 => Outcome::Proxy,
        _ => Outcome::Busy,
    };
    o as u8
}

/* ------------------------------------------------------------------------- */
/* plan                                                                       */
/* ------------------------------------------------------------------------- */

/// The plan bits: `bit0` TLS to proxy, `bit1` auth handshake, `bit2` name
/// resolution at the proxy (SOCKS4a).
#[no_mangle]
pub extern "C" fn pi_plan_bits(proxy: *const Proxy) -> u8 {
    let Some(p) = (unsafe { proxy.as_ref() }) else { return 0 };
    let plan = Plan::for_proxy(p);
    (plan.tls_to_proxy as u8) | ((plan.auth as u8) << 1) | ((plan.use_name as u8) << 2)
}

/* ------------------------------------------------------------------------- */
/* result bookkeeping                                                         */
/* ------------------------------------------------------------------------- */

/// Apply one outcome to a proxy's persisted stats. Returns the new [`State`]
/// code. This is the single place a check changes a proxy's state.
#[no_mangle]
pub unsafe extern "C" fn pi_apply(
    stats: *mut crate::check::ProxyStats,
    proxy: Proxy,
    outcome: u8,
    latency_ms: u32,
    exit_ip: u32,
    now: u32,
) -> u8 {
    let Some(s) = (unsafe { stats.as_mut() }) else { return State::Pending as u8 };
    let r = CheckResult {
        outcome: Outcome::from_code(outcome),        latency_ms,
        exit_ip,
        via: Via::Device,
        ..Default::default()
    };
    apply_outcome(s, &r, now, &proxy) as u8
}

/* ------------------------------------------------------------------------- */
/* self-check                                                                 */
/* ------------------------------------------------------------------------- */

/// 1 when the ABI is the one the device header was generated against.
#[no_mangle]
pub extern "C" fn pi_abi_version() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trips_through_the_boundary() {
        let mut fp = 0u32;
        let mut ep = 0u32;
        let mut pk = 0u32;
        let line = b"socks5://u:p@1.2.3.4:1080";
        assert!(unsafe {
            pi_proxy_parse(line.as_ptr(), line.len(), 1, &mut fp, &mut ep, &mut pk)
        });
        assert_ne!(fp, 0);
        assert_eq!(pk >> 24, Kind::Socks5.code() as u32);
        assert_eq!(pk & 0xFFFF, 1080);
        assert!(pi_proxy_status_ok((pk >> 16) as u8 & 0xFF));
        assert!(!unsafe { pi_proxy_parse(core::ptr::null(), 0, 1, &mut fp, &mut ep, &mut pk) });
    }

    #[test]
    fn http_reply_is_judged_across_calls() {
        let mut step = 0u8;
        let mut code = 0u8;
        let partial = b"HTTP/1.1 200 OK";
        assert!(!unsafe {
            pi_handshake_judge(Kind::Http.code(), 0, false, partial.as_ptr(), partial.len(), false, &mut step, &mut code)
        });
        let full = b"HTTP/1.1 200 OK\r\n";
        assert!(unsafe {
            pi_handshake_judge(Kind::Http.code(), 0, false, full.as_ptr(), full.len(), false, &mut step, &mut code)
        });
        assert_eq!(step, Step::Opened as u8);
        assert_eq!(code, 200);
    }

    #[test]
    fn socks5_stages_are_judged() {
        let mut step = 0u8;
        let mut code = 0u8;
        let greet = [5u8, 2];
        assert!(unsafe {
            pi_handshake_judge(Kind::Socks5.code(), 0, true, greet.as_ptr(), 2, false, &mut step, &mut code)
        });
        assert_eq!(step, Step::Opened as u8);
        let bad = [1u8, 1];
        assert!(unsafe {
            pi_handshake_judge(Kind::Socks5.code(), 1, true, bad.as_ptr(), 2, false, &mut step, &mut code)
        });
        assert_eq!(step, Step::AuthFailed as u8);
        let ok = [5u8, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(unsafe {
            pi_handshake_judge(Kind::Socks5.code(), 2, true, ok.as_ptr(), 10, false, &mut step, &mut code)
        });
        assert_eq!(step, Step::Opened as u8);
    }

    #[test]
    fn exit_and_step_codes_map_to_outcomes() {
        let mut packed = 0u32;
        let body = b"8.8.8.8\n";
        assert_eq!(unsafe { pi_exit_judge(200, body.as_ptr(), body.len(), &mut packed) }, 0);
        assert_eq!(packed, 0x0808_0808);
        assert_eq!(pi_step_outcome(Step::Opened as u8), Outcome::Ok as u8);
        assert_eq!(pi_step_outcome(Step::AuthFailed as u8), Outcome::AuthFailed as u8);
        assert_eq!(pi_abi_version(), 1);
    }

    #[test]
    fn plan_bits_describe_the_line() {
        let mut fp = 0u32;
        let mut ep = 0u32;
        let mut pk = 0u32;
        let line = b"https://u:p@1.2.3.4:443";
        assert!(unsafe { pi_proxy_parse(line.as_ptr(), line.len(), 1, &mut fp, &mut ep, &mut pk) });
        let p = parse_line(line, Kind::Http);
        assert_eq!(pi_plan_bits(&p), 0b011);
    }
}
