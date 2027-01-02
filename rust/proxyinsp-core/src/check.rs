//! The check-result model: what a failed exchange *means*.
//!
//! The device layer owns sockets and TLS; this module owns the rules. They are
//! pure functions over plain values, so every one of them is asserted on the
//! host instead of being discovered on a board.
//!
//! ## Four levels, never one flag
//!
//! PRD §6.2 keeps the chain separate because the answers are different:
//!
//! * **L1 reach** — did DNS resolve and the transport connect?
//! * **L2 handshake** — did TLS complete with a trusted chain, and did the
//!   protocol accept the credential?
//! * **L3 proxied** — did a real request traverse the tunnel and come back
//!   with the answer we asked for?
//!
//! Only L3 makes a proxy `Valid`. A proxy that passed L1+L2 and failed L3 is a
//! real, reportable failure. A proxy that never left L1 because *the device* had
//! no network says nothing about the proxy at all (§6.3), so it must not count
//! towards invalidation.
//!
//! ## The lifecycle rule, stated once
//!
//! [`apply_outcome`] is the only place a proxy's state changes because of a
//! check. Everything else (web UI, cloud sync, history ring) reads what it
//! wrote. That is what keeps "one timeout never deletes a proxy" true across
//! every protocol and every entry point.

use crate::fixed::FixedStr;
use crate::proxy::{Proxy, ProxyStatus};

/// How far a check got. Ordered: a higher value proves more of the chain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
#[repr(u8)]
pub enum Reach {
    #[default]
    None = 0,
    /// The hostname resolved.
    Dns = 1,
    /// The transport connected (TCP, or UDP for QUIC).
    Tcp = 2,
    /// TLS completed, with verification.
    Tls = 3,
    /// The protocol accepted the credential.
    Auth = 4,
    /// L3: a real request traversed the tunnel.
    Proxy = 5,
}

impl Reach {
    pub fn name(self) -> &'static str {
        match self {
            Reach::None => "none",
            Reach::Dns => "dns",
            Reach::Tcp => "tcp",
            Reach::Tls => "tls",
            Reach::Auth => "auth",
            Reach::Proxy => "proxy",
        }
    }

    /// The PRD level this reach corresponds to (1..=3); 0 when nothing was
    /// attempted.
    pub fn level(self) -> u8 {
        match self {
            Reach::None => 0,
            Reach::Dns | Reach::Tcp => 1,
            Reach::Tls | Reach::Auth => 2,
            Reach::Proxy => 3,
        }
    }
}

/// One transport/check outcome, as reported by the device layer.
///
/// Every variant maps onto exactly one [`State`]; the mapping lives in
/// [`State::for_outcome`] so it is written once and tested once, instead of
/// being repeated inside each protocol module.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Outcome {
    #[default]
    Ok,
    /// This device cannot check the mode at all.
    Unsupported,
    /// The proxy line's own configuration is unusable.
    ConfigError,
    /// The name did not resolve.
    Dns,
    /// Connect failed or was refused.
    Connect,
    /// The device had no network: not the proxy's fault.
    DeviceOffline,
    /// Deadline hit while connecting or reading.
    Timeout,
    /// Handshake failed: not TLS at all, or cut off mid-way.
    Tls,
    /// Handshake fine, certificate chain not trusted.
    TlsUntrusted,
    /// The protocol rejected the credential.
    AuthFailed,
    /// The peer spoke something we cannot parse.
    Protocol,
    /// Tunnel up, but the request did not traverse it (or carried no exit IP).
    Proxy,
    /// The peer returned an error status of its own.
    Remote,
    /// Out of memory / budget: retry later.
    Busy,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Unsupported => "unsupported",
            Outcome::ConfigError => "config_error",
            Outcome::Dns => "dns_error",
            Outcome::Connect => "connect_error",
            Outcome::DeviceOffline => "device_offline",
            Outcome::Timeout => "timeout",
            Outcome::Tls => "tls_error",
            Outcome::TlsUntrusted => "tls_untrusted",
            Outcome::AuthFailed => "auth_failed",
            Outcome::Protocol => "protocol_error",
            Outcome::Proxy => "proxy_error",
            Outcome::Remote => "remote_error",
            Outcome::Busy => "busy",
        }
    }

    /// Did the failure describe the *proxy* rather than this device?
    ///
    /// Only proxy faults advance the fail counter. A device that lost Wi-Fi must
    /// never invalidate a proxy (§6.3).
    pub fn is_proxy_fault(self) -> bool {
        matches!(
            self,
            Outcome::Dns
                | Outcome::Connect
                | Outcome::Timeout
                | Outcome::Tls
                | Outcome::TlsUntrusted
                | Outcome::AuthFailed
                | Outcome::Protocol
                | Outcome::Proxy
                | Outcome::Remote
        )
    }

    /// May this proxy be retried at all? One timeout must never delete a proxy
    /// (§6.5), but retrying REALITY every cycle only burns battery.
    pub fn retryable(self) -> bool {
        !matches!(self, Outcome::Unsupported | Outcome::ConfigError)
    }

    /// How far a check got when it ended in this outcome.
    pub fn reach(self) -> Reach {
        match self {
            Outcome::Ok => Reach::Proxy,
            Outcome::ConfigError | Outcome::Unsupported | Outcome::DeviceOffline => Reach::None,
            Outcome::Dns => Reach::None,
            Outcome::Connect => Reach::Dns,
            Outcome::Timeout => Reach::Tcp,
            Outcome::Tls | Outcome::TlsUntrusted => Reach::Tcp,
            Outcome::AuthFailed | Outcome::Protocol => Reach::Tls,
            Outcome::Proxy | Outcome::Remote | Outcome::Busy => Reach::Auth,
        }
    }

    /// Stable numeric code for the C boundary and the persisted history row.
    /// Unknown codes decode to `Protocol` (a failure, never a success).
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Outcome {
        match code {
            0 => Outcome::Ok,
            1 => Outcome::Unsupported,
            2 => Outcome::ConfigError,
            3 => Outcome::Dns,
            4 => Outcome::Connect,
            5 => Outcome::DeviceOffline,
            6 => Outcome::Timeout,
            7 => Outcome::Tls,
            8 => Outcome::TlsUntrusted,
            9 => Outcome::AuthFailed,
            10 => Outcome::Protocol,
            11 => Outcome::Proxy,
            12 => Outcome::Remote,
            13 => Outcome::Busy,
            _ => Outcome::Protocol,
        }
    }
}

/// The persisted check state (PRD §6.3). Values are stored on flash and appear
/// in JSON, so they are stable: append, never renumber.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum State {
    #[default]
    Pending = 0,
    Checking,
    /// L3 passed: a real proxied request succeeded.
    Valid,
    /// Failed, waiting on the retry counter.
    Retest,
    Invalid,
    /// A mode this device cannot check — never a kind of "dead".
    Unsupported,
    ConfigError,
    /// Device-side: says nothing about the proxy.
    NetworkError,
    AuthFailed,
    Timeout,
    TlsError,
    RemoteError,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Pending => "pending",
            State::Checking => "checking",
            State::Valid => "valid",
            State::Retest => "retest",
            State::Invalid => "invalid",
            State::Unsupported => "unsupported",
            State::ConfigError => "config_error",
            State::NetworkError => "network_error",
            State::AuthFailed => "auth_failed",
            State::Timeout => "timeout",
            State::TlsError => "tls_error",
            State::RemoteError => "remote_error",
        }
    }

    /// Stable wire value; the JSON API and the on-flash record both use it.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Unknown codes decode to `Pending`, never to a made-up success.
    pub fn from_code(code: u8) -> State {
        match code {
            0 => State::Pending,
            1 => State::Checking,
            2 => State::Valid,
            3 => State::Retest,
            4 => State::Invalid,
            5 => State::Unsupported,
            6 => State::ConfigError,
            7 => State::NetworkError,
            8 => State::AuthFailed,
            9 => State::Timeout,
            10 => State::TlsError,
            11 => State::RemoteError,
            _ => State::Pending,
        }
    }

    /// The state a *terminal* outcome maps to. Pending/Checking are lifecycle
    /// states owned by the scheduler and are never produced here.
    pub fn for_outcome(o: Outcome) -> State {
        match o {
            Outcome::Ok => State::Valid,
            Outcome::Unsupported => State::Unsupported,
            Outcome::ConfigError => State::ConfigError,
            Outcome::DeviceOffline | Outcome::Busy => State::NetworkError,
            Outcome::Dns | Outcome::Connect | Outcome::Protocol | Outcome::Proxy => State::Retest,
            Outcome::Timeout => State::Timeout,
            Outcome::Tls | Outcome::TlsUntrusted => State::TlsError,
            Outcome::AuthFailed => State::AuthFailed,
            Outcome::Remote => State::RemoteError,
        }
    }

    /// "Do not check again": an unsupported mode or a broken config is final.
    pub fn is_terminal(self) -> bool {
        matches!(self, State::Unsupported | State::ConfigError)
    }

    /// Is this proxy usable right now?
    pub fn is_valid(self) -> bool {
        matches!(self, State::Valid)
    }
}

/// The device-side view of a check, before it is written down.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckResult {
    pub outcome: Outcome,
    /// Time to success, or time to failure. 0 when nothing was attempted.
    pub latency_ms: u32,
    /// Exit IP read through the proxy on L3, packed big-endian. 0 = not read:
    /// an L3 success without one is not a success.
    pub exit_ip: u32,
    /// Where it ran: on the device or in the cloud worker.
    pub via: Via,
    /// Which checker produced it ("http/1", "socks5/1", "web"...), so an old row
    /// is traceable to the code that judged it.
    pub checker: FixedStr<16>,
    /// Short, log-safe explanation. Never a secret, never a credential.
    pub reason: FixedStr<48>,
}

impl Default for CheckResult {
    fn default() -> Self {
        Self {
            outcome: Outcome::Ok,
            latency_ms: 0,
            exit_ip: 0,
            via: Via::Device,
            checker: FixedStr::new(),
            reason: FixedStr::new(),
        }
    }
}

impl CheckResult {
    pub fn level(&self) -> u8 {
        self.outcome.reach().level()
    }

    pub fn reach(&self) -> Reach {
        self.outcome.reach()
    }
}

/// Who performed the check. The device reports both kinds in the same shape so
/// the UI does not need two code paths.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Via {
    #[default]
    Device = 0,
    Cloud = 1,
}

impl Via {
    pub fn name(self) -> &'static str {
        match self {
            Via::Device => "device",
            Via::Cloud => "cloud",
        }
    }
}

/* ------------------------------------------------------------------------- */
/* time budgets                                                               */
/* ------------------------------------------------------------------------- */

pub const TIMEOUT_MIN_MS: u32 = 5_000;
pub const TIMEOUT_MAX_MS: u32 = 30_000;
pub const TIMEOUT_DEFAULT_MS: u32 = 12_000;

/// Clamp a configured per-proxy timeout into the range the device can honour.
/// A bad config row is clamped, not used: it must not make the checker hang or
/// give up instantly.
pub fn timeout_clamp(configured_ms: u32) -> u32 {
    if configured_ms == 0 {
        return TIMEOUT_DEFAULT_MS;
    }
    configured_ms.clamp(TIMEOUT_MIN_MS, TIMEOUT_MAX_MS)
}

pub const RETEST_MIN_S: u32 = 5 * 60;
pub const RETEST_MAX_S: u32 = 6 * 3600;
pub const RETEST_DEFAULT_S: u32 = 30 * 60;

pub fn retest_interval_clamp(configured_s: u32) -> u32 {
    if configured_s == 0 {
        return RETEST_DEFAULT_S;
    }
    configured_s.clamp(RETEST_MIN_S, RETEST_MAX_S)
}

/// Longest latency anything reports. A longer value is a clock bug, not
/// latency, and would poison every average shown in the UI.
pub const LATENCY_CAP_MS: u32 = 600_000;

/// Elapsed milliseconds between two wrapped device-clock stamps.
pub fn elapsed_ms(started_ms: u32, finished_ms: u32) -> u32 {
    let d = finished_ms.wrapping_sub(started_ms);
    d.min(LATENCY_CAP_MS)
}

/// Failures a proxy may accumulate before it is called `Invalid` (§6.5).
pub const FAIL_THRESHOLD: u16 = 3;

/* ------------------------------------------------------------------------- */
/* lifecycle                                                                  */
/* ------------------------------------------------------------------------- */

/// What the device remembers about an accepted proxy between checks.
///
/// Kept separate from [`Proxy`]: identity and config come from the list line
/// and never change, while these counters change on every check. Mixing them
/// would rewrite the whole row to bump a counter.
///
/// `#[repr(C)]` because the C device layer owns this row (`pi_proxy_stats_t`
/// in `proxyinsp/ffi.h`, generated from this layout). Field order is the ABI.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(C)]
pub struct ProxyStats {
    pub fingerprint: u32,
    /// Address + port: proxies on one endpoint group together.
    pub endpoint: u32,
    /// [`crate::proxy::Kind::code`] of the stored line.
    pub kind: u8,
    pub first_seen: u32,
    pub last_seen: u32,
    pub last_check: u32,
    /// Last *successful* latency. A failure must not erase a known good value.
    pub latency_ms: u32,
    /// Last exit IP read through this proxy, packed big-endian. 0 = never read.
    pub exit_ip: u32,
    pub success_count: u16,
    /// Consecutive proxy faults; reset by any success.
    pub fail_count: u16,
    pub state: State,
    pub source_id: u16,
    /// crc32 of the line text, for change detection without re-parsing it.
    pub config_crc: u32,
}

impl ProxyStats {
    /// Start tracking a freshly accepted proxy.
    pub fn new(proxy: &Proxy, source_id: u16, now: u32, config_crc: u32) -> Self {
        Self {
            fingerprint: proxy.fingerprint,
            endpoint: proxy.endpoint,
            kind: proxy.kind.code(),
            first_seen: now,
            last_seen: now,
            last_check: 0,
            latency_ms: 0,
            exit_ip: 0,
            success_count: 0,
            fail_count: 0,
            state: State::Pending,
            source_id,
            config_crc,
        }
    }
}

/// Apply one outcome to a proxy's statistics and return the new state.
///
/// This is the lifecycle rule, in one place:
///
/// * success → `Valid`, success++ , consecutive failures reset, exit IP kept;
/// * proxy fault → failures ++, `Retest` until [`FAIL_THRESHOLD`], then
///   `Invalid`;
/// * device fault (offline, busy) → counters untouched, the previous verdict
///   stands: a proxy is never invalidated because the device lost Wi-Fi;
/// * unsupported / config error → terminal, never counted as `Invalid`.
pub fn apply_outcome(stats: &mut ProxyStats, r: &CheckResult, now: u32, proxy: &Proxy) -> State {
    // An outcome that disagrees with the line's own classification must not be
    // stored: an unsupported line whose check "timed out" was never checkable.
    let outcome = if proxy.status.is_checkable() {
        r.outcome
    } else {
        match proxy.status {
            ProxyStatus::ConfigError | ProxyStatus::BadAddress => Outcome::ConfigError,
            _ => Outcome::Unsupported,
        }
    };

    match outcome {
        Outcome::Ok => {
            // L3 success is the only path to Valid.
            stats.success_count = stats.success_count.saturating_add(1);
            stats.fail_count = 0;
            if r.latency_ms > 0 {
                stats.latency_ms = r.latency_ms.min(LATENCY_CAP_MS);
            }
            if r.exit_ip != 0 {
                stats.exit_ip = r.exit_ip;
            }
            stats.last_check = now;
            stats.state = State::Valid;
        }
        Outcome::Unsupported => {
            stats.last_check = now;
            stats.state = State::Unsupported;
        }
        Outcome::ConfigError => {
            stats.last_check = now;
            stats.state = State::ConfigError;
        }
        Outcome::DeviceOffline | Outcome::Busy => {
            // Device-side: do not touch last_check either. The proxy was not
            // examined, so claiming we checked it would be a lie the UI shows.
            stats.state = if stats.last_check == 0 { State::Pending } else { stats.state };
        }
        other => {
            debug_assert!(other.is_proxy_fault());
            stats.last_check = now;
            stats.fail_count = stats.fail_count.saturating_add(1);
            if stats.fail_count >= FAIL_THRESHOLD {
                stats.state = State::Invalid;
            } else {
                stats.state = State::for_outcome(other);
                if stats.state == State::Valid {
                    // Defensive: a failure can never be sticky-valid.
                    stats.state = State::Retest;
                }
            }
        }
    }
    stats.state
}

/// When should this proxy be checked again, in unix seconds?
///
/// `None` means never: terminal states are not retried, and a proxy without a
/// completed check waits for the scheduler rather than a due time.
pub fn next_check_at(stats: &ProxyStats, retest_s: u32) -> Option<u32> {
    if stats.state.is_terminal() || stats.last_check == 0 {
        return None;
    }
    let interval = retest_interval_clamp(retest_s);
    Some(stats.last_check.saturating_add(interval))
}

/// Is this proxy due at `now`?
pub fn is_due(stats: &ProxyStats, now: u32, retest_s: u32) -> bool {
    match next_check_at(stats, retest_s) {
        Some(at) => now >= at,
        None => stats.last_check == 0 && !stats.state.is_terminal(),
    }
}
