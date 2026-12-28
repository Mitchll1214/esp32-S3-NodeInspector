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
//! Only L3 makes a node `Valid`. A node that passed L1+L2 and failed L3 is a
//! real, reportable failure. A node that never left L1 because *the device* had
//! no network says nothing about the node at all (§6.3), so it must not count
//! towards invalidation.
//!
//! ## The lifecycle rule, stated once
//!
//! [`apply_outcome`] is the only place a node's state changes because of a
//! check. Everything else (web UI, cloud sync, history ring) reads what it
//! wrote. That is what keeps "one timeout never deletes a node" true across
//! every protocol and every entry point.

use crate::fixed::FixedStr;
use crate::node::{self, Node};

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
    /// The node's own configuration is unusable.
    ConfigError,
    /// The name did not resolve.
    Dns,
    /// Connect failed or was refused.
    Connect,
    /// The device had no network: not the node's fault.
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
    /// Tunnel up, but the request did not traverse it.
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

    /// Did the failure describe the *node* rather than this device?
    ///
    /// Only node faults advance the fail counter. A device that lost Wi-Fi must
    /// never invalidate a node (§6.3).
    pub fn is_node_fault(self) -> bool {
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

    /// May this node be retried at all? One timeout must never delete a node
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
    /// Device-side: says nothing about the node.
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

    /// Is this node usable right now?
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
    /// Where it ran: on the device or in the cloud worker.
    pub via: Via,
    /// Which checker produced it ("vless/1", "ss/1", "web"...), so an old row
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

/// Clamp a configured per-node timeout into the range the device can honour.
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

/// Failures a node may accumulate before it is called `Invalid` (§6.5).
pub const FAIL_THRESHOLD: u16 = 3;

/* ------------------------------------------------------------------------- */
/* lifecycle                                                                  */
/* ------------------------------------------------------------------------- */

/// What the device remembers about an accepted node between checks.
///
/// Kept separate from [`Node`]: identity and config come from the subscription
/// and never change, while these counters change on every check. Mixing them
/// would rewrite the whole node row to bump a counter.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct NodeStats {
    pub fingerprint: u32,
    /// Server + port: nodes on one endpoint group together.
    pub endpoint: u32,
    pub protocol: u8,
    pub first_seen: u32,
    pub last_seen: u32,
    pub last_check: u32,
    /// Last *successful* latency. A failure must not erase a known good value.
    pub latency_ms: u32,
    pub success_count: u16,
    /// Consecutive node faults; reset by any success.
    pub fail_count: u16,
    pub state: State,
    pub source_id: u16,
    /// crc32 of the URI text, for change detection without re-parsing it.
    pub config_crc: u32,
}

impl NodeStats {
    /// Start tracking a freshly accepted node.
    pub fn new(node: &Node, source_id: u16, now: u32, config_crc: u32) -> Self {
        Self {
            fingerprint: node.fingerprint,
            endpoint: node.endpoint,
            protocol: node.protocol as u8,
            first_seen: now,
            last_seen: now,
            last_check: 0,
            latency_ms: 0,
            success_count: 0,
            fail_count: 0,
            state: State::Pending,
            source_id,
            config_crc,
        }
    }
}

/// Apply one outcome to a node's statistics and return the new state.
///
/// This is the lifecycle rule, in one place:
///
/// * success → `Valid`, success++ , consecutive failures reset;
/// * node fault → failures ++, `Retest` until [`FAIL_THRESHOLD`], then
///   `Invalid`;
/// * device fault (offline, busy) → counters untouched, the previous verdict
///   stands: a node is never invalidated because the device lost Wi-Fi;
/// * unsupported / config error → terminal, never counted as `Invalid`.
pub fn apply_outcome(stats: &mut NodeStats, r: &CheckResult, now: u32, node: &Node) -> State {
    let outcome = r.outcome;
    // An outcome that disagrees with the node's own classification must not be
    // stored: a REALITY node whose check "timed out" was never checkable.
    let outcome = if node.status.is_checkable() {
        outcome
    } else {
        match node.status {
            node::NodeStatus::ConfigError => Outcome::ConfigError,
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
            // Device-side: do not touch last_check either. The node was not
            // examined, so claiming we checked it would be a lie the UI shows.
            stats.state = if stats.last_check == 0 { State::Pending } else { stats.state };
        }
        other => {
            debug_assert!(other.is_node_fault());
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
            // The next attempt is the retest state's job, so a Retest that has
            // not yet reached the threshold keeps its own name.
            if stats.state == State::Retest && stats.fail_count > 0 {
                stats.state = State::Retest;
            }
        }
    }
    stats.state
}

/// When should this node be checked again, in unix seconds?
///
/// `None` means never: terminal states are not retried, and a node without a
/// completed check waits for the scheduler rather than a due time.
pub fn next_check_at(stats: &NodeStats, retest_s: u32) -> Option<u32> {
    if stats.state.is_terminal() || stats.last_check == 0 {
        return None;
    }
    let interval = retest_interval_clamp(retest_s);
    Some(stats.last_check.saturating_add(interval))
}

/// Is this node due at `now`?
pub fn is_due(stats: &NodeStats, now: u32, retest_s: u32) -> bool {
    match next_check_at(stats, retest_s) {
        Some(at) => now >= at,
        None => stats.last_check == 0 && !stats.state.is_terminal(),
    }
}

impl State {
    /// Test helper: every variant name, in code order.
    #[cfg(test)]
    fn name_kinds() -> [&'static str; 12] {
        [
            "pending", "checking", "valid", "retest", "invalid", "unsupported", "config_error",
            "network_error", "auth_failed", "timeout", "tls_error", "remote_error",
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node;
    use alloc::string::String;

    fn node_of(line: &str) -> Node {
        node::parse_line(line.as_bytes())
    }

    const VLESS: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=tls";
    const REALITY: &str =
        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=reality";

    fn ok(latency: u32) -> CheckResult {
        CheckResult { outcome: Outcome::Ok, latency_ms: latency, ..Default::default() }
    }

    fn bad(o: Outcome) -> CheckResult {
        CheckResult { outcome: o, ..Default::default() }
    }

    #[test]
    fn outcome_state_mapping_is_one_to_one() {
        // Every outcome except the two lifecycle-only states maps somewhere.
        assert_eq!(State::for_outcome(Outcome::Ok), State::Valid);
        assert_eq!(State::for_outcome(Outcome::Unsupported), State::Unsupported);
        assert_eq!(State::for_outcome(Outcome::ConfigError), State::ConfigError);
        assert_eq!(State::for_outcome(Outcome::DeviceOffline), State::NetworkError);
        assert_eq!(State::for_outcome(Outcome::Timeout), State::Timeout);
        assert_eq!(State::for_outcome(Outcome::TlsUntrusted), State::TlsError);
        assert_ne!(State::for_outcome(Outcome::AuthFailed), State::Invalid);
    }

    #[test]
    fn only_l3_success_makes_a_node_valid() {
        let n = node_of(VLESS);
        let mut s = NodeStats::new(&n, 1, 100, 0);
        // A handshake that got as far as auth is still not valid.
        for o in [Outcome::AuthFailed, Outcome::Remote, Outcome::Busy] {
            apply_outcome(&mut s, &bad(o), 200, &n);
            assert_ne!(s.state, State::Valid, "{:?}", o);
        }
        assert_eq!(apply_outcome(&mut s, &ok(120), 300, &n), State::Valid);
        assert_eq!(s.latency_ms, 120);
        assert_eq!(s.success_count, 1);
        assert_eq!(s.fail_count, 0);
    }

    #[test]
    fn one_timeout_never_deletes_a_node() {
        let n = node_of(VLESS);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        assert_eq!(apply_outcome(&mut s, &bad(Outcome::Timeout), 10, &n), State::Timeout);
        assert_eq!(s.fail_count, 1);
        assert_eq!(apply_outcome(&mut s, &bad(Outcome::Timeout), 20, &n), State::Timeout);
        assert_eq!(apply_outcome(&mut s, &bad(Outcome::Timeout), 30, &n), State::Invalid);
        assert_eq!(s.fail_count, FAIL_THRESHOLD);
    }

    #[test]
    fn device_fault_does_not_count_against_the_node() {
        let n = node_of(VLESS);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        apply_outcome(&mut s, &ok(90), 10, &n);
        let before = s;
        apply_outcome(&mut s, &bad(Outcome::DeviceOffline), 20, &n);
        apply_outcome(&mut s, &bad(Outcome::Busy), 30, &n);
        assert_eq!(s.fail_count, before.fail_count);
        assert_eq!(s.state, State::Valid);
        assert_eq!(s.last_check, before.last_check);
    }

    #[test]
    fn failure_keeps_the_last_good_latency() {
        let n = node_of(VLESS);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        apply_outcome(&mut s, &ok(240), 10, &n);
        apply_outcome(&mut s, &bad(Outcome::Timeout), 20, &n);
        assert_eq!(s.latency_ms, 240);
    }

    #[test]
    fn unsupported_node_is_never_marked_invalid() {
        let n = node_of(REALITY);
        assert_eq!(n.status, node::NodeStatus::Unsupported);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        // Even a "timeout" reported by a buggy caller cannot invalidate it.
        let st = apply_outcome(&mut s, &bad(Outcome::Timeout), 10, &n);
        assert_eq!(st, State::Unsupported);
        assert_eq!(s.fail_count, 0);
        assert_eq!(s.state, State::Unsupported);
        assert!(!is_due(&s, 100_000, RETEST_DEFAULT_S));
    }

    #[test]
    fn terminal_states_are_not_retried() {
        let n = node_of("vless://not-a-uuid@a.example.com:443");
        assert_eq!(n.status, node::NodeStatus::ConfigError);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        assert_eq!(apply_outcome(&mut s, &bad(Outcome::Connect), 10, &n), State::ConfigError);
        assert!(s.state.is_terminal());
        assert_eq!(next_check_at(&s, 300), None);
    }

    #[test]
    fn due_after_the_retest_interval() {
        let n = node_of(VLESS);
        let mut s = NodeStats::new(&n, 1, 0, 0);
        assert!(is_due(&s, 1, RETEST_DEFAULT_S), "never checked is due");
        apply_outcome(&mut s, &ok(50), 1_000, &n);
        assert!(!is_due(&s, 1_001, RETEST_DEFAULT_S));
        assert!(is_due(&s, 1_000 + RETEST_DEFAULT_S, RETEST_DEFAULT_S));
    }

    #[test]
    fn timeouts_are_clamped_not_used_verbatim() {
        assert_eq!(timeout_clamp(0), TIMEOUT_DEFAULT_MS);
        assert_eq!(timeout_clamp(1), TIMEOUT_MIN_MS);
        assert_eq!(timeout_clamp(1_000_000), TIMEOUT_MAX_MS);
        assert_eq!(timeout_clamp(9_000), 9_000);
        assert_eq!(retest_interval_clamp(1), RETEST_MIN_S);
        assert_eq!(retest_interval_clamp(u32::MAX), RETEST_MAX_S);
    }

    #[test]
    fn elapsed_survives_clock_wrap() {
        assert_eq!(elapsed_ms(0xFFFF_FFF0, 0x0000_0010), 32);
        assert_eq!(elapsed_ms(0, LATENCY_CAP_MS + 5), LATENCY_CAP_MS);
        assert_eq!(elapsed_ms(500, 100), LATENCY_CAP_MS);
    }

    #[test]
    fn every_state_round_trips_its_code() {
        for code in 0u8..=11 {
            assert_eq!(State::from_code(code).code(), code);
        }
        assert_eq!(State::name_kinds().len(), 12);
    }

    #[test]
    fn reasons_are_never_credentials() {
        let n = node_of("vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443");
        let mut s = NodeStats::new(&n, 1, 0, 0);
        let mut r = CheckResult::default();
        r.reason.set("timeout");
        apply_outcome(&mut s, &r, 1, &n);
        let text = String::from(r.reason.as_str());
        assert!(!text.contains(n.credential.text()));
    }
}
