//! Proxy-check scheduling policy: which proxy runs next, how many at once, when to
//! retest.
//!
//! The device layer owns the worker task and the sockets; this module owns the
//! *policy*, so the rules in PRD §6.4 are asserted on the host instead of being
//! discovered on a board:
//!
//! * concurrency is capped (1 to start, 2 once the link is stable);
//! * every check has a deadline, and an overrunning worker is reclaimed;
//! * a failed proxy is retried after a backoff, never in a hot loop;
//! * a device-side failure (offline) stops the scheduler instead of walking the
//!   queue marking every proxy down.
//!
//! The queue is a caller-owned slice of [`Entry`], addressed by fingerprint so
//! the device layer never holds two views of the same proxy.

use crate::check::{
    retest_interval_clamp, timeout_clamp, Outcome, RETEST_DEFAULT_S, RETEST_MIN_S,
};

/// Marks an entry that is finished for this pass; it is never claimed again
/// until whatever produced it resets `next_due`.
pub const DONE_FAR: u32 = 0xF000_0000;

/// Minimum delay before a `Busy` / `DeviceOffline` entry may be re-claimed.
///
/// These are not verdicts on the proxy, but re-arming at `now` lets a
/// fast-failing check spin claim→complete in a tight loop. One second is far
/// below any retest interval yet breaks that loop.
pub const NORETRO_RETRY_S: u32 = 1;

pub const CONCURRENCY_MIN: u32 = 1;
pub const CONCURRENCY_MAX: u32 = 2;

/// Longest backoff a repeatedly failing proxy can reach.
pub const BACKOFF_MAX_S: u32 = 6 * 3600;

pub fn concurrency_clamp(configured: u32) -> u32 {
    configured.clamp(CONCURRENCY_MIN, CONCURRENCY_MAX)
}

/// One queue entry. The device layer keeps the URI; this needs only identity,
/// protocol and the timestamps that decide ordering.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Entry {
    pub fingerprint: u32,
    /// Same-server grouping, for fairness across endpoints.
    pub endpoint: u32,
    /// [`crate::proxy::Kind::code`] of the stored line.
    pub kind: u8,
    /// Higher runs first.
    pub priority: u8,
    pub in_flight: bool,
    /// unix seconds: FIFO tie-break.
    pub queued_at: u32,
    /// Earliest time a claim may pick it (retest scheduling).
    pub next_due: u32,
    /// unix seconds of the last claim; the watchdog's base.
    pub last_attempt: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Status {
    #[default]
    /// Nothing claimable right now.
    Idle = 0,
    /// Work available and slots free.
    Ready,
    /// All slots in flight.
    Busy,
    /// The device has no network: do not burn the queue.
    BlockedOffline,
    /// The queue holds nothing at all.
    Empty,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Idle => "idle",
            Status::Ready => "ready",
            Status::Busy => "busy",
            Status::BlockedOffline => "blocked_offline",
            Status::Empty => "empty",
        }
    }
}

/// Back-office values, already clamped so no caller can bypass the limits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub concurrency: u32,
    pub timeout_ms: u32,
    pub retest_s: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            concurrency: CONCURRENCY_MIN,
            timeout_ms: crate::check::TIMEOUT_DEFAULT_MS,
            retest_s: RETEST_DEFAULT_S,
        }
    }
}

impl Config {
    /// Fill a config from raw (possibly out-of-range) values. Clamping lives
    /// here so there is exactly one place a config can enter the scheduler.
    pub fn from_raw(concurrency: u32, timeout_ms: u32, retest_s: u32) -> Self {
        Self {
            concurrency: concurrency_clamp(concurrency),
            timeout_ms: timeout_clamp(timeout_ms),
            retest_s: retest_interval_clamp(retest_s),
        }
    }
}

/// Wrap-safe "a is at or before b" for the device's free-running second clock.
fn at_or_before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

pub fn in_flight(q: &[Entry]) -> u32 {
    q.iter().filter(|e| e.in_flight).count() as u32
}

fn claimable(e: &Entry, now: u32) -> bool {
    !e.in_flight && e.next_due != DONE_FAR && at_or_before(e.next_due, now)
}

/// Current status. `online` is the device's view of its own connectivity: when
/// false the queue is not examined and nothing is claimed (§6.3).
///
/// `now` must be the same clock [`pick`] uses. Comparing `next_due` against
/// `u32::MAX` instead reported every future retest as due (the wrap-safe
/// comparison treats `MAX` as "before every due time"), so a queue waiting on
/// backoff answered `Ready` and the device claimed nothing.
pub fn status(q: &[Entry], cfg: &Config, online: bool, now: u32) -> Status {
    if q.is_empty() {
        return Status::Empty;
    }
    if !online {
        return Status::BlockedOffline;
    }
    if in_flight(q) >= cfg.concurrency {
        return Status::Busy;
    }
    for e in q {
        if claimable(e, now) {
            return Status::Ready;
        }
    }
    Status::Idle
}

/// Ordering: priority desc, next_due asc, queued_at asc, fingerprint asc.
fn better(a: &Entry, b: &Entry) -> bool {
    if a.priority != b.priority {
        return a.priority > b.priority;
    }
    if a.next_due != b.next_due {
        return at_or_before(a.next_due, b.next_due);
    }
    if a.queued_at != b.queued_at {
        return at_or_before(a.queued_at, b.queued_at);
    }
    a.fingerprint < b.fingerprint
}

/// Pick the next entry to run, or `None` when nothing may be claimed.
///
/// Selection order:
///   1. offline: never
///   2. slots exhausted: never
///   3. highest `priority`
///   4. then earliest `next_due` (due retests before new work)
///   5. then earliest `queued_at` (FIFO)
///   6. finally the smallest fingerprint (stable across runs)
///
/// The chosen entry is *not* mutated: [`claim`] does that, so the status UI can
/// preview a pick without side effects.
pub fn pick(q: &[Entry], cfg: &Config, online: bool, now: u32) -> Option<usize> {
    if q.is_empty() || !online || in_flight(q) >= cfg.concurrency {
        return None;
    }
    let mut best: Option<usize> = None;
    for (i, e) in q.iter().enumerate() {
        if !claimable(e, now) {
            continue;
        }
        match best {
            None => best = Some(i),
            Some(b) if better(e, &q[b]) => best = Some(i),
            _ => {}
        }
    }
    best
}

/// Claim `index`: mark it in flight and stamp `last_attempt`.
pub fn claim(q: &mut [Entry], index: usize, cfg: &Config, online: bool, now: u32) -> bool {
    if !online || index >= q.len() {
        return false;
    }
    if q[index].in_flight || q[index].next_due == DONE_FAR {
        return false;
    }
    if in_flight(q) >= cfg.concurrency {
        return false;
    }
    q[index].in_flight = true;
    q[index].last_attempt = now;
    true
}

/// Backoff for a retest: the base interval, doubled per consecutive failure, up
/// to [`BACKOFF_MAX_S`] so a dead proxy is retried rarely and never in a loop.
pub fn backoff_s(base_s: u32, fail_count: u16) -> u32 {
    let base = if base_s < RETEST_MIN_S { RETEST_MIN_S } else { base_s };
    let mut v = base;
    let mut steps = fail_count.min(8);
    while steps > 0 {
        if v > BACKOFF_MAX_S / 2 {
            return BACKOFF_MAX_S;
        }
        v *= 2;
        steps -= 1;
    }
    v.min(BACKOFF_MAX_S)
}

/// Release a claimed entry after its result was applied.
pub fn complete(q: &mut [Entry], index: usize, outcome: Outcome, cfg: &Config, now: u32) {
    if index >= q.len() {
        return;
    }
    let e = &mut q[index];
    e.in_flight = false;

    match outcome {
        Outcome::Ok => {
            // Valid: look again after one base interval to prove stability.
            e.next_due = now.saturating_add(cfg.retest_s);
        }
        // Terminal: never claim again this pass.
        Outcome::Unsupported | Outcome::ConfigError => e.next_due = DONE_FAR,
        // Not a verdict on the proxy: retry once resources/network recover, but
        // never at `now` (that is the hot-loop this constant exists to break).
        Outcome::Busy | Outcome::DeviceOffline => {
            e.next_due = now.saturating_add(NORETRO_RETRY_S)
        }
        // Proxy fault: back off.
        _ => e.next_due = now.saturating_add(backoff_s(cfg.retest_s, 1)),
    }
}

/// Watchdog: the index of an entry whose check overran its deadline, if any.
///
/// The device layer turns a returned index into a `Timeout` outcome, so a
/// wedged socket can never hold a slot forever.
pub fn watchdog(q: &[Entry], cfg: &Config, now: u32) -> Option<usize> {
    // Rounded up to whole seconds: a 12 s deadline is never reclaimed at 11.9 s.
    let limit_s = cfg.timeout_ms.div_ceil(1000);
    for (i, e) in q.iter().enumerate() {
        if !e.in_flight {
            continue;
        }
        // A backwards clock jump must not fire.
        if now < e.last_attempt {
            continue;
        }
        if now - e.last_attempt >= limit_s {
            return Some(i);
        }
    }
    None
}

/// Seconds until at least one entry could be claimed (`0` = now).
///
/// `u32::MAX` means "nothing will become claimable on its own": an empty queue,
/// an offline device, or every entry terminal.
pub fn wait_s(q: &[Entry], cfg: &Config, online: bool, now: u32) -> u32 {
    if q.is_empty() || !online {
        return u32::MAX;
    }
    if in_flight(q) >= cfg.concurrency {
        // Slots free up when a check finishes or the watchdog fires.
        return 0;
    }
    let mut best = u32::MAX;
    for e in q {
        if e.in_flight || e.next_due == DONE_FAR {
            continue;
        }
        if at_or_before(e.next_due, now) {
            return 0;
        }
        let wait = e.next_due.wrapping_sub(now);
        if wait < best {
            best = wait;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        Config::from_raw(1, 12_000, RETEST_DEFAULT_S)
    }

    fn entry(fp: u32, due: u32) -> Entry {
        Entry { fingerprint: fp, priority: 0, queued_at: 0, next_due: due, ..Default::default() }
    }

    #[test]
    fn config_is_clamped_on_entry() {
        let c = Config::from_raw(9, 1, 1);
        assert_eq!(c.concurrency, CONCURRENCY_MAX);
        assert_eq!(c.timeout_ms, crate::check::TIMEOUT_MIN_MS);
        assert_eq!(c.retest_s, RETEST_MIN_S);
    }

    #[test]
    fn offline_blocks_everything() {
        let q = [entry(1, 0)];
        assert_eq!(status(&q, &cfg(), false, 100), Status::BlockedOffline);
        assert_eq!(pick(&q, &cfg(), false, 100), None);
        assert_eq!(wait_s(&q, &cfg(), false, 100), u32::MAX);
        let mut q = q;
        assert!(!claim(&mut q, 0, &cfg(), false, 100));
    }

    #[test]
    fn empty_queue_is_empty() {
        assert_eq!(status(&[], &cfg(), true, 0), Status::Empty);
        assert_eq!(pick(&[], &cfg(), true, 0), None);
        assert_eq!(wait_s(&[], &cfg(), true, 0), u32::MAX);
    }

    #[test]
    fn priority_then_due_then_fifo_then_fingerprint() {
        let mut q = vec![
            Entry { fingerprint: 9, next_due: 0, queued_at: 5, ..Default::default() },
            Entry { fingerprint: 3, next_due: 0, queued_at: 5, ..Default::default() },
            Entry { fingerprint: 4, next_due: 0, queued_at: 1, ..Default::default() },
            Entry { fingerprint: 7, priority: 1, next_due: 50, ..Default::default() },
        ];
        // Priority beats an earlier due time.
        assert_eq!(pick(&q, &cfg(), true, 100), Some(3));
        q[3].priority = 0;
        q[3].next_due = 0;
        // Give the demoted entry a late queue time so FIFO has to decide.
        q[3].queued_at = 9;
        // Then FIFO by queued_at.
        assert_eq!(pick(&q, &cfg(), true, 100), Some(2));
        q[2].queued_at = 5;
        // Then the smallest fingerprint.
        assert_eq!(pick(&q, &cfg(), true, 100), Some(1));
    }

    #[test]
    fn concurrency_caps_in_flight_and_busy_reports_it() {
        let mut q = vec![entry(1, 0), entry(2, 0)];
        let cfg = cfg();
        assert!(claim(&mut q, 0, &cfg, true, 10));
        assert_eq!(status(&q, &cfg, true, 10), Status::Busy);
        assert_eq!(pick(&q, &cfg, true, 10), None);
        // A second slot opens when the config allows it.
        let wide = Config::from_raw(2, 12_000, RETEST_DEFAULT_S);
        assert!(claim(&mut q, 1, &wide, true, 10));
        assert_eq!(in_flight(&q), 2);
    }

    #[test]
    fn complete_schedules_retests_with_backoff() {
        let mut q = vec![entry(1, 0)];
        let cfg = cfg();
        assert!(claim(&mut q, 0, &cfg, true, 100));
        complete(&mut q, 0, Outcome::Timeout, &cfg, 100);
        assert!(!q[0].in_flight);
        assert_eq!(q[0].next_due, 100 + backoff_s(RETEST_DEFAULT_S, 1));

        complete(&mut q, 0, Outcome::Ok, &cfg, 200);
        assert_eq!(q[0].next_due, 200 + RETEST_DEFAULT_S);

        complete(&mut q, 0, Outcome::Unsupported, &cfg, 300);
        assert_eq!(q[0].next_due, DONE_FAR);
        assert_eq!(pick(&q, &cfg, true, 10_000), None);
    }

    #[test]
    fn busy_never_requeues_at_now() {
        let mut q = vec![entry(1, 0)];
        let cfg = cfg();
        complete(&mut q, 0, Outcome::Busy, &cfg, 500);
        assert_eq!(q[0].next_due, 500 + NORETRO_RETRY_S);
        assert_eq!(pick(&q, &cfg, true, 500), None);
        assert_eq!(pick(&q, &cfg, true, 501), Some(0));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_s(RETEST_DEFAULT_S, 1), RETEST_DEFAULT_S * 2);
        assert_eq!(backoff_s(RETEST_DEFAULT_S, 2), RETEST_DEFAULT_S * 4);
        assert_eq!(backoff_s(RETEST_DEFAULT_S, 100), BACKOFF_MAX_S);
    }

    #[test]
    fn watchdog_fires_only_after_the_deadline() {
        let mut q = vec![entry(1, 0)];
        let cfg = cfg(); // 12 s
        assert!(claim(&mut q, 0, &cfg, true, 1_000));
        assert_eq!(watchdog(&q, &cfg, 1_011), None);
        assert_eq!(watchdog(&q, &cfg, 1_012), Some(0));
        // A backwards clock jump does not fire.
        assert_eq!(watchdog(&q, &cfg, 900), None);
    }

    #[test]
    fn wait_reports_until_next_due() {
        let q = vec![entry(1, 1_050)];
        let cfg = cfg();
        assert_eq!(wait_s(&q, &cfg, true, 1_000), 50);
        assert_eq!(wait_s(&q, &cfg, true, 1_050), 0);
    }

    #[test]
    fn clock_wrap_keeps_ordering_sane() {
        // One second before wrap vs just after: the wrapped value is "later".
        let q = vec![entry(1, 5), entry(2, 0xFFFF_FFF0)];
        assert!(at_or_before(0, 5));
        assert!(!at_or_before(5, 0));
        // After wrap, the small due time is the *later* one; the picker scans
        // both without panicking and still returns a claimable index.
        assert!(pick(&q, &cfg(), true, 0xFFFF_FFF8).is_some());
    }
}
