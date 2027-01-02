/* Check scheduling policy (stage 3, p3_sched). Pure C, allocation-free.
 * See sched.h for the contract. */
#include "proxyinsp/sched.h"

#include <string.h>

/* A node that is finished gets this as next_due: far enough that no realistic
 * run picks it up again, small enough not to trip a wrap-safe comparison. */
#define PI_SCHED_DONE_FAR (0xF0000000u)

const char *pi_sched_status_name(pi_sched_status_t s)
{
    switch (s) {
    case PI_SCHED_IDLE: return "idle";
    case PI_SCHED_READY: return "ready";
    case PI_SCHED_BUSY: return "busy";
    case PI_SCHED_BLOCKED_OFFLINE: return "blocked_offline";
    case PI_SCHED_EMPTY: return "empty";
    }
    return "idle";
}

uint32_t pi_sched_concurrency_clamp(uint32_t configured)
{
    if (configured < PI_SCHED_CONCURRENCY_MIN) {
        return PI_SCHED_CONCURRENCY_MIN;
    }
    if (configured > PI_SCHED_CONCURRENCY_MAX) {
        return PI_SCHED_CONCURRENCY_MAX;
    }
    return configured;
}

void pi_sched_cfg_init(pi_sched_cfg_t *cfg, uint32_t concurrency,
                       uint32_t timeout_ms, uint32_t retest_s)
{
    if (cfg == NULL) {
        return;
    }
    cfg->concurrency = pi_sched_concurrency_clamp(concurrency);
    cfg->timeout_ms = pi_check_timeout_clamp(timeout_ms);
    /* retest_s == 0 already means "default" inside the clamp. */
    cfg->retest_s = pi_retest_interval_clamp(retest_s);
}

uint32_t pi_sched_in_flight(const pi_sched_entry_t *q, int n)
{
    if (q == NULL || n <= 0) {
        return 0;
    }
    uint32_t used = 0;
    for (int i = 0; i < n; i++) {
        if (q[i].in_flight) {
            used++;
        }
    }
    return used;
}

/* Wrap-safe "a is at or before b". */
static bool at_or_before(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) <= 0;
}

/* Claimable right now: not in flight, not terminal, and its due time has
 * arrived. The DONE_FAR check is required: wrap-safe comparison treats a far
 * future stamp as "before now", which would report a terminal entry as due. */
static bool claimable(const pi_sched_entry_t *e, uint32_t now)
{
    return e != NULL && !e->in_flight && e->next_due != PI_SCHED_DONE_FAR &&
           at_or_before(e->next_due, now);
}

pi_sched_status_t pi_sched_status(const pi_sched_entry_t *q, int n,
                                  const pi_sched_cfg_t *cfg, bool online,
                                  uint32_t now)
{
    if (q == NULL || n <= 0) {
        return PI_SCHED_EMPTY;
    }
    /* Offline wins over everything: the queue is not examined and nothing is
     * claimed, so a Wi-Fi outage cannot walk the queue marking nodes down. */
    if (!online) {
        return PI_SCHED_BLOCKED_OFFLINE;
    }
    const uint32_t conc = cfg != NULL ? cfg->concurrency : PI_SCHED_CONCURRENCY_MIN;
    if (pi_sched_in_flight(q, n) >= conc) {
        return PI_SCHED_BUSY;
    }
    for (int i = 0; i < n; i++) {
        if (claimable(&q[i], now)) {
            return PI_SCHED_READY;
        }
    }
    /* Nothing due yet: a queue waiting on a retest or backoff is idle, not
     * ready. Reporting READY here made the device claim an entry the picker
     * then refused, spinning the worker until the due time arrived. */
    return PI_SCHED_IDLE;
}

/* Ordering: priority desc, next_due asc, queued_at asc, fingerprint asc. */
static bool better(const pi_sched_entry_t *a, const pi_sched_entry_t *b)
{
    if (a->priority != b->priority) {
        return a->priority > b->priority;
    }
    if (a->next_due != b->next_due) {
        return at_or_before(a->next_due, b->next_due);
    }
    if (a->queued_at != b->queued_at) {
        return at_or_before(a->queued_at, b->queued_at);
    }
    return a->fingerprint < b->fingerprint;
}

int pi_sched_pick(const pi_sched_entry_t *q, int n, const pi_sched_cfg_t *cfg,
                  bool online, uint32_t now)
{
    if (q == NULL || n <= 0 || !online) {
        return -1;
    }
    const uint32_t conc = cfg != NULL ? cfg->concurrency : PI_SCHED_CONCURRENCY_MIN;
    if (pi_sched_in_flight(q, n) >= conc) {
        return -1;
    }
    int best = -1;
    for (int i = 0; i < n; i++) {
        if (!claimable(&q[i], now)) {
            continue;
        }
        /* next_due in the far future marks a node that is done for this pass. */
        if (q[i].next_due == PI_SCHED_DONE_FAR) {
            continue;
        }
        if (best < 0 || better(&q[i], &q[best])) {
            best = i;
        }
    }
    return best;
}

bool pi_sched_claim(pi_sched_entry_t *q, int n, int index,
                    const pi_sched_cfg_t *cfg, bool online, uint32_t now)
{
    if (q == NULL || index < 0 || index >= n || !online) {
        return false;
    }
    const uint32_t conc = cfg != NULL ? cfg->concurrency : PI_SCHED_CONCURRENCY_MIN;
    pi_sched_entry_t *e = &q[index];
    if (e->in_flight || e->next_due == PI_SCHED_DONE_FAR) {
        return false;
    }
    if (pi_sched_in_flight(q, n) >= conc) {
        return false;
    }
    e->in_flight = 1;
    e->last_attempt = now;
    return true;
}

uint32_t pi_sched_backoff_s(uint32_t base_s, uint16_t fail_count)
{
    if (base_s < PI_RETEST_MIN_S) {
        base_s = PI_RETEST_MIN_S;
    }
    /* 1st failure keeps the base interval; each further consecutive failure
     * doubles it. Shift counting avoids O(n) loops and overflow. */
    uint32_t v = base_s;
    for (uint16_t i = 0; i < fail_count && i < 8; i++) {
        if (v > PI_SCHED_BACKOFF_MAX_S / 2u) {
            return PI_SCHED_BACKOFF_MAX_S;
        }
        v *= 2u;
    }
    return v > PI_SCHED_BACKOFF_MAX_S ? PI_SCHED_BACKOFF_MAX_S : v;
}

void pi_sched_complete(pi_sched_entry_t *q, int n, int index, pi_result_t r,
                       const pi_sched_cfg_t *cfg, uint32_t now)
{
    if (q == NULL || index < 0 || index >= n) {
        return;
    }
    pi_sched_entry_t *e = &q[index];
    e->in_flight = 0;

    if (r == PI_RESULT_OK) {
        /* Valid: re-check for stability after one base interval. */
        e->next_due = now + (cfg != NULL ? cfg->retest_s : PI_RETEST_DEFAULT_S);
        return;
    }
    if (!pi_result_retryable(r)) {
        e->next_due = PI_SCHED_DONE_FAR;
        return;
    }
    if (r == PI_RESULT_TOO_MANY || r == PI_RESULT_DEVICE_OFFLINE) {
        /* Not a verdict on the node: put it back for retry once resources or
         * the network recover — but never at `now`. A fast-failing check
         * (socket creation refusing, an offline-flag race window) with an
         * empty otherwise-due queue would otherwise spin claim→complete in a
         * microsecond loop and burn the whole CPU budget. One second is far
         * below any retest interval yet breaks that hot loop. */
        e->next_due = now + PI_SCHED_NORETRO_RETRY_S;
        return;
    }
    /* Node fault or a transient network error: back off so a dead node is not
     * retried in a tight loop. The fail count lives on the node record; this
     * module only knows the base interval, so use a single doubling step. */
    const uint32_t base = cfg != NULL ? cfg->retest_s : PI_RETEST_DEFAULT_S;
    e->next_due = now + pi_sched_backoff_s(base, 1);
}

int pi_sched_watchdog(const pi_sched_entry_t *q, int n, const pi_sched_cfg_t *cfg,
                      uint32_t now)
{
    if (q == NULL || n <= 0) {
        return -1;
    }
    const uint32_t limit_ms = cfg != NULL ? cfg->timeout_ms : PI_CHECK_TIMEOUT_DEFAULT_MS;
    /* Seconds, rounded up, so a 12 s deadline is never reclaimed at 11.9 s. */
    const uint32_t limit_s = (limit_ms + 999u) / 1000u;
    for (int i = 0; i < n; i++) {
        if (!q[i].in_flight) {
            continue;
        }
        const uint32_t elapsed = now - q[i].last_attempt;
        /* A backwards clock jump (now < last_attempt) must not fire. */
        if (now < q[i].last_attempt) {
            continue;
        }
        if (elapsed >= limit_s) {
            return i;
        }
    }
    return -1;
}

uint32_t pi_sched_wait_s(const pi_sched_entry_t *q, int n,
                         const pi_sched_cfg_t *cfg, bool online, uint32_t now)
{
    if (q == NULL || n <= 0) {
        return UINT32_MAX;
    }
    if (!online) {
        return UINT32_MAX;
    }
    const uint32_t conc = cfg != NULL ? cfg->concurrency : PI_SCHED_CONCURRENCY_MIN;
    if (pi_sched_in_flight(q, n) >= conc) {
        /* Slots free up when a check finishes or the watchdog fires. */
        return 0;
    }
    uint32_t best = UINT32_MAX;
    for (int i = 0; i < n; i++) {
        const pi_sched_entry_t *e = &q[i];
        if (e->in_flight || e->next_due == PI_SCHED_DONE_FAR) {
            continue;
        }
        if (at_or_before(e->next_due, now)) {
            return 0;
        }
        const uint32_t wait = e->next_due - now;
        if (wait < best) {
            best = wait;
        }
    }
    return best;
}
