/* Check scheduling: which node runs next, how many at once, when to retest
 * (stage 3, p3_sched).
 *
 * Pure C, no allocation, no ESP-IDF: the device layer owns the worker task and
 * the sockets, this module owns the *policy*. Keeping the policy here means the
 * rules in PRD §6.4 can be tested on a host instead of only on a board:
 *
 *   - concurrency is capped and clamped (1 initially, 2 once stable)
 *   - a check has a deadline; a worker that overruns it is reclaimed
 *   - a failed node is retested after a backoff, not immediately (a hot-loop
 *     retry against a dead node would burn the whole budget)
 *   - a device-side failure (offline) stops the scheduler instead of burning
 *     through the queue marking everything down (§6.3)
 *
 * The queue is a caller-owned array; entries are addressed by fingerprint so
 * the device layer never has to keep two views of the same node in sync.
 */
#ifndef PROXYINSP_SCHED_H
#define PROXYINSP_SCHED_H

#include <stdbool.h>
#include <stdint.h>

#include "proxyinsp/cache.h"
#include "proxyinsp/check.h"
#include "proxyinsp/node.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Marks a node that is finished for this pass (terminal verdict): it is never
 * claimed again until whatever produced it resets next_due. */
#define PI_SCHED_DONE_FAR (0xF0000000u)

/* Minimum delay before a TOO_MANY / DEVICE_OFFLINE entry may be re-claimed.
 * These results are not a verdict on the node, but re-arming at `now` lets a
 * fast-failing check spin claim→complete in a tight loop; one second is far
 * below any retest interval yet breaks that loop. */
#define PI_SCHED_NORETRO_RETRY_S 1u

/* PRD §6.4: start at 1 concurrent check, allow 2 once the link is stable. */
#define PI_SCHED_CONCURRENCY_MIN 1u
#define PI_SCHED_CONCURRENCY_MAX 2u
uint32_t pi_sched_concurrency_clamp(uint32_t configured);

/* One queue entry. The device layer may keep its own copy of the URI; this
 * module only needs the identity, the protocol and the timestamps that decide
 * ordering. */
typedef struct {
    uint32_t fingerprint;
    uint32_t endpoint;        /* same-server grouping for fairness */
    uint8_t protocol;         /* pi_protocol_t */
    uint8_t priority;         /* higher runs first; 0 = normal */
    uint8_t in_flight;        /* worker claimed it */
    uint32_t queued_at;       /* unix seconds: FIFO tie-break */
    uint32_t next_due;        /* earliest time a claim may pick it (retest) */
    uint32_t last_attempt;    /* unix seconds of the last claim; watchdog base */
} pi_sched_entry_t;

typedef enum {
    PI_SCHED_IDLE = 0,       /* nothing claimable right now */
    PI_SCHED_READY,          /* work available and slots free */
    PI_SCHED_BUSY,           /* all slots in flight */
    PI_SCHED_BLOCKED_OFFLINE, /* device has no network: do not burn the queue */
    PI_SCHED_EMPTY,          /* queue has nothing left at all */
} pi_sched_status_t;

const char *pi_sched_status_name(pi_sched_status_t s);

typedef struct {
    uint32_t concurrency;    /* clamped 1..PI_SCHED_CONCURRENCY_MAX */
    uint32_t timeout_ms;     /* per-check deadline, clamped */
    uint32_t retest_s;       /* base retest interval, clamped */
} pi_sched_cfg_t;

/* Fill a config from raw (possibly out-of-range) back-office values. Clamping
 * lives here so no caller can bypass it. */
void pi_sched_cfg_init(pi_sched_cfg_t *cfg, uint32_t concurrency,
                       uint32_t timeout_ms, uint32_t retest_s);

/* How many slots are currently used. */
uint32_t pi_sched_in_flight(const pi_sched_entry_t *q, int n);

/* Current status. `online` is the device's view of its own connectivity: when
 * false the scheduler reports BLOCKED_OFFLINE and claims nothing (§6.3). */
pi_sched_status_t pi_sched_status(const pi_sched_entry_t *q, int n,
                                  const pi_sched_cfg_t *cfg, bool online,
                                  uint32_t now);

/* Picks the next entry to run, or -1 when nothing may be claimed.
 *
 * Selection order:
 *   1. offline: never
 *   2. slots exhausted: never
 *   3. highest `priority`
 *   4. then earliest `next_due` (retests that became due before new work)
 *   5. then earliest `queued_at` (FIFO)
 *   6. finally the smallest fingerprint (stable across runs)
 *
 * The chosen entry's in_flight / last_attempt are NOT mutated: the caller
 * calls pi_sched_claim() so a preview (status UI) can pick without side
 * effects. */
int pi_sched_pick(const pi_sched_entry_t *q, int n, const pi_sched_cfg_t *cfg,
                  bool online, uint32_t now);

/* Claims `index`: marks it in flight and stamps last_attempt. Returns false
 * when the index is invalid, already claimed, or the build is offline. */
bool pi_sched_claim(pi_sched_entry_t *q, int n, int index,
                    const pi_sched_cfg_t *cfg, bool online, uint32_t now);

/* Releases a claimed entry after its result was applied. A node that should be
 * retested gets next_due = now + retest_s * backoff; a node that is done is
 * left with next_due far in the future so it is not claimed again. `index` is
 * bounds-checked against `n`, mirroring pi_sched_claim(). */
void pi_sched_complete(pi_sched_entry_t *q, int n, int index, pi_result_t r,
                       const pi_sched_cfg_t *cfg, uint32_t now);

/* Watchdog: returns the index of an entry whose check has overrun its deadline
 * (last_attempt + timeout_ms), or -1. The device layer treats a returned index
 * as a TIMEOUT result so a wedged socket can never hold a slot forever. */
int pi_sched_watchdog(const pi_sched_entry_t *q, int n, const pi_sched_cfg_t *cfg,
                      uint32_t now);

/* Seconds until at least one entry could be claimed (0 if now). Returns 0 when
 * a slot is free and something is due; UINT32_MAX when the queue is empty. */
uint32_t pi_sched_wait_s(const pi_sched_entry_t *q, int n,
                         const pi_sched_cfg_t *cfg, bool online, uint32_t now);

/* Backoff for a retest attempt: doubles per consecutive failure up to a cap so
 * a node that keeps failing is retried rarely, never in a tight loop. */
#define PI_SCHED_BACKOFF_MAX_S (6u * 3600u)
uint32_t pi_sched_backoff_s(uint32_t base_s, uint16_t fail_count);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_SCHED_H */
