/*
 * ProxyInspector — 二次信息更新 task (stage 3.6).
 *
 * The device half of the enrichment feature. Everything that *decides* what a
 * response means lives in proxyinsp_core/enrich.c and is host-tested; this
 * file only performs the HTTPS request and owns the task.
 *
 * What it does
 *   Once a check pass has finished (the scheduler reports no claimable work),
 *   it walks the node table for rows that passed L3 and have no exit-IP data
 *   yet, looks each one up at ipinfo.dkly.net and stores country / city / risk
 *   level / line type on the node row. The 有效代理 page then shows those
 *   columns — or hides them entirely while the switch is off.
 *
 * Why after the pass and not per node
 *   The service allows 60 lookups per minute for the whole key. A batch of 300
 *   valid proxies would need five windows either way, but doing it per node
 *   interleaves the lookups with the checks: the check pass then takes minutes
 *   longer for no gain, a stop in the middle leaves a random subset updated,
 *   and the progress counter would jump around while the operator watches the
 *   check page. Running it after the pass keeps the two phases separate — the
 *   check page finishes, then 二次信息更新 starts and reports its own
 *   progress — and it never delays a verdict.
 *
 * Run policy
 *   - nothing happens while the switch is off or no key is configured
 *     (pi_cfg_enrich_ready()); the task then sleeps
 *   - nothing happens while the device is offline: the rows stay 待更新 and the
 *     next pass picks them up
 *   - at most PI_ENRICH_LIMIT_PER_MIN lookups per rolling minute, so the shared
 *     key is never throttled
 *   - a failed lookup is retried on a later pass with a growing backoff; a bad
 *     key or an exhausted quota stops the pass instead of hammering
 *   - a row that is deleted or re-checked mid-pass is simply skipped
 *
 * Memory: one body buffer (PI_ENRICH_BODY_MAX, PSRAM) and one request scratch
 * buffer, both allocated once. Nothing grows with the node count.
 */
#ifndef PI_ENRICH_TASK_H
#define PI_ENRICH_TASK_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Lookup endpoint. The key travels in the `token` query parameter, exactly as
 * the service documents; there is no configurable host, so a wrong URL can
 * never be a silent misconfiguration. */
#define PI_ENRICH_API_URL "https://ipinfo.dkly.net/api/lookup"

/* Largest response we accept. The documented body with every member is well
 * under 4 KiB; anything bigger is not a lookup answer. */
#define PI_ENRICH_BODY_MAX 8192u
/* Per-lookup deadline: the service answers in well under a second, and a stuck
 * request must not hold the pass. */
#define PI_ENRICH_TIMEOUT_MS 8000u
/* How often the idle task wakes to see whether a pass should start. */
#define PI_ENRICH_TICK_MS 5000

/* Progress reported through /api/config and the 有效代理 page. */
typedef struct {
    bool enabled;      /* switch on and a key configured */
    bool running;      /* a pass is walking the table right now */
    uint32_t total;    /* lookups queued for this pass */
    uint32_t done;     /* lookups completed in this pass */
    uint32_t ok;       /* of which succeeded */
    uint32_t failed;   /* of which failed */
    uint32_t pending;  /* rows still waiting (no data yet) */
    uint32_t last_s;   /* unix seconds of the last finished pass, 0 = never */
    uint32_t stops;    /* passes stopped early (bad key / quota / offline) */
    char last_reason[48]; /* why the last pass stopped early, "" when none */
} pi_enrich_stats_t;

/* Create the task. Idle until the switch is on and a check pass has finished,
 * so creating it at boot does not spend radio time. */
bool pi_enrich_start(void);

/* Ask for a pass now instead of waiting for the next finished check pass
 * ("立即更新" on the 有效代理 page). Returns false when the feature is off. */
bool pi_enrich_request(void);

void pi_enrich_stats(pi_enrich_stats_t *out);

/* Read the current totals into the persisted config so the UI can show them
 * after a reboot or a page reload. Called when a pass finishes. */
void pi_enrich_sync_config(void);

/* True when a pass is in progress (the page shows a spinner). */
bool pi_enrich_busy(void);

#ifdef __cplusplus
}
#endif

#endif /* PI_ENRICH_TASK_H */
