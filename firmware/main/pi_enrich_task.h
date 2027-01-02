/*
 * ProxyInspector — 二次信息更新 task (stage 3.6).
 *
 * The device half of the enrichment feature. Everything that *decides* what a
 * response means lives in proxyinsp_core/enrich.c and is host-tested; this
 * file only performs the two lookups and owns the task.
 *
 * What it does — two-step lookup for a VALID proxy
 *   1. the exit address itself: a plain-HTTP echo fetched THROUGH the proxy's
 *      tunnel (pi_checker_exec's tunnel GET), because geojs can only answer
 *      for an address it is told, and the device's own address is not the
 *      exit;
 *   2. the device asks get.geojs.io/v1/ip/geo/<ip>.json directly (HTTPS) for
 *      country / city, and stores the answer on the node row.
 *
 * Why after the pass and not per node
 *   The two requests per node take a while, and doing them while the checker
 *   is still claiming work would stretch every check by that much. Running a
 *   pass once the checker reports nothing claimable keeps the phases separate
 *   and never delays a verdict. A lookup that fails marks the row 获取失败 and
 *   the pass moves on: it never stops or blocks the proxy check itself; the
 *   operator can click the row's 位置 cell to refresh that one row anytime.
 *
 * Run policy
 *   - always on: get.geojs.io is a free, keyless service, so there is
 *     nothing to configure and no switch to forget
 *   - nothing runs while the device is offline: the rows wait and a later
 *     pass picks them up
 *   - a pass starts PI_ENRICH_IDLE_S seconds after the checker has no
 *     claimable work, or immediately on request
 *   - a single row can be updated on demand (fingerprint queued); it runs
 *     even when the device is idle, as long as Wi-Fi is connected
 *
 * Memory: one row scratch array, one fingerprint queue, one body buffer and
 * one echo buffer, all allocated once. Nothing grows with the node count.
 */
#ifndef PI_ENRICH_TASK_H
#define PI_ENRICH_TASK_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Geo lookup endpoint: address in the path, no key. A fixed prefix/suffix
 * means a wrong URL can never be a silent misconfiguration. */
#define PI_ENRICH_GEO_PREFIX "https://get.geojs.io/v1/ip/geo/"
#define PI_ENRICH_GEO_SUFFIX ".json"

/* Largest geojs response we accept. The documented body with every member is
 * well under 2 KiB; anything bigger is not a lookup answer. */
#define PI_ENRICH_BODY_MAX 4096u
/* Per-request deadline: the services answer in well under a second, and a
 * stuck request must not hold the pass. */
#define PI_ENRICH_TIMEOUT_MS 8000u
/* How often the idle task wakes to see whether a pass should start. */
#define PI_ENRICH_TICK_MS 1000
/* Quiet seconds after the checker stops wanting work before a pass starts. */
#define PI_ENRICH_IDLE_S 5u

/* Progress reported through /api/nodes and the 有效代理 page. */
typedef struct {
    bool running;      /* a pass is walking the table right now */
    uint32_t total;    /* lookups queued for this pass */
    uint32_t done;     /* lookups completed in this pass */
    uint32_t ok;       /* of which succeeded */
    uint32_t failed;   /* of which failed */
    uint32_t pending;  /* VALID rows still waiting (no data yet) */
    uint32_t last_s;   /* unix seconds of the last finished pass, 0 = never */
    uint32_t stops;    /* passes stopped early (offline / checker stopped) */
    char last_reason[48]; /* why the last pass stopped early, "" when none */
} pi_enrich_stats_t;

/* Create the task. Idle until a check pass has finished, so creating it at
 * boot does not spend radio time. */
bool pi_enrich_start(void);

/* Ask for a full pass now instead of waiting for the next finished check
 * pass. Returns false when the task does not exist. */
bool pi_enrich_request(void);

/* Ask for one row to be refreshed now (有效代理 page click on the 位置 cell).
 * Works for any VALID row, whatever its current enrich_state. Returns false
 * when the task does not exist or the fingerprint is 0. */
bool pi_enrich_request_one(uint32_t fingerprint);

void pi_enrich_stats(pi_enrich_stats_t *out);

/* True when a pass or a single update is in progress (the page shows a
 * spinner and ignores a second click). */
bool pi_enrich_busy(void);

#ifdef __cplusplus
}
#endif

#endif /* PI_ENRICH_TASK_H */
