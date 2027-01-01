/*
 * Node Inspector — check loop (stage 3.5).
 *
 * The device half of the checker pipeline: it owns the worker task, the queue
 * view and the persistence of every verdict. Everything that *decides*
 * something lives elsewhere and is host-tested:
 *
 *   ni_sched_*    who runs next, concurrency, deadline, retest backoff
 *   ni_check_*    what a transport outcome means for a node (§6.3)
 *   ni_exec_*     the L1→L3 ladder itself (ni_checker_exec.c)
 *
 * This file only wires them: pull the queue out of the node table, claim a
 * slot, run the ladder, apply the verdict, write the record and history ring.
 *
 * Run policy
 *   - nothing is claimed unless the state machine is RUNNING (§9.1)
 *   - nothing is claimed while the device has no network: an offline device
 *     would otherwise burn the whole queue marking nodes down (§6.3)
 *   - concurrency and the per-check deadline come from the config and are
 *     clamped by the core, so a bad config row cannot wedge the checker
 *
 * Memory: the queue is a bounded static array sized for NI_STORE_MAX_NODES
 * entries (~24 B each) plus one URI scratch buffer reused per check. Nothing
 * grows with the number of nodes.
 */
#ifndef NI_CHECKER_H
#define NI_CHECKER_H

#include <stdbool.h>
#include <stdint.h>

#include "nodeinsp/check.h"
#include "nodeinsp/sched.h"

#ifdef __cplusplus
extern "C" {
#endif

/* How many URIs one pass may queue: the node table cap. */
#define NI_CHECKER_QUEUE_MAX 4096

/* Size of the history ring reported through /api/checks.
 *
 * 256 completed checks: a full batch run of 64 valid nodes is 64 records, so
 * a 32-entry ring only showed the tail of the previous batch and the operator
 * could not look back at a whole run. ~22 KB of PSRAM (see s_history in
 * ni_checker.c); the page reads it in pages through /api/checks/history. */
#define NI_CHECKER_HISTORY_LEN 256

/* Counters since boot, reported through /api/checks. */
typedef struct {
    uint32_t claims;          /* checks started */
    uint32_t valid;
    uint32_t invalid;
    uint32_t retest;
    uint32_t unsupported;
    uint32_t network_error;   /* device-side, not the node's fault */
    uint32_t timed_out;
    uint32_t other;           /* auth/tls/remote/config */
    uint32_t device_offline;  /* checks skipped because the device had no link */
    uint32_t oom;             /* skipped because the ladder ran out of memory */
    uint32_t last_ms;         /* unix seconds of the last completed check */
    uint32_t last_latency_ms;
    uint32_t queue_len;
    uint32_t due;             /* entries claimable right now */
    char last_result[24];     /* ni_result_name() of the last check */
    char last_reason[48];
    char status[20];          /* ni_sched_status_name() */
} ni_checker_stats_t;

/* Create the checker task. Like the downloader it idles unless the state
 * machine is RUNNING, so creating it at boot does not violate IDLE. */
bool ni_checker_start(void);

/* Reload the queue from the node table. Called automatically when the node
 * table changes (a collector ingest) and by the web API after an edit; a
 * manual call is also the way to pick up a new concurrency/timeout config. */
void ni_checker_reload(void);

/* Ask the checker to re-check one node now, ignoring its retest timer.
 * Returns false when the fingerprint is unknown or the run is not armed. */
bool ni_checker_request(uint32_t fingerprint);

/* Ask for a full pass: every non-terminal node becomes due immediately.
 * Ignored while the device is not running. */
void ni_checker_request_all(void);

/* True while the user's run is armed and the scheduler may claim work. */
bool ni_checker_active(void);

void ni_checker_stats(ni_checker_stats_t *out);

/* Number of records currently held in the history ring. */
int ni_checker_history_count(void);

/* Totals for the 检测历史 header: records in the ring, how many were VALID and
 * how many failed (`state != VALID`). Counted in one locked pass so the three
 * numbers can never disagree with each other. */
void ni_checker_history_summary(int *total, int *valid, int *fail);

/* Drop the completed-check ring ("清空" on the 检测历史 page). */
void ni_checker_history_clear(void);

/* Drop the scheduler log ("清空" on the overview's 状态变化 panel). The
 * state-machine history is a separate ring with its own entry point. */
void ni_checker_log_clear(void);

/* Recent scheduler events as short Chinese log lines (queue reloads, manual
 * requests, per-node outcomes), oldest first, JSON array text. The overview
 * panel renders them so a run that does nothing explains itself instead of
 * silently sitting at "运行中". Returns the number written (0 when empty). */
int ni_checker_log_json(char *out, size_t cap);

/* One history record by index (0 = oldest). Returns false when out of range. */
bool ni_checker_history_at(int index, ni_check_record_t *out);

/* Append a record to the history ring. Exposed for the cloud sync task: a
 * verdict computed off-device (via:"cloud") belongs in the same history as a
 * local one, so the web UI shows one timeline. */
void ni_checker_history_add(const ni_check_record_t *rec);

#ifdef __cplusplus
}
#endif

#endif /* NI_CHECKER_H */
