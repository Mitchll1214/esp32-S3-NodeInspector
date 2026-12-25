/*
 * Node Inspector — cloud sync task (stage 4, p4).
 *
 * The device half of the cloud layer. Everything that *decides* what to send
 * and when lives in nodeinsp_core/cloud.c and is host-tested; this file only
 * performs the HTTP and owns the task.
 *
 * One task, one loop, four jobs (§七 of the PRD):
 *   1. pull  GET  /api/v1/device/config   -> config + GitHub source table
 *   2. push  POST /api/v1/device/nodes    -> node statistics (batched)
 *   3. push  POST /api/v1/device/checks   -> check results (batched)
 *   4. beat  POST /api/v1/device/heartbeat-> running state
 *
 * Run policy
 *   - an empty api_base_url means the whole layer is disabled (default)
 *   - nothing is sent while the device is offline or not RUNNING; records stay
 *     in the bounded ring and are flushed when the link comes back (§7 断网暂存,
 *     recovery 补传)
 *   - the ring never grows: an outage costs new records, never the heap
 *   - the token is never logged and never written into a record
 */
#ifndef NI_CLOUD_H
#define NI_CLOUD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/check.h"
#include "nodeinsp/cloud.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Largest config response accepted (the source table lives here too). */
#define NI_CLOUD_CFG_MAX_BYTES 16384u
/* Largest upload body we generate. A 100-record check batch at ~200 B each
 * fits; the encoder reports how many records really fit, so an overrun is
 * handled by sending fewer, never by truncating JSON. */
#define NI_CLOUD_UPLOAD_MAX_BYTES 24576u
#define NI_CLOUD_HB_MAX_BYTES 512u
#define NI_CLOUD_TOKEN_MAX 128u

typedef struct {
    bool enabled;              /* api_base_url configured */
    bool online;               /* wifi connected */
    uint32_t sent_ok;          /* successful uploads */
    uint32_t sent_records;     /* records accepted by the cloud */
    uint32_t failed;           /* failed uploads (any reason) */
    uint32_t dropped;          /* records dropped (attempts or ring full) */
    uint32_t queued;           /* records waiting right now */
    uint32_t pending_nodes;
    uint32_t pending_checks;
    uint32_t last_sync;        /* unix seconds of the last successful upload */
    uint32_t last_pull;        /* unix seconds of the last config pull */
    uint32_t cfg_version;      /* last version applied from the cloud */
    uint32_t next_due;         /* unix seconds of the next send attempt */
    uint8_t streak;            /* consecutive failed sends */
    char last_status[64];      /* short log-safe text: "ok nodes=20" */
} ni_cloud_stats_t;

/* Create the sync task. Does not send anything until the device is RUNNING
 * and a base URL is configured. */
bool ni_cloud_start(void);

/* Wake the task now (web "sync now", or after a config change). */
void ni_cloud_kick(void);

/* Ask for a configuration pull on the next loop. */
void ni_cloud_request_pull(void);

void ni_cloud_stats(ni_cloud_stats_t *out);

/* Called by the checker for every completed check. Never blocks: the record
 * goes into the ring and the task uploads it later. */
void ni_cloud_report_check(const ni_check_record_t *rec);

/* Called after a node's statistics changed (verdict applied). The newest
 * record for a fingerprint supersedes the older pending one (§7 去重). */
void ni_cloud_report_node(const ni_known_node_t *known);

/* One-shot pull of the configuration; exposed for the web "拉取云端配置"
 * button so the UI can report the outcome synchronously. Returns true when a
 * response was applied, with `err` set otherwise (log-safe, no secret). */
bool ni_cloud_pull_now(const char **err);

#ifdef __cplusplus
}
#endif

#endif /* NI_CLOUD_H */
