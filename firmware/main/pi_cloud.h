/*
 * ProxyInspector — cloud sync task (stage 4, p4).
 *
 * The device half of the cloud layer. Everything that *decides* what to send
 * and when lives in proxyinsp_core/cloud.c and is host-tested; this file only
 * performs the HTTP and owns the task.
 *
 * One task, one loop, one job:
 *   1. push   POST <api_upload_url>        -> records to save + stale records
 *                                             to delete, one request per kind
 *
 * The sync is deliberately one-way: the device uploads, it never pulls. Config
 * and the source table are owned by the local web UI, so a cloud round trip
 * cannot silently rewrite them, and every request the device makes is one the
 * operator paid for out of the free-tier quota.
 *
 * Run policy
 *   - no write URL means the whole layer is disabled (default)
 *   - a write is only attempted once `batch_upload_size` records of one kind
 *     are queued *and* `upload_min_interval_s` has passed since the last one,
 *     so a free-tier request quota is never exceeded
 *   - a batch leaves the queue only when the server answers 2xx + {"ok":true};
 *     anything else keeps it (retry with backoff) or drops it (permanent 4xx)
 *   - nothing is sent while the device is offline; records stay in the bounded
 *     ring and are flushed when the link comes back (§7 断网暂存, 恢复补传)
 *   - the ring never grows: an outage costs new records, never the heap
 *   - the token is never logged and never written into a record
 */
#ifndef PI_CLOUD_H
#define PI_CLOUD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proxyinsp/check.h"
#include "proxyinsp/cloud.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Largest upload body we generate. A 100-record batch at ~200 B each plus a
 * 30-entry delete list fits; the encoder reports how many records really fit,
 * so an overrun is handled by sending fewer, never by truncating JSON. */
#define PI_CLOUD_UPLOAD_MAX_BYTES 24576u
#define PI_CLOUD_HB_MAX_BYTES 512u
#define PI_CLOUD_TOKEN_MAX 128u
/* Longest URL accepted from the config (see pi_config.h PI_URL_MAX). */
#define PI_CLOUD_URL_MAX 256u

typedef struct {
    bool enabled;              /* a write endpoint is configured */
    bool online;               /* wifi connected */
    uint32_t sent_ok;          /* successful uploads */
    uint32_t sent_records;     /* records accepted by the cloud */
    uint32_t failed;           /* failed uploads (any reason) */
    uint32_t dropped;          /* records dropped (attempts or ring full) */
    uint32_t queued;           /* records waiting right now */
    uint32_t pending_nodes;
    uint32_t pending_checks;
    uint32_t last_sync;        /* unix seconds of the last successful upload */
    uint32_t next_due;         /* unix seconds of the next send attempt */
    uint16_t threshold;        /* batch_upload_size in effect */
    uint8_t streak;            /* consecutive failed sends */
    char last_status[64];      /* short log-safe text: "ok checks=20" */
} pi_cloud_stats_t;

/* Create the sync task. Does not send anything until the device is RUNNING
 * and a URL is configured. */
bool pi_cloud_start(void);

/* Wake the task now (web "sync now", or after a config change). */
void pi_cloud_kick(void);

void pi_cloud_stats(pi_cloud_stats_t *out);

/* Called by the checker for every completed check. Never blocks: the record
 * goes into the ring and the task uploads it later. */
void pi_cloud_report_check(const pi_check_record_t *rec);

/* Called after a node's statistics changed (verdict applied). The newest
 * record for a fingerprint supersedes the older pending one (§7 去重). */
void pi_cloud_report_proxy(const pi_proxy_row_t *known);

/* Note that a node's check history older than `before` is gone from local
 * storage, so the next upload can ask the server to drop its copies too. The
 * list is a small fixed ring: it rides along with the next write and is
 * cleared when that write is confirmed. */
void pi_cloud_note_stale(uint32_t fingerprint, uint32_t before);

#ifdef __cplusplus
}
#endif

#endif /* PI_CLOUD_H */
