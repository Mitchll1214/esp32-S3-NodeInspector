/*
 * ProxyInspector — cloud sync core (stage 4, p4).
 *
 * Everything in this file is pure C with no ESP-IDF dependency, so the parts
 * that decide *what* gets uploaded and *when* are host-tested. The I/O half
 * (pi_cloud.c in firmware/main) only performs the requests this layer asks
 * for.
 *
 * What lives here:
 *   - batching: how many records go into one upload and when to flush
 *   - the pending queue: records that could not be sent stay queued (the
 *     "断网暂存 / 恢复补传" requirement, PRD §7 sync paragraph)
 *   - retry/backoff: transient failures are retried with a growing delay,
 *     permanent ones are dropped so a bad row cannot wedge the queue
 *   - JSON encoding of the two upload payloads (nodes, check results)
 *
 * The queue is a fixed ring: memory does not grow with the number of records
 * and an offline device cannot exhaust the heap by queueing (PRD §12.3).
 */
#ifndef PROXYINSP_CLOUD_H
#define PROXYINSP_CLOUD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proxyinsp/cache.h"
#include "proxyinsp/check.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One queued upload record. Both kinds carry a node fingerprint; the payload
 * is the record itself, not a rendered string, so batching happens at send
 * time and nothing is pre-rendered for a batch that may never be sent. */
typedef enum {
    PI_CLOUD_REC_STATS = 0,   /* one proxy row's statistics (upload /nodes) */
    PI_CLOUD_REC_CHECK,      /* one completed check (upload /checks) */
} pi_cloud_rec_kind_t;

typedef struct {
    uint8_t kind;                 /* pi_cloud_rec_kind_t */
    uint8_t attempts;             /* failed sends so far */
    uint16_t reserved;
    uint32_t queued_at;           /* unix seconds */
    uint32_t seq;                 /* monotonic id, gives server idempotency */
    pi_proxy_row_t stats;        /* valid when kind == STATS */
    pi_check_record_t check;      /* valid when kind == CHECK */
} pi_cloud_rec_t;

/* Queue depth. Each record is ~80 B, so 256 records cost ~20 KB: sized for a
 * long offline stretch without competing with the check path for PSRAM. */
#define PI_CLOUD_QUEUE_LEN 256u

/* Batch bounds (PRD §7: batch + de-dup; §6.4 default 10-20 per upload).
 * `batch_upload_size` is a *threshold*, not a ceiling: an upload is only
 * attempted once that many records of one kind are queued, which is how the
 * device stays inside a free-tier request quota. */
#define PI_CLOUD_BATCH_MIN 1u
#define PI_CLOUD_BATCH_MAX 100u

/* Smallest gap between two successful uploads, so a device that produces
 * records faster than the quota allows still cannot exceed it. 0 = no gate. */
#define PI_CLOUD_MIN_INTERVAL_MAX_S 3600u

/* Retry policy. A record that fails this many sends is dropped: keeping it
 * forever would let one poison row block the queue. */
#define PI_CLOUD_MAX_ATTEMPTS 5u
/* Backoff base, doubled per attempt, capped (seconds). */
#define PI_CLOUD_BACKOFF_BASE_S 15u
#define PI_CLOUD_BACKOFF_MAX_S 900u

typedef struct {
    pi_cloud_rec_t recs[PI_CLOUD_QUEUE_LEN];
    uint16_t head;          /* oldest record */
    uint16_t count;
    uint32_t seq;           /* next sequence number */
    uint32_t dropped;       /* dropped after exhausting attempts or full */
    uint32_t next_due;      /* unix seconds: no send before this */
    uint32_t last_ok;       /* unix seconds of the last successful upload */
    bool sent_once;         /* `last_ok` is meaningful (0 is a real time) */
    uint8_t streak;         /* consecutive failed sends, drives backoff */
} pi_cloud_queue_t;

void pi_cloud_queue_init(pi_cloud_queue_t *q);

/* Queue one proxy row's statistics. A newer record for the same fingerprint
 * replaces the older one (the cloud only needs the latest state; §7 "去重"). */
bool pi_cloud_queue_stats(pi_cloud_queue_t *q, const pi_proxy_row_t *row,
                          uint32_t now_s);

/* Queue one completed check. Checks are never merged: history is the point. */
bool pi_cloud_queue_check(pi_cloud_queue_t *q, const pi_check_record_t *rec,
                          uint32_t now_s);

uint16_t pi_cloud_queue_len(const pi_cloud_queue_t *q);

/* True when at least one record of `kind` is waiting. */
bool pi_cloud_queue_has(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind);

/* How many records of `kind` the next batch should contain, honouring the
 * configured batch size, the queue contents and PI_CLOUD_BATCH_MAX.
 * Returns 0 when nothing is due or the backoff timer has not expired. */
uint16_t pi_cloud_batch_size(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                             uint16_t configured, uint32_t now_s);

/* Same, but `configured` is a *threshold*: 0 is returned until at least that
 * many records of `kind` are queued, and the gap between two successful
 * uploads is at least `min_interval_s` (0 = no gap). This is the quota guard:
 * a device on a free tier decides "one request per N records, at most one
 * request per M seconds" instead of streaming every record as it arrives.
 * Once the threshold is met the whole backlog goes in one request, capped at
 * PI_CLOUD_BATCH_MAX. */
uint16_t pi_cloud_batch_ready(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                             uint16_t threshold, uint32_t min_interval_s,
                             uint32_t now_s);

/* Account for one send attempt of `sent` records of `kind`.
 *   ok         - success: they are removed and the backoff resets
 *   retryable  - transient: attempts++, backoff grows, records stay queued
 *   permanent  - the server rejected them: removed (a bad row must not block)
 * Returns the number of records removed from the queue. */
uint16_t pi_cloud_queue_result(pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                               uint16_t sent, bool ok, bool retryable,
                               uint32_t now_s);

/* Seconds to wait before the next send after `failed` consecutive failures. */
uint32_t pi_cloud_backoff_s(uint8_t failed);

/* Render the next batch of `kind` as an upload payload.
 *
 *   {"device":"<name>","seq":<n>,"nodes":[{...}, ...]}
 *   {"device":"<name>","seq":<n>,"checks":[{...}, ...]}
 *
 * Returns the bytes written (excluding the NUL), or -1 when `cap` is too
 * small for even one record. `*sent` receives how many records fit, so the
 * caller sends exactly what was rendered. Secrets (the URI) are never
 * included: the payload carries the fingerprint and the verdict only.
 */
int pi_cloud_encode_batch(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                          uint16_t max_records, const char *device,
                          char *out, size_t cap, uint16_t *sent);

/* Record ids and fingerprints are 8 hex digits, so one record is bounded even
 * with a full-length reason. */
#define PI_CLOUD_DEL_MAX 30
#define PI_CLOUD_FP_MAX 12

/* One stale-record notice for the server: "this node's checks older than
 * `before` are gone on the device". Only checks carry history; `nodes` keeps
 * one row per fingerprint and is overwritten, never deleted. */
typedef struct {
    uint32_t fingerprint;
    uint32_t before;
} pi_cloud_del_t;

/* ------------------------------------------------------------------------- */
/* Upload payload (v2: one write endpoint for both save and delete)          */
/* ------------------------------------------------------------------------- */

/* Wire shape (POST <api_upload_url>):
 *
 *   {"v":2,"device":"pi-one","seq":41,"kind":"checks","count":10,
 *    "records":[{"fingerprint":"00110000","checked_at":...,"seq":31}, ...],
 *    "delete":[{"fingerprint":"abc12345","before":1729999000}]}
 *
 * One request carries one `kind` (checks or nodes) plus the stale-record
 * notices that ride along with it. `delete` may be omitted when nothing is
 * stale. See docs/api/CLOUD_API.md §3 for the field-by-field contract. */
int pi_cloud_encode_write(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                          uint16_t max_records, const char *device,
                          uint32_t request_seq, const pi_cloud_del_t *del,
                          uint16_t del_count, char *out, size_t cap,
                          uint16_t *sent);

/* Read `ok` out of a write response. Only an explicit `true` counts: a 2xx
 * with a missing or malformed body is *not* a confirmation, so the batch stays
 * queued rather than being deleted on a guess. */
bool pi_cloud_resp_ok(const char *body);

/* Retry classification of one write exchange. */
typedef enum {
    PI_CLOUD_SEND_OK = 0,
    PI_CLOUD_SEND_RETRY,
    PI_CLOUD_SEND_DROP,
} pi_cloud_send_t;

/* Map a full write exchange (HTTP status + body) onto the retry policy.
 *   network_ok false                                   -> retry
 *   2xx + {"ok":true}                                  -> ok
 *   2xx + {"ok":false} or unusable body                -> drop (permanent)
 *   408/425/429/5xx                                    -> retry
 *   other 4xx                                          -> drop */
pi_cloud_send_t pi_cloud_classify_response(int http_status, bool network_ok,
                                           const char *body);

/* Status-only mapping (used by the heartbeat, which has no confirmation bit). */
pi_cloud_send_t pi_cloud_classify_status(int http_status, bool network_ok);

const char *pi_cloud_send_name(pi_cloud_send_t r);

/* ------------------------------------------------------------------------- */
/* Configuration pull (PRD §七 "获取系统配置 / 获取 GitHub 数据源")            */
/* ------------------------------------------------------------------------- */

/* The cloud may push a subset of the device configuration. Every field is
 * optional: an absent key leaves the device's own value alone, so a partial
 * response is a valid one and a server bug cannot zero the device.
 *
 * Wire shape (GET /api/v1/device/config):
 *   {"ok":true,
 *    "config":{"batch_size":100,"check_concurrency":1,"check_timeout_ms":12000,
 *              "retest_interval_min":30,"batch_upload_size":20,
 *              "sync_interval_s":300,"max_retry":3,"retest_on_fail":true},
 *    "sources":[{"source_id":1,"name":"list-a","url":"https://...",
 *                "type":"online","priority":0,"enabled":true,
 *                "fetch_interval_s":3600,"max_download":262144,
 *                "batch_size":0}],
 *    "version":17}
 *
 * `sources` is optional too; when present it replaces the device's table
 * (a server that sends `"sources":[]` means "no sources").
 */
typedef struct {
    uint16_t batch_size;          /* 0 = unchanged */
    uint16_t check_concurrency;   /* 0 = unchanged */
    uint16_t check_timeout_ms;    /* 0 = unchanged */
    uint16_t retest_interval_min; /* 0 = unchanged */
    uint16_t batch_upload_size;   /* 0 = unchanged */
    uint32_t sync_interval_s;     /* 0 = unchanged */
    uint16_t max_retry;           /* 0 = unchanged */
    uint8_t retest_on_fail;       /* 0xff = unchanged, else 0/1 */
    uint32_t version;             /* server config version, 0 = unknown */
} pi_cloud_cfg_t;

void pi_cloud_cfg_init(pi_cloud_cfg_t *c);

/* Bounds shared with the device layer (pi_config.h keeps its own copy so the
 * core stays free of device headers). */
#define PI_CLOUD_TIMEOUT_MIN_MS 3000u
#define PI_CLOUD_TIMEOUT_MAX_MS 30000u
#define PI_CLOUD_RETEST_MIN_S (5u * 60u)
#define PI_CLOUD_RETEST_MAX_S (24u * 3600u)
#define PI_CLOUD_SYNC_MIN_S 30u
#define PI_CLOUD_SYNC_MAX_S 86400u
#define PI_CLOUD_UPLOAD_MIN 1u
#define PI_CLOUD_UPLOAD_MAX 100u
#define PI_CLOUD_RETRY_MAX 5u
#define PI_CLOUD_CONCURRENCY_MIN 1u
#define PI_CLOUD_CONCURRENCY_MAX 2u

/* Parse a configuration response. Every numeric value is clamped to the
 * documented device limits, so a hostile or buggy server cannot make the
 * device unsustainable. Returns false when the body is not a JSON object, or
 * when the server marked the response `"ok":false`. On success `*cfg` is
 * filled and `applied` counts the fields the server actually sent (0 means the
 * body was well formed but empty: the device keeps its own values). */
bool pi_cloud_parse_config(const char *body, pi_cloud_cfg_t *cfg,
                           size_t *applied);

/* Parse the `sources` array into `out`. Returns the number of sources written
 * (0..max), or -1 when the body is malformed or has no `sources` key (so the
 * caller can tell "leave the table alone" from "replace with nothing").
 * Each row goes through pi_source_sanitize; a row that fails
 * pi_source_validate is skipped rather than fatal. Source ids are de-duplicated
 * (the later row loses) so the device table never holds two rows with one id. */
int pi_cloud_parse_sources(const char *body, pi_source_t *out, size_t max);

/* ------------------------------------------------------------------------- */
/* Cloud-side check results (stage 5: Hysteria2 / QUIC and other modes the    */
/* device cannot check itself)                                                */
/* ------------------------------------------------------------------------- */

/* How many results one GET /checks response may contribute. The worker orders
 * by recency and caps at 100; the device table is smaller than that anyway. */
#define PI_CLOUD_RESULTS_MAX 64u

typedef struct {
    uint32_t fingerprint;
    uint8_t protocol;      /* pi_protocol_t, as reported by the server */
    uint8_t state;         /* pi_check_state_t, derived from `result` */
    uint8_t via;           /* pi_check_via_t: always CLOUD here */
    uint32_t latency_ms;
    uint32_t checked_at;
    pi_result_t result;    /* parsed from the server's `state` name */
    char reason[48];       /* log-safe; never a secret */
} pi_cloud_result_t;

/* Map a server result name ("valid"/"timeout"/...) onto the device verdict
 * vocabulary. Unknown names become PI_RESULT_REMOTE_ERROR: a result we cannot
 * classify must never silently count as a success. */
pi_result_t pi_cloud_result_from_name(const char *name);

/* Parse GET /api/v1/device/checks. Returns the number of results written
 * (0..max), or -1 when the body is malformed or has no `results` array (so the
 * caller can tell "nothing to merge" from "server said something unusable").
 * Rows that are not objects, carry no numeric fingerprint, or are not marked
 * `via:"cloud"` are skipped rather than fatal. */
int pi_cloud_parse_results(const char *body, pi_cloud_result_t *out, size_t max);

/* ------------------------------------------------------------------------- */
/* Device status report (PRD §七 "更新设备运行状态")                          */
/* ------------------------------------------------------------------------- */

/* Render the heartbeat body:
 *   {"device":"<name>","uptime_s":n,"fw":"<version>","rssi":n,"heap":n,
 *    "ip":"...","state":"<pi_state_t name>","nodes_total":n,"nodes_valid":n,
 *    "queue":n,"sources":n,"cfg_version":n}
 * Returns bytes written or -1 when `cap` is too small. Never contains a
 * secret (no token, no SSID password, no node URI). */
typedef struct {
    const char *device;
    const char *firmware;
    const char *ip;
    const char *state;
    uint32_t uptime_s;
    int rssi;               /* dBm, negative */
    uint32_t heap_kb;
    uint32_t nodes_total;
    uint32_t nodes_valid;
    uint16_t queue;
    uint16_t sources;
    uint32_t cfg_version;
} pi_cloud_heartbeat_t;

int pi_cloud_encode_heartbeat(const pi_cloud_heartbeat_t *hb, char *out,
                              size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_CLOUD_H */
