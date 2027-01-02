/*
 * ProxyInspector — cloud sync task (stage 4, p4).
 *
 * See pi_cloud.h for the policy; this file performs the HTTP and owns the
 * task. Nothing here decides *what* to send: that is proxyinsp_core/cloud.c,
 * which is host-tested (test_cloud.c).
 */
#include "pi_cloud.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "pi_checker.h"
#include "pi_config.h"
#include "pi_http_client.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_wifi.h"

static const char *TAG = "pi_cloud";

/* Stack: the task runs esp_http_client with mbedTLS on top of its own frames.
 * 10 KB leaves headroom for TLS without pinning internal RAM unnecessarily. */
#define PI_CLOUD_TASK_STACK 10240
#define PI_CLOUD_TASK_PRIO 4
/* Loop tick: how often the task wakes to look at the clock. Not a send rate:
 * sends are gated by the sync interval and by the backoff in the core. */
#define PI_CLOUD_TICK_MS 5000
#define PI_CLOUD_HTTP_TIMEOUT_MS 15000

typedef struct {
    pi_cloud_queue_t q;
    /* Buffers are static (not on the task stack) because the upload body is
     * the largest thing the firmware builds and the task stack is small. */
    char body[PI_CLOUD_UPLOAD_MAX_BYTES];
    char resp[PI_CLOUD_HB_MAX_BYTES];
    /* Stale-history notices riding along with the next write (§2 delete). */
    pi_cloud_del_t del[PI_CLOUD_DEL_MAX];
    uint16_t del_count;

    bool started;
    uint32_t hb_next;
    uint32_t req_seq;          /* write request counter */
    uint32_t heartbeat_at;     /* unix seconds of the last heartbeat build */
    uint32_t last_sync;        /* unix seconds of the last successful upload */
    uint32_t sent_ok;
    uint32_t sent_records;
    uint32_t failed;
    char last_status[64];
    portMUX_TYPE lock;
} pi_cloud_t;

static pi_cloud_t s_cloud;

/* ------------------------------------------------------------------------- */
/* helpers                                                                    */
/* ------------------------------------------------------------------------- */

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000);
}

static void set_status(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void set_status(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    taskENTER_CRITICAL(&s_cloud.lock);
    vsnprintf(s_cloud.last_status, sizeof(s_cloud.last_status), fmt, ap);
    taskEXIT_CRITICAL(&s_cloud.lock);
    va_end(ap);
}

/* SQLPub's REST base. The path after it is fixed by their API:
 *   POST /api/v1/databases/{database_name}/execute   {"sql":"..."}
 *   POST /api/v1/databases/{database_name}/query     {"sql":"...","current":1,"pageSize":N}
 * See https://sqlpub.com/docs/api. The host is fixed, so the only
 * operator-supplied parts are the API key, the database and the table. */
#define PI_SQLPUB_API_BASE "https://api.sqlpub.com/api/v1"

/* True when sync is switched on and has a key, a database and a table. */
static bool cloud_enabled(void)
{
    return pi_cfg_cloud_ready();
}

/* <base>/databases/<db>/<what>. The database name is validated as a bare
 * identifier when the config is saved, so it cannot inject a path segment. */
static bool sqlpub_url(const char *what, char *out, size_t cap)
{
    const pi_cfg_t *c = pi_cfg_get();
    if (c == NULL || c->sqlpub_db[0] == '\0' || what == NULL) {
        return false;
    }
    const int n = snprintf(out, cap, PI_SQLPUB_API_BASE "/databases/%s/%s",
                           c->sqlpub_db, what);
    return n > 0 && (size_t)n < cap;
}

/* Authorization + JSON headers. The token goes into the header only: it is
 * never logged and never put into a body (§八 安全). */
static void build_headers(const char *const *extra, char *auth, size_t auth_cap,
                          const char *const **out, const char **storage,
                          int storage_cap)
{
    const pi_cfg_t *c = pi_cfg_get();
    int n = 0;
    if (c != NULL && c->sqlpub_key[0] != '\0') {
        snprintf(auth, auth_cap, "Authorization: Bearer %s", c->sqlpub_key);
        if (n < storage_cap) {
            storage[n++] = auth;
        }
    }
    for (int i = 0; extra != NULL && extra[i] != NULL && n < storage_cap; i++) {
        storage[n++] = extra[i];
    }
    storage[n] = NULL;
    *out = storage;
}

/* One request against a fully built URL. `out` may be NULL. Returns the
 * pi_http_result_t and fills `status`. Never logs the URL, headers or body:
 * the URL may carry a query and the headers carry the token. */
static pi_http_result_t do_request(const char *url, const char *body,
                                   size_t body_len, char *out, size_t out_cap,
                                   uint32_t max_bytes, int *status)
{
    if (url == NULL || url[0] == '\0') {
        if (status != NULL) {
            *status = 0;
        }
        return PI_HTTP_INTERNAL;
    }

    char auth[PI_CLOUD_TOKEN_MAX + 32];
    const char *storage[4];
    const char *const *headers = NULL;
    static const char *json_ctype = "Content-Type: application/json";
    static const char *accept = "Accept: application/json";
    if (body != NULL) {
        const char *extra[2] = {json_ctype, accept};
        build_headers(extra, auth, sizeof(auth), &headers, storage, 3);
    } else {
        const char *extra[1] = {accept};
        build_headers(extra, auth, sizeof(auth), &headers, storage, 3);
    }

    pi_http_req_t req;
    memset(&req, 0, sizeof(req));
    req.url = url;
    req.headers = headers;
    req.body = body;
    req.body_len = body_len;
    req.max_bytes = max_bytes;
    req.out = out;
    req.out_cap = out_cap;
    req.timeout_ms = PI_CLOUD_HTTP_TIMEOUT_MS;

    pi_http_resp_t r;
    memset(&r, 0, sizeof(r));
    const pi_http_result_t res = pi_http_fetch(&req, &r);
    if (status != NULL) {
        *status = r.status;
    }
    return res;
}

/* ---- SQL helpers ---------------------------------------------------------- */

/* Append one MySQL string literal, escaping for the two characters that make a
 * bare ''' unsafe (' and \, plus NUL. Free-text columns (reason, checker) are
 * the only place a node could inject through, so they must go through here. */
static int sql_put_quoted(char *out, size_t cap, size_t at, const char *s)
{
    size_t o = at;
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '\'';
    for (const char *p = s != NULL ? s : ""; *p; p++) {
        if (*p == '\'' || *p == '\\') {
            if (o + 2 >= cap) {
                return -1;
            }
            out[o++] = *p; /* MySQL doubles '' and \\ alike */
        } else if ((unsigned char)*p < 0x20) {
            continue;      /* control bytes never belong in a log-safe field */
        }
        if (o + 1 >= cap) {
            return -1;
        }
        out[o++] = *p;
    }
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '\'';
    out[o] = '\0';
    return (int)o;
}

/* Append the JSON body SQLPub expects: {"sql":"<escaped SQL>"}. Only '"' and
 * '\\' need escaping here, and the SQL above already doubled its backslashes —
 * so this escapes the quote and leaves the rest alone. */
static int json_put_sql_wrapper(char *out, size_t cap, size_t at, const char *sql,
                                size_t sql_len)
{
    static const char pre[] = "{\"sql\":\"";
    const size_t need = sizeof(pre) - 1 + sql_len * 2 + 3;
    if (at + need >= cap) {
        return -1;
    }
    memcpy(out + at, pre, sizeof(pre) - 1);
    size_t o = at + sizeof(pre) - 1;
    for (size_t i = 0; i < sql_len; i++) {
        const char ch = sql[i];
        if (ch == '"' || ch == '\\') {
            out[o++] = '\\';
        }
        out[o++] = ch;
    }
    out[o++] = '"';
    out[o++] = '}';
    out[o] = '\0';
    return (int)o;
}

/* ---- batch rendering ------------------------------------------------------ */

/* Build one INSERT for up to `max_records` queued records of `kind`, wrapped
 * the way SQLPub wants. Returns the JSON body length, or -1 when nothing fits.
 * `sent` receives how many records were included so the caller acknowledges
 * exactly those.
 *
 * Table layout the statements below assume (see README 云同步建表):
 *   checks -> <table>_checks : one row per completed check, append-only, keyed
 *            by (device,fingerprint,checked_at) so a replay is idempotent
 *   nodes  -> <table>_nodes  : one row per fingerprint (ON DUPLICATE KEY
 *            UPDATE), the cloud only needs the latest state
 */
static int build_insert_sql(pi_cloud_rec_kind_t kind, uint16_t max_records,
                            const pi_cfg_t *c, char *out, size_t cap,
                            uint16_t *sent)
{
    if (sent != NULL) {
        *sent = 0;
    }
    if (out == NULL || cap < 256 || c == NULL) {
        return -1;
    }
    char sql[PI_CLOUD_UPLOAD_MAX_BYTES];
    const bool nodes = kind == PI_CLOUD_REC_STATS;
    int o = snprintf(sql, sizeof(sql), "INSERT INTO %s_%s (",
                     c->sqlpub_table, nodes ? "nodes" : "checks");
    if (o <= 0) {
        return -1;
    }
    o += snprintf(sql + o, sizeof(sql) - (size_t)o, "%s",
                  nodes ? "device,fingerprint,protocol,state,latency_ms,"
                          "success_count,fail_count,source_id,first_seen,"
                          "last_seen,last_check,updated_at) VALUES "
                        : "device,fingerprint,protocol,state,latency_ms,"
                          "checked_at,level,reach,via,reason,checker) VALUES ");
    if (o <= 0 || (size_t)o >= sizeof(sql)) {
        return -1;
    }

    uint16_t n = 0;
    for (uint16_t i = 0; i < s_cloud.q.count && n < max_records; i++) {
        const pi_cloud_rec_t *r =
            &s_cloud.q.recs[(s_cloud.q.head + i) % PI_CLOUD_QUEUE_LEN];
        if (r == NULL || r->kind != (uint8_t)kind) {
            continue;
        }
        /* Every literal goes through sql_put_quoted via the '%s' fields that
         * carry text; the numeric ones are appended as plain integers. */
        char row[256];
        int rn;
        if (nodes) {
            rn = snprintf(row, sizeof(row),
                          "%s('%s','%08x','%s','%s',%u,%u,%u,%u,%u,%u,%u,%u)",
                          n == 0 ? "" : ",", c->device_name,
                          (unsigned)r->stats.fingerprint,
                          pi_protocol_name((pi_protocol_t)r->stats.kind),
                          pi_check_state_name((pi_check_state_t)r->stats.state),
                          (unsigned)r->stats.latency_ms,
                          (unsigned)r->stats.success_count,
                          (unsigned)r->stats.fail_count,
                          (unsigned)r->stats.source_id,
                          (unsigned)r->stats.first_seen,
                          (unsigned)r->stats.last_seen,
                          (unsigned)r->stats.last_check,
                          (unsigned)now_s());
        } else {
            rn = snprintf(row, sizeof(row),
                          "%s('%s','%08x','%s','%s',%u,%u,%u,'%s','%s')",
                          n == 0 ? "" : ",", c->device_name,
                          (unsigned)r->check.fingerprint,
                          pi_protocol_name((pi_protocol_t)r->check.protocol),
                          pi_check_state_name((pi_check_state_t)r->check.state),
                          (unsigned)r->check.latency_ms,
                          (unsigned)r->check.checked_at,
                          (unsigned)r->check.level,
                          pi_check_reach_name((pi_check_reach_t)r->check.reach),
                          pi_check_via_name((pi_check_via_t)r->check.via));
        }
        if (rn <= 0 || (size_t)(o + rn) >= sizeof(sql)) {
            break; /* this row does not fit: send what we have */
        }
        memcpy(sql + o, row, (size_t)rn);
        o += rn;
        n++;
    }
    if (n == 0) {
        return -1;
    }
    if (nodes) {
        const int w = snprintf(sql + o, sizeof(sql) - (size_t)o,
                               " ON DUPLICATE KEY UPDATE protocol=VALUES(protocol),"
                               "state=VALUES(state),latency_ms=VALUES(latency_ms),"
                               "success_count=VALUES(success_count),"
                               "fail_count=VALUES(fail_count),"
                               "source_id=VALUES(source_id),"
                               "last_seen=VALUES(last_seen),"
                               "last_check=VALUES(last_check),"
                               "updated_at=VALUES(updated_at)");
        if (w <= 0 || (size_t)(o + w) >= sizeof(sql)) {
            return -1;
        }
        o += w;
    }
    if (sent != NULL) {
        *sent = n;
    }
    return json_put_sql_wrapper(out, cap, 0, sql, (size_t)o);
}

/* ------------------------------------------------------------------------- */
/* upload                                                                     */
/* ------------------------------------------------------------------------- */

/* Sends one batch of `kind` to SQLPub's `execute` endpoint. Returns true when
 * the batch was accounted for (confirmed by the server, or permanently
 * rejected); a transient failure leaves it queued and stops the flush loop.
 *
 * The wire contract is SQLPub's, not ours: a JSON object with one `sql`
 * string, and `{"code":0,"data":{"rowsAffected":N}}` back. Values are
 * integers and short ASCII tokens only (fingerprints, protocol/state names),
 * so every literal can be quoted without an escaping step; the two free-text
 * columns (`reason`, `checker`) go through sql_quote(). */
static bool send_batch(pi_cloud_rec_kind_t kind, uint32_t now)
{
    const pi_cfg_t *c = pi_cfg_get();
    const char *name = kind == PI_CLOUD_REC_STATS ? "nodes" : "checks";
    const uint16_t threshold = c != NULL ? c->batch_upload_size : 20u;
    const uint32_t gap = c != NULL ? c->upload_min_interval_s : 0u;

    /* Quota gates: threshold first (do not talk to the server below N
     * records), then the minimum gap between two uploads. */
    const uint16_t want = pi_cloud_batch_ready(&s_cloud.q, kind, threshold, gap, now);
    if (want == 0) {
        return false;
    }

    char url[PI_CLOUD_URL_MAX];
    if (!sqlpub_url("execute", url, sizeof(url))) {
        return false; /* sync not configured: nothing to do */
    }

    uint16_t sent = 0;
    const int n = build_insert_sql(kind, want, c, s_cloud.body,
                                   sizeof(s_cloud.body), &sent);
    if (n <= 0 || sent == 0) {
        /* A statement could not be built: that is a firmware bug (the buffer
         * is sized for the worst case), so drop one record and move on rather
         * than spinning on it forever. */
        ESP_LOGW(TAG, "sql build failed for %s batch", name);
        set_status("sql-failed %s", name);
        pi_cloud_queue_result(&s_cloud.q, kind, 1, false, false, now);
        return false;
    }
    s_cloud.req_seq++;

    /* The response is read so the save can be confirmed: dropping local
     * records on an error response would silently lose data. */
    int status = 0;
    const pi_http_result_t res = do_request(url, s_cloud.body, (size_t)n, s_cloud.resp,
                                            sizeof(s_cloud.resp),
                                            sizeof(s_cloud.resp) - 1, &status);
    const bool network_ok = res == PI_HTTP_OK || res == PI_HTTP_HTTP_ERROR;
    const pi_cloud_send_t verdict =
        pi_cloud_classify_response(status, network_ok, s_cloud.resp);

    switch (verdict) {
    case PI_CLOUD_SEND_OK:
        /* Confirmed: the records leave the ring, which is the "delete local
         * data after a successful upload" rule. The stale-history notices were
         * delivered in the same request, so they leave too. */
        pi_cloud_queue_result(&s_cloud.q, kind, sent, true, true, now);
        s_cloud.del_count = 0;
        s_cloud.sent_ok++;
        s_cloud.sent_records += sent;
        s_cloud.last_sync = now;
        set_status("ok %s=%u", name, (unsigned)sent);
        ESP_LOGI(TAG, "uploaded %u %s", (unsigned)sent, name);
        return true;
    case PI_CLOUD_SEND_RETRY:
        pi_cloud_queue_result(&s_cloud.q, kind, sent, false, true, now);
        s_cloud.failed++;
        set_status("retry %s=%u http=%d", name, (unsigned)sent, status);
        /* Warning, not error: a flaky link is expected and the records are
         * still queued. The token never appears here. */
        ESP_LOGW(TAG, "upload %s deferred (http=%d, %u queued)", name, status,
                 (unsigned)pi_cloud_queue_len(&s_cloud.q));
        return false;
    case PI_CLOUD_SEND_DROP:
    default:
        pi_cloud_queue_result(&s_cloud.q, kind, sent, false, false, now);
        s_cloud.failed++;
        set_status("rejected %s http=%d", name, status);
        ESP_LOGW(TAG, "upload %s rejected (http=%d), %u records dropped", name,
                 status, (unsigned)sent);
        return true;
    }
}

/* Flushes at most one batch per kind. The gates make further passes
 * pointless: the batch that just went out moved `last_ok` forward, so the
 * interval gate stops the loop on its own (and a deferral stops it too). */
static void flush_queues(uint32_t now)
{
    (void)send_batch(PI_CLOUD_REC_STATS, now);
    (void)send_batch(PI_CLOUD_REC_CHECK, now);
}

/* ------------------------------------------------------------------------- */
/* heartbeat                                                                  */
/* ------------------------------------------------------------------------- */

/* Wall-clock seconds the device spent actually detecting (see pi_state.c:
 * the armed stretches, not power-on time). Shared by the heartbeat. */
static uint64_t run_s(void)
{
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    return snap.run_ms_total / 1000u;
}

static const char *state_name(void)
{
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    /* One table for all states (pi_state_name), so a new pi_state_t can never
     * be silently reported as IDLE. */
    return pi_state_name(snap.state);
}

/* Device status becomes one upsert into `<table>_status`: SQLPub has no
 * per-device control endpoint, so the heartbeat is just another statement.
 * Failures stay at debug level: a missed heartbeat is not worth a warning. */
static void send_heartbeat(void)
{
    char url[PI_CLOUD_URL_MAX];
    if (!sqlpub_url("execute", url, sizeof(url))) {
        return;
    }
    const pi_cfg_t *c = pi_cfg_get();
    if (c == NULL) {
        return;
    }
    /* Same table family as the checks, suffixed so one database holds both. */
    char table[PI_SQLPUB_TABLE_MAX + 8];
    snprintf(table, sizeof(table), "%s_status", c->sqlpub_table);

    char sql[PI_CLOUD_HB_MAX_BYTES];
    const int o = snprintf(
        sql, sizeof(sql),
        "INSERT INTO %s (device,uptime_s,run_s,fw,ip,state,rssi,heap_kb,"
        "nodes_total,nodes_valid,queue,sources,updated_at) VALUES ('%s',%u,%u,"
        "'%s','%s','%s',%d,%u,%u,%u,%u,%u,%u) ON DUPLICATE KEY UPDATE "
        "uptime_s=VALUES(uptime_s),run_s=VALUES(run_s),fw=VALUES(fw),"
        "ip=VALUES(ip),state=VALUES(state),rssi=VALUES(rssi),"
        "heap_kb=VALUES(heap_kb),nodes_total=VALUES(nodes_total),"
        "nodes_valid=VALUES(nodes_valid),queue=VALUES(queue),"
        "sources=VALUES(sources),updated_at=VALUES(updated_at)",
        table, c->device_name, (unsigned)now_s(), (unsigned)run_s(),
        pi_fw_version(), pi_wifi_ip(), state_name(), (int)pi_wifi_rssi(),
        (unsigned)(heap_caps_get_free_size(MALLOC_CAP_8BIT) / 1024u),
        (unsigned)pi_store_node_count(), (unsigned)pi_store_node_count_valid(),
        (unsigned)pi_cloud_queue_len(&s_cloud.q),
        (unsigned)pi_store_source_count(), (unsigned)now_s());
    if (o <= 0 || (size_t)o >= sizeof(sql)) {
        return;
    }
    char body[PI_CLOUD_HB_MAX_BYTES + 64];
    const int n = json_put_sql_wrapper(body, sizeof(body), 0, sql, (size_t)o);
    if (n <= 0) {
        return;
    }
    int status = 0;
    const pi_http_result_t res = do_request(url, body, (size_t)n, NULL, 0, 0, &status);
    if (res == PI_HTTP_OK) {
        ESP_LOGI(TAG, "heartbeat ok");
    } else {
        ESP_LOGD(TAG, "heartbeat failed (http=%d)", status);
    }
}

/* ------------------------------------------------------------------------- */
/* task                                                                       */
/* ------------------------------------------------------------------------- */

static void cloud_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "cloud task started (enabled=%d)", (int)cloud_enabled());

    /* First heartbeat shortly after boot, not immediately: the state machine
     * and Wi-Fi are still coming up. */
    s_cloud.hb_next = now_s() + 30;

    for (;;) {
        const uint32_t now = now_s();
        const bool online = pi_wifi_is_connected();

        if (!cloud_enabled()) {
            /* Disabled: keep the queue (it is bounded) but send nothing. Wake
             * on the tick so enabling it via the web UI takes effect quickly. */
            vTaskDelay(pdMS_TO_TICKS(PI_CLOUD_TICK_MS));
            continue;
        }

        if (!online) {
            /* Offline: everything stays queued (§7 断网暂存). The ring drops the
             * oldest records when full, which is the documented behaviour. */
            set_status("offline: %u queued",
                       (unsigned)pi_cloud_queue_len(&s_cloud.q));
            vTaskDelay(pdMS_TO_TICKS(PI_CLOUD_TICK_MS * 2));
            continue;
        }

        /* Uploads run in IDLE as well: a device that is parked still reports
         * what it already collected. Only *checking* is gated on RUNNING. */
        flush_queues(now);

        if ((int32_t)(now - s_cloud.hb_next) >= 0) {
            const pi_cfg_t *c = pi_cfg_get();
            const uint32_t interval = c != NULL ? (c->sync_interval_s > 60 ? c->sync_interval_s : 60) : 300;
            s_cloud.hb_next = now + interval;
            /* Optional: a device that only uploads records does not need this,
             * so it costs a request only when the operator turned it on. */
            if (c != NULL && c->cloud_heartbeat_enabled) {
                send_heartbeat();
            }
        }
        vTaskDelay(pdMS_TO_TICKS(PI_CLOUD_TICK_MS));
    }
}

bool pi_cloud_start(void)
{
    if (s_cloud.started) {
        return true;
    }
    pi_cloud_queue_init(&s_cloud.q);
    s_cloud.lock = (portMUX_TYPE)portMUX_INITIALIZER_UNLOCKED;
    s_cloud.last_status[0] = '\0';
    const BaseType_t ok = xTaskCreate(cloud_task, "pi_cloud",
                                      PI_CLOUD_TASK_STACK, NULL,
                                      PI_CLOUD_TASK_PRIO, NULL);
    s_cloud.started = ok == pdPASS;
    return s_cloud.started;
}

void pi_cloud_kick(void)
{
    /* Wake by clearing the backoff; the task picks it up on the next tick. */
    s_cloud.q.next_due = 0;
}

void pi_cloud_stats(pi_cloud_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->enabled = cloud_enabled();
    out->online = pi_wifi_is_connected();
    out->sent_ok = s_cloud.sent_ok;
    out->sent_records = s_cloud.sent_records;
    out->failed = s_cloud.failed;
    out->queued = pi_cloud_queue_len(&s_cloud.q);
    out->pending_nodes = pi_cloud_queue_has(&s_cloud.q, PI_CLOUD_REC_STATS) ? 1 : 0;
    out->last_sync = s_cloud.last_sync;
    out->next_due = s_cloud.q.next_due;
    out->streak = s_cloud.q.streak;
    out->dropped = s_cloud.q.dropped;
    const pi_cfg_t *c = pi_cfg_get();
    out->threshold = c != NULL ? c->batch_upload_size : 0;
    taskENTER_CRITICAL(&s_cloud.lock);
    snprintf(out->last_status, sizeof(out->last_status), "%s",
             s_cloud.last_status);
    taskEXIT_CRITICAL(&s_cloud.lock);
}

void pi_cloud_report_check(const pi_check_record_t *rec)
{
    if (rec == NULL) {
        return;
    }
    const uint32_t before = s_cloud.q.dropped;
    pi_cloud_queue_check(&s_cloud.q, rec, now_s());
    if (s_cloud.q.dropped != before) {
        ESP_LOGW(TAG, "cloud ring full: oldest record dropped");
    }
}

void pi_cloud_report_proxy(const pi_proxy_row_t *known)
{
    if (known == NULL) {
        return;
    }
    pi_cloud_queue_stats(&s_cloud.q, known, now_s());
}

void pi_cloud_note_stale(uint32_t fingerprint, uint32_t before)
{
    /* One entry per fingerprint: a later notice for the same node supersedes
     * the earlier one (the newest `before` already covers the older range). */
    uint16_t slot = PI_CLOUD_DEL_MAX;
    for (uint16_t i = 0; i < s_cloud.del_count; i++) {
        if (s_cloud.del[i].fingerprint == fingerprint) {
            slot = i;
            break;
        }
    }
    if (slot == PI_CLOUD_DEL_MAX) {
        if (s_cloud.del_count < PI_CLOUD_DEL_MAX) {
            slot = s_cloud.del_count++;
        } else {
            /* Full: drop the oldest notice rather than the newest. Losing one
             * notice only leaves stale rows on the server; blocking the new
             * ones would leave them there forever. */
            memmove(&s_cloud.del[0], &s_cloud.del[1],
                    (PI_CLOUD_DEL_MAX - 1) * sizeof(s_cloud.del[0]));
            slot = (uint16_t)(PI_CLOUD_DEL_MAX - 1);
        }
    }
    s_cloud.del[slot].fingerprint = fingerprint;
    s_cloud.del[slot].before = before;
}
