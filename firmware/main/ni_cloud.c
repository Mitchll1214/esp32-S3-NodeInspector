/*
 * Node Inspector — cloud sync task (stage 4, p4).
 *
 * See ni_cloud.h for the policy; this file performs the HTTP and owns the
 * task. Nothing here decides *what* to send: that is nodeinsp_core/cloud.c,
 * which is host-tested (test_cloud.c).
 */
#include "ni_cloud.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "ni_checker.h"
#include "ni_config.h"
#include "ni_http_client.h"
#include "ni_state.h"
#include "ni_store.h"
#include "ni_wifi.h"

static const char *TAG = "ni_cloud";

/* Stack: the task runs esp_http_client with mbedTLS on top of its own frames.
 * 10 KB leaves headroom for TLS without pinning internal RAM unnecessarily. */
#define NI_CLOUD_TASK_STACK 10240
#define NI_CLOUD_TASK_PRIO 4
/* Loop tick: how often the task wakes to look at the clock. Not a send rate:
 * sends are gated by the sync interval and by the backoff in the core. */
#define NI_CLOUD_TICK_MS 5000
#define NI_CLOUD_HTTP_TIMEOUT_MS 15000

typedef struct {
    ni_cloud_queue_t q;
    /* Buffers are static (not on the task stack) because the upload body is
     * the largest thing the firmware builds and the task stack is small. */
    char body[NI_CLOUD_UPLOAD_MAX_BYTES];
    char resp[NI_CLOUD_HB_MAX_BYTES];
    /* Stale-history notices riding along with the next write (§2 delete). */
    ni_cloud_del_t del[NI_CLOUD_DEL_MAX];
    uint16_t del_count;

    bool started;
    uint32_t hb_next;
    uint32_t req_seq;          /* write request counter (protocol `seq`) */
    uint32_t last_sync;        /* unix seconds of the last successful upload */
    uint32_t sent_ok;
    uint32_t sent_records;
    uint32_t failed;
    char last_status[64];
    portMUX_TYPE lock;
} ni_cloud_t;

static ni_cloud_t s_cloud;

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

/* True when the write endpoint is configured. The sync is one-way, so there is
 * no second URL to fall back on: no upload URL means the layer is off. */
static bool cloud_enabled(void)
{
    char url[NI_CLOUD_URL_MAX];
    return ni_cfg_upload_url(url, sizeof(url));
}

/* Resolve the write endpoint from the config (`api_upload_url`, or the legacy
 * base + /upload). */
static bool upload_url(char *out, size_t cap)
{
    return ni_cfg_upload_url(out, cap);
}

/* Authorization + JSON headers. The token goes into the header only: it is
 * never logged and never put into a body (§八 安全). */
static void build_headers(const char *const *extra, char *auth, size_t auth_cap,
                          const char *const **out, const char **storage,
                          int storage_cap)
{
    const ni_cfg_t *c = ni_cfg_get();
    int n = 0;
    if (c != NULL && c->api_token[0] != '\0') {
        snprintf(auth, auth_cap, "Authorization: Bearer %s", c->api_token);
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
 * ni_http_result_t and fills `status`. Never logs the URL, headers or body:
 * the URL may carry a query and the headers carry the token. */
static ni_http_result_t do_request(const char *url, const char *body,
                                   size_t body_len, char *out, size_t out_cap,
                                   uint32_t max_bytes, int *status)
{
    if (url == NULL || url[0] == '\0') {
        if (status != NULL) {
            *status = 0;
        }
        return NI_HTTP_INTERNAL;
    }

    char auth[NI_CLOUD_TOKEN_MAX + 32];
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

    ni_http_req_t req;
    memset(&req, 0, sizeof(req));
    req.url = url;
    req.headers = headers;
    req.body = body;
    req.body_len = body_len;
    req.max_bytes = max_bytes;
    req.out = out;
    req.out_cap = out_cap;
    req.timeout_ms = NI_CLOUD_HTTP_TIMEOUT_MS;

    ni_http_resp_t r;
    memset(&r, 0, sizeof(r));
    const ni_http_result_t res = ni_http_fetch(&req, &r);
    if (status != NULL) {
        *status = r.status;
    }
    return res;
}

/* ------------------------------------------------------------------------- */
/* upload                                                                     */
/* ------------------------------------------------------------------------- */

/* Sends one batch of `kind` to the write endpoint. Returns true when the batch
 * was accounted for (confirmed by the server, or permanently rejected); a
 * transient failure leaves it queued and stops the flush loop. */
static bool send_batch(ni_cloud_rec_kind_t kind, uint32_t now)
{
    const ni_cfg_t *c = ni_cfg_get();
    const char *name = kind == NI_CLOUD_REC_NODE ? "nodes" : "checks";
    const uint16_t threshold = c != NULL ? c->batch_upload_size : 20u;
    const uint32_t gap = c != NULL ? c->upload_min_interval_s : 0u;

    /* Quota gates: threshold first (do not talk to the server below N
     * records), then the minimum gap between two uploads. */
    const uint16_t want = ni_cloud_batch_ready(&s_cloud.q, kind, threshold, gap, now);
    if (want == 0) {
        return false;
    }

    char url[NI_CLOUD_URL_MAX];
    if (!upload_url(url, sizeof(url))) {
        return false; /* no write endpoint configured: nothing to do */
    }

    uint16_t sent = 0;
    const int n = ni_cloud_encode_write(&s_cloud.q, kind, want,
                                       c != NULL ? c->device_name : "nodeinspector",
                                       s_cloud.req_seq + 1u, s_cloud.del,
                                       s_cloud.del_count, s_cloud.body,
                                       sizeof(s_cloud.body), &sent);
    if (n <= 0 || sent == 0) {
        /* The encoder could not fit a single record: that is a firmware bug
         * (the buffer is sized for the worst case), so drop one record and
         * move on rather than spinning on it forever. */
        ESP_LOGW(TAG, "encode failed for %s batch", name);
        set_status("encode-failed %s", name);
        ni_cloud_queue_result(&s_cloud.q, kind, 1, false, false, now);
        return false;
    }
    s_cloud.req_seq++;

    /* The response is read so the confirmation bit can be checked: a 2xx
     * without {"ok":true} is not a save, and deleting local records on it
     * would silently lose data. */
    int status = 0;
    const ni_http_result_t res = do_request(url, s_cloud.body, (size_t)n, s_cloud.resp,
                                            sizeof(s_cloud.resp),
                                            sizeof(s_cloud.resp) - 1, &status);
    const bool network_ok = res == NI_HTTP_OK || res == NI_HTTP_HTTP_ERROR;
    const ni_cloud_send_t verdict =
        ni_cloud_classify_response(status, network_ok, s_cloud.resp);

    switch (verdict) {
    case NI_CLOUD_SEND_OK:
        /* Confirmed: the records leave the ring, which is the "delete local
         * data after a successful upload" rule. The stale-history notices were
         * delivered in the same request, so they leave too. */
        ni_cloud_queue_result(&s_cloud.q, kind, sent, true, true, now);
        s_cloud.del_count = 0;
        s_cloud.sent_ok++;
        s_cloud.sent_records += sent;
        s_cloud.last_sync = now;
        set_status("ok %s=%u", name, (unsigned)sent);
        ESP_LOGI(TAG, "uploaded %u %s", (unsigned)sent, name);
        return true;
    case NI_CLOUD_SEND_RETRY:
        ni_cloud_queue_result(&s_cloud.q, kind, sent, false, true, now);
        s_cloud.failed++;
        set_status("retry %s=%u http=%d", name, (unsigned)sent, status);
        /* Warning, not error: a flaky link is expected and the records are
         * still queued. The token never appears here. */
        ESP_LOGW(TAG, "upload %s deferred (http=%d, %u queued)", name, status,
                 (unsigned)ni_cloud_queue_len(&s_cloud.q));
        return false;
    case NI_CLOUD_SEND_DROP:
    default:
        ni_cloud_queue_result(&s_cloud.q, kind, sent, false, false, now);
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
    (void)send_batch(NI_CLOUD_REC_NODE, now);
    (void)send_batch(NI_CLOUD_REC_CHECK, now);
}

/* ------------------------------------------------------------------------- */
/* heartbeat                                                                  */
/* ------------------------------------------------------------------------- */

static const char *state_name(void)
{
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    /* One table for all states (ni_state_name), so a new ni_state_t can never
     * be silently reported as IDLE. */
    return ni_state_name(snap.state);
}

static void send_heartbeat(void)
{
    char url[NI_CLOUD_URL_MAX];
    if (!upload_url(url, sizeof(url))) {
        return;
    }
    ni_cloud_heartbeat_t hb;
    memset(&hb, 0, sizeof(hb));
    const ni_cfg_t *c = ni_cfg_get();
    hb.device = c != NULL ? c->device_name : "";
    hb.firmware = ni_fw_version();
    hb.ip = ni_wifi_ip();
    hb.state = state_name();
    hb.uptime_s = now_s();
    hb.rssi = ni_wifi_rssi();
    hb.heap_kb = (uint32_t)(heap_caps_get_free_size(MALLOC_CAP_8BIT) / 1024u);
    hb.nodes_total = ni_store_node_count();
    hb.nodes_valid = ni_store_node_count_valid();
    /* queued is uint16_t already: a clamp would compare against a constant the
     * type cannot reach (-Wtype-limits). */
    hb.queue = ni_cloud_queue_len(&s_cloud.q);
    hb.sources = ni_store_source_count();
    /* 配置完全由本地后台维护，云端不再下发，因此固定报 0：让云端知道
     * 这个字段没有意义，而不是误以为设备应用过某个版本。 */
    hb.cfg_version = 0;

    char buf[NI_CLOUD_HB_MAX_BYTES];
    const int n = ni_cloud_encode_heartbeat(&hb, buf, sizeof(buf));
    if (n <= 0) {
        return;
    }
    int status = 0;
    const ni_http_result_t res = do_request(url, buf, (size_t)n, NULL, 0, 0, &status);
    if (res == NI_HTTP_OK) {
        ESP_LOGI(TAG, "heartbeat ok");
    } else {
        /* Debug level: a missed heartbeat is not worth a warning every minute. */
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
        const bool online = ni_wifi_is_connected();

        if (!cloud_enabled()) {
            /* Disabled: keep the queue (it is bounded) but send nothing. Wake
             * on the tick so enabling it via the web UI takes effect quickly. */
            vTaskDelay(pdMS_TO_TICKS(NI_CLOUD_TICK_MS));
            continue;
        }

        if (!online) {
            /* Offline: everything stays queued (§7 断网暂存). The ring drops the
             * oldest records when full, which is the documented behaviour. */
            set_status("offline: %u queued",
                       (unsigned)ni_cloud_queue_len(&s_cloud.q));
            vTaskDelay(pdMS_TO_TICKS(NI_CLOUD_TICK_MS * 2));
            continue;
        }

        /* Uploads run in IDLE as well: a device that is parked still reports
         * what it already collected. Only *checking* is gated on RUNNING. */
        flush_queues(now);

        if ((int32_t)(now - s_cloud.hb_next) >= 0) {
            const ni_cfg_t *c = ni_cfg_get();
            const uint32_t interval = c != NULL ? (c->sync_interval_s > 60 ? c->sync_interval_s : 60) : 300;
            s_cloud.hb_next = now + interval;
            /* Optional: a device that only uploads records does not need this,
             * so it costs a request only when the operator turned it on. */
            if (c != NULL && c->cloud_heartbeat_enabled) {
                send_heartbeat();
            }
        }
        vTaskDelay(pdMS_TO_TICKS(NI_CLOUD_TICK_MS));
    }
}

bool ni_cloud_start(void)
{
    if (s_cloud.started) {
        return true;
    }
    ni_cloud_queue_init(&s_cloud.q);
    s_cloud.lock = (portMUX_TYPE)portMUX_INITIALIZER_UNLOCKED;
    s_cloud.last_status[0] = '\0';
    const BaseType_t ok = xTaskCreate(cloud_task, "ni_cloud",
                                      NI_CLOUD_TASK_STACK, NULL,
                                      NI_CLOUD_TASK_PRIO, NULL);
    s_cloud.started = ok == pdPASS;
    return s_cloud.started;
}

void ni_cloud_kick(void)
{
    /* Wake by clearing the backoff; the task picks it up on the next tick. */
    s_cloud.q.next_due = 0;
}

void ni_cloud_stats(ni_cloud_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->enabled = cloud_enabled();
    out->online = ni_wifi_is_connected();
    out->sent_ok = s_cloud.sent_ok;
    out->sent_records = s_cloud.sent_records;
    out->failed = s_cloud.failed;
    out->queued = ni_cloud_queue_len(&s_cloud.q);
    out->pending_nodes = ni_cloud_queue_has(&s_cloud.q, NI_CLOUD_REC_NODE) ? 1 : 0;
    out->last_sync = s_cloud.last_sync;
    out->next_due = s_cloud.q.next_due;
    out->streak = s_cloud.q.streak;
    out->dropped = s_cloud.q.dropped;
    const ni_cfg_t *c = ni_cfg_get();
    out->threshold = c != NULL ? c->batch_upload_size : 0;
    taskENTER_CRITICAL(&s_cloud.lock);
    snprintf(out->last_status, sizeof(out->last_status), "%s",
             s_cloud.last_status);
    taskEXIT_CRITICAL(&s_cloud.lock);
}

void ni_cloud_report_check(const ni_check_record_t *rec)
{
    if (rec == NULL) {
        return;
    }
    const uint32_t before = s_cloud.q.dropped;
    ni_cloud_queue_check(&s_cloud.q, rec, now_s());
    if (s_cloud.q.dropped != before) {
        ESP_LOGW(TAG, "cloud ring full: oldest record dropped");
    }
}

void ni_cloud_report_node(const ni_known_node_t *known)
{
    if (known == NULL) {
        return;
    }
    ni_cloud_queue_node(&s_cloud.q, known, now_s());
}

void ni_cloud_note_stale(uint32_t fingerprint, uint32_t before)
{
    /* One entry per fingerprint: a later notice for the same node supersedes
     * the earlier one (the newest `before` already covers the older range). */
    uint16_t slot = NI_CLOUD_DEL_MAX;
    for (uint16_t i = 0; i < s_cloud.del_count; i++) {
        if (s_cloud.del[i].fingerprint == fingerprint) {
            slot = i;
            break;
        }
    }
    if (slot == NI_CLOUD_DEL_MAX) {
        if (s_cloud.del_count < NI_CLOUD_DEL_MAX) {
            slot = s_cloud.del_count++;
        } else {
            /* Full: drop the oldest notice rather than the newest. Losing one
             * notice only leaves stale rows on the server; blocking the new
             * ones would leave them there forever. */
            memmove(&s_cloud.del[0], &s_cloud.del[1],
                    (NI_CLOUD_DEL_MAX - 1) * sizeof(s_cloud.del[0]));
            slot = (uint16_t)(NI_CLOUD_DEL_MAX - 1);
        }
    }
    s_cloud.del[slot].fingerprint = fingerprint;
    s_cloud.del[slot].before = before;
}
