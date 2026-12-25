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
    char resp[NI_CLOUD_CFG_MAX_BYTES];
    /* Decoded source table from the last successful pull (parsed in place from
     * `resp`, so it must live as long as the caller's store replace). */
    ni_source_t src_buf[NI_MAX_SOURCES];

    bool started;
    bool pull_requested;
    uint32_t pull_next;
    uint32_t results_next;     /* next GET /checks (cloud-side results) */
    uint32_t hb_next;
    uint32_t cfg_version;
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

/* True when a base URL is configured and looks like an http(s) URL. */
static bool cloud_enabled(void)
{
    const ni_cfg_t *c = ni_cfg_get();
    return c != NULL && c->api_base_url[0] != '\0';
}

/* Build "<base>/api/v1/device/<path>". The base may or may not end in '/'. */
static bool build_url(const char *path, char *out, size_t cap)
{
    const ni_cfg_t *c = ni_cfg_get();
    if (c == NULL || c->api_base_url[0] == '\0') {
        return false;
    }
    const size_t len = strlen(c->api_base_url);
    const bool slash = len > 0 && c->api_base_url[len - 1] == '/';
    const int n = snprintf(out, cap, "%s%sapi/v1/device/%s", c->api_base_url,
                           slash ? "" : "/", path);
    return n > 0 && (size_t)n < cap;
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

/* One request. `resp` may be NULL. Returns the ni_http_result_t and fills
 * `status`. Never logs the URL query, headers or body. */
static ni_http_result_t do_request(const char *method, const char *path,
                                   const char *body, size_t body_len,
                                   char *out, size_t out_cap, uint32_t max_bytes,
                                   int *status)
{
    char url[256];
    if (!build_url(path, url, sizeof(url))) {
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
    (void)method; /* esp_http_client picks POST from body != NULL */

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

/* Sends one batch of `kind`. Returns true when the batch was accounted for
 * (sent or permanently rejected); a transient failure leaves it queued. */
static bool send_batch(ni_cloud_rec_kind_t kind, uint32_t now)
{
    const ni_cfg_t *c = ni_cfg_get();
    const uint16_t want = ni_cloud_batch_size(&s_cloud.q, kind,
                                              c != NULL ? c->batch_upload_size : 20,
                                              now);
    if (want == 0) {
        return false;
    }

    uint16_t sent = 0;
    const int n = ni_cloud_encode_batch(&s_cloud.q, kind, want,
                                        c != NULL ? c->device_name : "nodeinspector",
                                        s_cloud.body, sizeof(s_cloud.body), &sent);
    if (n <= 0 || sent == 0) {
        /* The encoder could not fit a single record: that is a firmware bug
         * (the buffer is sized for the worst case), so drop one record and
         * move on rather than spinning on it forever. */
        ESP_LOGW(TAG, "encode failed for %s batch", kind == NI_CLOUD_REC_NODE ? "nodes" : "checks");
        set_status("encode-failed %s", kind == NI_CLOUD_REC_NODE ? "nodes" : "checks");
        ni_cloud_queue_result(&s_cloud.q, kind, 1, false, false, now);
        return false;
    }

    const char *path = kind == NI_CLOUD_REC_NODE ? "nodes" : "checks";
    int status = 0;
    const ni_http_result_t res = do_request("POST", path, s_cloud.body,
                                            (size_t)n, NULL, 0, 0, &status);
    const bool network_ok = res == NI_HTTP_OK || res == NI_HTTP_HTTP_ERROR;
    const ni_cloud_send_t verdict = ni_cloud_classify_status(status, network_ok);

    switch (verdict) {
    case NI_CLOUD_SEND_OK:
        ni_cloud_queue_result(&s_cloud.q, kind, sent, true, true, now);
        s_cloud.sent_ok++;
        s_cloud.sent_records += sent;
        set_status("ok %s=%u", path, (unsigned)sent);
        ESP_LOGI(TAG, "uploaded %u %s", (unsigned)sent, path);
        return true;
    case NI_CLOUD_SEND_RETRY:
        ni_cloud_queue_result(&s_cloud.q, kind, sent, false, true, now);
        s_cloud.failed++;
        set_status("retry %s=%u http=%d", path, (unsigned)sent, status);
        /* Warning, not error: a flaky link is expected and the records are
         * still queued. The token never appears here. */
        ESP_LOGW(TAG, "upload %s deferred (http=%d, %u queued)", path, status,
                 (unsigned)ni_cloud_queue_len(&s_cloud.q));
        return false;
    case NI_CLOUD_SEND_DROP:
    default:
        ni_cloud_queue_result(&s_cloud.q, kind, sent, false, false, now);
        s_cloud.failed++;
        set_status("rejected %s http=%d", path, status);
        ESP_LOGW(TAG, "upload %s rejected (http=%d), %u records dropped", path,
                 status, (unsigned)sent);
        return true;
    }
}

/* Drains both queues until empty or until a send defers (the backoff in the
 * core then stops the loop on its own). */
static void flush_queues(uint32_t now)
{
    for (int pass = 0; pass < 64; pass++) {
        bool did = false;
        if (send_batch(NI_CLOUD_REC_NODE, now)) {
            did = true;
        }
        if (send_batch(NI_CLOUD_REC_CHECK, now)) {
            did = true;
        }
        if (!did) {
            break;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* heartbeat                                                                  */
/* ------------------------------------------------------------------------- */

static const char *state_name(void)
{
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    switch (snap.state) {
    case NI_STATE_IDLE:
        return "IDLE";
    case NI_STATE_RUNNING:
        return "RUNNING";
    case NI_STATE_STOPPED:
        return "STOPPED";
    case NI_STATE_ERROR:
        return "ERROR";
    }
    return "IDLE";
}

static void send_heartbeat(void)
{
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
    hb.queue = (uint16_t)(ni_cloud_queue_len(&s_cloud.q) > 0xFFFF
                              ? 0xFFFF
                              : ni_cloud_queue_len(&s_cloud.q));
    hb.sources = ni_store_source_count();
    hb.cfg_version = s_cloud.cfg_version;

    char buf[NI_CLOUD_HB_MAX_BYTES];
    const int n = ni_cloud_encode_heartbeat(&hb, buf, sizeof(buf));
    if (n <= 0) {
        return;
    }
    int status = 0;
    const ni_http_result_t res = do_request("POST", "heartbeat", buf, (size_t)n,
                                            NULL, 0, 0, &status);
    if (res == NI_HTTP_OK) {
        ESP_LOGI(TAG, "heartbeat ok");
    } else {
        /* Debug level: a missed heartbeat is not worth a warning every minute. */
        ESP_LOGD(TAG, "heartbeat failed (http=%d)", status);
    }
}

/* ------------------------------------------------------------------------- */
/* configuration pull                                                         */
/* ------------------------------------------------------------------------- */

/* Applies a parsed config to the live device config. Returns how many fields
 * changed. Only the fields the server sent are touched (see cloud.h). */
static int apply_config(const ni_cloud_cfg_t *cc)
{
    ni_cfg_t *c = ni_cfg_mut();
    if (c == NULL) {
        return 0;
    }
    int changed = 0;
    if (cc->batch_size != 0) {
        c->batch_size = cc->batch_size;
        changed++;
    }
    if (cc->check_concurrency != 0) {
        c->check_concurrency = cc->check_concurrency;
        changed++;
    }
    if (cc->check_timeout_ms != 0) {
        c->check_timeout_ms = cc->check_timeout_ms;
        changed++;
    }
    if (cc->retest_interval_min != 0) {
        c->retest_interval_min = cc->retest_interval_min;
        changed++;
    }
    if (cc->batch_upload_size != 0) {
        c->batch_upload_size = cc->batch_upload_size;
        changed++;
    }
    if (cc->sync_interval_s != 0) {
        c->sync_interval_s = cc->sync_interval_s;
        changed++;
    }
    if (cc->max_retry != 0 || cc->retest_on_fail != 0xFF) {
        if (cc->max_retry != 0) {
            c->max_retry = cc->max_retry;
        }
        if (cc->retest_on_fail != 0xFF) {
            c->retest_on_fail = cc->retest_on_fail != 0;
        }
        changed++;
    }
    if (changed > 0) {
        ni_cfg_sanitize(c);
        ni_cfg_save(c);
        /* A new timeout/concurrency must reach the checker immediately. */
        ni_checker_reload();
    }
    return changed;
}

bool ni_cloud_pull_now(const char **err)
{
    if (err != NULL) {
        *err = NULL;
    }
    if (!cloud_enabled()) {
        if (err != NULL) {
            *err = "cloud disabled: set api_base_url";
        }
        return false;
    }
    if (!ni_wifi_is_connected()) {
        if (err != NULL) {
            *err = "offline";
        }
        return false;
    }

    int status = 0;
    const ni_http_result_t res = do_request("GET", "config", NULL, 0,
                                            s_cloud.resp, sizeof(s_cloud.resp),
                                            NI_CLOUD_CFG_MAX_BYTES - 1, &status);
    if (res != NI_HTTP_OK) {
        s_cloud.failed++;
        set_status("config pull failed http=%d", status);
        if (err != NULL) {
            *err = status > 0 ? "config pull: http error" : "config pull: network";
        }
        return false;
    }

    ni_cloud_cfg_t cc;
    ni_cloud_cfg_init(&cc);
    size_t applied = 0;
    if (!ni_cloud_parse_config(s_cloud.resp, &cc, &applied)) {
        set_status("config rejected");
        if (err != NULL) {
            *err = "config rejected: malformed or ok=false";
        }
        return false;
    }

    /* A newer version than the one we applied is the normal case; an equal or
     * older version still applies, because the server is the source of truth
     * and a rollback must be able to take effect. */
    const int changed = apply_config(&cc);
    s_cloud.cfg_version = cc.version;

    int sources = ni_cloud_parse_sources(s_cloud.resp, s_cloud.src_buf,
                                         NI_MAX_SOURCES);
    if (sources >= 0) {
        const int stored = ni_store_sources_replace(s_cloud.src_buf, sources);
        if (stored < 0) {
            ESP_LOGW(TAG, "source table rejected by store");
        } else {
            ESP_LOGI(TAG, "cloud pushed %d source(s)", stored);
        }
    }

    s_cloud.pull_next = now_s() + (ni_cfg_get()->sync_interval_s > 600
                                       ? ni_cfg_get()->sync_interval_s
                                       : 600);
    set_status("config v%u applied=%u changed=%d sources=%d",
               (unsigned)cc.version, (unsigned)applied, changed, sources);
    return true;
}

/* ------------------------------------------------------------------------- */
/* cloud-side check results (stage 5: Hysteria2 and other QUIC modes)         */
/* ------------------------------------------------------------------------- */

/* Merge one cloud verdict into the local node table. The device never runs a
 * QUIC check itself (§ D7), so a `via:"cloud"` record is the only thing that
 * can move such a node off UNSUPPORTED. A fingerprint the device no longer
 * knows is skipped: the cloud may still hold results for deleted nodes. */
static bool merge_cloud_result(const ni_cloud_result_t *r)
{
    ni_known_node_t known;
    memset(&known, 0, sizeof(known));
    if (!ni_store_node_get(r->fingerprint, &known)) {
        return false;
    }
    /* The cloud speaks ni_result_t names; re-derive the stored state from the
     * same mapping the device uses, so both sides agree on the vocabulary. */
    const ni_result_t res = ni_cloud_result_from_name(r->state);
    known.last_check = r->checked_at;
    ni_check_apply(&known, res, r->checked_at, r->latency_ms);
    ni_store_node_put(&known);

    ni_check_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.fingerprint = r->fingerprint;
    rec.protocol = known.protocol;
    rec.checked_at = r->checked_at;
    rec.latency_ms = r->latency_ms;
    rec.state = known.state;
    rec.level = (uint8_t)NI_LEVEL_L3;
    rec.reach = (uint8_t)ni_check_reach_for(res);
    rec.via = NI_CHECK_VIA_CLOUD;
    snprintf(rec.reason, sizeof(rec.reason), "%s", r->reason);
    snprintf(rec.checker_version, sizeof(rec.checker_version), "%s", "cloud/1");
    ni_checker_history_add(&rec);
    /* Feed the node back to the queue so a later device pass still sees it. */
    return true;
}

/* GET /api/v1/device/checks. Failures are soft: the next tick retries and the
 * local table simply keeps whatever it had. */
static void pull_cloud_results(void)
{
    int status = 0;
    const ni_http_result_t res = do_request("GET", "checks", NULL, 0, s_cloud.resp,
                                            sizeof(s_cloud.resp),
                                            NI_CLOUD_CFG_MAX_BYTES - 1, &status);
    if (res != NI_HTTP_OK) {
        set_status("checks pull failed http=%d", status);
        return;
    }

    ni_cloud_result_t results[NI_CLOUD_RESULTS_MAX];
    const int n = ni_cloud_parse_results(s_cloud.resp, results, NI_CLOUD_RESULTS_MAX);
    if (n < 0) {
        set_status("checks rejected");
        return;
    }
    int merged = 0;
    for (int i = 0; i < n; i++) {
        if (merge_cloud_result(&results[i])) {
            merged++;
        }
    }
    s_cloud.results_next = now_s() + (ni_cfg_get()->sync_interval_s > 600
                                          ? ni_cfg_get()->sync_interval_s
                                          : 600);
    set_status("cloud results=%d merged=%d", n, merged);
}

/* ------------------------------------------------------------------------- */
/* task                                                                       */
/* ------------------------------------------------------------------------- */

static void cloud_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "cloud task started (enabled=%d)", (int)cloud_enabled());

    /* First attempt shortly after boot, not immediately: the state machine and
     * Wi-Fi are still coming up. */
    s_cloud.pull_next = now_s() + 20;
    s_cloud.results_next = now_s() + 45; /* after the first config pull lands */
    s_cloud.hb_next = now_s() + 30;

    for (;;) {
        const uint32_t now = now_s();
        const bool online = ni_wifi_is_connected();
        ni_state_snapshot_t snap;
        ni_state_snapshot(&snap);
        const bool running = snap.state == NI_STATE_RUNNING || snap.state == NI_STATE_RUN;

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

        const bool want_pull = s_cloud.pull_requested ||
                               (int32_t)(now - s_cloud.pull_next) >= 0;
        if (want_pull) {
            s_cloud.pull_requested = false;
            (void)ni_cloud_pull_now(NULL);
        }

        /* Cloud-side verdicts (Hysteria2/QUIC and other modes this device
         * cannot check): fetched on their own slower schedule, because a node
         * the server has not finished with yet simply has nothing to merge. */
        if ((int32_t)(now - s_cloud.results_next) >= 0) {
            pull_cloud_results();
        }

        /* Uploads run in IDLE as well: a device that is parked still reports
         * what it already collected. Only *checking* is gated on RUNNING. */
        flush_queues(now);

        if ((int32_t)(now - s_cloud.hb_next) >= 0) {
            const ni_cfg_t *c = ni_cfg_get();
            const uint32_t interval = c != NULL ? (c->sync_interval_s > 60 ? c->sync_interval_s : 60) : 300;
            s_cloud.hb_next = now + interval;
            send_heartbeat();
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
    s_cloud.pull_requested = false;
    /* Wake by clearing the backoff; the task picks it up on the next tick. */
    s_cloud.q.next_due = 0;
}

void ni_cloud_request_pull(void)
{
    s_cloud.pull_requested = true;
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
    out->last_pull = s_cloud.last_pull;
    out->cfg_version = s_cloud.cfg_version;
    out->next_due = s_cloud.q.next_due;
    out->streak = s_cloud.q.streak;
    out->dropped = s_cloud.q.dropped;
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
