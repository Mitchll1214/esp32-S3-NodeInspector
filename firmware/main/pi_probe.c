/*
 * ProxyInspector — data-source connectivity probe (device half, ds_03).
 *
 * The web UI offers "检测" per source. This module turns that click into one
 * bounded HTTPS request and a persisted verdict, so an unreachable address is
 * found *before* the scheduler burns a fetch cycle on it.
 *
 * Why a dedicated task instead of running on the web handler:
 *   - one request in flight at a time (the radio, the TLS heap and the fetch
 *     task all prefer that), so a burst of clicks is coalesced, not raced
 *   - a probe never blocks the HTTP server: a dead host can take the whole
 *     timeout, and the admin page must stay responsive
 *   - the body is never accumulated: only the first few hundred bytes are
 *     kept for the "is there content" test, then the rest is discarded. A
 *     100 MB "subscription" therefore costs a fixed 512 bytes of RAM.
 *
 * Persistence:
 *   - the verdict lives on the source row itself (probe fields appended to
 *     the pxisrc line) so it survives a reboot with no extra file
 *   - running counters live in RAM only: they are diagnostics, and a reboot
 *     resetting them is the "还原" the operator asked for by default
 */
#include "pi_probe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "pi_config.h"
#include "pi_http_client.h"
#include "pi_store.h"
#include "pi_wifi.h"
#include "proxyinsp/probe.h"

static const char *TAG = "pi_probe";

/* One probe at a time. 8 KB is plenty: no body buffer lives on the stack. */
#define PI_PROBE_TASK_PRIO 4
#define PI_PROBE_TASK_STACK 8192
/* Idle poll: the queue is checked this often when nobody asked for anything. */
#define PI_PROBE_TICK_MS 1000
/* Per-request budget (clamped by the config's check timeout). */
#define PI_PROBE_TIMEOUT_MS 12000
#define PI_PROBE_TIMEOUT_MIN_MS 3000
#define PI_PROBE_TIMEOUT_MAX_MS 30000
/* Only this much of the body is kept: enough to tell "empty" from "has
 * content". The rest is read and dropped by the HTTP client. */
#define PI_PROBE_SNIFF_BYTES 512
/* Queued ids are a bitset over the 16-slot source table. */
#define PI_PROBE_MAX_IDS PI_MAX_SOURCES

static TaskHandle_t s_task;
static SemaphoreHandle_t s_lock;
/* Requested source ids; guarded by s_lock. */
static uint16_t s_todo[PI_PROBE_MAX_IDS];
static int s_todo_n;
/* Pending probes still to run in the current pass (task only). */
static bool s_busy;
static uint16_t s_running;
/* Counters. Written by the task, read by the web handler: a short critical
 * section rather than a mutex keeps the handler non-blocking. */
static portMUX_TYPE s_stat_mux = portMUX_INITIALIZER_UNLOCKED;
static pi_probe_stats_t s_stats;
/* Last probe outcome, for the sync-request path (/api/sources/probe). */
static volatile uint16_t s_last_id;
static volatile uint32_t s_last_seq;

/* Wall-clock seconds, 0 when the clock is not set yet. `probe_at` is shown to
 * the operator as an absolute time and formatted with `ago()` in the page, so
 * an uptime stamp would read as 1970-era on every boot. SNTP sets the clock
 * once Wi-Fi associates; before that 0 means "unknown", which the UI hides.
 * Same rule as pi_collector.c's stamp(). */
static uint32_t now_s(void)
{
    const time_t t = time(NULL);
    return t > 1600000000 ? (uint32_t)t : 0;
}

static uint32_t clamp_timeout(uint32_t ms)
{
    if (ms < PI_PROBE_TIMEOUT_MIN_MS) {
        return PI_PROBE_TIMEOUT_MIN_MS;
    }
    if (ms > PI_PROBE_TIMEOUT_MAX_MS) {
        return PI_PROBE_TIMEOUT_MAX_MS;
    }
    return ms;
}

static bool sniff_has_content(const char *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        const char c = buf[i];
        if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
            return true;
        }
    }
    return false;
}

/* Applies one verdict to the stored row. Read-modify-write so a concurrent
 * fetch outcome (status/last_fetch) is not clobbered by an older copy. */
static void store_verdict(uint16_t id, const pi_probe_result_t *r)
{
    pi_source_t row;
    if (!pi_store_source_get(id, &row)) {
        return;
    }
    row.probe_verdict = r->verdict;
    row.probe_http_status = r->http_status < 0 ? 0 : (uint16_t)r->http_status;
    row.probe_latency_ms = r->latency_ms;
    row.probe_at = r->at;
    snprintf(row.probe_reason, sizeof(row.probe_reason), "%s", r->reason);
    pi_store_source_update(id, &row);
}

/* Bumped by pi_probe_stats_clear(). A probe that was already in flight read
 * the old value before it started and its result is then NOT folded into the
 * zeroed counters: "清空统计" means zero, not "zero until the next timeout
 * lands". Its verdict is still stored on the row, because that is a fact about
 * the source rather than a counter. */
static volatile uint32_t s_stat_gen;

static uint32_t stats_gen(void)
{
    uint32_t g;
    portENTER_CRITICAL(&s_stat_mux);
    g = s_stat_gen;
    portEXIT_CRITICAL(&s_stat_mux);
    return g;
}

/* `gen` is the generation read when the probe started; a stale one is dropped. */
static void stats_add(uint32_t gen, uint8_t verdict, uint32_t latency_ms)
{
    portENTER_CRITICAL(&s_stat_mux);
    if (gen == s_stat_gen) {
        pi_probe_stats_add(&s_stats, verdict, latency_ms, now_s());
    }
    portEXIT_CRITICAL(&s_stat_mux);
}

/* Runs one probe for `id` and persists the verdict. Never on the web task. */
static void probe_one(uint16_t id)
{
    pi_probe_result_t res;
    memset(&res, 0, sizeof(res));
    /* Read before the first byte goes out: a clear during the request makes
     * this result invisible to the counters (see stats_add). */
    const uint32_t gen = stats_gen();

    pi_source_t row;
    if (!pi_store_source_get(id, &row)) {
        res.verdict = PI_PROBE_NONE;
        snprintf(res.reason, sizeof(res.reason), "source removed");
        return;
    }

    /* A local or disabled source is not dialed. A remote row that fails URL
     * validation is *not* reported as a network failure either: the address
     * was never tried, so it gets its own reason rather than a misleading
     * "unreachable". */
    const char *blocker = pi_probe_blocker(&row);
    if (blocker != NULL) {
        res.verdict = PI_PROBE_SKIPPED;
        snprintf(res.reason, sizeof(res.reason), "%.*s", 39, blocker);
        res.at = now_s();
        store_verdict(id, &res);
        stats_add(gen, res.verdict, 0);
        return;
    }

    /* The device has no link: the address cannot be judged from here, so the
     * click is answered with SKIPPED rather than blaming the source. */
    if (!pi_wifi_is_connected()) {
        res.verdict = PI_PROBE_SKIPPED;
        snprintf(res.reason, sizeof(res.reason), "device offline");
        res.at = now_s();
        store_verdict(id, &res);
        stats_add(gen, PI_PROBE_SKIPPED, 0);
        return;
    }

    char sniff[PI_PROBE_SNIFF_BYTES + 1];
    pi_http_req_t req = {
        .url = row.url,
        .headers = NULL,
        .max_bytes = PI_PROBE_SNIFF_BYTES,
        .out = sniff,
        .out_cap = sizeof(sniff),
        .timeout_ms = clamp_timeout(pi_cfg_get() != NULL ? pi_cfg_get()->check_timeout_ms
                                                         : PI_PROBE_TIMEOUT_MS),
    };
    pi_http_resp_t resp;
    memset(&resp, 0, sizeof(resp));

    const int64_t t0 = esp_timer_get_time();
    ESP_LOGI(TAG, "src %u probe", (unsigned)id);
    const pi_http_result_t hr = pi_http_fetch(&req, &resp);
    const uint32_t latency = (uint32_t)((esp_timer_get_time() - t0) / 1000LL);

    const bool tls = hr == PI_HTTP_TLS;
    /* A 304 answers "your copy is current", which for a reachability probe is
     * as good as a 2xx: the address answered. */
    int http = resp.status;
    if (hr == PI_HTTP_NOT_MODIFIED) {
        http = 200;
    }
    bool content = resp.bytes > 0 && sniff_has_content(sniff, resp.bytes);
    if (hr == PI_HTTP_NOT_MODIFIED) {
        content = true;
    }
    /* A client-side failure (DNS/connect/timeout) leaves status 0, which the
     * classifier reads as unreachable. TOO_LARGE here means "body longer than
     * the sniff window", i.e. definitely content. */
    if (hr == PI_HTTP_TOO_LARGE) {
        content = true;
    }

    const char *why = NULL;
    res.verdict = pi_probe_classify(http, tls, resp.bytes, content, &why);
    res.http_status = (int16_t)(resp.status > 0 && resp.status < 600 ? resp.status : 0);
    res.latency_ms = latency > 0xFFFFu ? 0xFFFFu : (uint16_t)latency;
    res.at = now_s();
    snprintf(res.reason, sizeof(res.reason), "%.*s", (int)sizeof(res.reason) - 1,
             why != NULL ? why : "");

    store_verdict(id, &res);
    stats_add(gen, res.verdict, latency);
    s_last_id = id;
    s_last_seq++;
    /* Host and verdict only: the URL may embed a token, so it is never logged. */
    ESP_LOGI(TAG, "src %u -> %s (%d, %ums)", (unsigned)id,
             pi_probe_verdict_name(res.verdict), (int)res.http_status,
             (unsigned)res.latency_ms);
}

/* Takes the next requested id, or 0. */
static uint16_t take_todo(void)
{
    if (s_lock == NULL) {
        return 0;
    }
    uint16_t id = 0;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_todo_n > 0) {
        id = s_todo[0];
        memmove(s_todo, s_todo + 1, (size_t)(s_todo_n - 1) * sizeof(s_todo[0]));
        s_todo_n--;
    }
    xSemaphoreGive(s_lock);
    return id;
}
static void probe_task(void *arg)
{
    (void)arg;
    for (;;) {
        const uint16_t id = take_todo();
        if (id == 0) {
            s_busy = false;
            vTaskDelay(pdMS_TO_TICKS(PI_PROBE_TICK_MS));
            continue;
        }
        s_busy = true;
        s_running = id;
        probe_one(id);
        s_running = 0;
        /* A verdict is worth surviving a power cut. The flush happens here,
         * once the queue is drained, so a burst of clicks costs one flash
         * write instead of one per probe. */
        if (s_todo_n == 0) {
            pi_store_flush();
        }
    }
}

void pi_probe_stats(pi_probe_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    portENTER_CRITICAL(&s_stat_mux);
    *out = s_stats;
    portEXIT_CRITICAL(&s_stat_mux);
}

void pi_probe_stats_clear(void)
{
    portENTER_CRITICAL(&s_stat_mux);
    pi_probe_stats_reset(&s_stats);
    /* Invalidates any probe already in flight, so it cannot add a stale
     * counter back after the operator zeroed them. */
    s_stat_gen++;
    portEXIT_CRITICAL(&s_stat_mux);
}

bool pi_probe_start(void)
{
    if (s_task != NULL) {
        return true;
    }
    if (s_lock == NULL) {
        s_lock = xSemaphoreCreateMutex();
        if (s_lock == NULL) {
            ESP_LOGE(TAG, "no mutex");
            return false;
        }
    }
    if (xTaskCreate(probe_task, "pi_probe", PI_PROBE_TASK_STACK, NULL,
                    PI_PROBE_TASK_PRIO, &s_task) != pdPASS) {
        ESP_LOGE(TAG, "probe task failed to start");
        s_task = NULL;
        return false;
    }
    return true;
}

bool pi_probe_request(uint16_t source_id)
{
    if (source_id == 0 || s_lock == NULL) {
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = false;
    /* Already queued: coalesce instead of dialing twice. */
    for (int i = 0; i < s_todo_n; i++) {
        if (s_todo[i] == source_id) {
            ok = true;
            break;
        }
    }
    if (!ok && s_todo_n < PI_PROBE_MAX_IDS) {
        s_todo[s_todo_n++] = source_id;
        ok = true;
    }
    xSemaphoreGive(s_lock);
    return ok;
}

int pi_probe_request_all(void)
{
    /* Heap, not stack: 16 rows x ~460 B (~7.4 KB) vs an 8 KB task stack.
     * See pi_sources_from_body. */
    pi_source_t *rows = malloc(PI_MAX_SOURCES * sizeof(pi_source_t));
    if (rows == NULL) {
        return 0;
    }
    const int n = pi_store_sources(rows, PI_MAX_SOURCES);
    int queued = 0;
    for (int i = 0; i < n; i++) {
        /* Local sources are listed but never dialed. */
        if (pi_source_is_local(&rows[i])) {
            continue;
        }
        if (pi_probe_request(rows[i].source_id)) {
            queued++;
        }
    }
    free(rows);
    return queued;
}

bool pi_probe_busy(void)
{
    return s_busy;
}

void pi_probe_runtime(pi_probe_runtime_t *out)
{
    if (out == NULL) {
        return;
    }
    out->busy = s_busy;
    out->running_id = s_running;
    out->queued = 0;
    if (s_lock != NULL) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        out->queued = (uint32_t)s_todo_n;
        xSemaphoreGive(s_lock);
    }
    out->last_id = s_last_id;
    out->last_seq = s_last_seq;
}
