/*
 * ProxyInspector — 二次信息更新 task (stage 3.6). See pi_enrich_task.h.
 *
 * The I/O half of the enrichment feature. Every decision (what a geojs body
 * means, the Chinese wording, what counts as an exit address) lives in
 * proxyinsp_core/enrich.c and is host-tested; this file only performs the two
 * requests and owns the task.
 *
 * Pass model
 *   A full pass starts PI_ENRICH_IDLE_S seconds after the checker reports no
 *   claimable work (it is armed, online and its scheduler has nothing due),
 *   or immediately when the operator asks for one. It walks the node table
 *   for every VALID row still 待更新 (no data yet) and refreshes one at a
 *   time: exit address through the proxy's own tunnel, then the geojs city /
 *   country record over direct HTTPS. Rows already answered or marked 获取失败
 *   are left alone — the operator can click the 位置 cell of any row to
 *   refresh that one row on demand (pi_enrich_request_one()).
 *
 * Never in the way
 *   The two requests per row run on this low-priority task, never on the
 *   checker: a slow echo service, a dead geojs endpoint or a hanging proxy
 *   marks the row 获取失败 and moves on, it never delays or stops a check.
 *   A pass yields right away if the checker becomes busy again.
 *
 * Run policy
 *   - always on: get.geojs.io is free and keyless, there is nothing to
 *     configure and no switch to forget
 *   - nothing runs while the device is offline: the row is left as it was
 *   - a single-row request runs even when the checker is idle/unarmed, as
 *     long as Wi-Fi is connected
 *
 * Memory: one row scratch array, one fingerprint snapshot, one body buffer,
 * one echo buffer, all allocated once (PSRAM first). Nothing grows with the
 * node count.
 */
#include "pi_enrich_task.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "pi_checker.h"
#include "pi_checker_exec.h"
#include "pi_http_client.h"
#include "pi_store.h"
#include "pi_wifi.h"
#include "proxyinsp/enrich.h"

static const char *TAG = "pi_enrich";

/* Lower than the checker, the downloader and the web server: enrichment is
 * the least urgent work on the device. The stack matches the checker's: a
 * lookup opens a TLS session (to the proxy or to geojs), whose handshake is
 * the deepest frame this task ever runs. */
#define PI_ENRICH_TASK_PRIO 2
#define PI_ENRICH_TASK_STACK 12288
/* Pause between two rows of a pass: let the Wi-Fi stack and the checker
 * breathe between lookups. */
#define PI_ENRICH_PAUSE_MS 100u
/* Longest URI we fetch out of seen.dat (same bound the web layer uses). */
#define PI_ENRICH_URI_MAX 512u
/* Echo reply cap. Cloudflare's trace is ~300 bytes, a bare address body is
 * under 46; anything much larger is not an echo answer. */
#define PI_ENRICH_ECHO_MAX 512u
/* Queued single-row requests. An operator can click a page of rows quickly;
 * one slot per distinct fingerprint, oldest dropped when full. */
#define PI_ENRICH_ONE_MAX 32u

/* Echo services, tried in this order THROUGH the proxy's tunnel (plain HTTP,
 * port 80). The first one that yields an address wins. Formats:
 *   api.ipify.org        whole body is the address
 *   www.cloudflare.com   "key=value" lines, ip= is the address */
static const struct {
    const char *host;
    const char *path;
} s_echo_services[] = {
    {"api.ipify.org", "/"},
    {"www.cloudflare.com", "/cdn-cgi/trace"},
};

static TaskHandle_t s_task;
static SemaphoreHandle_t s_lock;
static bool s_started;
static volatile bool s_request;

/* Counters. Written by the task, read by the web handlers (under s_lock). */
static pi_enrich_stats_t s_stats;
static bool s_single; /* a single-row update is running right now */

/* Row scratch: one PSRAM array plus a fingerprint snapshot, allocated once
 * and reused by every pass. */
static pi_proxy_row_t *s_rows;
static int s_rows_cap;
static uint32_t *s_fps;

/* Request scratch owned by the task: geojs body, echo body, URL and URI. */
static char *s_body;
static char *s_echo;
static char s_url[512];
static char s_uri[PI_ENRICH_URI_MAX + 1];

/* Single-row request queue. */
static uint32_t s_one[PI_ENRICH_ONE_MAX];
static uint8_t s_one_head;
static uint8_t s_one_count;

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000LL);
}

static void lock(void)
{
    if (s_lock != NULL) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
    }
}

static void unlock(void)
{
    if (s_lock != NULL) {
        xSemaphoreGive(s_lock);
    }
}

static void *psram_alloc(size_t bytes)
{
    void *p = heap_caps_malloc(bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    return p != NULL ? p : malloc(bytes);
}

/* Allocate the scratch once. Caller holds s_lock (heap_caps_malloc is
 * thread-safe, but the lazily-allocated globals must not race). */
static bool rows_ready(void)
{
    if (s_rows == NULL) {
        s_rows_cap = (int)PI_STORE_MAX_NODES;
        s_rows = (pi_proxy_row_t *)psram_alloc((size_t)s_rows_cap *
                                               sizeof(pi_proxy_row_t));
        if (s_rows == NULL) {
            s_rows_cap = 512;
            s_rows = (pi_proxy_row_t *)psram_alloc((size_t)s_rows_cap *
                                                   sizeof(pi_proxy_row_t));
        }
        if (s_rows == NULL) {
            ESP_LOGE(TAG, "no memory for the node scratch");
            s_rows_cap = 0;
            return false;
        }
    }
    if (s_fps == NULL) {
        s_fps = (uint32_t *)psram_alloc((size_t)s_rows_cap * sizeof(uint32_t));
        if (s_fps == NULL) {
            ESP_LOGE(TAG, "no memory for the fingerprint scratch");
            return false;
        }
    }
    if (s_body == NULL) {
        s_body = (char *)psram_alloc(PI_ENRICH_BODY_MAX + 1);
        if (s_body == NULL) {
            ESP_LOGE(TAG, "no memory for the response buffer");
            return false;
        }
    }
    if (s_echo == NULL) {
        s_echo = (char *)psram_alloc(PI_ENRICH_ECHO_MAX);
        if (s_echo == NULL) {
            ESP_LOGE(TAG, "no memory for the echo buffer");
            return false;
        }
    }
    return true;
}

/* --- request halves ------------------------------------------------------- */

/* Step 1: the exit address, read through the proxy's own tunnel. `uri` is the
 * stored proxy line; `ip` receives the address on success. */
static bool fetch_exit_ip(const char *uri, size_t uri_len, char *ip, size_t ip_cap)
{
    ip[0] = '\0';
    for (size_t i = 0; i < sizeof(s_echo_services) / sizeof(s_echo_services[0]);
         i++) {
        size_t blen = 0;
        if (!pi_exec_tunnel_http_line(uri, uri_len, s_echo_services[i].host,
                                      s_echo_services[i].path,
                                      PI_ENRICH_TIMEOUT_MS, s_echo,
                                      PI_ENRICH_ECHO_MAX, &blen)) {
            continue;
        }
        if (pi_enrich_exit_ip(s_echo, blen, ip, ip_cap)) {
            return true;
        }
    }
    return false;
}

/* Step 2: the geojs record for one address, direct HTTPS. Returns true when
 * the body decoded into `out` (out->state is OK then). */
static bool geo_lookup(const char *ip, pi_enrich_info_t *out)
{
    const int n = snprintf(s_url, sizeof(s_url), "%s%s%s", PI_ENRICH_GEO_PREFIX,
                           ip, PI_ENRICH_GEO_SUFFIX);
    if (n < 0 || (size_t)n >= sizeof(s_url)) {
        return false;
    }
    static const char *accept = "Accept: application/json";
    const char *headers[2] = {accept, NULL};

    pi_http_req_t req;
    memset(&req, 0, sizeof(req));
    req.url = s_url;
    req.headers = headers;
    req.max_bytes = PI_ENRICH_BODY_MAX;
    req.out = s_body;
    req.out_cap = PI_ENRICH_BODY_MAX + 1;
    req.timeout_ms = PI_ENRICH_TIMEOUT_MS;

    pi_http_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    if (pi_http_fetch(&req, &resp) != PI_HTTP_OK) {
        return false;
    }
    return pi_enrich_parse(s_body, resp.bytes, out);
}

/* --- one row -------------------------------------------------------------- */

/* Write the decoded answer onto the row. */
static void apply_info(pi_proxy_row_t *row, const pi_enrich_info_t *info)
{
    row->enrich_state = (uint8_t)info->state;
    row->enrich_at = info->at;
    snprintf(row->enrich_country, sizeof(row->enrich_country), "%s", info->country);
    snprintf(row->enrich_cc, sizeof(row->enrich_cc), "%s", info->cc);
    snprintf(row->enrich_city, sizeof(row->enrich_city), "%s", info->city);
}

/* Mark a row 获取失败: no data, just the attempt timestamp so the UI can say
 * when it tried. The operator can click the row to try again. */
static void mark_error(pi_proxy_row_t *row)
{
    row->enrich_state = (uint8_t)PI_ENRICH_STATE_ERROR;
    row->enrich_at = now_s();
    row->enrich_country[0] = '\0';
    row->enrich_cc[0] = '\0';
    row->enrich_city[0] = '\0';
}

/* Refresh one stored row: tunnel echo -> geojs -> write back. Returns true
 * when the row now holds a fresh answer, false when it was marked 获取失败
 * (or the row is gone / no longer VALID). Caller must not hold s_lock. */
static bool update_one(uint32_t fp)
{
    pi_proxy_row_t row;
    if (!pi_store_node_get(fp, &row)) {
        return false;
    }
    if (row.state != PI_CHECK_VALID) {
        return false;
    }

    pi_enrich_info_t info;
    memset(&info, 0, sizeof(info));
    bool ok = false;
    size_t uri_len = 0;
    if (pi_store_seen_uri(fp, s_uri, sizeof(s_uri), &uri_len)) {
        char exit_ip[PI_ENRICH_IP_MAX];
        exit_ip[0] = '\0';
        if (fetch_exit_ip(s_uri, uri_len, exit_ip, sizeof(exit_ip)) &&
            geo_lookup(exit_ip, &info)) {
            ok = true;
        }
    }

    /* Re-read: a check may have rewritten the row while the two requests
     * were in flight, and this write must not undo its verdict. */
    if (!pi_store_node_get(fp, &row)) {
        return false;
    }
    if (row.state != PI_CHECK_VALID) {
        return false;
    }
    if (ok) {
        info.at = now_s();
        apply_info(&row, &info);
    } else {
        mark_error(&row);
    }
    pi_store_node_put(&row);
    return ok;
}

/* True while the checker is armed and its scheduler still has work: a full
 * pass yields the radio to it instead of delaying a verdict. */
static bool checker_busy(void)
{
    if (!pi_checker_active()) {
        return false;
    }
    pi_checker_stats_t st;
    memset(&st, 0, sizeof(st));
    pi_checker_stats(&st);
    return st.due > 0u;
}

/* True when the checker is armed, online, and has nothing claimable. */
static bool checker_idle(void)
{
    return pi_checker_active() && pi_wifi_is_connected() && !checker_busy();
}

/* --- pass ----------------------------------------------------------------- */

/* Whether a row still needs its first answer: VALID and never looked up.
 * ERROR rows are only retried on an explicit click, so a dead endpoint can
 * never turn the idle loop into a hot retry loop over the whole table. */
static bool needs_first_lookup(const pi_proxy_row_t *r)
{
    return r->state == PI_CHECK_VALID &&
           r->enrich_state == (uint8_t)PI_ENRICH_STATE_PENDING;
}

/* One full pass over the 待更新 rows. Returns how many rows it attempted. */
static uint32_t run_pass(void)
{
    lock();
    const bool ready = rows_ready();
    unlock();
    if (!ready) {
        return 0;
    }

    lock();
    const int rows = pi_store_nodes(s_rows, s_rows_cap);
    uint32_t todo = 0;
    for (int i = 0; i < rows; i++) {
        s_fps[i] = s_rows[i].fingerprint;
        if (needs_first_lookup(&s_rows[i])) {
            todo++;
        }
    }
    s_stats.running = true;
    s_stats.total = todo;
    s_stats.done = 0;
    s_stats.ok = 0;
    s_stats.failed = 0;
    s_stats.last_reason[0] = '\0';
    unlock();

    uint32_t done = 0;
    uint32_t ok = 0;
    uint32_t failed = 0;
    const char *reason = "";

    for (int i = 0; i < rows; i++) {
        if (!pi_wifi_is_connected()) {
            reason = "设备离线";
            break;
        }
        if (!pi_checker_active()) {
            reason = "检测已停止";
            break;
        }
        if (checker_busy()) {
            /* The checker has work again: yield the radio back to it and
             * pick the rest up after it settles. */
            reason = "检测进行中";
            break;
        }
        pi_proxy_row_t row;
        if (!pi_store_node_get(s_fps[i], &row)) {
            continue; /* deleted meanwhile */
        }
        if (!needs_first_lookup(&row)) {
            continue; /* answered, failed or re-checked since the snapshot */
        }
        const bool good = update_one(s_fps[i]);
        done++;
        if (good) {
            ok++;
        } else {
            failed++;
        }
        lock();
        s_stats.done = done;
        s_stats.ok = ok;
        s_stats.failed = failed;
        unlock();
        vTaskDelay(pdMS_TO_TICKS(PI_ENRICH_PAUSE_MS));
    }

    lock();
    s_stats.running = false;
    s_stats.done = done;
    s_stats.ok = ok;
    s_stats.failed = failed;
    s_stats.last_s = now_s();
    snprintf(s_stats.last_reason, sizeof(s_stats.last_reason), "%s", reason);
    if (reason[0] != '\0') {
        s_stats.stops++;
    }
    unlock();
    if (reason[0] != '\0') {
        ESP_LOGW(TAG, "pass stopped after %u lookups: %s", (unsigned)done, reason);
    } else {
        ESP_LOGI(TAG, "pass finished: %u lookups (%u ok, %u failed)",
                 (unsigned)done, (unsigned)ok, (unsigned)failed);
    }
    return done;
}

/* --- single-row queue ----------------------------------------------------- */

static bool one_pop(uint32_t *fp)
{
    bool got = false;
    lock();
    if (s_one_count > 0) {
        *fp = s_one[s_one_head];
        s_one_head = (uint8_t)((s_one_head + 1u) % PI_ENRICH_ONE_MAX);
        s_one_count--;
        got = true;
    }
    unlock();
    return got;
}

/* --- task ----------------------------------------------------------------- */

static void enrich_task(void *arg)
{
    (void)arg;
    uint32_t idle_since = 0;
    for (;;) {
        /* Operator-driven: a single-row click runs first and right away, even
         * while the checker is idle (or stopped). */
        uint32_t fp = 0;
        if (one_pop(&fp)) {
            lock();
            const bool ready = rows_ready();
            unlock();
            if (ready && pi_wifi_is_connected()) {
                lock();
                s_single = true;
                unlock();
                (void)update_one(fp);
                lock();
                s_single = false;
                unlock();
            }
            idle_since = 0;
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }

        if (s_request) {
            s_request = false;
            idle_since = 0;
            if (pi_wifi_is_connected()) {
                (void)run_pass();
            }
            continue;
        }

        const uint32_t t = now_s();
        if (checker_idle()) {
            if (idle_since == 0) {
                idle_since = t != 0 ? t : 1;
            }
            if ((uint32_t)(t - idle_since) >= PI_ENRICH_IDLE_S) {
                idle_since = 0;
                (void)run_pass();
                continue;
            }
        } else {
            idle_since = 0;
        }
        vTaskDelay(pdMS_TO_TICKS(PI_ENRICH_TICK_MS));
    }
}

bool pi_enrich_start(void)
{
    if (s_started) {
        return true;
    }
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) {
        return false;
    }
    memset(&s_stats, 0, sizeof(s_stats));
    if (xTaskCreate(enrich_task, "pi_enrich", PI_ENRICH_TASK_STACK, NULL,
                    PI_ENRICH_TASK_PRIO, &s_task) != pdPASS) {
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return false;
    }
    s_started = true;
    ESP_LOGI(TAG, "enrichment task started");
    return true;
}

bool pi_enrich_request(void)
{
    if (!s_started) {
        return false;
    }
    s_request = true;
    return true;
}

bool pi_enrich_request_one(uint32_t fingerprint)
{
    if (!s_started || fingerprint == 0) {
        return false;
    }
    bool ok = true;
    lock();
    bool queued = false;
    for (uint8_t i = 0; i < s_one_count; i++) {
        if (s_one[(s_one_head + i) % PI_ENRICH_ONE_MAX] == fingerprint) {
            queued = true;
            break;
        }
    }
    if (!queued) {
        if (s_one_count < PI_ENRICH_ONE_MAX) {
            s_one[(s_one_head + s_one_count) % PI_ENRICH_ONE_MAX] = fingerprint;
            s_one_count++;
        } else {
            ok = false;
        }
    }
    unlock();
    return ok;
}

void pi_enrich_stats(pi_enrich_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    lock();
    *out = s_stats;
    out->running = s_stats.running || s_single;
    uint32_t pending = 0;
    if (rows_ready()) {
        const int rows = pi_store_nodes(s_rows, s_rows_cap);
        for (int i = 0; i < rows; i++) {
            if (needs_first_lookup(&s_rows[i])) {
                pending++;
            }
        }
    }
    unlock();
    out->pending = pending;
}

bool pi_enrich_busy(void)
{
    bool busy = false;
    lock();
    busy = s_stats.running || s_single;
    unlock();
    return busy;
}
