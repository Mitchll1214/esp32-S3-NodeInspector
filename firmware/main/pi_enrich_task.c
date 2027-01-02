/*
 * ProxyInspector — 二次信息更新 task (stage 3.6). See pi_enrich_task.h.
 *
 * The I/O half of the enrichment feature: build the request, look up one
 * exit address, store the decoded answer on the node row. Every decision
 * (what a response means, the Chinese wording, the per-minute budget) lives
 * in proxyinsp_core/enrich.c and is host-tested.
 *
 * Pass model
 *   A pass starts when the switch is on, a key is set, the device is online,
 *   and either the operator asked for one explicitly or the checker has
 *   finished (no claimable work left for PI_ENRICH_IDLE_S seconds). It then
 *   walks the node table in insertion order, looking up every VALID row that
 *   has no exit data yet, at most PI_ENRICH_LIMIT_PER_MIN requests per rolling
 *   minute. The pass ends when the table is exhausted, the budget runs out for
 *   good (a bad key / exhausted quota), the switch is turned off, or the
 *   operator stops the run.
 *
 * Why after the pass instead of per node — see the header: 60 lookups/min is
 * shared by every caller of the key, and interleaving would stretch the check
 * pass and leave a random subset updated on a stop.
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
#include "pi_config.h"
#include "pi_http_client.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_wifi.h"
#include "proxyinsp/enrich.h"

static const char *TAG = "pi_enrich";

/* Lower than the checker and the downloader: enrichment is the least urgent
 * work on the device. */
#define PI_ENRICH_TASK_PRIO 2
#define PI_ENRICH_TASK_STACK 8192
/* Wake-up while idle. A pass is only ever started from here, so this is the
 * latency between "the check pass finished" and "enrichment starts". */
#define PI_ENRICH_IDLE_S 5u
/* A failed lookup is retried on a later pass, but not before this long: a
 * service that is down must not turn into a hot loop over the whole table. */
#define PI_ENRICH_RETRY_MIN_S 300u
#define PI_ENRICH_RETRY_MAX_S 3600u
/* Lookups per pass before the task yields the radio back to the checker even
 * if the budget would allow more. Keeps a long pass from monopolising Wi-Fi. */
#define PI_ENRICH_PAUSE_MS 250

static TaskHandle_t s_task;
static SemaphoreHandle_t s_lock;
static bool s_started;
static volatile bool s_request;

/* Counters. Written by the task, read by the web handlers. */
static pi_enrich_stats_t s_stats;

/* Rows scratch: one PSRAM array, allocated once, reused by every pass. */
static pi_proxy_row_t *s_rows;
static int s_rows_cap;

/* Request scratch: the body buffer and the URL both live for the whole task. */
static char *s_body;
static char s_url[512];

/* Per-fingerprint retry gate: a lookup that failed is not attempted again
 * before its backoff expired. Bounded ring — a node that is not in it has no
 * pending retry, which is the common case. */
#define PI_ENRICH_RETRY_RING 256u
static struct {
    uint32_t fp;
    uint32_t at;   /* earliest next attempt */
    uint16_t fails; /* consecutive failures, drives the backoff */
} s_retry[PI_ENRICH_RETRY_RING];
static uint16_t s_retry_next;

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

/* Earliest next attempt for this fingerprint, 0 when it may be tried now. */
static uint32_t retry_at(uint32_t fp)
{
    for (size_t i = 0; i < PI_ENRICH_RETRY_RING; i++) {
        if (s_retry[i].fp == fp) {
            return s_retry[i].at;
        }
    }
    return 0;
}

/* Record a failure and compute the next attempt time (exponential backoff,
 * capped). Called from the task only. */
static void retry_note(uint32_t fp, uint32_t now)
{
    size_t slot = PI_ENRICH_RETRY_RING;
    for (size_t i = 0; i < PI_ENRICH_RETRY_RING; i++) {
        if (s_retry[i].fp == fp) {
            slot = i;
            break;
        }
    }
    if (slot == PI_ENRICH_RETRY_RING) {
        slot = s_retry_next;
        s_retry_next = (uint16_t)((s_retry_next + 1u) % PI_ENRICH_RETRY_RING);
        s_retry[slot].fp = fp;
        s_retry[slot].fails = 0;
    }
    if (s_retry[slot].fails < 16u) {
        s_retry[slot].fails++;
    }
    uint32_t delay = PI_ENRICH_RETRY_MIN_S;
    for (uint16_t i = 1; i < s_retry[slot].fails && delay < PI_ENRICH_RETRY_MAX_S; i++) {
        delay *= 2u;
    }
    if (delay > PI_ENRICH_RETRY_MAX_S) {
        delay = PI_ENRICH_RETRY_MAX_S;
    }
    s_retry[slot].at = now + delay;
}

/* A success clears the backoff: the address was answered, whatever it said. */
static void retry_clear(uint32_t fp)
{
    for (size_t i = 0; i < PI_ENRICH_RETRY_RING; i++) {
        if (s_retry[i].fp == fp) {
            s_retry[i].fp = 0;
            s_retry[i].at = 0;
            s_retry[i].fails = 0;
            return;
        }
    }
}

static bool rows_ready(void)
{
    if (s_rows == NULL) {
        s_rows_cap = (int)PI_STORE_MAX_NODES;
        s_rows = (pi_proxy_row_t *)heap_caps_malloc(
            (size_t)s_rows_cap * sizeof(pi_proxy_row_t),
            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_rows == NULL) {
            s_rows_cap = 512;
            s_rows = (pi_proxy_row_t *)malloc((size_t)s_rows_cap *
                                              sizeof(pi_proxy_row_t));
        }
        if (s_rows == NULL) {
            ESP_LOGE(TAG, "no memory for the node scratch");
            s_rows_cap = 0;
            return false;
        }
    }
    if (s_body == NULL) {
        s_body = (char *)heap_caps_malloc(PI_ENRICH_BODY_MAX + 1,
                                          MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_body == NULL) {
            s_body = (char *)malloc(PI_ENRICH_BODY_MAX + 1);
        }
        if (s_body == NULL) {
            ESP_LOGE(TAG, "no memory for the response buffer");
            return false;
        }
    }
    return true;
}

/* Copy the decoded answer onto a node row. */
static void apply_info(pi_proxy_row_t *row, const pi_enrich_info_t *info)
{
    row->enrich_state = (uint8_t)info->state;
    row->enrich_risk = (uint8_t)info->risk;
    row->enrich_conn = (uint8_t)info->conn;
    row->enrich_datacenter = info->datacenter;
    row->enrich_vpn = info->is_vpn;
    row->enrich_proxy = info->is_proxy;
    row->enrich_tor = info->is_tor;
    row->enrich_threat = info->is_threat;
    row->enrich_at = info->at;
    snprintf(row->enrich_ip, sizeof(row->enrich_ip), "%s", info->ip);
    snprintf(row->enrich_country, sizeof(row->enrich_country), "%s", info->country);
    snprintf(row->enrich_cc, sizeof(row->enrich_cc), "%s", info->cc);
    snprintf(row->enrich_city, sizeof(row->enrich_city), "%s", info->city);
}

/* Look up one address. Returns the pi_http_result_t so the caller can tell a
 * rejected key (stop the pass) from a transient network error (retry later). */
static pi_http_result_t lookup(const char *key, const char *ip,
                               pi_enrich_info_t *out, int *status)
{
    /* The service takes the address in the path and the key in `token`, per
     * the documented API. */
    const int n = snprintf(s_url, sizeof(s_url), "%s/%s?token=%s", PI_ENRICH_API_URL,
                           ip, key);
    if (n < 0 || (size_t)n >= sizeof(s_url)) {
        if (status != NULL) {
            *status = 0;
        }
        return PI_HTTP_INTERNAL;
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
    const pi_http_result_t res = pi_http_fetch(&req, &resp);
    if (status != NULL) {
        *status = resp.status;
    }
    if (res != PI_HTTP_OK) {
        return res;
    }
    if (!pi_enrich_parse(s_body, resp.bytes, out)) {
        return PI_HTTP_HTTP_ERROR; /* 200 with an error document */
    }
    out->at = now_s();
    return PI_HTTP_OK;
}

/* One pass. Returns how many lookups completed. */
static uint32_t run_pass(void)
{
    if (!rows_ready()) {
        return 0;
    }
    const pi_cfg_t *cfg = pi_cfg_get();
    char key[PI_ENRICH_KEY_MAX + 1];
    snprintf(key, sizeof(key), "%s", cfg != NULL ? cfg->enrich_key : "");

    const int rows = pi_store_nodes(s_rows, s_rows_cap);

    /* Count what is queued so the page can show "12/48". */
    uint32_t todo = 0;
    for (int i = 0; i < rows; i++) {
        if (s_rows[i].state == PI_CHECK_VALID && s_rows[i].enrich_state == 0) {
            todo++;
        }
    }
    lock();
    s_stats.running = true;
    s_stats.total = todo;
    s_stats.done = 0;
    s_stats.ok = 0;
    s_stats.failed = 0;
    s_stats.last_reason[0] = '\0';
    unlock();
    if (todo == 0) {
        lock();
        s_stats.running = false;
        s_stats.last_s = now_s();
        unlock();
        return 0;
    }

    pi_enrich_budget_t budget;
    pi_enrich_budget_init(&budget, PI_ENRICH_LIMIT_PER_MIN);

    uint32_t done = 0;
    uint32_t ok = 0;
    uint32_t failed = 0;
    const char *reason = "";

    for (int i = 0; i < rows; i++) {
        if (!pi_cfg_enrich_ready()) {
            reason = "开关已关闭";
            break;
        }
        if (!pi_checker_active()) {
            reason = "检测已停止";
            break;
        }
        if (!pi_wifi_is_connected()) {
            reason = "设备离线";
            break;
        }
        /* Re-read the row: a check may have replaced it since the snapshot. */
        pi_proxy_row_t row;
        if (!pi_store_node_get(s_rows[i].fingerprint, &row)) {
            continue; /* deleted meanwhile */
        }
        if (row.state != PI_CHECK_VALID || row.enrich_state != 0) {
            continue;
        }
        const uint32_t t = now_s();
        const uint32_t wait_until = retry_at(row.fingerprint);
        if (wait_until != 0 && t < wait_until) {
            continue; /* backing off after a failure */
        }
        /* The budget is per rolling minute: wait it out instead of skipping,
         * because the next window will free the slot. */
        while (!pi_enrich_budget_take(&budget, now_s())) {
            if (!pi_cfg_enrich_ready() || !pi_checker_active()) {
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
        if (!pi_cfg_enrich_ready() || !pi_checker_active()) {
            reason = pi_cfg_enrich_ready() ? "检测已停止" : "开关已关闭";
            break;
        }

        pi_enrich_info_t info;
        int status = 0;
        const pi_http_result_t res = lookup(key, row.enrich_ip, &info, &status);
        done++;
        if (res == PI_HTTP_OK) {
            ok++;
            retry_clear(row.fingerprint);
            apply_info(&row, &info);
        } else {
            failed++;
            /* Keep the address out of the row but remember the failure, so the
             * UI shows 更新失败 instead of looking like it never ran. */
            memset(&info, 0, sizeof(info));
            info.state = PI_ENRICH_STATE_ERROR;
            info.at = now_s();
            apply_info(&row, &info);
            retry_note(row.fingerprint, now_s());
            if (status == 401 || status == 403) {
                reason = "API Key 无效";
                pi_store_node_put(&row);
                break;
            }
            if (status == 429) {
                reason = "超出接口频率限制";
                pi_store_node_put(&row);
                break;
            }
            if (status == 402) {
                reason = "接口额度已用尽";
                pi_store_node_put(&row);
                break;
            }
        }
        pi_store_node_put(&row);
        lock();
        s_stats.done = done;
        s_stats.ok = ok;
        s_stats.failed = failed;
        unlock();
        vTaskDelay(pdMS_TO_TICKS(PI_ENRICH_PAUSE_MS));
    }

    const uint32_t t_end = now_s();
    lock();
    s_stats.running = false;
    s_stats.done = done;
    s_stats.ok = ok;
    s_stats.failed = failed;
    s_stats.last_s = t_end;
    snprintf(s_stats.last_reason, sizeof(s_stats.last_reason), "%s", reason);
    if (reason[0] != '\0') {
        s_stats.stops++;
    }
    unlock();
    pi_enrich_sync_config();
    if (reason[0] != '\0') {
        ESP_LOGW(TAG, "pass stopped after %u lookups: %s", (unsigned)done, reason);
    } else {
        ESP_LOGI(TAG, "pass finished: %u lookups (%u ok, %u failed)", (unsigned)done,
                 (unsigned)ok, (unsigned)failed);
    }
    return done;
}

/* True when the checker has no work left: it is armed, online, and the
 * scheduler reports nothing claimable. */
static bool checker_idle(void)
{
    if (!pi_checker_active() || !pi_wifi_is_connected()) {
        return false;
    }
    pi_checker_stats_t st;
    memset(&st, 0, sizeof(st));
    pi_checker_stats(&st);
    return st.due == 0u;
}

static void enrich_task(void *arg)
{
    (void)arg;
    uint32_t idle_since = 0;
    for (;;) {
        if (!pi_cfg_enrich_ready()) {
            idle_since = 0;
            s_request = false;
            lock();
            s_stats.enabled = false;
            s_stats.running = false;
            unlock();
            vTaskDelay(pdMS_TO_TICKS(PI_ENRICH_TICK_MS));
            continue;
        }
        lock();
        s_stats.enabled = true;
        unlock();

        const uint32_t t = now_s();
        const bool asked = s_request;
        if (checker_idle()) {
            if (idle_since == 0) {
                idle_since = t;
            }
        } else {
            idle_since = 0;
        }
        const bool settled =
            idle_since != 0 && (uint32_t)(t - idle_since) >= PI_ENRICH_IDLE_S;
        /* A pending row that is still waiting also counts as work: otherwise a
         * device that booted with unfinished rows would never try again. */
        if (asked || settled) {
            s_request = false;
            if (pi_cfg_enrich_ready() && pi_wifi_is_connected()) {
                run_pass();
            }
            idle_since = 0;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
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
    s_stats.enabled = pi_cfg_enrich_ready();
    if (xTaskCreate(enrich_task, "pi_enrich", PI_ENRICH_TASK_STACK, NULL,
                    PI_ENRICH_TASK_PRIO, &s_task) != pdPASS) {
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return false;
    }
    s_started = true;
    ESP_LOGI(TAG, "enrichment task started (enabled=%d)",
             (int)pi_cfg_enrich_ready());
    return true;
}

bool pi_enrich_request(void)
{
    if (!s_started || !pi_cfg_enrich_ready()) {
        return false;
    }
    s_request = true;
    return true;
}

void pi_enrich_stats(pi_enrich_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    lock();
    *out = s_stats;
    unlock();
    out->enabled = pi_cfg_enrich_ready();
    /* How many VALID rows still have no data: the page shows this instead of a
     * stale counter from the last pass. */
    uint32_t pending = 0;
    if (rows_ready()) {
        const int rows = pi_store_nodes(s_rows, s_rows_cap);
        for (int i = 0; i < rows; i++) {
            if (s_rows[i].state == PI_CHECK_VALID && s_rows[i].enrich_state == 0) {
                pending++;
            }
        }
    }
    out->pending = pending;
}

void pi_enrich_sync_config(void)
{
    pi_cfg_t *cfg = pi_cfg_mut();
    if (cfg == NULL) {
        return;
    }
    pi_enrich_stats_t st;
    memset(&st, 0, sizeof(st));
    lock();
    st = s_stats;
    unlock();
    const uint8_t state = st.running ? 1u : (st.total > 0 ? 2u : 0u);
    if (cfg->enrich_state == state && cfg->enrich_at == st.last_s &&
        cfg->enrich_done == (uint16_t)st.done &&
        cfg->enrich_total == (uint16_t)st.total) {
        return;
    }
    cfg->enrich_state = state;
    cfg->enrich_at = st.last_s;
    cfg->enrich_done = (uint16_t)st.done;
    cfg->enrich_total = (uint16_t)st.total;
    pi_cfg_save(cfg);
}

bool pi_enrich_busy(void)
{
    lock();
    const bool busy = s_stats.running;
    unlock();
    return busy;
}
