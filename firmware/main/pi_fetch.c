/*
 * ProxyInspector — data-source downloader + scheduler (stage 2, p2_fetch).
 *
 * A single task walks the stored source table and performs at most one HTTPS
 * fetch at a time (PRD §4.1 "顺序调度"). The policy — when a source is due,
 * which one runs next, how a result maps onto a status — lives in
 * proxyinsp_core/fetch.h and is host-tested; this file is the I/O half:
 *
 *   - conditional GET (If-None-Match / If-Modified-Since) so an unchanged file
 *     costs one 304 instead of a full download (PRD §4.4)
 *   - bounded body: the buffer is sized from the source's max_download (capped
 *     at PI_FETCH_BODY_MAX) and allocated from PSRAM, never from internal SRAM
 *   - failure isolation: a bad source is marked, gets its own backoff, and the
 *     next source runs; stored nodes are never touched by a failed fetch
 *   - it only runs while the state machine reports RUNNING, so a boot or a stop
 *     can never silently start downloading (§9.1)
 *
 * This module does not parse the body. A successful download is handed to the
 * collector through pi_fetch_collect() with the buffer still owned here; the
 * buffer is released as soon as that hook returns, so the peak cost is one body
 * plus the parser's own working set.
 */
#include "pi_fetch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "pi_http_client.h"
#include "pi_collector.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_wifi.h"
#include "proxyinsp/fetch.h"
#include "proxyinsp/node.h"

static const char *TAG = "pi_fetch";

/* One fetch at a time, low priority: detection (stage 3) outranks collection. */
#define PI_FETCH_TASK_PRIO 3
#define PI_FETCH_TASK_STACK 10240
/* Scheduler wake-up. Sources are minutes apart, so a 2 s tick is cheap and
 * keeps "fetch now" responsive. */
#define PI_FETCH_TICK_MS 2000
/* Pause between attempts of the same source. */
#define PI_FETCH_RETRY_DELAY_MS 3000
#define PI_FETCH_TIMEOUT_MS 20000
/* If-None-Match + If-Modified-Since. */
#define PI_FETCH_HEADERS_MAX 2

static TaskHandle_t s_task;
/* Row index used last, for round-robin fairness (only the task writes it). */
static int s_last_pick = -1;
static uint32_t s_runs;
static uint32_t s_runs_failed;
static volatile uint32_t s_last_ms;
static char s_last_state[24] = "idle";

/* Source-table scratch, one row array for the whole task (both call sites run
 * in the fetch task only). ~8.7 KB on the 10 KB task stack would overflow it,
 * so the rows live in PSRAM instead, allocated once on first use. */
static pi_source_t *s_rows;

/* --- 本轮（一次运行）已拉取过的源 ---------------------------------------- */

/* 一次「开始运行」= 一轮：每个启用的在线源在本轮最多拉一次。checker 靠
 * pi_fetch_run_pending() 判断能不能自动停止运行，所以这里要记住本轮哪些源
 * 已经被尝试过。成功、304、失败都算：它们在本轮不会再被调度。
 *
 * 集合按 source_id 记（最多 PI_MAX_SOURCES 个），归属的 run 编号变化时整体
 * 清空。互斥保护：fetch task 写，checker task 读。 */
static SemaphoreHandle_t s_run_mux;
static uint32_t s_fetch_run_id;
static uint16_t s_fetched_ids[PI_MAX_SOURCES];
static int s_fetched_n;
/* 正在拉取的源 id（0 = 没有）。一次下载最长可到 20 秒超时，这期间 checker
 * 必须把「本轮还没做完」当作真的：否则只有在线源、节点表还空着的场景会在
 * 下载完成前就被自动停止掉。 */
static uint16_t s_fetching_id;

static void run_mux_take(void)
{
    if (s_run_mux != NULL) {
        xSemaphoreTake(s_run_mux, portMAX_DELAY);
    }
}

static void run_mux_give(void)
{
    if (s_run_mux != NULL) {
        xSemaphoreGive(s_run_mux);
    }
}

/* 调用者持 s_run_mux。run 编号变了 = 新的一轮：清掉上一轮的记录。 */
static void run_reset_locked(uint32_t run_id)
{
    if (run_id == s_fetch_run_id) {
        return;
    }
    s_fetch_run_id = run_id;
    s_fetched_n = 0;
}

static bool run_fetched_locked(uint16_t id)
{
    for (int i = 0; i < s_fetched_n; i++) {
        if (s_fetched_ids[i] == id) {
            return true;
        }
    }
    return false;
}

static void run_mark_fetched(uint32_t run_id, uint16_t id)
{
    run_mux_take();
    run_reset_locked(run_id);
    if (id != 0 && !run_fetched_locked(id) && s_fetched_n < PI_MAX_SOURCES) {
        s_fetched_ids[s_fetched_n++] = id;
    }
    run_mux_give();
}

/* checker task 专用（单线程调用）的探针缓冲：不能复用 s_rows，它可能正被
 * fetch task 的一次下载占着。 */
static pi_source_t *s_probe_rows;

bool pi_fetch_run_pending(void)
{
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    if (s_probe_rows == NULL) {
        s_probe_rows = heap_caps_malloc((size_t)PI_MAX_SOURCES * sizeof(pi_source_t),
                                        MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_probe_rows == NULL) {
            s_probe_rows = malloc((size_t)PI_MAX_SOURCES * sizeof(pi_source_t));
        }
        if (s_probe_rows == NULL) {
            return false; /* 没内存探针：不阻塞自动停止 */
        }
    }
    const int n = pi_store_sources(s_probe_rows, PI_MAX_SOURCES);
    bool pending = false;
    run_mux_take();
    run_reset_locked(snap.run_id);
    if (s_fetching_id != 0) {
        pending = true; /* 一次下载还在路上 */
    }
    for (int i = 0; i < n && !pending; i++) {
        /* 本地（粘贴）源没有下载路径，不算待拉取。 */
        if (!s_probe_rows[i].enabled || pi_source_is_local(&s_probe_rows[i])) {
            continue;
        }
        if (!run_fetched_locked(s_probe_rows[i].source_id)) {
            pending = true;
        }
    }
    run_mux_give();
    return pending;
}

static pi_source_t *fetch_rows(void)
{
    if (s_rows == NULL) {
        s_rows = heap_caps_malloc((size_t)PI_MAX_SOURCES * sizeof(pi_source_t),
                                  MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_rows == NULL) {
            s_rows = malloc((size_t)PI_MAX_SOURCES * sizeof(pi_source_t));
        }
        if (s_rows == NULL) {
            ESP_LOGE(TAG, "no memory for the source table scratch");
        }
    }
    return s_rows;
}

static uint32_t now_s(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000000LL);
}

/* Parses a HTTP date ("Tue, 14 Nov 2023 22:13:20 GMT") into a unix stamp.
 * Used only to detect "the file changed"; an unparsable value means 0 = none. */
static uint32_t http_date_pack(const char *lm)
{
    static const char *const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    char mon[4] = {0};
    int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
    if (lm == NULL || sscanf(lm, "%*3s, %d %3s %d %d:%d:%d", &day, mon, &year, &hh,
                             &mm, &ss) != 6) {
        return 0;
    }
    int mi = 0;
    for (int i = 0; i < 12; i++) {
        if (strncmp(mon, months[i], 3) == 0) {
            mi = i + 1;
            break;
        }
    }
    if (mi == 0 || year < 1970 || year > 2100 || day < 1 || day > 31) {
        return 0;
    }
    static const int mdays[] = {0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334};
    long days = (long)(year - 1970) * 365 + (year - 1969) / 4 - (year - 1901) / 100 +
                (year - 1601) / 400 + mdays[mi - 1] + (day - 1);
    if (mi > 2 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) {
        days++;
    }
    return (uint32_t)(days * 86400L + hh * 3600L + mm * 60L + ss);
}

/* Inverse of http_date_pack(): renders a unix stamp as an HTTP date, used to
 * build If-Modified-Since from the stored validator. */
static void http_date_render(uint32_t ts, char *out, size_t cap)
{
    static const char *const days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char *const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const uint32_t days_total = ts / 86400u;
    const uint32_t secs = ts % 86400u;
    /* Civil date from days since 1970-01-01 (Howard Hinnant's algorithm). */
    const uint32_t z = days_total + 719468u;
    const uint32_t era = z / 146097u;
    const uint32_t doe = z - era * 146097u;
    const uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    const uint32_t y = yoe + era * 400u;
    const uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const uint32_t mp = (5u * doy + 2u) / 153u;
    const uint32_t d = doy - (153u * mp + 2u) / 5u + 1u;
    const uint32_t m = mp < 10u ? mp + 3u : mp - 9u;
    const uint32_t year = m <= 2u ? y + 1u : y;
    snprintf(out, cap, "%s, %02u %s %04u %02u:%02u:%02u GMT",
             days[(days_total + 4u) % 7u], (unsigned)d, months[m - 1u],
             (unsigned)year, (unsigned)(secs / 3600u), (unsigned)((secs / 60u) % 60u),
             (unsigned)(secs % 60u));
}

/* Copies the outcome of one attempt onto the persisted source row. */
static void result_to_source(const pi_source_t *src, pi_fetch_result_t r,
                             const pi_http_resp_t *resp, pi_source_t *out)
{
    *out = *src;
    out->last_fetch = now_s();
    out->http_status = resp != NULL ? (uint32_t)resp->status : 0;

    const char *err = NULL;
    out->status = (uint8_t)pi_fetch_map(r, resp != NULL ? resp->status : 0,
                                        resp != NULL && resp->truncated, &err);
    snprintf(out->error, sizeof(out->error), "%s", err ? err : "");

    /* Validators only move on a real body: a failed or empty attempt must keep
     * the old ones so the next GET can still be a 304. */
    if (r == PI_FETCH_RES_OK && resp != NULL) {
        /* resp->etag is char[64], out->etag is char[48] (nickname bound), so
         * say "copy what fits" explicitly: gcc treats a plain %s into the
         * smaller buffer as a possible truncation under -Werror. */
        snprintf(out->etag, sizeof(out->etag), "%.*s",
                 (int)(sizeof(out->etag) - 1), resp->etag);
        const uint32_t lm = http_date_pack(resp->last_modified);
        if (lm != 0) {
            out->last_modified = lm;
        }
    }
}

static bool buf_has_content(const char *buf, uint32_t bytes, size_t cap)
{
    const uint32_t n = bytes < cap ? bytes : (uint32_t)cap;
    for (uint32_t i = 0; i < n; i++) {
        const char c = buf[i];
        if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
            return true;
        }
    }
    return false;
}

/* One source: conditional fetch, retried only when the failure is transient. */
static pi_fetch_result_t fetch_once(const pi_source_t *src, pi_http_resp_t *resp,
                                    char *buf, size_t cap)
{
    static char hdr_arena[160];
    const char *hdrs[PI_FETCH_HEADERS_MAX + 1] = {NULL};

    char lm_date[40] = "";
    if (src->last_modified != 0) {
        http_date_render(src->last_modified, lm_date, sizeof(lm_date));
    }
    unsigned offsets[PI_FETCH_HEADERS_MAX] = {0};
    unsigned used = 0;
    const int hn = pi_source_conditional_headers(
        src, lm_date[0] != '\0' ? lm_date : NULL, hdr_arena, sizeof(hdr_arena),
        offsets, PI_FETCH_HEADERS_MAX, &used);
    for (int i = 0; i < hn && i < PI_FETCH_HEADERS_MAX; i++) {
        hdrs[i] = hdr_arena + offsets[i];
    }
    hdrs[hn > 0 ? hn : 0] = NULL;

    pi_http_req_t req = {
        .url = src->url,
        .headers = hdrs,
        .max_bytes = cap > 0 ? cap - 1 : 0,
        .out = buf,
        .out_cap = cap,
        .timeout_ms = PI_FETCH_TIMEOUT_MS,
    };

    pi_fetch_result_t last = PI_FETCH_RES_NETWORK;
    for (unsigned attempt = 0; attempt <= PI_FETCH_RETRY_MAX; attempt++) {
        const pi_http_result_t r = pi_http_fetch(&req, resp);
        switch (r) {
        case PI_HTTP_OK:
            if (resp->truncated) {
                /* The source exceeds max_download. The partial body is dropped:
                 * feeding half a subscription would invent node loss. */
                return PI_FETCH_RES_TOO_LARGE;
            }
            if (!buf_has_content(buf, resp->bytes, cap)) {
                return PI_FETCH_RES_EMPTY;
            }
            return PI_FETCH_RES_OK;
        case PI_HTTP_NOT_MODIFIED:
            return PI_FETCH_RES_NOT_MODIFIED;
        case PI_HTTP_HTTP_ERROR:
            last = PI_FETCH_RES_HTTP_ERROR;
            if (!pi_fetch_retryable(last, resp->status)) {
                return last;
            }
            break;
        case PI_HTTP_TLS:
            last = PI_FETCH_RES_TLS;
            break;
        case PI_HTTP_TOO_LARGE:
            return PI_FETCH_RES_TOO_LARGE;
        default:
            last = PI_FETCH_RES_NETWORK;
            break;
        }
        /* A dead link is a device condition, not a source verdict: stop
         * retrying and let the scheduler return once Wi-Fi is back (§12.1). */
        if (!pi_wifi_is_connected()) {
            return PI_FETCH_RES_NETWORK;
        }
        if (attempt < PI_FETCH_RETRY_MAX) {
            vTaskDelay(pdMS_TO_TICKS(PI_FETCH_RETRY_DELAY_MS));
        }
    }
    return last;
}

/* Fetches the row at `idx` of the stored table and persists the outcome. */
static void fetch_source(int idx)
{
    pi_source_t *rows = fetch_rows();
    const int n = rows != NULL ? pi_store_sources(rows, PI_MAX_SOURCES) : 0;
    if (idx < 0 || idx >= n) {
        return;
    }
    pi_source_t src = rows[idx];

    const char *bad = pi_source_validate(&src);
    if (bad != NULL) {
        src.status = PI_SRC_STATUS_HTTP_ERROR;
        src.last_fetch = now_s();
        snprintf(src.error, sizeof(src.error), "invalid: %s", bad);
        pi_store_source_update(src.source_id, &src);
        return;
    }

    const size_t cap = (size_t)pi_source_body_cap(&src) + 1u;
    char *buf = heap_caps_malloc(cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (buf == NULL) {
        buf = heap_caps_malloc(cap, MALLOC_CAP_8BIT);
    }
    if (buf == NULL) {
        /* Out of memory is not the source's fault: leave last_fetch alone so
         * it is retried on the next tick rather than parked for hours. */
        ESP_LOGW(TAG, "src %u: no room for %u byte body, retry later",
                 (unsigned)src.source_id, (unsigned)cap);
        snprintf(s_last_state, sizeof(s_last_state), "no-memory");
        return;
    }

    ESP_LOGI(TAG, "src %u fetch", (unsigned)src.source_id);
    pi_http_resp_t resp;
    memset(&resp, 0, sizeof(resp));
    const pi_fetch_result_t r = fetch_once(&src, &resp, buf, cap);

    pi_source_t upd;
    result_to_source(&src, r, &resp, &upd);
    if (r == PI_FETCH_RES_OK) {
        /* Cheap change detection for URLs without an ETag: the collector can
         * compare this CRC to skip re-parsing an identical file. */
        upd.content_hash = pi_crc32(buf, resp.bytes);
    } else {
        upd.content_hash = src.content_hash;
    }
    upd.nodes_last = src.nodes_last;
    pi_store_source_update(upd.source_id, &upd);

    if (r == PI_FETCH_RES_OK) {
        pi_fetch_body_t body = {
            .source_id = upd.source_id,
            .data = buf,
            .len = resp.bytes,
            .hash = upd.content_hash,
            .format_hint = 0, /* container format is always auto-detected */
        };
        pi_fetch_collect(&body);
        snprintf(s_last_state, sizeof(s_last_state), "ok");
        s_runs++;
    } else if (r == PI_FETCH_RES_NOT_MODIFIED) {
        snprintf(s_last_state, sizeof(s_last_state), "not-modified");
        s_runs++;
    } else {
        snprintf(s_last_state, sizeof(s_last_state), "%.23s", pi_fetch_result_name(r));
        s_runs_failed++;
        /* Source id and reason only: never the URL or the body. */
        ESP_LOGW(TAG, "src %u failed: %s (http %d)", (unsigned)src.source_id,
                 pi_fetch_result_name(r), (int)resp.status);
    }
    free(buf);
    s_last_ms = now_s();
    pi_store_flush();
}

/* 拉一个源，期间把 s_fetching_id 立起来：一次下载最长 20 秒，这期间 checker
 * 必须认为本轮还没做完，否则只有在线源、节点表还空着的场景会在下载完成前
 * 被自动停止掉。 */
static void fetch_source_tracked(int idx, uint16_t id)
{
    run_mux_take();
    s_fetching_id = id;
    run_mux_give();
    fetch_source(idx);
    run_mux_take();
    s_fetching_id = 0;
    run_mux_give();
}

static void fetch_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(PI_FETCH_TICK_MS));

        pi_state_snapshot_t snap;
        pi_state_snapshot(&snap);
        if (snap.state != PI_STATE_RUNNING) {
            continue;
        }
        if (!pi_wifi_is_connected()) {
            snprintf(s_last_state, sizeof(s_last_state), "offline");
            continue;
        }

        pi_source_t *rows = fetch_rows();
        const int n = rows != NULL ? pi_store_sources(rows, PI_MAX_SOURCES) : 0;
        if (n <= 0) {
            snprintf(s_last_state, sizeof(s_last_state), "no-sources");
            continue;
        }

        /* 一轮（一次运行）里每个启用的在线源只拉一次：先挑本轮还没拉过的，
         * 全部拉过就停手，等 checker 把节点检完自动停止运行。旧写法只按
         * fetch_interval 周期重拉，配合每秒 reload 就是现场看到的循环处理。 */
        int idx = -1;
        run_mux_take();
        run_reset_locked(snap.run_id);
        for (int i = 0; i < n; i++) {
            const int k = (s_last_pick + 1 + i) % n;
            const pi_source_t *s = &rows[k];
            if (!s->enabled || pi_source_is_local(s)) {
                continue;
            }
            if (!run_fetched_locked(s->source_id)) {
                idx = k;
                break;
            }
        }
        run_mux_give();
        if (idx < 0) {
            /* 本轮所有启用的在线源都拉过了：空闲等待自动停止。 */
            snprintf(s_last_state, sizeof(s_last_state), "round-done");
            continue;
        }
        s_last_pick = idx;
        /* 登记「本轮已拉过」和「正在拉」放在同一个锁区里：先立 s_fetching_id
         * 再记已拉，中间不能有空隙让 checker 看到「没有待拉源、也没有在拉」。 */
        run_mux_take();
        run_reset_locked(snap.run_id);
        s_fetching_id = rows[idx].source_id;
        if (!run_fetched_locked(rows[idx].source_id) && s_fetched_n < PI_MAX_SOURCES) {
            s_fetched_ids[s_fetched_n++] = rows[idx].source_id;
        }
        run_mux_give();
        fetch_source(idx);
        run_mux_take();
        s_fetching_id = 0;
        run_mux_give();
    }
}

void pi_fetch_start(void)
{
    if (s_task != NULL) {
        return;
    }
    if (s_run_mux == NULL) {
        s_run_mux = xSemaphoreCreateMutex();
    }
    if (xTaskCreate(fetch_task, "pi_fetch", PI_FETCH_TASK_STACK, NULL,
                    PI_FETCH_TASK_PRIO, &s_task) != pdPASS) {
        ESP_LOGE(TAG, "fetch task failed to start");
        s_task = NULL;
    }
}

/* The collector is the only strong definition of pi_fetch_collect: the weak
 * stub below is just documentation for a build that links without it. */
void pi_fetch_collect(const pi_fetch_body_t *body)
{
    if (body == NULL) {
        return;
    }
    pi_collector_ingest(body->source_id, body->format_hint, body->data, body->len,
                        body->hash);
}

void pi_fetch_stats(pi_fetch_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    out->runs = s_runs;
    out->failed = s_runs_failed;
    out->last_ms = s_last_ms;
    snprintf(out->last_state, sizeof(out->last_state), "%s", s_last_state);
}
