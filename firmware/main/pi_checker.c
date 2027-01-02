/*
 * ProxyInspector — check loop (stage 3.5). See pi_checker.h for the contract.
 *
 * The task is deliberately single-writer: it is the only place a node's check
 * state changes, so the node table, the history ring and the counters can never
 * disagree. The web server reads copies through the snapshot functions and
 * never mutates checker state.
 */
#include "pi_checker.h"

#include "pi_cloud.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "pi_checker_exec.h"
#include "pi_config.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_wifi.h"
#include "proxyinsp/cache.h"
#include "proxyinsp/node.h"

static const char *TAG = "pi_checker";

/* Pause between passes when nothing is claimable. Short enough that a "check
 * now" from the web UI feels immediate, long enough to stay idle. */
#define PI_CHECKER_TICK_MS 500
/* Longest single URI we re-parse from the dedup ring. */
#define PI_CHECKER_URI_MAX PI_CACHE_LINE_MAX

/* Stack of the checker task.
 *
 * 6 KiB was too small. The worst path is
 *   checker_task → run_one → pi_exec_check_line (pi_proxy_t ~280 B on the
 *   stack) → pi_exec_check_parsed (pi_l3_target_t ~150 B) → attempt_target →
 *   handshake_open, which alone keeps a 512 B request buffer plus three
 *   reply_t objects (each with a 1 KiB read buffer; a SOCKS5 proxy with
 *   credentials uses all three) — and inside that chain run printf-family
 *   formatting (snprintf in step_reason/copy_str, ESP_LOGI), the TLS
 *   handshake and the lwIP connect call. A board that finished one node and
 *   started the next died with
 *   "A stack overflow in task pi_check has been detected", which panics and
 *   reboots, and the boot after a reset leaves armed cleared (IDLE).
 *
 * 12 KiB is that chain plus margin for an https proxy with SOCKS5 auth. */
#define PI_CHECKER_TASK_STACK 12288
/* Warn when a completed check leaves less than this much stack unused. The
 * ladder's depth depends on the protocol (TLS to the proxy is the deepest),
 * so a new path that eats the margin must show up as one log line here
 * instead of as "A stack overflow in task pi_check" + panic reboot. */
#define PI_CHECKER_STACK_WARN 1024

/* The queue is indexed by fingerprint lookup into the node table; the node
 * table is the source of truth, this is the scheduler's view of it.
 *
 * Table placement: the queue (4096 x sizeof(pi_sched_entry_t), ~96 KB) and the
 * reload scratch rows (4096 x sizeof(pi_proxy_row_t), ~112 KB) are large and
 * only touched row-by-row, so they live in PSRAM (.ext_ram_bss). Internal DRAM
 * on the S3 is the scarce resource (TLS buffers, the network stacks); static
 * tables that size there overflow dram0_0_seg at link time.
 *
 * EXT_RAM_BSS_ATTR comes from esp_attr.h and expands to nothing unless PSRAM is
 * enabled AND CONFIG_SPIRAM_ALLOW_BSS_ATTR_EXTERNAL_MEMORY is set (both are in
 * sdkconfig.defaults), so a PSRAM-less build still links — just in DRAM. */
static EXT_RAM_BSS_ATTR pi_sched_entry_t s_queue[PI_CHECKER_QUEUE_MAX];
static int s_queue_len;
static pi_sched_cfg_t s_cfg;
static SemaphoreHandle_t s_lock;

static pi_checker_stats_t s_stats;
/* 256 completed checks x ~88 B = ~22 KB: too much for internal DRAM next to
 * the TLS and Wi-Fi stacks, so the ring lives in PSRAM like s_queue. Only the
 * checker task writes it and the web task copies one record at a time. */
static EXT_RAM_BSS_ATTR pi_check_record_t s_history[PI_CHECKER_HISTORY_LEN];
static int s_history_head;
static int s_history_count;

/* One reusable scratch buffer for the stored URI, owned by the task. */
static char s_uri[PI_CHECKER_URI_MAX];
static TaskHandle_t s_task;
static bool s_started;
static bool s_empty_logged;
/* Last time the low-stack warning was logged (ms, 0 = never); see the warning
 * in checker_task. */
static uint32_t s_stack_warned_ms;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* Unix seconds: the record timestamps and the scheduler both work in seconds
 * (the scheduler's retest intervals are minutes to hours).
 *
 * This used to be now_ms()/1000 — the seconds since power-on — while every
 * consumer (the history table, the cloud upload, the node row's last_check)
 * reads it as a wall clock. A freshly booted device therefore stamped its
 * checks 1970-01-01 and the 检测历史 page showed no date at all. */
static uint32_t now_s(void)
{
    const time_t t = time(NULL);
    /* Before SNTP sync the clock is near zero: 0 means "unknown" upstream, the
     * same convention pi_collector.c and pi_probe.c use. */
    return t > 1600000000 ? (uint32_t)t : 0u;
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

/* Defined with the scheduler log below; queue maintenance reports through it
 * too, so it is declared before its definition. */
static void clog(const char *fmt, ...);

/* ------------------------------------------------------------------------- */
/* Queue maintenance                                                          */
/* ------------------------------------------------------------------------- */

/* Copy the node table into the scheduler's queue view. Terminal states keep
 * their DONE_FAR marker so a finished node is never claimed again this boot. */
void pi_checker_reload(void)
{
    const pi_cfg_t *c = pi_cfg_get();
    pi_sched_cfg_t cfg;
    pi_sched_cfg_init(&cfg, c->check_concurrency, c->check_timeout_ms,
                      (uint32_t)c->retest_interval_min * 60u);

    /* Snapshot the table outside the lock: pi_store_nodes() copies from the
     * store's own RAM view and must not hold the checker lock while doing it.
     * Static scratch rather than a stack frame: 4096 x sizeof(pi_proxy_row_t)
     * will not fit in the task stack, and PSRAM placement keeps it out of DRAM. */
    static EXT_RAM_BSS_ATTR pi_proxy_row_t rows[PI_CHECKER_QUEUE_MAX];
    const int n = pi_store_nodes(rows, PI_CHECKER_QUEUE_MAX);

    lock();
    s_cfg = cfg;
    const int prev_len = s_queue_len;
    s_queue_len = 0;
    for (int i = 0; i < n && s_queue_len < PI_CHECKER_QUEUE_MAX; i++) {
        const pi_proxy_row_t *k = &rows[i];
        pi_sched_entry_t *e = &s_queue[s_queue_len++];
        memset(e, 0, sizeof(*e));
        e->fingerprint = k->fingerprint;
        e->endpoint = k->endpoint;
        e->protocol = k->kind;
        e->queued_at = k->last_seen;
        e->last_attempt = k->last_check;
        if (pi_check_state_terminal(k->state)) {
            /* INVALID/UNSUPPORTED/CONFIG_ERROR: nothing left to prove. */
            e->next_due = PI_SCHED_DONE_FAR;
        } else if (k->state == PI_CHECK_RETEST && k->fail_count > 0u) {
            /* Back off from the last attempt rather than retrying at once: a
             * node that failed twice must not be hit on every reload. */
            e->next_due = k->last_check +
                          pi_sched_backoff_s(cfg.retest_s, k->fail_count);
        } else {
            e->next_due = 0; /* pending / never checked / known good */
        }
    }
    const int new_len = s_queue_len;
    unlock();
    ESP_LOGD(TAG, "queue reloaded: %d entries", new_len);
    /* One line per actual change: the task reloads every second, so logging
     * every pass would push each real event straight out of the ring. */
    if (new_len != prev_len) {
        clog("队列已重载：%d 个节点", new_len);
    }
}

bool pi_checker_request(uint32_t fingerprint)
{
    bool found = false;
    lock();
    for (int i = 0; i < s_queue_len; i++) {
        if (s_queue[i].fingerprint == fingerprint) {
            /* Clear the terminal marker too: an explicit request is honoured
             * even for a node already marked invalid or unsupported. */
            s_queue[i].next_due = 0;
            s_queue[i].priority = 1;
            found = true;
            break;
        }
    }
    const int queued = s_queue_len;
    unlock();
    /* A manual request while stopped is refused rather than logged: writing
     * "手动重检…已排队" after 停止 made 状态变化 look alive when nothing would
     * ever claim that slot. */
    if (!pi_checker_active()) {
        return false;
    }
    if (found) {
        clog("手动重检：%08x 已排队", (unsigned)fingerprint);
    } else {
        clog("手动重检：%08x 不在队列中（共 %d 个节点）", (unsigned)fingerprint,
             queued);
    }
    return found;
}

void pi_checker_request_all(void)
{
    if (!pi_checker_active()) {
        return;
    }
    lock();
    for (int i = 0; i < s_queue_len; i++) {
        s_queue[i].next_due = 0;
        s_queue[i].priority = 1;
    }
    const int n = s_queue_len;
    unlock();
    clog("全部重检：%d 个节点已排队", n);
}

/* ------------------------------------------------------------------------- */
/* Scheduler log                                                              */
/* ------------------------------------------------------------------------- */

/* Bounded ring of short Chinese lines saying what the checker is doing right
 * now: queue reloads, manual re-checks, per-node verdicts, evictions. Without
 * it the overview showed "运行中" plus a scheduler status word and no evidence
 * that anything was happening, so a stuck run looked exactly like an idle one.
 * Each line is prefixed with the wall clock once SNTP has run, and falls back
 * to "[<uptime>s]" while the clock is still near zero (a 1970 stamp would be
 * worse than an honest uptime). */
#define PI_CHECKER_LOG_LEN 40
#define PI_CHECKER_LOG_LINE 128

static char s_log[PI_CHECKER_LOG_LEN][PI_CHECKER_LOG_LINE];
static int s_log_head;
static int s_log_count;
static portMUX_TYPE s_log_mux = portMUX_INITIALIZER_UNLOCKED;

static const char *result_cn(pi_result_t r)
{
    switch (r) {
    case PI_RESULT_OK: return "有效";
    case PI_RESULT_UNSUPPORTED: return "不支持";
    case PI_RESULT_CONFIG_ERROR: return "配置错误";
    case PI_RESULT_DNS_ERROR: return "域名解析失败";
    case PI_RESULT_CONNECT_ERROR: return "连接失败";
    case PI_RESULT_DEVICE_OFFLINE: return "设备离线";
    case PI_RESULT_TIMEOUT: return "超时";
    case PI_RESULT_TLS_ERROR: return "TLS 握手失败";
    case PI_RESULT_TLS_UNTRUSTED: return "TLS 证书不受信任";
    case PI_RESULT_AUTH_FAILED: return "认证失败";
    case PI_RESULT_PROTOCOL_ERROR: return "协议错误";
    case PI_RESULT_PROXY_ERROR: return "代理请求失败";
    case PI_RESULT_REMOTE_ERROR: return "远端错误";
    case PI_RESULT_TOO_MANY: return "资源不足";
    }
    return "未知";
}

static const char *reach_cn(pi_check_reach_t r)
{
    switch (r) {
    case PI_REACH_NONE: return "未建立连接";
    case PI_REACH_DNS: return "已解析域名";
    case PI_REACH_TCP: return "已建立连接";
    case PI_REACH_TLS: return "TLS 已握手";
    case PI_REACH_AUTH: return "已通过认证";
    case PI_REACH_PROXY: return "代理请求成功";
    }
    return "未建立连接";
}

/* Append one line. Safe from any task and any lock context: the ring has its
 * own critical section and never touches the checker mutex.
 *
 * The checker used to stamp each line with the uptime, which read as evidence
 * of "still updating" long after a stop. Once SNTP has set the clock the line
 * carries the local wall clock (HH:MM:SS) instead. */
static void clog(const char *fmt, ...)
{
    /* 状态变化面板只反映“当前这次运行”里发生的事。停止后既不认领新任务，也
     * 不再刷日志：run_one 收尾时可能还有一条结果行，但此时 armed 已清，
     * 若继续写入，面板在 已停止 之后还在滚动，看上去像没停。 */
    if (!pi_checker_active()) {
        return;
    }
    char line[PI_CHECKER_LOG_LINE];
    const uint32_t wall = now_s();
    int head;
    if (wall != 0u) {
        struct tm tm_local;
        time_t t = (time_t)wall;
        if (localtime_r(&t, &tm_local) != NULL) {
            head = snprintf(line, sizeof(line), "[%02d:%02d:%02d] ",
                            tm_local.tm_hour, tm_local.tm_min, tm_local.tm_sec);
        } else {
            head = snprintf(line, sizeof(line), "[%us] ",
                            (unsigned)(now_ms() / 1000u));
        }
    } else {
        head = snprintf(line, sizeof(line), "[%us] ",
                        (unsigned)(now_ms() / 1000u));
    }
    if (head > 0 && (size_t)head < sizeof(line)) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(line + head, sizeof(line) - (size_t)head, fmt, ap);
        va_end(ap);
    } else {
        head = 0;
    }
    /* vsnprintf would have left the tail untouched if the message was cut. */
    line[sizeof(line) - 1] = '\0';
    taskENTER_CRITICAL(&s_log_mux);
    memcpy(s_log[s_log_head], line, sizeof(s_log[0]));
    s_log_head = (s_log_head + 1) % PI_CHECKER_LOG_LEN;
    if (s_log_count < PI_CHECKER_LOG_LEN) {
        s_log_count++;
    }
    taskEXIT_CRITICAL(&s_log_mux);
    ESP_LOGI(TAG, "%s", line);
}

/* Drop the scheduler log ("清空" on the overview's 状态变化 panel). The history
 * ring is a separate thing and keeps its own clear entry point. */
void pi_checker_log_clear(void)
{
    taskENTER_CRITICAL(&s_log_mux);
    s_log_head = 0;
    s_log_count = 0;
    taskEXIT_CRITICAL(&s_log_mux);
}

/* ------------------------------------------------------------------------- */
/* History                                                                    */
/* ------------------------------------------------------------------------- */

void pi_checker_history_add(const pi_check_record_t *rec)
{
    lock();
    s_history[s_history_head] = *rec;
    s_history_head = (s_history_head + 1) % PI_CHECKER_HISTORY_LEN;
    if (s_history_count < PI_CHECKER_HISTORY_LEN) {
        s_history_count++;
    }
    unlock();
}

/* Drop the completed-check ring ("清空" on the 检测历史 page). */
void pi_checker_history_clear(void)
{
    lock();
    s_history_head = 0;
    s_history_count = 0;
    unlock();
}

bool pi_checker_history_at(int index, pi_check_record_t *out)
{
    if (out == NULL) {
        return false;
    }
    bool ok = false;
    lock();
    if (index >= 0 && index < s_history_count) {
        const int slot = (s_history_head - s_history_count + index +
                          PI_CHECKER_HISTORY_LEN * 2) %
                         PI_CHECKER_HISTORY_LEN;
        *out = s_history[slot];
        ok = true;
    }
    unlock();
    return ok;
}

/* JSON-escape into `out`. Reasons and checker versions are short and
 * unquoted-safe by construction, but a protocol name reaching JSON from a
 * future source must never break the document. */
static int jesc(char *out, size_t cap, const char *in)
{
    size_t used = 0;
    for (const char *p = in != NULL ? in : ""; *p && used + 1 < cap; p++) {
        const unsigned char c = (unsigned char)*p;
        if (c == '"' || c == '\\') {
            if (used + 2 >= cap) {
                break;
            }
            out[used++] = '\\';
            out[used++] = (char)c;
        } else if (c < 0x20) {
            if (used + 2 >= cap) {
                break;
            }
            out[used++] = '?';
        } else {
            out[used++] = (char)c;
        }
    }
    out[used] = '\0';
    return (int)used;
}

int pi_checker_history_count(void)
{
    lock();
    const int n = s_history_count;
    unlock();
    return n;
}

void pi_checker_history_summary(int *total, int *valid, int *fail)
{
    int t = 0;
    int v = 0;
    int f = 0;
    lock();
    for (int i = 0; i < s_history_count; i++) {
        const int slot = (s_history_head - s_history_count + i +
                          PI_CHECKER_HISTORY_LEN * 2) %
                         PI_CHECKER_HISTORY_LEN;
        t++;
        if (s_history[slot].state == PI_CHECK_VALID) {
            v++;
        } else {
            f++;
        }
    }
    unlock();
    if (total != NULL) {
        *total = t;
    }
    if (valid != NULL) {
        *valid = v;
    }
    if (fail != NULL) {
        *fail = f;
    }
}

int pi_checker_log_json(char *out, size_t cap)
{
    if (out == NULL || cap == 0) {
        return 0;
    }
    size_t used = 0;
    int count = 0;
    used += (size_t)snprintf(out + used, cap - used, "[");
    for (int i = 0; i < PI_CHECKER_LOG_LEN && used + 1 < cap; i++) {
        char raw[PI_CHECKER_LOG_LINE];
        bool have = false;
        /* Copy under the lock; escaping and formatting happen outside so a
         * long line never holds the critical section. */
        taskENTER_CRITICAL(&s_log_mux);
        if (i < s_log_count) {
            const int slot = (s_log_head - s_log_count + i +
                              PI_CHECKER_LOG_LEN * 2) %
                             PI_CHECKER_LOG_LEN;
            memcpy(raw, s_log[slot], sizeof(raw));
            have = true;
        }
        taskEXIT_CRITICAL(&s_log_mux);
        if (!have) {
            break;
        }
        char esc[PI_CHECKER_LOG_LINE * 2];
        jesc(esc, sizeof(esc), raw);
        const int n = snprintf(out + used, cap - used, "%s\"%s\"",
                               count ? "," : "", esc);
        if (n < 0 || (size_t)n >= cap - used) {
            break;
        }
        used += (size_t)n;
        count++;
    }
    if (used + 1 < cap) {
        out[used++] = ']';
    }
    out[used] = '\0';
    return count;
}

/* ------------------------------------------------------------------------- */
/* One check                                                                  */
/* ------------------------------------------------------------------------- */

static void count_result(pi_result_t r, uint8_t state)
{
    lock();
    switch (state) {
    case PI_CHECK_VALID:
        s_stats.valid++;
        break;
    case PI_CHECK_INVALID:
        s_stats.invalid++;
        break;
    case PI_CHECK_RETEST:
        s_stats.retest++;
        break;
    case PI_CHECK_UNSUPPORTED:
        s_stats.unsupported++;
        break;
    case PI_CHECK_NETWORK_ERROR:
        s_stats.network_error++;
        break;
    case PI_CHECK_TIMEOUT:
        s_stats.timed_out++;
        break;
    default:
        s_stats.other++;
        break;
    }
    if (r == PI_RESULT_TOO_MANY) {
        s_stats.oom++;
    }
    unlock();
}

/*
 * Run one claimed entry: resolve the URI, check it, persist the verdict.
 *
 * The URI comes from the dedup ring (seen.dat), which is the only place the
 * full config lives; a node whose URI was evicted from the ring can no longer
 * be checked. That is reported as CONFIG_ERROR locally, but the *stored state*
 * is left alone: an evicted URI is our housekeeping, not evidence about the
 * node, so it must not invalidate it.
 */
static void run_one(int index)
{
    const uint32_t fp = s_queue[index].fingerprint;
    const uint32_t started_ms = now_ms();

    size_t uri_len = 0;
    lock();
    const uint32_t timeout_ms = s_cfg.timeout_ms;
    unlock();

    if (!pi_store_seen_uri(fp, s_uri, sizeof(s_uri), &uri_len)) {
        ESP_LOGW(TAG, "node %08x: uri evicted, check skipped", (unsigned)fp);
        clog("%08x 缺少节点配置：URI 不在去重环中，本次跳过（重新导入数据源可修复）",
             (unsigned)fp);
        lock();
        s_stats.other++;
        s_stats.last_ms = now_s();
        snprintf(s_stats.last_result, sizeof(s_stats.last_result), "%s",
                 pi_result_name(PI_RESULT_CONFIG_ERROR));
        snprintf(s_stats.last_reason, sizeof(s_stats.last_reason), "%s",
                 "URI 已丢失，请重新导入数据源");
        unlock();
        /* Nothing changed: put it back so a later re-ingest can check it. */
        lock();
        pi_sched_complete(s_queue, s_queue_len, index, PI_RESULT_TOO_MANY,
                          &s_cfg, now_s());
        unlock();
        return;
    }

    pi_exec_out_t out;
    const bool online = pi_wifi_is_connected();
    /* The stored line is the whole truth about a proxy: scheme, address and
     * credential are all in it. The executor parses it again (pi_proxy_load)
     * so a line that parses but cannot be checked still gets a verdict rather
     * than a "not a node" answer.
     *
     * The L3 probe target is the built-in 204 endpoint list (no operator
     * configuration): the executor walks it and stops at the first endpoint
     * that proves the tunnel. */
    pi_exec_check_line(s_uri, uri_len, PI_KIND_UNKNOWN, NULL, NULL, online,
                       timeout_ms, &out);

    const uint32_t elapsed = pi_check_elapsed_ms(started_ms, now_ms());
    /* `elapsed` is the wall time of the whole L1..L3 attempt (DNS+TCP+TLS+WS
     * included); `out.latency_ms` is the tunnel's own round trip (TTFB) when a
     * reply arrived. The stored/reported latency uses the latter so a slow
     * TLS handshake cannot be read as a slow node, and falls back to `elapsed`
     * when nothing came back. */
    const uint32_t effective_ms = out.latency_ms > 0 ? out.latency_ms : elapsed;

    /* Apply the verdict to the persisted record. Device-side failures must not
     * touch the counters (§6.3), which pi_check_apply already enforces. */
    pi_proxy_row_t known;
    memset(&known, 0, sizeof(known));
    known.fingerprint = fp;
    known.last_check = now_s();
    if (!pi_store_node_get(fp, &known)) {
        /* The row vanished (web delete) between reload and check: drop it. */
        ESP_LOGD(TAG, "node %08x deleted mid-check", (unsigned)fp);
        return;
    }
    pi_check_apply(&known, out.result, now_s(), effective_ms);

    /* Failure policy: a node that accumulates `max_retry` consecutive node
     * faults is dropped from the store entirely instead of lingering as
     * INVALID forever. max_retry == 0 disables the removal. The verdict is
     * applied first so a web delete / recheck racing this point still sees the
     * final counters. */
    const pi_cfg_t *cfg = pi_cfg_get();
    const uint16_t max_retry = cfg != NULL ? cfg->max_retry : 0;
    const bool drop = max_retry > 0u && known.fail_count > 0u &&
                      known.fail_count >= (uint16_t)max_retry;
    if (drop) {
        /* pi_store_node_del() bumps the table generation, so the checker
         * reloads on its next tick and stops claiming this fingerprint. */
        pi_store_node_del(fp);
        ESP_LOGW(TAG, "%08x dropped after %u consecutive failures (max_retry)",
                 (unsigned)fp, (unsigned)known.fail_count);
    } else {
        pi_store_node_put(&known);
    }

    pi_check_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.fingerprint = fp;
    rec.protocol = known.kind;
    rec.checked_at = now_s();
    rec.latency_ms = effective_ms;
    rec.state = known.state;
    rec.level = (uint8_t)(out.reach >= PI_REACH_PROXY ? PI_LEVEL_L3
                                                      : PI_LEVEL_L2);
    rec.reach = (uint8_t)out.reach;
    rec.via = PI_CHECK_VIA_DEVICE;
    /* The finer outcome: `state` collapses timeout / tls_error / auth_failed
     * into a handful of buckets, so the history page would otherwise lose
     * what actually happened. */
    rec.result = (uint8_t)out.result;
    snprintf(rec.reason, sizeof(rec.reason), "%s", out.reason);
    snprintf(rec.checker_version, sizeof(rec.checker_version), "%s",
             out.checker_version);
    pi_checker_history_add(&rec);
    count_result(out.result, known.state);
    /* Only a VALID verdict goes to the cloud: the server keeps a table of good
     * nodes, so a failing node is noise there, and a node we just deleted (or
     * one whose row VANISHED mid-check) must not reappear on the server. The
     * report never blocks and never fails: an offline device just accumulates
     * records (bounded ring) and flushes them later. */
    if (!drop && known.state == PI_CHECK_VALID) {
        pi_cloud_report_proxy(&known);
        pi_cloud_report_check(&rec);
    }

    lock();
    s_stats.claims++;
    s_stats.last_ms = rec.checked_at;
    s_stats.last_latency_ms = effective_ms;
    snprintf(s_stats.last_result, sizeof(s_stats.last_result), "%s",
             pi_result_name(out.result));
    snprintf(s_stats.last_reason, sizeof(s_stats.last_reason), "%s", out.reason);
    pi_sched_complete(s_queue, s_queue_len, index, out.result, &s_cfg, now_s());
    unlock();

    ESP_LOGI(TAG, "%08x -> %s (reach %s, %u ms lat / %u ms total, %s)",
             (unsigned)fp, pi_result_name(out.result), pi_check_reach_name(out.reach),
             (unsigned)effective_ms, (unsigned)elapsed, out.reason);
    clog("%08x：%s（%s，延迟 %u ms，用时 %u ms）%s%s", (unsigned)fp,
         result_cn(out.result), reach_cn(out.reach), (unsigned)effective_ms,
         (unsigned)elapsed, out.reason[0] != '\0' ? "，原因：" : "",
         out.reason);
}

/* ------------------------------------------------------------------------- */
/* Task                                                                       */
/* ------------------------------------------------------------------------- */

/* True only while the user's run is still armed. `armed` is cleared by the
 * shell the moment 停止 lands (even inside SYNCING), while the state word sits
 * at PAUSING until the drain reports — so 停止 must not leave a window in which
 * a new pass starts or a log line lands. */
bool pi_checker_active(void)
{
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    if (!snap.shell.armed) {
        return false;
    }
    const char *state = pi_state_current_name();
    return strcmp(state, pi_state_name(PI_STATE_RUNNING)) == 0 ||
           strcmp(state, pi_state_name(PI_STATE_READY)) == 0;
}

/* True only while the user's run is actually armed. */
static bool state_running(void)
{
    return pi_checker_active();
}

/* Between the moment a slot is claimed and the moment run_one() returns (one
 * ladder attempt can take the whole per-node timeout) the operator may press
 * 停止. The claim is already spent and the verdict is still worth recording,
 * but two things must not happen after a stop: a fresh run of tests, and new
 * scheduler-log lines — those were what made 状态变化 keep scrolling five
 * minutes after the device reported 已停止. */
static void run_one(int index);

static void checker_task(void *arg)
{
    (void)arg;
    uint32_t last_reload_s = 0;
    for (;;) {
        if (!state_running()) {
            /* IDLE/PROVISIONING: hold still. A queued "check now" stays queued
             * until the user starts the run. */
            s_empty_logged = false;
            vTaskDelay(pdMS_TO_TICKS(PI_CHECKER_TICK_MS));
            continue;
        }

        /* Re-read the queue when the node table may have changed. The collector
         * bumps a generation counter; reloading on a timer as well keeps the
         * cost bounded and picks up config edits made through the web UI. */
        const uint32_t t = now_s();
        if (t != last_reload_s) {
            pi_checker_reload();
            last_reload_s = t;
        }

        const bool online = pi_wifi_is_connected();
        lock();
        s_stats.queue_len = (uint32_t)s_queue_len;
        const pi_sched_status_t status =
            pi_sched_status(s_queue, s_queue_len, &s_cfg, online, t);
        snprintf(s_stats.status, sizeof(s_stats.status), "%s",
                 pi_sched_status_name(status));
        if (!online) {
            s_stats.device_offline++;
        }
        /* An armed run with an empty queue does nothing at all: say so once in
         * 状态变化 instead of looking RUNNING and silent. */
        if (s_queue_len == 0 && !s_empty_logged) {
            s_empty_logged = true;
            unlock();
            clog("当前没有可检测的代理（节点表为空），请先导入数据源");
            lock();
        }
        if (s_queue_len > 0) {
            s_empty_logged = false;
        }
        /* The watchdog reclaims a slot whose ladder overran its deadline. The
         * socket layer already bounds every read, so this is a second line of
         * defence: a wedged worker can never hold a slot forever. */
        const int overdue = pi_sched_watchdog(s_queue, s_queue_len, &s_cfg, t);
        if (overdue >= 0) {
            ESP_LOGW(TAG, "check %d overran its deadline, reclaiming",
                     (int)s_queue[overdue].fingerprint);
            pi_sched_complete(s_queue, s_queue_len, overdue, PI_RESULT_TIMEOUT,
                              &s_cfg, t);
        }

        /* Claim as many slots as the concurrency allows this tick. */
        s_stats.due = 0;
        for (;;) {
            /* Checked inside the loop too: a stop that arrives after the first
             * node of this pass must stop the pass, not just the next tick. */
            if (!state_running()) {
                break;
            }
            const int idx = pi_sched_pick(s_queue, s_queue_len, &s_cfg, online, t);
            if (idx < 0) {
                break;
            }
            if (!pi_sched_claim(s_queue, s_queue_len, idx, &s_cfg, online, t)) {
                break;
            }
            unlock();
            run_one(idx);
            /* The ladder's stack depth is set by the protocol of the node just
             * checked (TLS to the proxy is the deepest), so a reading below the
             * warning line means the next new path can cost a panic reboot.
             * Logged at most once a minute so a stack that is merely close to
             * the line cannot flood the console. */
            const UBaseType_t stack_left = uxTaskGetStackHighWaterMark(NULL);
            if (stack_left < PI_CHECKER_STACK_WARN) {
                const uint32_t now = now_ms();
                if (s_stack_warned_ms == 0 ||
                    (uint32_t)(now - s_stack_warned_ms) >= 60000u) {
                    s_stack_warned_ms = now;
                    ESP_LOGW(TAG, "low stack after check: %u bytes left (warn < %u)",
                             (unsigned)stack_left,
                             (unsigned)PI_CHECKER_STACK_WARN);
                }
            }
            lock();
        }
        unlock();

        vTaskDelay(pdMS_TO_TICKS(PI_CHECKER_TICK_MS));
    }
}

bool pi_checker_start(void)
{
    if (s_started) {
        return true;
    }
    s_lock = xSemaphoreCreateMutex();
    if (s_lock == NULL) {
        return false;
    }
    /* See PI_CHECKER_TASK_STACK: the ladder's stack frames (not the heap
     * buffers) are what this has to cover. */
    if (xTaskCreate(checker_task, "pi_check", PI_CHECKER_TASK_STACK, NULL, 4,
                    &s_task) != pdPASS) {
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return false;
    }
    s_started = true;
    ESP_LOGI(TAG, "checker task started");
    return true;
}

void pi_checker_stats(pi_checker_stats_t *out)
{
    if (out == NULL) {
        return;
    }
    lock();
    *out = s_stats;
    out->queue_len = (uint32_t)s_queue_len;
    unlock();
}
