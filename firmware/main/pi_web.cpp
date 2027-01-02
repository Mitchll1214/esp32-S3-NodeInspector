#include "pi_web.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"

#include "pi_checker.h"
#include "pi_cloud.h"
#include "pi_config.h"
#include "pi_collector.h"
#include "pi_diag.h"
#include "pi_enrich_task.h"
#include "pi_fetch.h"
#include "pi_hwinfo.h"
#include "pi_http_client.h"
#include "pi_probe.h"
#include "pi_state.h"
#include "pi_store.h"
#include "pi_sources_api.h"
#include "pi_wifi.h"
#include "proxyinsp/cache.h"
#include "proxyinsp/enrich.h"
#include "proxyinsp/ffi.h"
#include "proxyinsp/json.h"
#include "proxyinsp/l3.h"
#include "proxyinsp/probe.h"
#include "proxyinsp/subparse.h"

static const char *TAG = "pi_web";

#define PI_BODY_MAX 1024
/* /api/sources posts a whole source table, which is far larger than a config
 * body; it gets its own buffer so the common path keeps the small one. */
#define PI_SOURCES_JSON_BUF PI_SOURCES_JSON_MAX
/* Session kept short: a stale browser tab must not hold admin rights forever. */
#define PI_SESSION_TTL_MS (30u * 60u * 1000u)
#define PI_SESSION_COOKIE "pi_sess"

static httpd_handle_t s_server;
static char s_body[PI_BODY_MAX + 1];
/* Body of a POST /api/sources request (bounded by PI_SOURCES_BODY_MAX). Only
 * the sources handlers use it, and the http server is single-threaded. */
static char s_sources_body[PI_SOURCES_BODY_MAX + 1];
/* Rendered table for GET /api/sources: ~12 KB of JSON, written and drained
 * inside one request. PSRAM (.ext_ram_bss) keeps it off internal DRAM. */
static EXT_RAM_BSS_ATTR char s_sources_json[PI_SOURCES_JSON_BUF];

static char s_cookie_header[96];
/* Only one admin session at a time: a single-user device, and this keeps the
 * cookie check constant-size. s_session_mint_ms is when the token was issued;
 * a session older than PI_SESSION_TTL_MS is refused (and dropped). */
static char s_session_token[33];
static uint32_t s_session_mint_ms;

/* Probe status snapshot for GET /api/sources/probe. Refreshed once per
 * request, so the JSON built from it is internally consistent. */
static pi_probe_stats_t s_probe_stats;
static pi_probe_runtime_t s_probe_rt;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static esp_err_t send_json_len(httpd_req_t *req, const char *json, size_t len)
{
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_send(req, json, (ssize_t)len);
}

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    return send_json_len(req, json, strlen(json));
}

static esp_err_t send_err(httpd_req_t *req, const char *status, const char *msg)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "{\"ok\":false,\"error\":\"%s\"}", msg);
    httpd_resp_set_status(req, status);
    return send_json(req, buf);
}

/* True between an accepted START and a STOP (including the wind-down states).
 * The source table and the config form are read-only while this holds, so a
 * running job is never rewritten underneath the downloader. */
static bool run_armed(void)
{
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    return snap.shell.armed;
}

/* Returns 0 on success, -1 on error; body length in *out_len. */
static int read_body(httpd_req_t *req, size_t *out_len)
{
    if (req->content_len > PI_BODY_MAX) {
        return -1;
    }
    int total = 0;
    while ((size_t)total < req->content_len) {
        int n = httpd_req_recv(req, s_body + total, req->content_len - (size_t)total);
        if (n <= 0) {
            return -1;
        }
        total += n;
    }
    s_body[total] = '\0';
    *out_len = (size_t)total;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Authentication                                                             */
/* ------------------------------------------------------------------------- */

/* FNV-1a: the stored token is compared through a hash so the comparison time
 * does not depend on how many leading characters a guess gets right. */
static uint32_t hash_str(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (uint8_t)*s;
        h *= 16777619u;
    }
    return h;
}

static void session_clear(void)
{
    memset(s_session_token, 0, sizeof(s_session_token));
    s_session_token[0] = '\0';
    s_session_mint_ms = 0;
}

static bool session_valid(httpd_req_t *req)
{
    if (s_session_token[0] == '\0') {
        return false;
    }
    /* Unsigned 32-bit difference is wraparound-safe for a 30-minute TTL on a
     * counter that wraps every ~49.7 days. */
    if ((uint32_t)(now_ms() - s_session_mint_ms) > PI_SESSION_TTL_MS) {
        session_clear();
        return false;
    }
    if (httpd_req_get_hdr_value_str(req, "Cookie", s_cookie_header,
                                   sizeof(s_cookie_header)) != ESP_OK) {
        return false;
    }
    /* Expect "pi_sess=<token>" and nothing else this server issues. */
    const char *val = strstr(s_cookie_header, PI_SESSION_COOKIE "=");
    if (val == NULL) {
        return false;
    }
    val += strlen(PI_SESSION_COOKIE "=");
    size_t n = strcspn(val, "; ");
    if (n != strlen(s_session_token)) {
        return false;
    }
    return hash_str(val) == hash_str(s_session_token);
}

/*
 * Admin rights, in order:
 *   1. valid session cookie (normal case)
 *   2. X-Admin-Pass header matching NVS (scripts, curl)
 *   3. no password set yet: first-boot setup on the LAN
 */
static bool admin_ok(httpd_req_t *req)
{
    const pi_cfg_t *cfg = pi_cfg_get();
    if (cfg->admin_pass[0] == '\0') {
        return true;
    }
    if (session_valid(req)) {
        return true;
    }
    char given[65] = {0};
    if (httpd_req_get_hdr_value_str(req, "X-Admin-Pass", given, sizeof(given)) !=
        ESP_OK) {
        return false;
    }
    return hash_str(given) == hash_str(cfg->admin_pass);
}

static esp_err_t api_login(httpd_req_t *req)
{
    size_t len = 0;
    if (read_body(req, &len) != 0 || len == 0) {
        return send_err(req, "400 Bad Request", "empty or oversized body");
    }
    /* pi_json_pool_t only *points* at value/arena storage, so a bare calloc
     * leaves nodes == NULL and every parse fails. pi_json_buf_t carries the
     * storage inline; pi_json_init() wires the pool to it. */
    pi_json_buf_t *bufp = (pi_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    pi_json_init(bufp);
    const pi_json_value_t *root = pi_json_parse(&bufp->pool, s_body);
    const char *pass = pi_json_get_str(root, "password", NULL);
    const bool ok = admin_ok(req) || (pass != NULL && pass[0] != '\0' &&
                                      hash_str(pass) == hash_str(pi_cfg_get()->admin_pass));
    free(bufp);
    if (!ok) {
        session_clear();
        return send_err(req, "401 Unauthorized", "wrong password");
    }

    /* Mint a session: random bytes from the hardware RNG, hex encoded. */
    uint32_t r[4];
    esp_fill_random(r, sizeof(r));
    snprintf(s_session_token, sizeof(s_session_token), "%08x%08x%08x%08x",
             (unsigned)r[0], (unsigned)r[1], (unsigned)r[2], (unsigned)r[3]);
    s_session_mint_ms = now_ms();
    char cookie[96];
    snprintf(cookie, sizeof(cookie), PI_SESSION_COOKIE "=%s; Path=/; ",
             s_session_token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    return send_json(req, "{\"ok\":true,\"session\":true}");
}

static esp_err_t api_logout(httpd_req_t *req)
{
    session_clear();
    httpd_resp_set_hdr(req, "Set-Cookie",
                       PI_SESSION_COOKIE "=; Path=/; Max-Age=0; HttpOnly");
    return send_json(req, "{\"ok\":true}");
}

/* ------------------------------------------------------------------------- */
/* State                                                                      */
/* ------------------------------------------------------------------------- */

/* Escapes a text block for a JSON string value. */
static void json_escape(const char *in, char *out, size_t cap)
{
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in;
         *p != 0 && o + 7 < cap; p++) {
        switch (*p) {
        case '"': out[o++] = '\\'; out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
        case '\n': out[o++] = '\\'; out[o++] = 'n'; break;
        case '\r': out[o++] = '\\'; out[o++] = 'r'; break;
        case '\t': out[o++] = '\\'; out[o++] = 't'; break;
        default:
            if (*p < 0x20) {
                o += (size_t)snprintf(out + o, cap - o, "\\u%04x", (unsigned)*p);
            } else {
                out[o++] = (char)*p;
            }
        }
    }
    out[o] = '\0';
}

/* Appends formatted text to a bounded buffer. snprintf() alone would make
 * every caller that builds JSON out of variable-length strings trip
 * -Wformat-truncation (a compile error here); this stops at the end instead
 * and never overflows or reads past the buffer. */
static void buf_add(char *out, size_t cap, size_t *used, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static void buf_add(char *out, size_t cap, size_t *used, const char *fmt, ...)
{
    if (*used >= cap) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(out + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (n < 0) {
        out[*used] = '\0';
        return;
    }
    if ((size_t)n >= cap - *used) {
        *used = cap - 1;
    } else {
        *used += (size_t)n;
    }
}

static esp_err_t api_state(httpd_req_t *req)
{
    /* Every other handler guards itself; this one used to be reachable without
     * a session, so an unauthenticated client on the setup AP could read the
     * hardware fingerprint (flash/PSRAM size, free heap), the joined Wi-Fi SSID
     * and IP, the RSSI and the boot history. */
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    /* The poller hits this every second: the last mark written before a crash
     * names the handler that was running when the heap blew up. */
    pi_diag_mark("http:/api/state");
    pi_state_snapshot_t snap;
    pi_state_snapshot(&snap);
    pi_hwinfo_t hw;
    pi_hwinfo_collect(&hw);

    const esp_app_desc_t *app = esp_app_get_description();

    /* The ring separates its entries with a real newline; written straight into
     * the JSON string that made the whole reply invalid, so the browser's
     * response.json() threw and the overview showed "读取失败: HTTP 200" on every
     * poll. Escaped, the same text arrives as one JSON string and is rendered
     * verbatim by the log panel. */
    char hist[512];
    static EXT_RAM_BSS_ATTR char hist_json[1040];
    pi_state_history(hist, sizeof(hist));
    json_escape(hist, hist_json, sizeof(hist_json));

    char json[1760];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"device\":{\"name\":\"%s\",\"state\":\"%s\","
             "\"armed\":%s,\"transitions\":%u,\"cycles\":%u,"
             "\"since_ms\":%u,\"stop_left_ms\":%u},"
             "\"hardware\":{\"flash\":%u,\"psram\":%u,\"psram_ok\":%s,"
             "\"free_heap\":%u,\"largest_internal\":%u,\"free_psram\":%u,"
             "\"largest_psram\":%u,\"cores\":%u},"
             "\"wifi\":{\"state\":\"%s\",\"ip\":\"%s\",\"rssi\":%d,"
             "\"configured\":%s,\"ssid\":\"%s\",\"sta_ssid\":\"%s\","
             "\"ap_ssid\":\"%s\",\"ever_connected\":%s,\"reconnects\":%u},"
             "\"fw\":{\"version\":\"%s\",\"idf\":\"%s\"},"
             "\"uptime_ms\":%u,\"run_ms\":%llu,\"history\":\"%s\"}",
             pi_cfg_get()->device_name, pi_state_current_name(),
             snap.shell.armed ? "true" : "false", (unsigned)snap.transitions,
             (unsigned)snap.cycles, (unsigned)snap.since_ms,
             (unsigned)pi_shell_remaining_stop_ms(&snap.shell, now_ms()),
             (unsigned)hw.flash_size, (unsigned)hw.psram_size,
             hw.psram_ok ? "true" : "false", (unsigned)hw.free_heap,
             (unsigned)hw.largest_internal, (unsigned)hw.free_psram,
             (unsigned)hw.largest_psram, (unsigned)hw.chip_cores,
             pi_wifi_state_name(), pi_wifi_ip(), (int)pi_wifi_rssi(),
             pi_cfg_get()->wifi_ssid[0] ? "true" : "false",
             pi_cfg_get()->wifi_ssid, pi_wifi_sta_ssid(),
             pi_wifi_ap_ssid(), pi_wifi_ever_connected() ? "true" : "false",
             (unsigned)pi_wifi_reconnects(), app->version, app->idf_ver,
             (unsigned)now_ms(), (unsigned long long)snap.run_ms_total,
             hist_json);
    return send_json(req, json);
}

/* ------------------------------------------------------------------------- */
/* Run preflight (before START)                                               */
/* ------------------------------------------------------------------------- */

/* What a run needs before it can do anything useful. Every field is filled by
 * preflight_run(); the JSON reply and the START gate read one snapshot, so the
 * page and the API can never disagree about whether a run may start. */
typedef struct {
    bool wifi_ok;              /* station joined a network (not AP-only) */
    bool internet_ok;          /* a built-in 204 endpoint answered from here */
    bool data_ok;              /* an enabled source or a checkable node exists */
    int sources_enabled;
    uint32_t nodes_total;
    uint32_t nodes_checkable;
    char internet_detail[48];  /* endpoint that answered, or why none did */
} pi_preflight_t;

/* One HTTP GET against a built-in 204 endpoint, straight from the device (no
 * proxy). It answers the only question that matters before a run: can this
 * board reach the outside world at all? A LAN with no route or a captive
 * portal fails here — exactly the case where a run would mark every node dead
 * for a reason that has nothing to do with the nodes. */
static bool preflight_internet(char *detail, size_t cap, uint32_t budget_ms)
{
    const int count = pi_l3_target_count();
    const uint32_t started = now_ms();
    snprintf(detail, cap, "%s", "无响应");
    for (int i = 0; i < count; i++) {
        pi_l3_target_t t;
        if (!pi_l3_target_at(i, &t)) {
            continue;
        }
        const uint32_t spent = now_ms() - started;
        if (i > 0 && spent + 1000u >= budget_ms) {
            break; /* no budget left for another endpoint */
        }
        uint32_t remain = budget_ms > spent ? budget_ms - spent : 1000u;
        if (remain > 4000u) {
            remain = 4000u;
        }
        if (remain < 1500u) {
            remain = 1500u;
        }
        char url[160];
        snprintf(url, sizeof(url), "http://%s%s", t.host, t.path);
        char body[8];
        pi_http_req_t req;
        memset(&req, 0, sizeof(req));
        req.url = url;
        req.max_bytes = 4;
        req.out = body;
        req.out_cap = sizeof(body);
        req.timeout_ms = remain;
        pi_http_resp_t resp;
        memset(&resp, 0, sizeof(resp));
        const pi_http_result_t r = pi_http_fetch(&req, &resp);
        if (r == PI_HTTP_OK && resp.status == 204) {
            snprintf(detail, cap, "%s", t.host);
            return true;
        }
        /* Something answered but not with 204: a captive portal or a hijacked
         * connection. Try the next endpoint rather than condemning the LAN. */
        if (r == PI_HTTP_OK) {
            snprintf(detail, cap, "%s HTTP %d", t.host, resp.status);
        } else if (r == PI_HTTP_NETWORK) {
            snprintf(detail, cap, "%s", "网络不可达");
        } else if (r == PI_HTTP_TLS) {
            snprintf(detail, cap, "%s", "TLS 失败");
        } else if (r == PI_HTTP_INTERNAL) {
            snprintf(detail, cap, "%s", "内部错误");
        } else {
            snprintf(detail, cap, "%s", "HTTP 错误");
        }
    }
    return false;
}

/* The probe costs up to 8 s of the single web task, and one click of 开始运行
 * asks twice (the page's /api/preflight, then the START gate). Reusing an
 * answer a few seconds old keeps the click from blocking the page twice over;
 * a link that died in between still surfaces in the run's own checks, which
 * report DEVICE_OFFLINE instead of blaming the nodes. */
#define PI_PREFLIGHT_INET_TTL_MS 5000u
static bool s_inet_valid;
static bool s_inet_ok;
static char s_inet_detail[48];
static uint32_t s_inet_at_ms;

static bool preflight_internet_cached(char *detail, size_t cap)
{
    const uint32_t now = now_ms();
    if (!s_inet_valid ||
        (uint32_t)(now - s_inet_at_ms) > PI_PREFLIGHT_INET_TTL_MS) {
        s_inet_ok = preflight_internet(s_inet_detail, sizeof(s_inet_detail),
                                       8000u);
        s_inet_valid = true;
        /* Stamp after the probe: a slow probe must not hand the next caller
         * an already-expired answer, which would probe a second time. */
        s_inet_at_ms = now_ms();
    }
    snprintf(detail, cap, "%s", s_inet_detail);
    return s_inet_ok;
}

static void preflight_run(pi_preflight_t *pf)
{
    memset(pf, 0, sizeof(*pf));
    pf->wifi_ok = pi_wifi_is_connected();

    /* Heap, not stack: PI_MAX_SOURCES rows x ~460 B is too much for the web
     * task, and the sources handler already does the same. */
    pi_source_t *rows = (pi_source_t *)malloc((size_t)PI_MAX_SOURCES *
                                              sizeof(pi_source_t));
    if (rows != NULL) {
        const int n = pi_store_sources(rows, PI_MAX_SOURCES);
        for (int i = 0; i < n; i++) {
            if (rows[i].enabled) {
                pf->sources_enabled++;
            }
        }
        free(rows);
    }
    pf->nodes_total = pi_store_node_count();
    pf->nodes_checkable = pi_store_node_count_checkable();
    /* A run only does something when there is a checkable proxy in the node
     * table. An enabled source whose body parsed to zero checkable entries
     * (for example a socks5-only list) used to pass this gate, so START armed
     * RUNNING with an empty scheduler queue and the overview showed no check
     * activity at all. Require the queue to have work instead. */
    pf->data_ok = pf->nodes_checkable > 0;

    if (pf->wifi_ok) {
        pf->internet_ok = preflight_internet_cached(pf->internet_detail,
                                                    sizeof(pf->internet_detail));
    } else {
        /* No station link: the probe would only burn its budget on a dead
         * interface, and the reason is already known. */
        snprintf(pf->internet_detail, sizeof(pf->internet_detail), "%s",
                 "未连接 Wi-Fi");
    }
}

/* Why a run may not start, in the order the operator should fix them. */
static int preflight_collect(const pi_preflight_t *pf, const char **why, int max)
{
    int n = 0;
    if (!pf->wifi_ok && n < max) {
        why[n++] = "未连接 Wi-Fi（当前仅热点）";
    }
    if (!pf->internet_ok && n < max) {
        why[n++] = "无法访问外部网络";
    }
    if (!pf->data_ok && n < max) {
        if (pf->sources_enabled > 0) {
            why[n++] = "数据源未解析出可检测的代理（仅支持 HTTP/HTTPS/SOCKS4/SOCKS5）";
        } else {
            why[n++] = "没有需要检测的代理（请启用数据源或导入代理）";
        }
    }
    return n;
}

static int preflight_blockers_text(const pi_preflight_t *pf, char *out, size_t cap)
{
    const char *why[3];
    const int n = preflight_collect(pf, why, 3);
    if (out == NULL || cap == 0) {
        return n;
    }
    out[0] = '\0';
    size_t used = 0;
    for (int i = 0; i < n; i++) {
        const int w = snprintf(out + used, cap - used, "%s%s",
                               i > 0 ? "；" : "", why[i]);
        if (w < 0 || (size_t)w >= cap - used) {
            break;
        }
        used += (size_t)w;
    }
    return n;
}

static int preflight_blockers_json(const pi_preflight_t *pf, char *out, size_t cap)
{
    const char *why[3];
    const int n = preflight_collect(pf, why, 3);
    if (out == NULL || cap == 0) {
        return n;
    }
    out[0] = '\0';
    size_t used = 0;
    int w = snprintf(out, cap, "[");
    if (w > 0) {
        used = (size_t)w;
    }
    for (int i = 0; i < n && used + 1 < cap; i++) {
        w = snprintf(out + used, cap - used, "%s\"%s\"", i > 0 ? "," : "", why[i]);
        if (w < 0 || (size_t)w >= cap - used) {
            break;
        }
        used += (size_t)w;
    }
    if (used + 2 <= cap) {
        memcpy(out + used, "]", 2);
    }
    return n;
}

static esp_err_t api_preflight(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_preflight_t pf;
    preflight_run(&pf);
    char blockers[256];
    const int nb = preflight_blockers_json(&pf, blockers, sizeof(blockers));
    char json[768];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"ready\":%s,"
             "\"wifi\":{\"ok\":%s,\"state\":\"%s\"},"
             "\"internet\":{\"ok\":%s,\"detail\":\"%s\"},"
             "\"data\":{\"ok\":%s,\"sources_enabled\":%d,\"nodes_total\":%lu,"
             "\"nodes_checkable\":%lu},"
             "\"blockers\":%s}",
             nb == 0 ? "true" : "false",
             pf.wifi_ok ? "true" : "false", pi_wifi_state_name(),
             pf.internet_ok ? "true" : "false", pf.internet_detail,
             pf.data_ok ? "true" : "false", pf.sources_enabled,
             (unsigned long)pf.nodes_total, (unsigned long)pf.nodes_checkable,
             nb > 0 ? blockers : "[]");
    return send_json(req, json);
}

static esp_err_t api_control_start(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    /* Every click of 开始运行 first confirms the run can work at all: the
     * station is on a network, that network reaches the outside, and there is
     * something to detect. Refusing here is far better than arming a run that
     * marks every node dead for a reason that has nothing to do with the
     * nodes. The old check only looked at enabled sources, so an empty source
     * table with a full node table could not start, and a run with no
     * internet started happily and failed every check. */
    pi_preflight_t pf;
    preflight_run(&pf);
    char blockers[192];
    if (preflight_blockers_text(&pf, blockers, sizeof(blockers)) > 0) {
        char msg[256];
        snprintf(msg, sizeof(msg), "无法开始：%s", blockers);
        return send_err(req, "409 Conflict", msg);
    }
    /* Report RUNNING only once the runner has applied the event: a queued
     * start that never lands must not look like success. */
    if (!pi_state_post_wait(PI_EV_START, 500)) {
        return send_err(req, "409 Conflict", "state machine rejected start");
    }
    return send_json(req, "{\"ok\":true,\"state\":\"running\"}");
}

static esp_err_t api_control_stop(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (!pi_state_post(PI_EV_STOP)) {
        return send_err(req, "409 Conflict", "event queue full");
    }
    return send_json(req, "{\"ok\":true,\"state\":\"stopping\"}");
}

/* DELETE /api/checks/logs: drop the checker's own scheduler log ("清空" on the
 * overview's 状态变化 panel). The state-machine history is not touched. */
static esp_err_t api_checks_log_clear(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_checker_log_clear();
    return send_json(req, "{\"ok\":true,\"cleared\":\"logs\"}");
}

/* DELETE /api/checks/history: drop the completed-check ring ("清空" on the
 * 检测历史 page). Node rows keep their last_check/success/fail counters: those
 * are facts about a node, not lines in this table. */
static esp_err_t api_checks_history_clear(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_checker_history_clear();
    return send_json(req, "{\"ok\":true,\"cleared\":\"history\"}");
}

/* ------------------------------------------------------------------------- */
/* Config                                                                     */
/* ------------------------------------------------------------------------- */

static esp_err_t api_config_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const pi_cfg_t *c = pi_cfg_get();
    char json[1024];
    /* Passwords/tokens are not echoed: the UI shows "set" or "not set". */
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"config\":{\"device_name\":\"%s\","
             "\"wifi_ssid\":\"%s\",\"wifi_pass_set\":%s,\"admin_pass_set\":%s,"
             "\"batch_size\":%u,\"check_concurrency\":%u,\"check_timeout_ms\":%u,"
             "\"retest_interval_min\":%u,\"batch_upload_size\":%u,\"max_retry\":%u,"
             "\"retest_on_fail\":%s,"
             "\"cloud_enabled\":%s,"
             "\"sqlpub_key_set\":%s,\"sqlpub_db\":\"%s\","
             "\"sqlpub_table\":\"%s\",\"sync_interval_s\":%lu,"
             "\"upload_min_interval_s\":%lu,\"cloud_heartbeat_enabled\":%s,"
             "\"enrich_enabled\":%s,\"enrich_key_set\":%s,"
             "\"enrich_state\":%u,\"enrich_at\":%lu,"
             "\"enrich_done\":%u,\"enrich_total\":%u}}",
             c->device_name, c->wifi_ssid, c->wifi_pass[0] ? "true" : "false",
             c->admin_pass[0] ? "true" : "false", (unsigned)c->batch_size,
             (unsigned)c->check_concurrency, (unsigned)c->check_timeout_ms,
             (unsigned)c->retest_interval_min, (unsigned)c->batch_upload_size,
             (unsigned)c->max_retry, c->retest_on_fail ? "true" : "false",
             c->cloud_enabled ? "true" : "false",
             c->sqlpub_key[0] ? "true" : "false", c->sqlpub_db, c->sqlpub_table,
             (unsigned long)c->sync_interval_s,
             (unsigned long)c->upload_min_interval_s,
             c->cloud_heartbeat_enabled ? "true" : "false",
             c->enrich_enabled ? "true" : "false",
             c->enrich_key[0] ? "true" : "false", (unsigned)c->enrich_state,
             (unsigned long)c->enrich_at, (unsigned)c->enrich_done,
             (unsigned)c->enrich_total);
    return send_json(req, json);
}

/* Copy one string member into a fixed field. Truncation is refused rather than
 * performed: a silently shortened URL or password would be stored as if it were
 * what the user typed, and the failure would only show up much later as an
 * unreachable cloud endpoint. `cap` includes the terminator, so a value of
 * cap-1 bytes or more cannot fit and is reported through `overflow`. */
static bool copy_field(char *dst, size_t cap, const pi_json_value_t *root,
                       const char *key, bool *overflow)
{
    const char *v = pi_json_get_str(root, key, NULL);
    if (v == NULL) {
        return true; /* absent: keep the current value */
    }
    const size_t len = strlen(v);
    if (len >= cap) {
        *overflow = true;
        return false;
    }
    memcpy(dst, v, len + 1);
    return true;
}

static esp_err_t api_config_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    size_t len = 0;
    if (read_body(req, &len) != 0 || len == 0) {
        return send_err(req, "400 Bad Request", "empty or oversized body");
    }
    /* See api_login(): the pool must be bound to real storage. */
    pi_json_buf_t *bufp = (pi_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    pi_json_init(bufp);
    const pi_json_value_t *root = pi_json_parse(&bufp->pool, s_body);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        free(bufp);
        return send_err(req, "400 Bad Request", "body is not a JSON object");
    }

    pi_cfg_t next = *pi_cfg_get(); /* absent fields keep current values */
    bool overflow = false;
    /* device_name is NOT read from the request: it is the hotspot the device
     * broadcasts (derived from the MAC by pi_cfg_sanitize), so a POSTed value
     * is ignored instead of stored. */
    copy_field(next.wifi_ssid, sizeof(next.wifi_ssid), root, "wifi_ssid", &overflow);
    copy_field(next.wifi_pass, sizeof(next.wifi_pass), root, "wifi_pass", &overflow);
    copy_field(next.admin_pass, sizeof(next.admin_pass), root, "admin_pass",
               &overflow);
    copy_field(next.sqlpub_key, sizeof(next.sqlpub_key), root, "sqlpub_key",
               &overflow);
    copy_field(next.sqlpub_db, sizeof(next.sqlpub_db), root, "sqlpub_db", &overflow);
    copy_field(next.sqlpub_table, sizeof(next.sqlpub_table), root, "sqlpub_table",
               &overflow);
    if (overflow) {
        free(bufp);
        /* Report the offending field instead of silently shortening it. */
        return send_err(req, "400 Bad Request", "field too long");
    }

    next.batch_size = (uint16_t)pi_json_get_int(root, "batch_size", next.batch_size);
    next.check_concurrency =
        (uint16_t)pi_json_get_int(root, "check_concurrency", next.check_concurrency);
    next.check_timeout_ms =
        (uint16_t)pi_json_get_int(root, "check_timeout_ms", next.check_timeout_ms);
    next.retest_interval_min = (uint16_t)pi_json_get_int(
        root, "retest_interval_min", next.retest_interval_min);
    next.batch_upload_size =
        (uint16_t)pi_json_get_int(root, "batch_upload_size", next.batch_upload_size);
    next.max_retry = (uint16_t)pi_json_get_int(root, "max_retry", next.max_retry);
    next.retest_on_fail = pi_json_get_bool(root, "retest_on_fail", next.retest_on_fail);
    next.cloud_enabled = pi_json_get_bool(root, "cloud_enabled", next.cloud_enabled);
    next.sync_interval_s =
        (uint32_t)pi_json_get_int(root, "sync_interval_s", (long)next.sync_interval_s);
    next.upload_min_interval_s = (uint32_t)pi_json_get_int(
        root, "upload_min_interval_s", (long)next.upload_min_interval_s);
    next.cloud_heartbeat_enabled = pi_json_get_bool(root, "cloud_heartbeat_enabled",
                                                   next.cloud_heartbeat_enabled);
    next.enrich_enabled =
        pi_json_get_bool(root, "enrich_enabled", next.enrich_enabled);
    /* An empty/absent key keeps the stored one, exactly like sqlpub_key: the UI
     * never refills a secret field, so posting nothing must not wipe it. */
    if (!copy_field(next.enrich_key, sizeof(next.enrich_key), root, "enrich_key",
                    &overflow)) {
        free(bufp);
        return send_err(req, "400 Bad Request", "field too long");
    }
    free(bufp);

    const char *why = pi_cfg_validate(&next);
    if (why != NULL) {
        char msg[128];
        snprintf(msg, sizeof(msg), "invalid config: %s", why);
        return send_err(req, "400 Bad Request", msg);
    }
    const bool wifi_changed = strcmp(next.wifi_ssid, pi_cfg_get()->wifi_ssid) != 0 ||
                              strcmp(next.wifi_pass, pi_cfg_get()->wifi_pass) != 0;
    /* Compare BEFORE the assignment: once *pi_cfg_mut() = next runs, the two
     * admin_pass fields are the same string and the change is undetectable. */
    const bool pass_changed =
        strcmp(next.admin_pass, pi_cfg_get()->admin_pass) != 0;
    *pi_cfg_mut() = next;
    if (!pi_cfg_save(&next)) {
        return send_err(req, "500 Internal Server Error", "failed to persist config");
    }
    /* An existing password change invalidates the current session. */
    if (pass_changed) {
        session_clear();
    }
    if (wifi_changed) {
        pi_wifi_apply_credentials();
    }
    return send_json(req, "{\"ok\":true,\"saved\":true}");
}

/* ------------------------------------------------------------------------- */
/* GitHub data sources (PRD §4)                                               */
/* ------------------------------------------------------------------------- */

/* GET /api/sources: the whole configured table plus storage state. */
static esp_err_t api_sources_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (pi_sources_to_json(s_sources_json, sizeof(s_sources_json)) < 0) {
        return send_err(req, "500 Internal Server Error", "table does not fit");
    }
    return send_json(req, s_sources_json);
}

/* POST /api/sources: replace the table from {"sources":[...]}. The body is
 * read into its own buffer because a full table is far larger than a config
 * body; pi_sources_from_body() validates every row before anything is stored.
 *
 * Editing is refused while the device is armed: the downloader reads this
 * table every tick, and swapping it mid-run would change what is being
 * fetched under the running job. The web UI disables the form to match. */
static esp_err_t api_sources_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (run_armed()) {
        return send_err(req, "409 Conflict",
                        "stop the run before editing data sources");
    }
    if (req->content_len == 0 || req->content_len > PI_SOURCES_BODY_MAX) {
        return send_err(req, "413 Payload Too Large", "source table too large");
    }
    size_t total = 0;
    while (total < req->content_len) {
        const int n = httpd_req_recv(req, s_sources_body + total,
                                     req->content_len - total);
        if (n <= 0) {
            return send_err(req, "400 Bad Request", "body read failed");
        }
        total += (size_t)n;
    }
    s_sources_body[total] = '\0';

    const char *why = NULL;
    const int stored = pi_sources_from_body(s_sources_body, &why);
    if (stored < 0) {
        char msg[128];
        snprintf(msg, sizeof(msg), "invalid sources: %s", why ? why : "unknown");
        return send_err(req, "400 Bad Request", msg);
    }
    char ok[64];
    snprintf(ok, sizeof(ok), "{\"ok\":true,\"stored\":%d}", stored);
    return send_json(req, ok);
}

/* GET /api/sources/<id>/local: the pasted body of a local source.
 * POST with {"body":"..."}: replace it (an empty body clears it).
 * DELETE: drop it.
 *
 * The paste is posted on its own because it can reach PI_SOURCE_PASTE_MAX
 * (64 KB), far past a whole source table, so it cannot ride in /api/sources.
 * Editing is refused while armed for the same reason the table is. */
static int parse_local_id(httpd_req_t *req, uint16_t *out)
{
    /* Accept "/api/sources/local?id=<n>" only. The id used to sit in the path
     * as /api/sources/<id>/local, which needs a wildcard route; the IDF matcher
     * does not match that reliably (it answered the built-in 404 on real
     * hardware), so the id moved to a query parameter and the route is now an
     * exact string that cannot be mis-matched. A missing or bad id is a 400:
     * the route did match, the caller just sent nothing usable. */
    static const char prefix[] = "/api/sources/local?";
    char query[64];
    (void)prefix;
    if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK) {
        return -1;
    }
    char val[8];
    if (httpd_query_key_value(query, "id", val, sizeof(val)) != ESP_OK) {
        return -1;
    }
    size_t nlen = strlen(val);
    if (nlen == 0 || nlen > 5) {
        return -1;
    }
    long v = 0;
    for (size_t i = 0; i < nlen; i++) {
        if (val[i] < '0' || val[i] > '9') {
            return -1;
        }
        v = v * 10 + (val[i] - '0');
    }
    if (v <= 0 || v > 0xFFFF) {
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

static esp_err_t api_sources_local_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    uint16_t id = 0;
    if (parse_local_id(req, &id) != 0) {
        return send_err(req, "404 Not Found", "bad source id");
    }
    char *body = NULL;
    size_t len = 0;
    pi_store_local_get(id, &body, &len);
    /* A local source may legitimately have no body yet: 200 with len 0 keeps
     * the UI from treating "nothing pasted" as an error. The reply is built
     * in a PSRAM buffer: the escaped worst case adds one byte per control
     * character, and the source itself is capped at PI_SOURCE_PASTE_MAX. */
    const size_t need = len * 2u + 64u;
    char *out = static_cast<char *>(malloc(need));
    if (out == NULL) {
        free(body);
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    size_t o = 0;
    o += (size_t)snprintf(out + o, need - o, "{\"ok\":true,\"len\":%u,\"body\":\"",
                          (unsigned)len);
    for (size_t i = 0; i < len; i++) {
        const unsigned char c = (unsigned char)body[i];
        switch (c) {
        case '"': out[o++] = '\\'; out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
        case '\n': out[o++] = '\\'; out[o++] = 'n'; break;
        case '\r': out[o++] = '\\'; out[o++] = 'r'; break;
        case '\t': out[o++] = '\\'; out[o++] = 't'; break;
        default:
            if (c < 0x20) {
                o += (size_t)snprintf(out + o, need - o, "\\u%04x", (unsigned)c);
            } else {
                out[o++] = (char)c;
            }
        }
    }
    out[o++] = '"';
    out[o++] = '}';
    out[o] = '\0';
    free(body);
    /* Sent with an explicit length: the list itself may contain a NUL, and a
     * strlen() reply would stop at it. */
    const esp_err_t rc = send_json_len(req, out, o);
    free(out);
    return rc;
}

static esp_err_t api_sources_local_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    uint16_t id = 0;
    if (parse_local_id(req, &id) != 0) {
        return send_err(req, "404 Not Found", "bad source id");
    }
    if (run_armed()) {
        return send_err(req, "409 Conflict",
                        "stop the run before editing data sources");
    }
    /* The body arrives as JSON, so it is read into its own buffer rather
     * than s_body: one escaped 64 KB list is well past PI_BODY_MAX. */
    static EXT_RAM_BSS_ATTR char paste[PI_SOURCE_PASTE_MAX + 16];
    if (req->content_len == 0 || req->content_len > PI_SOURCE_PASTE_MAX + 8) {
        return send_err(req, "413 Payload Too Large", "paste too large");
    }
    size_t total = 0;
    while (total < req->content_len) {
        const int n = httpd_req_recv(req, paste + total, req->content_len - total);
        if (n <= 0) {
            return send_err(req, "400 Bad Request", "body read failed");
        }
        total += (size_t)n;
    }
    paste[total] = '\0';

    /* The only member is `body`, but its value is the whole paste: a 64 KB
     * list needs a text arena that large. The 64-byte arena this used to have
     * made every real paste fail as "body is not valid JSON". The arena is a
     * PSRAM static because the httpd stack cannot hold 64 KB. */
    static EXT_RAM_BSS_ATTR char paste_arena[PI_SOURCE_PASTE_MAX + 64];
    pi_json_value_t nodes[8];
    pi_json_pool_t pool;
    pi_json_init_ex(&pool, nodes, 8, paste_arena, sizeof(paste_arena));
    const pi_json_value_t *root = pi_json_parse(&pool, paste);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        return send_err(req, "400 Bad Request", "body is not valid JSON");
    }
    const char *text = pi_json_get_str(root, "body", NULL);
    const size_t len = text != NULL ? strlen(text) : 0;
    if (len > PI_SOURCE_PASTE_MAX) {
        return send_err(req, "413 Payload Too Large", "paste too large");
    }
    if (!pi_store_local_set(id, text, len)) {
        return send_err(req, "500 Internal Server Error", "paste not saved");
    }
    pi_store_flush();
    char ok[64];
    snprintf(ok, sizeof(ok), "{\"ok\":true,\"len\":%u}", (unsigned)len);
    return send_json(req, ok);
}

static esp_err_t api_sources_local_del(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    uint16_t id = 0;
    if (parse_local_id(req, &id) != 0) {
        return send_err(req, "404 Not Found", "bad source id");
    }
    if (run_armed()) {
        return send_err(req, "409 Conflict",
                        "stop the run before editing data sources");
    }
    /* An empty body is the same thing to the store; either way the row is
     * left in place so the operator can paste again. */
    pi_store_local_del(id);
    pi_store_flush();
    return send_json(req, "{\"ok\":true,\"len\":0}");
}

/* POST /api/sources/local/ingest: feed every stored paste through the
 * collector again. A local source has no fetch path (the scheduler never picks
 * it), so this is the only way a saved paste reaches the proxy table after the
 * operator clears the table or changes the parser. It is refused while the
 * device is armed, like every other table edit, because it writes proxy rows
 * that the running job is counting. */
static esp_err_t api_sources_local_ingest(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (run_armed()) {
        return send_err(req, "409 Conflict",
                        "stop the run before editing data sources");
    }
    const int fed = pi_collector_ingest_local(0);
    char ok[64];
    snprintf(ok, sizeof(ok), "{\"ok\":true,\"sources\":%d}", fed);
    return send_json(req, ok);
}

/* POST /api/sources/fetch was removed: collection timing is owned entirely by
 * the scheduler while the device runs (PRD §11.3 "立即拉取" dropped), so there
 * is no manual trigger left to expose. */

/* ------------------------------------------------------------------------- */
/* Collection status (PRD §10.1 "节点检测面板")                                */
/* ------------------------------------------------------------------------- */

/* GET /api/collect: downloader state, parse counters and the node table size.
 * Counters are cumulative since boot; the node table survives reboots. */
static esp_err_t api_collect(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_fetch_stats_t fs;
    pi_fetch_stats(&fs);
    pi_collector_stats_t cs;
    pi_collector_stats(&cs);
    pi_store_info_t si;
    pi_store_info(&si);

    char json[768];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"fetch\":{\"runs\":%lu,\"failed\":%lu,"
             "\"last_ms\":%lu,\"last_state\":\"%s\"},"
             "\"parse\":{\"bodies\":%lu,\"entries\":%lu,\"ok\":%lu,"
             "\"unsupported\":%lu,\"config_error\":%lu,\"not_target\":%lu,"
             "\"unknown\":%lu,\"accepted\":%lu,\"known\":%lu,\"changed\":%lu,"
             "\"rejected\":%lu,\"last_source\":%u,\"last_entries\":%lu,"
             "\"last_accepted\":%lu,\"last_ms\":%lu,\"last_format\":\"%s\"},"
             "\"store\":{\"mounted\":%s,\"nodes\":%lu,\"seen\":%lu,"
             "\"used\":%lu,\"free\":%lu,\"save_errors\":%lu}}",
             (unsigned long)fs.runs, (unsigned long)fs.failed,
             (unsigned long)fs.last_ms, fs.last_state, (unsigned long)cs.bodies,
             (unsigned long)cs.entries, (unsigned long)cs.ok,
             (unsigned long)cs.unsupported, (unsigned long)cs.config_error,
             (unsigned long)cs.not_target, (unsigned long)cs.unknown,
             (unsigned long)cs.accepted, (unsigned long)cs.known,
             (unsigned long)cs.changed, (unsigned long)cs.rejected,
             (unsigned)cs.last_source, (unsigned long)cs.last_entries,
             (unsigned long)cs.last_accepted, (unsigned long)cs.last_ms,
             pi_sub_format_name((pi_sub_format_t)cs.last_format),
             si.mounted ? "true" : "false", (unsigned long)si.nodes_rows,
             (unsigned long)si.seen_rows, (unsigned long)si.used_bytes,
             (unsigned long)si.free_bytes, (unsigned long)si.save_errors);
    return send_json(req, json);
}

/* ------------------------------------------------------------------------- */
/* Nodes + check status (PRD §6, §10.1)                                       */
/* ------------------------------------------------------------------------- */

/* Longest URIs /api/nodes returns per row. Longer rows are truncated and
 * flagged, never dropped: the UI can still show the proxy. */
#define PI_WEB_NODE_URI_MAX 512
/* 32 KB: a page of valid proxies carries the URI plus host/source/counters
 * (~350 B per row), so the old 16 KB could not hold a full 64-row page. */
#define PI_WEB_NODES_BODY_MAX (32 * 1024)
/* Body of /api/nodes POST (delete / recheck requests). */
#define PI_NODES_REQ_MAX 256

/* Large response buffers for /api/sources and /api/nodes, plus the row scratch
 * behind them: everything is written and drained within one request. Both are
 * 16 KB and 4096 x sizeof(pi_proxy_row_t) (~112 KB), which internal DRAM on the
 * S3 cannot spare next to the TLS and Wi-Fi stacks, so they go to .ext_ram_bss
 * via EXT_RAM_BSS_ATTR (expands to nothing without PSRAM: still links in DRAM). */
static EXT_RAM_BSS_ATTR char s_nodes_json[PI_WEB_NODES_BODY_MAX];
static char s_nodes_req[PI_NODES_REQ_MAX + 1];
static EXT_RAM_BSS_ATTR pi_proxy_row_t s_nodes_rows[PI_CHECKER_QUEUE_MAX];
/* Source table copy for /api/nodes: only used to resolve `source_id` into the
 * source's display name. ~7.4 KB, so PSRAM like the row scratch above. */
static EXT_RAM_BSS_ATTR pi_source_t s_nodes_srcs[PI_MAX_SOURCES];

/* Rows are rendered in insertion order; `offset`/`limit` bound the work so a
 * full 4096-row table cannot exceed the server's send timeout in one call. */
static int parse_query_int(httpd_req_t *req, const char *key, int fallback)
{
    char q[128];
    if (httpd_req_get_url_query_str(req, q, sizeof(q)) != ESP_OK) {
        return fallback;
    }
    char val[16];
    if (httpd_query_key_value(q, key, val, sizeof(val)) != ESP_OK) {
        return fallback;
    }
    const long v = strtol(val, NULL, 10);
    if (v < 0 || v > 1000000) {
        return fallback;
    }
    return (int)v;
}

/* Node rows the valid-proxy page renders. Each row costs ~350 B of JSON
 * (URI, host, source name, counters), so a page of 64 is ~22 KB.
 *
 * The page shows only VALID proxies: the point of the list is what survived
 * the check, so rows that failed (or were never checked) are filtered out
 * here rather than rendered greyed-out. `all_total` is still reported so the
 * page can say "有效 N / 总计 M". */
#define PI_WEB_NODES_PAGE_MAX 64

/* GET /api/nodes: the valid proxies, paginated.
 *
 * Fields are chosen for the list the operator works from after a run:
 *   host/port   the endpoint (credentials are not echoed; uri carries them)
 *   proto       protocol name
 *   state       always "valid" today, kept so the schema is stable
 *   latency_ms  last successful latency
 *   success/fail  counters since first seen
 *   source/source_name  where the proxy came from
 *   exit_ip/exit_loc    reserved: exit geolocation is not probed yet, both
 *                        are emitted as "" so a later backend can fill them
 *                        without changing the page's shape
 *   first_seen/last_seen/last_check  timeline
 *   uri         the full line, for copying into a client
 */
static esp_err_t api_nodes_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const int all_total = pi_store_nodes(s_nodes_rows, PI_CHECKER_QUEUE_MAX);
    /* Compact the VALID rows to the front of the request's own copy: the
     * table is already private to this call, so no second 112 KB array is
     * needed to hold the filtered view. */
    int valid_total = 0;
    for (int i = 0; i < all_total; i++) {
        if (s_nodes_rows[i].state == PI_CHECK_VALID) {
            if (valid_total != i) {
                s_nodes_rows[valid_total] = s_nodes_rows[i];
            }
            valid_total++;
        }
    }
    int offset = parse_query_int(req, "offset", 0);
    int limit = parse_query_int(req, "limit", 64);
    if (limit <= 0) {
        limit = 64;
    }
    if (limit > PI_WEB_NODES_PAGE_MAX) {
        limit = PI_WEB_NODES_PAGE_MAX;
    }
    if (offset > valid_total) {
        offset = valid_total;
    }
    int end = offset + limit;
    if (end > valid_total) {
        end = valid_total;
    }

    const int src_n = pi_store_sources(s_nodes_srcs, PI_MAX_SOURCES);

    /* 二次信息更新 columns are shown only while the switch is on and a key is
     * configured: with it off the page hides them, so the API stops emitting
     * the fields instead of sending blanks the UI would have to filter. */
    const bool enrich_on = pi_cfg_enrich_ready();

    /* The URI is what makes a row actionable (it carries the server, port and
     * credential); it is returned only to an authenticated admin. */
    size_t used = 0;
    int emitted = 0;
    used += (size_t)snprintf(s_nodes_json + used, sizeof(s_nodes_json) - used,
                             "{\"ok\":true,\"total\":%d,\"all_total\":%d,"
                             "\"offset\":%d,\"limit\":%d,\"nodes\":[",
                             valid_total, all_total, offset, limit);
    for (int i = offset; i < end && used + 1 < sizeof(s_nodes_json); i++) {
        const pi_proxy_row_t *k = &s_nodes_rows[i];
        char uri[PI_WEB_NODE_URI_MAX + 1];
        size_t uri_len = 0;
        const bool has_uri =
            pi_store_seen_uri(k->fingerprint, uri, sizeof(uri), &uri_len);
        /* Escape the URI for JSON; it can contain '"' in a #fragment name. */
        char esc[PI_WEB_NODE_URI_MAX * 2 + 8];
        size_t e = 0;
        if (has_uri) {
            for (size_t j = 0; j < uri_len && e + 2 < sizeof(esc); j++) {
                const unsigned char c = (unsigned char)uri[j];
                if (c == '"' || c == '\\') {
                    esc[e++] = '\\';
                    esc[e++] = (char)c;
                } else if (c < 0x20) {
                    esc[e++] = ' ';
                } else {
                    esc[e++] = (char)c;
                }
            }
        }
        esc[e] = '\0';

        /* Endpoint of the proxy itself (no credentials): parsed from the
         * stored line with the same parser the checker uses, so the address
         * the page shows is the one that was actually checked.
         * pi_proxy_t::host is an 80-byte fixed string, so 96 bytes is the
         * whole reachable range: keeping the scratch small leaves the httpd
         * task stack (10 KiB) free for the 1.5 KiB URI/escape pair above. */
        char host[96];
        host[0] = '\0';
        uint16_t port = 0;
        if (has_uri) {
            pi_proxy_t px;
            if (pi_proxy_load((const uint8_t *)uri, uri_len,
                              (uint8_t)k->kind, &px)) {
                size_t hl = px.host.len < sizeof(px.host.buf)
                                ? px.host.len
                                : sizeof(px.host.buf);
                if (hl >= sizeof(host)) {
                    hl = sizeof(host) - 1;
                }
                memcpy(host, px.host.buf, hl);
                host[hl] = '\0';
                port = px.port;
            }
        }
        /* Escaped copy: at most two bytes per input byte, and only quotes and
         * backslashes are escaped here. */
        char host_esc[200];
        json_escape(host, host_esc, sizeof(host_esc));

        const char *src_name = "";
        for (int s = 0; s < src_n; s++) {
            if (s_nodes_srcs[s].source_id == k->source_id) {
                src_name = s_nodes_srcs[s].name;
                break;
            }
        }
        char src_esc[128];
        json_escape(src_name, src_esc, sizeof(src_esc));

        /* 二次信息更新: the exit facts are emitted only while the feature is
         * on. With the switch off the page must not show the columns either,
         * so the JSON omits them entirely rather than sending blanks that a
         * later UI could mistake for "unknown".
         *
         * Built piece by piece rather than with one snprintf: every value
         * here is variable-length (and the escaped ones can double), so a
         * single format string made the compiler assume a worst case larger
         * than this buffer and fail the build under -Werror=format-truncation.
         * buf_add() stops at the end of the buffer instead of overflowing. */
        char enrich_json[560];
        size_t ej = 0;
        enrich_json[0] = '\0';
        if (enrich_on) {
            char ip_esc[96];
            char country_esc[96];
            char city_esc[96];
            char cc_esc[16];
            json_escape(k->enrich_ip, ip_esc, sizeof(ip_esc));
            json_escape(k->enrich_country, country_esc, sizeof(country_esc));
            json_escape(k->enrich_city, city_esc, sizeof(city_esc));
            json_escape(k->enrich_cc, cc_esc, sizeof(cc_esc));
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    ",\"enrich_state\":\"%s\",\"enrich_risk\":\"%s\",",
                    pi_enrich_state_name((pi_enrich_state_t)k->enrich_state),
                    pi_enrich_risk_name((pi_enrich_risk_t)k->enrich_risk));
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    "\"enrich_risk_label\":\"%s\",",
                    pi_enrich_risk_name((pi_enrich_risk_t)k->enrich_risk));
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    "\"enrich_conn\":\"%s\",\"enrich_conn_label\":\"%s\",",
                    pi_enrich_conn_name((pi_enrich_conn_t)k->enrich_conn),
                    pi_enrich_conn_name((pi_enrich_conn_t)k->enrich_conn));
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    "\"enrich_datacenter\":%s,",
                    k->enrich_datacenter ? "true" : "false");
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    "\"exit_ip\":\"%s\",\"exit_country\":\"%s\",", ip_esc,
                    country_esc);
            buf_add(enrich_json, sizeof(enrich_json), &ej,
                    "\"exit_cc\":\"%s\",\"exit_city\":\"%s\",", cc_esc,
                    city_esc);
            buf_add(enrich_json, sizeof(enrich_json), &ej, "\"enrich_at\":%u",
                    (unsigned)k->enrich_at);
        }

        const int n = snprintf(
            s_nodes_json + used, sizeof(s_nodes_json) - used,
            "%s{\"fp\":\"%08x\",\"proto\":\"%s\",\"state\":\"%s\","
            "\"host\":\"%s\",\"port\":%u,"
            "\"latency_ms\":%u,\"success\":%u,\"fail\":%u,"
            "\"source\":%u,\"source_name\":\"%s\"%s,"
            "\"first_seen\":%u,\"last_seen\":%u,\"last_check\":%u,"
            "\"has_uri\":%s,\"uri\":\"%s\"}",
            emitted ? "," : "", (unsigned)k->fingerprint,
            pi_protocol_name((pi_protocol_t)k->kind),
            pi_check_state_name((pi_check_state_t)k->state), host_esc,
            (unsigned)port, (unsigned)k->latency_ms,
            (unsigned)k->success_count, (unsigned)k->fail_count,
            (unsigned)k->source_id, src_esc, enrich_json,
            (unsigned)k->first_seen, (unsigned)k->last_seen, (unsigned)k->last_check,
            has_uri ? "true" : "false", esc);
        if (n < 0 || (size_t)n >= sizeof(s_nodes_json) - used) {
            break; /* buffer full: the UI pages with offset/limit */
        }
        used += (size_t)n;
        emitted++;
    }
    if (used + 2 < sizeof(s_nodes_json)) {
        memcpy(s_nodes_json + used, "]}", 3);
    } else {
        s_nodes_json[sizeof(s_nodes_json) - 1] = '\0';
    }
    return send_json(req, s_nodes_json);
}

/* POST /api/nodes  {"action":"delete","fp":"1a2b3c4d"}
 *              or {"action":"recheck","fp":"..."} / {"action":"recheck_all"} */
static esp_err_t api_nodes_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (req->content_len == 0 || req->content_len > PI_NODES_REQ_MAX) {
        return send_err(req, "413 Payload Too Large", "request too large");
    }
    size_t total = 0;
    while (total < req->content_len) {
        const int n = httpd_req_recv(req, s_nodes_req + total,
                                     req->content_len - total);
        if (n <= 0) {
            return send_err(req, "400 Bad Request", "body read failed");
        }
        total += (size_t)n;
    }
    s_nodes_req[total] = '\0';

    /* See api_login(): the pool must be bound to real storage. */
    pi_json_buf_t *bufp = (pi_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    pi_json_init(bufp);
    const pi_json_value_t *root = pi_json_parse(&bufp->pool, s_nodes_req);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        free(bufp);
        return send_err(req, "400 Bad Request", "body is not a JSON object");
    }
    char action[16];
    const char *a = pi_json_get_str(root, "action", "");
    snprintf(action, sizeof(action), "%s", a);
    /* Fingerprint travels as 8 hex chars so JSON number precision cannot
     * mangle it (a 32-bit value is fine, but hex matches the UI and logs).
     * Copy it out BEFORE freeing the pool: pi_json_get_str() hands back a
     * pointer into the pool's arena, and strtoul() on that pointer after
     * free(bufp) read freed heap — every 重检 answered "missing or invalid
     * fp" no matter what the UI posted. */
    const char *fps = pi_json_get_str(root, "fp", "");
    char fp_hex[16];
    snprintf(fp_hex, sizeof(fp_hex), "%s", fps);
    free(bufp);

    if (strcmp(action, "recheck_all") == 0) {
        pi_checker_request_all();
        return send_json(req, "{\"ok\":true,\"queued\":\"all\"}");
    }
    /* A fingerprint is exactly 8 hex chars. Checking the length first means a
     * longer body cannot be silently truncated into a *different* node's
     * fingerprint by the 16-byte copy above. */
    const size_t fp_len = strlen(fp_hex);
    char *endp = NULL;
    const unsigned long fp = strtoul(fp_hex, &endp, 16);
    if (fp_len == 0 || fp_len > 8 || endp == NULL || *endp != '\0' || fp == 0) {
        return send_err(req, "400 Bad Request", "missing or invalid fp");
    }
    if (strcmp(action, "delete") == 0) {
        const bool gone = pi_store_node_del((uint32_t)fp);
        pi_store_flush();
        pi_checker_reload();
        return send_json(req, gone ? "{\"ok\":true,\"deleted\":true}"
                                   : "{\"ok\":false,\"error\":\"not found\"}");
    }
    if (strcmp(action, "recheck") == 0) {
        if (!pi_checker_request((uint32_t)fp)) {
            return send_err(req, "404 Not Found", "unknown node");
        }
        return send_json(req, "{\"ok\":true,\"queued\":true}");
    }
    return send_err(req, "400 Bad Request", "unknown action");
}

/* GET /api/checks: scheduler state, counters, the scheduler log and the
 * history ring's totals. The completed-check ring itself (256 records) is
 * served by /api/checks/history: one 256-entry array would be ~55 KB, more
 * than the httpd task can build or a page can usefully render. */
static esp_err_t api_checks(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_checker_stats_t cs;
    pi_checker_stats(&cs);
    /* esp_http_server serves requests on a single worker, so one request runs
     * at a time: static keeps these ~12 KB off the 10 KB httpd stack, and PSRAM
     * (.ext_ram_bss) keeps them off internal DRAM. */
    static EXT_RAM_BSS_ATTR char logs[6144];
    static EXT_RAM_BSS_ATTR char json[12288];
    int htotal = 0;
    int hvalid = 0;
    int hfail = 0;
    pi_checker_history_summary(&htotal, &hvalid, &hfail);
    const int nl = pi_checker_log_json(logs, sizeof(logs));
    const int used = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"sched\":{\"status\":\"%s\",\"queue\":%lu,\"due\":%lu},"
        "\"runs\":{\"claims\":%lu,\"valid\":%lu,\"invalid\":%lu,\"retest\":%lu,"
        "\"unsupported\":%lu,\"network_error\":%lu,\"timeout\":%lu,"
        "\"other\":%lu,\"device_offline\":%lu,\"oom\":%lu},"
        "\"last\":{\"at\":%lu,\"latency_ms\":%lu,\"result\":\"%s\","
        "\"reason\":\"%s\"},"
        "\"history\":{\"total\":%d,\"valid\":%d,\"fail\":%d},"
        "\"logs\":%s}",
        cs.status, (unsigned long)cs.queue_len, (unsigned long)cs.due,
        (unsigned long)cs.claims, (unsigned long)cs.valid,
        (unsigned long)cs.invalid, (unsigned long)cs.retest,
        (unsigned long)cs.unsupported, (unsigned long)cs.network_error,
        (unsigned long)cs.timed_out, (unsigned long)cs.other,
        (unsigned long)cs.device_offline, (unsigned long)cs.oom,
        (unsigned long)cs.last_ms, (unsigned long)cs.last_latency_ms,
        cs.last_result[0] != '\0' ? cs.last_result : "none", cs.last_reason,
        htotal, hvalid, hfail, nl >= 0 ? logs : "[]");
    if (used < 0 || (size_t)used >= sizeof(json)) {
        return send_err(req, "500 Internal Server Error", "response too large");
    }
    return send_json(req, json);
}

/* Rows one /api/checks/history page may carry. A row is ~300 B of JSON (the
 * endpoint, counters and reason), so 40 is ~12 KB and stays inside the
 * buffer below. */
#define PI_WEB_HIST_PAGE_MAX 40

/* GET /api/checks/history: the completed-check ring, NEWEST FIRST, paginated.
 *
 * This is the detailed log the operator reads after a run: every check that
 * happened, good or bad, with what was actually attempted. `state` is the
 * coarse bucket the node table stores, `result` is the fine outcome the check
 * itself returned (timeout vs tls_error vs auth_failed all share one state),
 * so a failure can be diagnosed from the list alone.
 *
 * `host`/`port` are resolved from the stored URI: the ring is deliberately
 * secret-free (fingerprint only), but a row the operator cannot identify is
 * not a log. The URI itself is never echoed here — only the endpoint.
 */
static esp_err_t api_checks_history_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    static EXT_RAM_BSS_ATTR char json[16384];
    int total = 0;
    int valid = 0;
    int fail = 0;
    pi_checker_history_summary(&total, &valid, &fail);
    int offset = parse_query_int(req, "offset", 0);
    int limit = parse_query_int(req, "limit", 20);
    if (limit <= 0) {
        limit = 20;
    }
    if (limit > PI_WEB_HIST_PAGE_MAX) {
        limit = PI_WEB_HIST_PAGE_MAX;
    }
    if (offset > total) {
        offset = total;
    }
    size_t used = 0;
    int emitted = 0;
    used += (size_t)snprintf(json + used, sizeof(json) - used,
                             "{\"ok\":true,\"total\":%d,\"valid\":%d,"
                             "\"fail\":%d,\"offset\":%d,\"limit\":%d,\"items\":[",
                             total, valid, fail, offset, limit);
    for (int i = 0; i < limit && used + 1 < sizeof(json); i++) {
        const int rank = offset + i;
        if (rank >= total) {
            break;
        }
        pi_check_record_t r;
        if (!pi_checker_history_at(total - 1 - rank, &r)) {
            break;
        }
        /* The checked endpoint, parsed from the stored line with the same
         * parser the checker used. pi_proxy_t::host is an 80-byte fixed
         * string, so 96 bytes covers it; keeping the scratch small leaves the
         * httpd task stack room for the URI read below. */
        char uri[PI_WEB_NODE_URI_MAX + 1];
        char host[96];
        host[0] = '\0';
        uint16_t port = 0;
        size_t uri_len = 0;
        if (pi_store_seen_uri(r.fingerprint, uri, sizeof(uri), &uri_len) &&
            uri_len > 0) {
            pi_proxy_t px;
            if (pi_proxy_load((const uint8_t *)uri, uri_len,
                              (uint8_t)r.protocol, &px)) {
                size_t hl = px.host.len < sizeof(px.host.buf)
                                ? px.host.len
                                : sizeof(px.host.buf);
                if (hl >= sizeof(host)) {
                    hl = sizeof(host) - 1;
                }
                memcpy(host, px.host.buf, hl);
                host[hl] = '\0';
                port = px.port;
            }
        }
        char host_esc[200];
        json_escape(host, host_esc, sizeof(host_esc));
        char reason_esc[128];
        json_escape(r.reason, reason_esc, sizeof(reason_esc));
        char ver_esc[40];
        json_escape(r.checker_version, ver_esc, sizeof(ver_esc));
        const int n = snprintf(
            json + used, sizeof(json) - used,
            "%s{\"fp\":\"%08x\",\"host\":\"%s\",\"port\":%u,\"proto\":\"%s\","
            "\"at\":%u,\"latency_ms\":%u,\"state\":\"%s\",\"result\":\"%s\","
            "\"level\":%u,\"reach\":\"%s\",\"via\":\"%s\",\"reason\":\"%s\","
            "\"checker\":\"%s\"}",
            emitted ? "," : "", (unsigned)r.fingerprint, host_esc, (unsigned)port,
            pi_protocol_name((pi_protocol_t)r.protocol), (unsigned)r.checked_at,
            (unsigned)r.latency_ms,
            pi_check_state_name((pi_check_state_t)r.state),
            pi_result_name((pi_result_t)r.result), (unsigned)r.level,
            pi_check_reach_name((pi_check_reach_t)r.reach),
            pi_check_via_name((pi_check_via_t)r.via), reason_esc, ver_esc);
        /* +3 leaves room for the closing "]}", so a full buffer still yields a
         * parseable document instead of a truncated one. */
        if (n < 0 || (size_t)n + 3 > sizeof(json) - used) {
            break;
        }
        used += (size_t)n;
        emitted++;
    }
    if (used + 2 < sizeof(json)) {
        json[used++] = ']';
        json[used++] = '}';
    }
    json[used] = '\0';
    return send_json(req, json);
}

/* POST /api/checks/run: re-check everything now (admin "检测全部"). */
static esp_err_t api_checks_run(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (strcmp(pi_state_current_name(), pi_state_name(PI_STATE_RUNNING)) != 0) {
        /* The checker only claims work while RUNNING (§9.1); say so instead of
         * reporting a queued run that would never happen. */
        return send_err(req, "409 Conflict", "device is not running");
    }
    pi_checker_request_all();
    return send_json(req, "{\"ok\":true,\"queued\":\"all\"}");
}

/* GET /api/enrich: 二次信息更新 progress for the 有效代理 page.
 * POST /api/enrich {"action":"refresh"}: ask for a pass now instead of
 * waiting for the checker to finish. The lookups run on the enrichment task,
 * so this handler only sets a flag. */
static esp_err_t api_enrich_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_enrich_stats_t es;
    pi_enrich_stats(&es);
    char reason_esc[128];
    json_escape(es.last_reason, reason_esc, sizeof(reason_esc));
    char json[512];
    const int n = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"enabled\":%s,\"running\":%s,\"total\":%lu,\"done\":%lu,"
        "\"ok_count\":%lu,\"failed\":%lu,\"pending\":%lu,\"last\":%lu,"
        "\"stops\":%lu,\"reason\":\"%s\"}",
        es.enabled ? "true" : "false", es.running ? "true" : "false",
        (unsigned long)es.total, (unsigned long)es.done, (unsigned long)es.ok,
        (unsigned long)es.failed, (unsigned long)es.pending,
        (unsigned long)es.last_s, (unsigned long)es.stops, reason_esc);
    if (n < 0 || (size_t)n >= sizeof(json)) {
        return send_err(req, "500 Internal Server Error", "response too large");
    }
    return send_json(req, json);
}

static esp_err_t api_enrich_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (!pi_cfg_enrich_ready()) {
        /* Switched off or no key: nothing would be requested, so say so rather
         * than queue a pass that can never run. */
        return send_err(req, "409 Conflict",
                        "enrichment is off or the api key is not set");
    }
    if (!pi_enrich_request()) {
        return send_err(req, "503 Service Unavailable", "enrichment task not running");
    }
    return send_json(req, "{\"ok\":true,\"queued\":\"enrich\"}");
}

/* GET /api/sources/probe: probe counters since boot (or since the last clear)
 * plus whether a probe is running. The UI polls this while a 检测 is busy.
 * POST /api/sources/probe {"id":N}: queue one source for a connectivity test;
 * {"all":true} queues every remote source. The work runs on the probe task,
 * so a dead address can never block this handler.
 * DELETE /api/sources/probe: reset the counters ("清空统计"). Stored per-source
 * verdicts are facts about a URL, not statistics, and are left alone. */
static esp_err_t api_sources_probe(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    /* One consistent snapshot per request. */
    pi_probe_stats(&s_probe_stats);
    pi_probe_runtime(&s_probe_rt);
    char json[512];
    const int used = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"stats\":{\"runs\":%lu,\"ok\":%lu,\"failed\":%lu,"
        "\"skipped\":%lu,\"last_at\":%lu},"
        "\"busy\":%s,\"running_id\":%u,\"queued\":%lu,"
        "\"last_id\":%u,\"online\":%s}",
        (unsigned long)s_probe_stats.runs, (unsigned long)s_probe_stats.ok,
        (unsigned long)s_probe_stats.failed, (unsigned long)s_probe_stats.skipped,
        (unsigned long)s_probe_stats.last_ms, s_probe_rt.busy ? "true" : "false",
        (unsigned)s_probe_rt.running_id, (unsigned long)s_probe_rt.queued,
        (unsigned)s_probe_rt.last_id, pi_wifi_is_connected() ? "true" : "false");
    if (used < 0 || (size_t)used >= sizeof(json)) {
        return send_err(req, "500 Internal Server Error", "response too large");
    }
    return send_json(req, json);
}

static esp_err_t api_sources_probe_run(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    size_t len = 0;
    if (read_body(req, &len) != 0) {
        return send_err(req, "400 Bad Request", "body too large");
    }
    /* An empty body means "probe everything". */
    int queued = 0;
    bool all = len == 0;
    long id = 0;
    if (!all) {
        pi_json_value_t nodes[16];
        char arena[128];
        pi_json_pool_t pool;
        pi_json_init_ex(&pool, nodes, 16, arena, sizeof(arena));
        const pi_json_value_t *root = pi_json_parse(&pool, s_body);
        if (root == NULL || root->type != PI_JSON_OBJECT) {
            return send_err(req, "400 Bad Request", "body is not valid JSON");
        }
        const pi_json_value_t *v = pi_json_get(root, "all");
        if (v != NULL && ((v->type == PI_JSON_BOOL && v->boolean) ||
                          (v->type == PI_JSON_STRING && strcmp(v->str, "true") == 0))) {
            all = true;
        } else {
            id = pi_json_get_int(root, "id", 0);
        }
    }
    if (all) {
        queued = pi_probe_request_all();
    } else {
        /* A local source is accepted but answered with "not dialed": the
         * click is a no-op instead of an error the UI has to special-case. */
        pi_source_t row;
        if (id <= 0 || !pi_store_source_get((uint16_t)id, &row)) {
            return send_err(req, "404 Not Found", "no such source");
        }
        if (!pi_probe_eligible(&row)) {
            return send_json(req, "{\"ok\":true,\"queued\":0,\"skipped\":true}");
        }
        queued = pi_probe_request((uint16_t)id) ? 1 : 0;
    }
    if (queued <= 0) {
        return send_err(req, "503 Service Unavailable", "probe queue full");
    }
    char json[96];
    snprintf(json, sizeof(json), "{\"ok\":true,\"queued\":%d}", queued);
    return send_json(req, json);
}

/* DELETE /api/sources/probe: zero the counters. */
static esp_err_t api_sources_probe_clear(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_probe_stats_clear();
    return send_json(req, "{\"ok\":true,\"stats\":{\"runs\":0,\"ok\":0,"
                          "\"failed\":0,\"skipped\":0,\"last_at\":0}}");
}

/* GET /api/cloud: cloud sync state (queue depth, last result, config version).
 * GET /api/cloud/sync: kick the task (flush the queues now). */
static esp_err_t api_cloud_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    pi_cloud_stats_t cs;
    pi_cloud_stats(&cs);
    char json[640];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"cloud\":{\"enabled\":%s,\"online\":%s,"
             "\"sent_ok\":%lu,\"sent_records\":%lu,\"failed\":%lu,"
             "\"dropped\":%lu,\"queued\":%lu,\"last_sync\":%lu,"
             "\"next_due\":%lu,\"threshold\":%u,"
             "\"streak\":%u,\"last_status\":\"%s\"}}",
             cs.enabled ? "true" : "false", cs.online ? "true" : "false",
             (unsigned long)cs.sent_ok, (unsigned long)cs.sent_records,
             (unsigned long)cs.failed, (unsigned long)cs.dropped,
             (unsigned long)cs.queued, (unsigned long)cs.last_sync,
             (unsigned long)cs.next_due, (unsigned)cs.threshold,
             (unsigned)cs.streak, cs.last_status);
    return send_json(req, json);
}

static esp_err_t api_cloud_sync(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (!pi_cfg_cloud_ready()) {
        return send_err(req, "409 Conflict",
                        "cloud sync is off: enable it and fill in key, database and table");
    }
    pi_cloud_kick();
    return send_json(req, "{\"ok\":true,\"queued\":\"sync\"}");
}

/* GET /api/wifi/scan: list the 2.4 GHz APs in range so the config form can
 * offer them instead of making the user type an SSID blind. Results are
 * sorted by RSSI; at most PI_SCAN_MAX entries are returned. */
#define PI_SCAN_MAX 16

/* GET /api/version: which commit and build time this image carries. Open on
 * purpose (no admin check): it reveals no secrets and lets a burned device be
 * identified with one curl before anyone has logged in. */
static esp_err_t api_version(httpd_req_t *req)
{
    const esp_app_desc_t *app = esp_app_get_description();
    char json[384];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"version\":\"%s\",\"commit\":\"%s\","
             "\"build_time\":\"%s\",\"build_date\":\"%s\","
             "\"idf\":\"%s\"}",
             app != NULL ? app->version : "unknown", pi_build_git(),
             app != NULL ? app->time : "unknown",
             app != NULL ? app->date : "unknown",
             app != NULL ? app->idf_ver : "unknown");
    return send_json(req, json);
}

static esp_err_t api_wifi_scan(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const char *err = NULL;
    if (!pi_wifi_scan_start(&err)) {
        return send_err(req, "409 Conflict", err != NULL ? err : "scan failed");
    }
    static wifi_ap_record_t recs[PI_SCAN_MAX];
    uint16_t n = PI_SCAN_MAX;
    if (!pi_wifi_scan_collect(recs, &n, 8000)) {
        return send_err(req, "504 Gateway Timeout", "scan timed out");
    }
    char json[1200];
    size_t off = (size_t)snprintf(json, sizeof(json), "{\"ok\":true,\"aps\":[");
    bool first = true;
    uint16_t seen = 0;
    for (uint16_t i = 0; i < n && seen < PI_SCAN_MAX; i++) {
        const char *ssid = (const char *)recs[i].ssid;
        if (ssid[0] == '\0') {
            continue; /* hidden network: nothing to offer in the picker */
        }
        size_t need = strlen(ssid) * 2u + 64u;
        if (off + need >= sizeof(json)) {
            break;
        }
        if (!first) {
            json[off++] = ',';
        }
        first = false;
        off += (size_t)snprintf(json + off, sizeof(json) - off,
                                "{\"ssid\":\"");
        for (const char *p = ssid; *p != '\0' && off + 8 < sizeof(json); p++) {
            const unsigned char u = (unsigned char)*p;
            if (u == '"' || u == '\\') {
                json[off++] = '\\';
                json[off++] = (char)u;
            } else if (u < 0x20) {
                off += (size_t)snprintf(json + off, sizeof(json) - off, "\\u%04x", u);
            } else {
                json[off++] = (char)u;
            }
        }
        off += (size_t)snprintf(json + off, sizeof(json) - off,
                                "\",\"rssi\":%d,\"secure\":%s}",
                                (int)recs[i].rssi,
                                recs[i].authmode == WIFI_AUTH_OPEN ? "false" : "true");
        seen++;
    }
    snprintf(json + off, sizeof(json) - off, "]}");
    return send_json(req, json);
}

/* ------------------------------------------------------------------------- */
/* Index page: the whole admin UI is one self-contained document              */
/* ------------------------------------------------------------------------- */

/* The UI is embedded, not fetched: the device lives on a LAN with no internet
 * and often with no link at all, so a CDN font or a bundled JS framework would
 * be a dependency it cannot satisfy. Everything below is plain HTML/CSS/JS,
 * and the page holds no secrets — the data arrives through the authenticated
 * /api endpoints (any path under /api). Served with HTTPD_RESP_USE_STRLEN (it is far larger than
 * any stack buffer would allow). */
static const char PI_INDEX_HTML[] =
    "<!doctype html><html lang=zh><head><meta charset=utf-8><meta name=viewport content='width=devi"
    "ce-width,initial-scale=1'><title>ESP32-S3 ProxyInspector</title><style>:root{--bg:#0b0f1a;--ca"
    "rd:#131a2b;--line:#263155;--fg:#c7d2fe;--dim:#7185b8;--ok:#34d399;--warn:#fbbf24;--bad:#f87171"
    ";--acc:#818cf8}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font"
    ":14px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}header{display:flex;gap:12px;align-ite"
    "ms:center;padding:12px 18px;border-bottom:1px solid var(--line);position:sticky;top:0;backgrou"
    "nd:var(--bg);z-index:5;flex-wrap:wrap}h1{font-size:15px;margin:0;font-weight:600}main{padding:"
    "18px;max-width:1200px;margin:0 auto}nav{display:flex;gap:4px;flex-wrap:wrap;background:#0f1725"
    ";border:1px solid var(--line);border-radius:9px;padding:3px}nav button{background:none;border:"
    "1px solid transparent;color:var(--dim);padding:6px 13px;border-radius:7px;cursor:pointer;font:"
    "inherit;white-space:nowrap;transition:color .12s,background .12s,border-color .12s}nav button:"
    "hover{color:var(--fg);background:#18213a}nav button.on{background:var(--acc);border-color:var("
    "--acc);color:#0b0f1a;font-weight:600}.card{background:var(--card);border:1px solid var(--line)"
    ";border-radius:10px;padding:14px 16px;margin:0 0 14px}.row{display:flex;gap:10px;flex-wrap:wra"
    "p;align-items:center}.grow{flex:1 1 220px}.dim{color:var(--dim)}.kv{display:grid;grid-template"
    "-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.kv div{background:#0f1725;border-radius:"
    "8px;padding:8px 10px}.kv b{display:block;font-size:16px;font-weight:600}.kv span{font-size:11p"
    "x;color:var(--dim);letter-spacing:.4px;text-transform:uppercase}button.act{background:#1e2740;"
    "border:1px solid var(--line);color:var(--fg);padding:7px 12px;border-radius:8px;cursor:pointer"
    ";font:inherit}button.act:hover{border-color:var(--acc)}button.act:disabled{opacity:.45;cursor:"
    "not-allowed}button.pri{background:var(--acc);border-color:var(--acc);color:#0b0f1a;font-weight"
    ":600}button.danger{color:var(--bad);border-color:#4b2233}button.big{padding:11px 20px;font-siz"
    "e:15px;min-width:150px}button.mini{padding:2px 8px;font-size:12px}input[type=checkbox]{width:a"
    "uto;accent-color:var(--acc)}input,select,textarea{background:#0f1725;color:var(--fg);border:1p"
    "x solid var(--line);border-radius:8px;padding:7px 9px;font:inherit;width:100%}label{display:bl"
    "ock;font-size:11px;color:var(--dim);margin:0 0 4px;letter-spacing:.4px;text-transform:uppercas"
    "e}.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.help{d"
    "isplay:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;border-rad"
    "ius:50%;border:1px solid var(--dim);color:var(--dim);font-size:11px;cursor:pointer;vertical-"
    "align:middle;margin-left:6px;user-select:none}.help:hover{border-color:var(--acc);color:var(--"
    "acc)}.helpBox{margin:12px 0 0;padding:10px 12px;border:1px solid var(--line);border-radius:8p"
    "x;background:#0f1725;font-size:12px;line-height:1.65}.helpBox pre{margin:8px 0 0;padding:10p"
    "x;background:#0a0f1c;border-radius:6px;overflow:auto;font-size:11px;line-height:1.5;max-heig"
    "ht:320px}table{"
    "width:100%;border-collapse:collapse;font-size:13px}table.srt{table-layout:fixed}table.srt td{p"
    "adding:6px 8px;vertical-align:middle}table.srt input,table.srt select{padding:4px 7px;font-siz"
    "e:13px}table.srt .thc{width:52px}table.srt .thu{width:auto}table.srt .thn{width:86px}table.srt"
    " .tho{width:150px}table.srt tr.new td{background:#16203a;animation:newrow 1.6s ease-out}@keyfr"
    "ames newrow{0%{background:#2b3a63}100%{background:#16203a}}table.srt code.srUrl{display:block;"
    "max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}table.srt td.srcell{p"
    "adding:2px 6px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #1d2740;vertical-"
    "align:top}th{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.4px;font"
    "-weight:600}tr:last-child td{border-bottom:none}.pill{display:inline-block;padding:1px 8px;bor"
    "der-radius:99px;font-size:11px;border:1px solid var(--line)}.pill.ok{color:var(--ok);border-co"
    "lor:#14532d}.pill.warn{color:var(--warn);border-color:#4a3a10}.pill.bad{color:var(--bad);borde"
    "r-color:#4b2233}.pill.dim{color:var(--dim)}code{font-family:ui-monospace,Menlo,Consolas,monosp"
    "ace;font-size:12px;word-break:break-all;color:#9db2e8}.log{font-family:ui-monospace,Menlo,Cons"
    "olas,monospace;font-size:12px;max-height:210px;overflow:auto;white-space:pre-wrap;color:var(--"
    "dim)}#toast{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;gap:8px;z"
    "-index:50}#toast div{background:#1b2540;border:1px solid var(--line);border-left:3px solid var"
    "(--acc);padding:9px 12px;border-radius:8px;box-shadow:0 6px 22px #0008;max-width:340px}#toast "
    "div.bad{border-left-color:var(--bad)}#toast div.ok{border-left-color:var(--ok)}.hide{display:n"
    "one!important}@media(max-width:560px){main{padding:12px}th:nth-child(6),td:nth-child(6){displa"
    "y:none}header{padding:10px 12px;gap:8px}h1{width:100%;font-size:14px}nav{width:100%;overflow-x"
    ":auto;flex-wrap:nowrap;scrollbar-width:none}nav::-webkit-scrollbar{display:none}nav button{pad"
    "ding:6px 11px;font-size:13px}#hdr{font-size:12px}}.srcList{display:flex;flex-direction:column;ga"
    "p:8px}.srcCard{display:flex;align-items:flex-start;gap:12px;padding:12px 14px;border:1px solid v"
    "ar(--line);border-radius:10px;background:#141c30}.srcCard.new{border-color:var(--acc)}.srcCard>i"
    "nput[type=checkbox]{margin-top:4px;flex:none}.srcMain{flex:1;min-width:0;display:flex;flex-direc"
    "tion:column;gap:5px}.srcTitle{display:flex;align-items:center;gap:8px;font-weight:600;flex-wrap:"
    "wrap}.srcSub{font-size:12px}.srcUrl code{display:block;max-width:100%;overflow:hidden;text-overf"
    "low:ellipsis;white-space:nowrap}.srcMeta{display:flex;gap:8px;flex-wrap:wrap;font-size:12px}.src"
    "Ops{flex:none;flex-wrap:wrap;justify-content:flex-end}.srcPasteRow{padding:0 14px 12px 44px}.mas"
    "k{position:fixed;inset:0;background:#000a;display:flex;align-items:center;justify-content:center"
    ";z-index:60;padding:16px}.dlg{background:#16203a;border:1px solid var(--line);border-radius:12px"
    ";padding:18px 20px;width:min(520px,100%);max-height:90vh;overflow:auto;box-shadow:0 18px 60px #0"
    "00c}.dlg h3{margin:0 0 14px;font-size:15px}.dlg input[type=checkbox]{width:auto}.dlgMsg{color:va"
    "r(--bad);margin-top:8px;min-height:16px;font-size:12px}</style></head><body><header><h1>&#128225"
    "; ProxyInspector</h1><nav id=nav></nav><span class=grow></span><span class=dim id=hdr></span><bu"
    "tton class=act id=btnAuth>登录</button></header><main><section id=p-ov><div class=card><div cl"
    "ass=row><button class='act pri big' id=btnStart>&#9654; 开始运行</button><button class='act "
    "danger big' id=btnStop>&#9632; 停止运行</button><span class=dim id=ovRunMsg>设备未运行<"
    "/span></div></div><div class=card><h3 style='margin:0 0 8px'>无线网络</h3><div class=kv id=o"
    "vWifi></div></div><div class=card><div class=kv id=ovKv></div></div><div class=card><h3 style='m"
    "argin:0 0 8px'>检测</h3><div class=kv id=ckKv></div><div class=row style='margin-top:12px'><bu"
    "tton class=act id=btnRunAll>全部重新检测</button><button class=act id=btnRefNodes>刷新"
    "代理</button><span class=dim id=ckStatus></span></div></div><div class=card><div class=row><h3 "
    "style='margin:0'>状态变化</h3><span class=grow></span><button class=act mini id=btnClrLog>"
    "清空</button></div><div class=log id=ovLog></div></div></section><section id=p-nd class=h"
    "ide><div class=card><div class=row><div class=grow><label>筛选（地址 / 来源 / 指纹）</label><in"
    "put id=ndFilter placeholder='例如 1.2.3.4:8080、数据源名 或 1a2b3c4d'></div><div><label>协"
    "议</label><select id=ndProto><option value=''>全部</option><option value=http>http</optio"
    "n><option value=https>https</option><option value=socks4>socks4</option><option value=soc"
    "ks4a>socks4a</option><option value=socks5>socks5</option><option value=other>其他</option"
    "></select></div></div><div class=dim style='margin-top:8px'>这里只列出检测结果为<b>有效</b>"
    "的代理；失败、超时与未检测的条目不会出现在此列表（逐次记录见「检测历史」）。</div><div cl"
    "ass=row style='margin-top:10px'><span class=dim id=ndInfo></span><span class=grow></span><"
    "button class=act id=btnCopyNd>复制结果</button><button class=act id=ndPrev>上一页</button>"
    "<button class=act id=ndNext>下一页</button><button class=act id=btnEnRefresh>更新出口信息</button></div></div>"
    "<div class=dim id=ndEnInfo style='margin:-2px 0 8px'></div><div class=card><table><thead><tr><"
    "th>代理地址</th><th>协议</th><th>来源</th><th>延迟</th><th>成败</th>"
    "<th class=enCol>出口 IP</th><th class=enCol>国家/城市</th><th class=enCol>风险</th>"
    "<th class=enCol>线路</th><th styl"
    "e='cursor:pointer;white-space:nowrap' id=thLastCheck title='点击按最后检测时间排序'>最后"
    "检测 <span class=dim id=ndSortMark></span></th><th></th></tr></thead><tbody id=ndBody></"
    "tbody></table></div>"
    "></section><section id=p-hi class=hide><div class=card><div class=row><span class=dim id=hiInfo>"
    "</span><span class=grow></span><select id=hiFilter><option value=''>全部结果</option>"
    "<option value=ok>仅成功</option><option value=fail>仅失败</option></select>"
    "<button class=act id=hiPrev>上一页</button><button class=act id=hiNext>下一页</button>"
    "<button class=act id=btnClrHi>清空历史</button></div>"
    "<div class=dim style='margin-top:8px'>每一次检测（成功与失败）都会在这里留一条记录，"
    "最多保留最近 256 条；失败条目的「结果 / 原因」写明卡在哪一步。</div></div><div"
    " class=card><table><thead><tr><th>时间</th><th>代理地址</th><th>协议</th>"
    "<th>结果</th><th>阶段</th><th>延迟</th><th>原因</th><th>检测器"
    "</th></tr></thead><tbody id=hiBody></tbody></table></div></section><section id=p-sr class=hide><"
    "div class=card><div class=row><span class=dim id=srHint>勾选要启用的数据源，用 ↑↓"
    " 调整顺序；只有启用的数据源会在运行时被拉取。</span><span class=grow></spa"
    "n><button class=act id=btnProbeAll>检测全部</button><button class=act id=btnProbeClr>清空"
    "统计</button><button class=act id=btnAddSrc>+ 新增</button><button class=\"act pri\" id=btnS"
    "aveSrc>保存</button></div><div id=srLock class=\"dim hide\" style=\"margin-top:8px;color:var(-"
    "-warn)\">运行中，数据源不可编辑。请先在首页概览停止运行。</div><div clas"
    "s=dim id=srStat style=\"margin-top:8px\"></div></div><div class=card><div id=srList class=srcLis"
    "t></div><div id=srEmpty class=dim style=\"padding:14px 4px\">还没有数据源，点“新增"
    "”添加一个。</div></div><div id=srcDlg class=\"mask hide\"><div class=dlg><h3 id=srcDlgT>"
    "编辑数据源</h3><div id=srcDlgBody></div><div class=row style=\"justify-content:flex-end;mar"
    "gin-top:14px\"><button class=act id=srcDlgCancel>取消</button><button class=\"act pri\" id=src"
    "DlgOk>确定</button></div></div></div></section><section id=p-cf class=hide><div class=card><h3>基础配置</h3><div class=grid2><div><label>设备"
    "名（热点名）</label><input id=cfName readonly style='opacity:.75;cursor:not-allowed'></div><div><label>Wi-Fi SSID（留空=不改）</lab"
    "el><div class=row><input id=cfSsid list=cfSsidList style='flex:1' maxlength=32 placeholder='选择或输入 SSID'><datalist id=cfSsidList></datalist><button class=act id=btnScan type=button>扫描</button></div></div><div><label>Wi-Fi 密码（留"
    "空=不改）</label><input id=cfWifi type=password></div><div><label>管理密码（留空=不改）</label><input "
    "id=cfPass type=password></div></div><div class=dim style='margin-top:10px'>设备名固定为设备广播的热点名（NodeIn"
    "spector-XXXX，由芯片 MAC 派生，不可修改），同时用于云端上报的 device 标识。</div></div><div class=card><h3>检测配置</h3><div class=gri"
    "d2><div><label>批量大小 50-500</label><input id=cfBatch type=number min=50 max=500></div><di"
    "v><label>并发 1-2</label><input id=cfConc type=number min=1 max=2></div><div><label>单个代理超时 "
    "ms</label><input id=cfTo type=number min=3000 max=30000 step=500></div><div><label>复检间隔 分钟（0=即时关闭）</label><input id=cfRet ty"
    "pe=number min=0 max=1440></div><div><label>上传条数阈值 1-100</label><input id=cfUp type=number min=1 max=100></div><div><l"
    "abel>最大重试 0-5</label><input id=cfRetry type=number min=0 max=5></div></div>"
    "<h3 style='margin-top:18px'>二次信息更新 <span class=help id=cfEnHelpBtn2 "
    "title='帮助：出口信息接口与获取方式'>?</span></h3>"
    "<div class=dim style='margin-bottom:10px'>检测通过的代理会向 ipinfo.dkly.net 查询出口地址，"
    "补充国家、城市、风险等级与线路类型。关闭时不做任何查询，有效代理页也不显示这些字段。</div>"
    "<div class=grid2><div><label>启用二次信息更新</label><select id=cfEnEn>"
    "<option value=0>关闭</option><option value=1>开启</option></select></div>"
    "<div><label>API Key（留空=不改）<span class=help id=cfEnHelpBtn "
    "title='帮助：Key 从哪里获取'>?</span></label><input id=cfEnKey type=password "
    "placeholder='ipinfo.dkly.net 的 API Key'></div></div>"
    "<div class=dim id=cfEnHint style='margin-top:8px'></div>"
    "<div id=cfEnHelp class=helpBox hide><div style='margin-bottom:8px'><b>如何获取</b></div>"
    "<div>1. 打开 <code>ipinfo.dkly.net</code> 注册账号。</div>"
    "<div>2. 在控制台「API Key / Token」页面创建或复制 Key（本机只用这一个接口，无需额外权限）。</div>"
    "<div>3. 把 Key 填到上面的输入框；留空表示保留已保存的 Key。</div>"
    "<div>4. 接口限制 <b>60 次/分钟</b>（同一个 Key 共享），本机已按此限速，检测完成后按队列依次更新。</div>"
    "<div>5. 接口文档：<code>https://ipinfo.dkly.net/zh/documentation/</code></div>"
    "<div style='margin-top:8px'>判断依据：<code>location.country/city</code> 为出口国家与城市；"
    "<code>security.is_vpn/is_proxy/is_tor/is_threat</code> 汇总为风险等级；"
    "<code>connection.type</code>（isp/hosting/business/education）用于区分住宅与机房线路。</div></div>"
    "<div cl"
    "ass=card><h3>同步配置 <span class=help id=cfHelpBtn title='帮助：获取方式与建表语句'>?</span></h3><div c"
    "lass=grid2><div><label>云 写入地址</label><select id=cfCloud><option value=0>关闭</option><opti"
    "on value=1>SQLPUB</option></select></div><div><label>API Key（留空=不改）</label><input id=cfK"
    "ey type=password placeholder='创建 execute 权限的 Key'></div><div><label>数据库名称</label><input "
    "id=cfDb placeholder='my_db'></div><div><label>表名</label><input id=cfTable placeholder='n"
    "ode_checks'></div><div><label>同步间隔 秒</label><input id=cfSync type=number></div><div><lab"
    "el>最小上传间隔 秒（0=不限）</label><input id=cfGap type=number></div><div><label>上报心跳</label><sele"
    "ct id=cfHb><option value=0>关闭</option><option value=1>开启</option></select></div></div>"
    "<div id=cfHelp class=hide><div style='margin-bottom:8px'><b>如何获取</b></div><div>1. 注册并开通 SQLPub 付费 MySQL 共享库（基础版即可）"
    "。</div><div>2. 控制台「个人中心 → 密钥管理」创建 API Key，权限勾选 <code>execute</code>（本机需要写入，只读的 query 权限不"
    "够用）。</div><div>3. 数据库名称 = 控制台数据库列表里的名称，例如 <code>my_db</code>（只能含字母、数字、下划线）。</div><div>4."
    " 表名可自行指定，例如 <code>node_checks</code>；设备实际写入 <code>&lt;表名&gt;_checks</code> 与 <code>&lt;表"
    "名&gt;_nodes</code> 两张表。</div><div>5. 先在 SQLPub 的 Web SQL 客户端执行下面的建表语句，再回到本页保存配置。</div><d"
    "iv style='margin-top:10px'><b>建表语句</b>（把 <code>node_checks</code> 换成你的表名前缀）</div><pr"
    "e id=cfHelpDdl>CREATE TABLE IF NOT EXISTS node_checks_checks ("
    "\n"
    "  id          BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT COMMENT '自增主键',"
    "\n"
    "  device      VARCHAR(32)      NOT NULL COMMENT '设备名（基础配置里的设备名）',"
    "\n"
    "  fingerprint CHAR(8)          NOT NULL COMMENT '代理指纹，8 位十六进制（出口地址 crc32）',"
    "\n"
    "  protocol    VARCHAR(16)      NOT NULL COMMENT '协议：http/https/socks4/socks4a/"
    "socks5/other',"
    "\n"
    "  state       VARCHAR(16)      NOT NULL COMMENT '检测状态：valid/invalid/retest/timeout 等"
    "',"
    "\n"
    "  latency_ms  INT UNSIGNED     NOT NULL DEFAULT 0 COMMENT '本次检测耗时（毫秒）',"
    "\n"
    "  checked_at  INT UNSIGNED     NOT NULL COMMENT '检测完成时间（Unix 秒）',"
    "\n"
    "  level       TINYINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '连通深度 0-5：0 未连通，5 代理请求成功',"
    "\n"
    "  reach       VARCHAR(16)      NOT NULL DEFAULT 'none' COMMENT '最远到达：none/dns/tcp/tl"
    "s/auth/proxy',"
    "\n"
    "  via         VARCHAR(8)       NOT NULL DEFAULT 'device' COMMENT '检测来源：device 本机 / c"
    "loud 云端',"
    "\n"
    "  reason      VARCHAR(191)     NOT NULL DEFAULT '' COMMENT '失败原因码',"
    "\n"
    "  checker     VARCHAR(64)      NOT NULL DEFAULT '' COMMENT '发起检测的数据源标识',"
    "\n"
    "  PRIMARY KEY (id),"
    "\n"
    "  UNIQUE KEY uk_device_fp_time (device, fingerprint, checked_at),"
    "\n"
    "  KEY idx_device_time (device, checked_at),"
    "\n"
    "  KEY idx_fp_time (fingerprint, checked_at)"
    "\n"
    ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='代理出口检测流水，追"
    "加写';"
    "\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS node_checks_nodes ("
    "\n"
    "  device        VARCHAR(32)  NOT NULL COMMENT '设备名',"
    "\n"
    "  fingerprint   CHAR(8)      NOT NULL COMMENT '代理指纹，8 位十六进制（出口地址 crc32）',"
    "\n"
    "  protocol      VARCHAR(16)  NOT NULL COMMENT '协议',"
    "\n"
    "  state         VARCHAR(16)  NOT NULL COMMENT '最近一次检测状态',"
    "\n"
    "  latency_ms    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次延迟（毫秒）',"
    "\n"
    "  success_count INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计成功次数',"
    "\n"
    "  fail_count    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计失败次数',"
    "\n"
    "  source_id     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '来源数据源 id',"
    "\n"
    "  first_seen    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '首次发现（Unix 秒）',"
    "\n"
    "  last_seen     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次出现在列表里（Unix 秒）',"
    "\n"
    "  last_check    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '最近一次检测（Unix 秒）',"
    "\n"
    "  updated_at    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '云端行更新时间（Unix 秒）',"
    "\n"
    "  PRIMARY KEY (device, fingerprint),"
    "\n"
    "  KEY idx_device_state (device, state)"
    "\n"
    ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='代理最新出口状态，按"
    "指纹覆盖';"
    "\n"
    "\n"
    "CREATE TABLE IF NOT EXISTS node_checks_status ("
    "\n"
    "  device      VARCHAR(32)  NOT NULL COMMENT '设备名，一台设备一行',"
    "\n"
    "  uptime_s    INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本次上电以来的秒数',"
    "\n"
    "  run_s       INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '累计实际检测运行秒数，仅 RUNNING 累加',"
    "\n"
    "  fw          VARCHAR(32)  NOT NULL DEFAULT '' COMMENT '固件版本',"
    "\n"
    "  ip          VARCHAR(15)  NOT NULL DEFAULT '' COMMENT '设备当前 IPv4',"
    "\n"
    "  state       VARCHAR(16)  NOT NULL DEFAULT '' COMMENT '状态机状态：IDLE/READY/RUNNING 等',"
    "\n"
    "  rssi        INT          NOT NULL DEFAULT 0 COMMENT 'Wi-Fi 信号强度（dBm，负数）',"
    "\n"
    "  heap_kb     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '当前空闲堆（KB）',"
    "\n"
    "  nodes_total INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本地代理条目总数',"
    "\n"
    "  nodes_valid INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '本地出口有效条目数',"
    "\n"
    "  queue       INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '尚未上传的记录条数',"
    "\n"
    "  sources     INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '已配置的数据源数量',"
    "\n"
    "  updated_at  INT UNSIGNED NOT NULL DEFAULT 0 COMMENT '该行最后更新（Unix 秒）',"
    "\n"
    "  PRIMARY KEY (device)"
    "\n"
    ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci COMMENT='设备心跳，按设备名覆盖';"
    "</pre></div></div>"
    "<div class=row style='margin-top:4px'><bu"
    "tton class='act pri' id=btnSaveCf>保存配置</button><span class=dim id=cfMsg></span></div><div"
    " class=row style='margin-top:10px'><button class=act id=btnCloudSync>立即同步</button><span "
    "class=dim id=clMsg>云端状态加载中…</span></div><div class=dim id=clStat style='margin-top:8px'>"
    "</div></section></main><div id=toast></div><script>\"use strict\";var $=function(s){return document.querySelec"
    "tor(s)};var GRP={valid:'ok',ok:'ok',retest:'warn',pending:'warn',timeout:'warn',unsupported:'dim"
    "',config_error:'bad',invalid:'bad',auth_failed:'bad',tls_error:'bad',remote_error:'bad',network_"
    "error:'dim'};var ST={ok:'有效',valid:'有效',invalid:'失效',retest:'复检',pending:'待检"
    "测',checking:'检测中',unsupported:'不支持',config_error:'配置错误',timeout:'超时',auth_failed:'认证失"
    "败',tls_error:'TLS 错误',tls_untrusted:'证书不可信',remote_error:'远端错误',network_"
    "error:'网络错误',device_offline:'设备离线',proxy_error:'代理请求失败',protocol_err"
    "or:'协议错误',dns_error:'域名解析失败',connect_error:'连接失败',out_of_memory:'资源不足'"
    ",unknown:'未知'};var SS={idle:'空"
    "闲',ready:'就绪',busy:'忙碌',blocked_offline:'离线阻塞',empty:'队列为空'};var RSN={"
    "ok:'成功',uri:'URI 无法解析',tcp_timeout:'连接超时',tcp_refused:'连接被拒绝',dns:"
    "'域名解析失败',tls_handshake:'TLS 握手失败',tls_verify:'证书校验失败',tls_config"
    ":'TLS 配置错误',oom:'内存不足',config:'配置错误','ws upgrade':'WebSocket 握手失"
    "败','device offline':'设备离线',mode:'该协议模式不支持',unsupported:'不支持','no"
    " proxy':'没有代理配置'};var WS={off:'未开启',connecting:'连接中',connected:'已连接"
    "',ap:'仅热点'};var SSTM={BOOT:'启动',IDLE:'空闲',READY:'就绪',RUNNING:'运行中',PAUSI"
    "NG:'暂停中',RUN:'运行',STOPPED:'已停止',SYNCING:'同步中',ERROR:'错误'};var REACH={n"
    "one:'未建立连接',dns:'已解析域名',tcp:'已建立连接',tls:'TLS 已握手',auth:'已"
    "通过认证',proxy:'代理请求成功'};var VIA={device:'本机',cloud:'云端'};var RST={none"
    ":'无'};function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;if(h!=null)e.inner"
    "HTML=h;return e}function esc(v){var s=String(v==null?'':v);var o='';for(var i=0;i<s.length;i++){"
    "var c=s.charCodeAt(i);if(c===38)o+='&amp;';else if(c===60)o+='&lt;';else if(c===62)o+='&gt;';els"
    "e if(c===34)o+='&quot;';else if(c===39)o+='&#39;';else o+=s.charAt(i)}return o}function toast(m,"
    "k){var d=el('div',k||'',esc(m));$('#toast').appendChild(d);setTimeout(function(){d.remove()},420"
    "0)}var tab='ov',ndOff=0,NDN=20,ndTotal=0,ndSort='';"
    "var hiOff=0,HIN=20,hiTotal=0;var srcRows=[],srcLocked=false,cfgSsid='';function api(path,opt){o"
    "pt=opt||{};var h={'Content-Type':'application/json'};return fetch(path,{method:opt.method||'GET'"
    ",headers:h,body:opt.body?JSON.stringify(opt.body):undefined,credentials:'same-origin'}).then(fun"
    "ction(r){return r.json().catch(function(){return {ok:false,error:'HTTP '+r.status}}).then(functi"
    "on(j){if(!r.ok||j.ok===false)throw new Error(j.error||('HTTP '+r.status));return j})})}function "
    "pill(s){return '<span class=\"pill '+(GRP[s]||'dim')+'\">'+esc(ST[s]||s)+'</span>'}function ts(u"
    "){if(!u)return '-';var d=new Date(u*1000);return d.toLocaleString('zh-CN',{hour12:false})}functi"
    "on ago(u){if(!u)return '-';var s=Math.max(0,Math.floor(Date.now()/1000-u));if(s<60)return s+' "
    "秒前';if(s<3600)return Math.floor(s/60)+' 分钟前';if(s<86400)return Math.floor(s/3600)+' "
    "小时前';return Math.floor(s/86400)+' 天前'}"
    "/* 0 = the device clock has not been set by SNTP yet: show 未同步 instead of a 1970 date. */"
    "function tsFull(u){if(!u)return '<span class=dim>未同步</span>';var d=new Date(u*1000);"
    "return d.toLocaleString('zh-CN',{hour12:false})}"
    "function tsAgo(u){return u?esc(ago(u)):'<span class=dim>未同步</span>'}"
    "function fmtDur(ms){var s=Math.max(0,Math.floor((+ms||0)/1000));if(s<60)return s+' 秒';"
    "var m=Math.floor(s/60);if(m<60)return m+' 分 '+(s%60)+' 秒';"
    "var h=Math.floor(m/60);if(h<24)return h+' 小时 '+(m%60)+' 分';"
    "return Math.floor(h/24)+' 天 '+(h%24)+' 小时'}"
    "var TABS=[['ov','概览'],['nd','有效代理'],['hi',"
    "'检测历史'],['sr','数据源'],['cf','配置']];function renderNav(){var n=$('#nav');n.inner"
    "HTML='';TABS.forEach(function(t){var b=el('button',t[0]===tab?'on':'',t[1]);b.type='button';b.se"
    "tAttribute('aria-current',t[0]===tab?'page':'false');b.onclick=function(){tab=t[0];renderNav();T"
    "ABS.forEach(function(x){$('#p-'+x[0]).classList.toggle('hide',x[0]!==tab)});/* Reset scroll: a s"
    "hared <main> meant switching from a long tab kept the old offset, so the new tab looked blank. *"
    "/window.scrollTo(0,0);refresh()};n.appendChild(b)})}function loadOverview(){return api('/api/sta"
    "te').then(function(j){var d=j.device,h=j.hardware,w=j.wifi,f=j.fw;$('#hdr').textContent=f.versio"
    "n+' / '+(SSTM[d.state]||d.state);/* d.armed is true from an accepted START until STOP; it drives"
    " both run * buttons and the read-only lock on the data-source tab. */var armed=!!d.armed;$('#btn"
    "Start').disabled=armed;$('#btnStop').disabled=!armed;$('#ovRunMsg').textContent=(armed?'运行"
    "中 · ':'未运行 · ')+(SSTM[d.state]||d.state);srcLocked=armed;$('#ovWifi').innerHTML=[[w.co"
    "nfigured?'已配置':'未配置','是否配置'],[w.configured?(w.sta_ssid||'未连接'):'—','"
    "当前无线网络'],[WS[w.state]||w.state,'连接状态'],[w.ip||'-','IP'],[w.rssi+' dBm','信"
    "号'],[w.reconnects,'重连次数']].map(function(x){return '<div><span>'+x[1]+'</span><b>'+esc("
    "x[0])+'</b></div>'}).join('');$('#ovKv').innerHTML=[[SSTM[d.state]||d.state,'状态'],[fmtDur"
    "(j.run_ms),'运行时长'],[f.version,'固件'],[(h.free_heap/1024).toFixed(0)+' KB"
    "','可用堆'],[(h.free_psram/1024).toFixed(0)+' KB','可用 PSRAM']].map(function(x){return '<d"
    "iv><span>'+x[1]+'</span><b>'+esc(x[0])+'</b></div>'}).join('');return api('/api/checks').then(fu"
    "nction(k){/* 状态变化面板：调度日志（新→旧）在前，状态机迁移在后，"
    "能直接看出跑没跑、跑到哪一步 */var lg=(k.logs||[]).slice().reverse();$('#ovLog').t"
    "extContent=(lg.join('\\n')||'(暂无检测日志)')+(j.history?'\\n--- 状态迁移 ---\\n'+j.hi"
    "story:'');var r=k.runs,l=k.last;$('#ckKv').innerHTML=[['valid','有效'],['invalid','失效'],['"
    "retest','复检'],['unsupported','不支持'],['network_error','网络错误'],['timeout','超"
    "时']].map(function(x){return '<div><span>'+x[1]+'</span><b>'+r[x[0]]+'</b></div>'}).join('')+'<"
    "div><span>队列</span><b>'+k.sched.queue+'</b></div>';$('#ckStatus').textContent='调度: '+(SS"
    "[k.sched.status]||k.sched.status||'—')+' · 上次: '+(ST[l.result]||RST[l.result]||l.result)+"
    "' '+(RSN[l.reason]||l.reason)+' ('+l.latency_ms+' ms)'})}).catch(function(e){toast('读取失败"
    ": '+e.message,'bad')})}"
    "/* 代理地址：优先用后端解析好的 host:port（与检测时用的是同一"
    " * 行文字），退回对 URI 的字符串切分，保证旧固件/缺字段时仍能显示。 */"
    "function ndHost(n){if(n.host)return n.host+(n.port?':'+n.port:'');"
    "return n.uri?((n.uri.split('://')[1]||'').split(/[?#]/)[0]):'-'}"
    "/* Rows left after the current 筛选(文本/协议) and 排序. The renderer and 复制结果 both go"
    " * through here, so they can never disagree about what 当前查询结果 means. */"
    "function ndFilterRows(rows){var pr=$('#ndProto').value,"
    "f=($('#ndFilter').value||'').trim().toLowerCase();"
    "var out=(rows||[]).filter(function(n){"
    "if(pr&&n.proto!==pr)return false;if(!f)return true;"
    "if((n.uri||'').toLowerCase().indexOf(f)>=0||n.fp.indexOf(f)>=0||"
    "ndHost(n).toLowerCase().indexOf(f)>=0||"
    "(n.source_name||'').toLowerCase().indexOf(f)>=0)return true;"
    /* 出口信息也参与筛选：按国家 / 城市 / 风险等级 / 线路的中文文字能直接找到行。 */
    "return [n.exit_ip,n.exit_country,n.exit_city,n.exit_cc,"
    "n.enrich_risk_label,n.enrich_conn_label].some(function(v){"
    "return v&&String(v).toLowerCase().indexOf(f)>=0})});"
    "if(ndSort==='desc')out.sort(function(a,b){return (b.last_check||0)-(a.last_check||0)});"
    "else if(ndSort==='asc')out.sort(function(a,b){return (a.last_check||0)-(b.last_check||0)});return out}"
    "/* 二次信息更新开关：关闭时整列隐藏（含表头、行、空状态），与后端不下发字段保持一致。 */"
    "var ndEnOn=false;function ndEnApply(){var ths=document.querySelectorAll('.enCol');"
    "for(var i=0;i<ths.length;i++)ths[i].style.display=ndEnOn?'':'none';"
    "$('#btnEnRefresh').classList.toggle('hide',!ndEnOn);"
    "$('#ndEnInfo').classList.toggle('hide',!ndEnOn);loadEnrich()}"
    /* 配置页的开关提示：key_set 由 /api/config 给出（Key 本身从不回显）。 */
    "var cfEnKeySet=false;function cfEnHint(){var on=$('#cfEnEn').value==='1';"
    "$('#cfEnHint').textContent=!on?'已关闭：检测时不请求出口信息，有效代理页也不显示出口字段。':"
    "(cfEnKeySet?'已开启：检测完成后按每分钟 60 次的上限依次更新出口信息。':"
    "'已开启但还没填 API Key，填好并保存后才会生效。');"
    "$('#cfEnHint').style.color=on&&!cfEnKeySet?'var(--warn)':'var(--dim)'}"
    "$('#cfEnEn').onchange=cfEnHint;$('#btnEnRefresh').onclick=function(){var b=$('#btnEnRefresh');"
    "b.disabled=true;api('/api/enrich',{method:'POST',body:{action:'refresh'}}).then(function(){"
    "toast('已排队更新出口信息','ok');if(tab==='nd')loadEnrich()}).catch(function(e){"
    "toast('无法开始更新: '+e.message,'bad')}).then(function(){b.disabled=false})};"
    "function loadEnrich(){if(!ndEnOn){return Promise.resolve()}return api('/api/enrich').then(function(j){"
    "var t='';if(j.running){t='正在更新出口信息 '+j.done+'/'+j.total+'…'}else if(j.total>0){"
    "t='上次更新 '+(j.last?tsAgo(j.last):'—')+'：成功 '+j.ok_count+' / 失败 '+j.failed}"
    "else{t='尚无需要更新的出口信息'}if(j.reason)t+='（已暂停：'+j.reason+'）';"
    "if(!j.enabled)t='二次信息更新未开启或未填写 API Key';$('#ndEnInfo').textContent=t;"
    "if(j.running)setTimeout(function(){if(tab==='nd')loadEnrich()},3000)}).catch(function(){})}"
    "function enRiskCell(n){if(!n.enrich_state||n.enrich_state==='待更新')return '<span class=dim>待更新</span>';"
    "if(n.enrich_state!=='已更新')return '<span class=dim>更新失败</span>';"
    "var r=n.enrich_risk_label||n.enrich_risk||'';var c=r==='高'?'bad':(r==='中'?'warn':'ok');"
    "return '<span class='+c+'>'+esc(r)+'</span>'}"
    "function enLineCell(n){if(n.enrich_state!=='已更新')return '<span class=dim>-</span>';"
    "return esc(n.enrich_conn_label||n.enrich_conn||'-')}"
    "function enLocCell(n){if(n.enrich_state!=='已更新')return '<span class=dim>-</span>';"
    "var c=[n.exit_country||'',n.exit_city||''].filter(function(x){return !!x}).join(' ');"
    "if(n.exit_cc)c+=' ('+n.exit_cc+')';return c?esc(c.trim()):'<span class=dim>未知</span>'}"
    "function enIpCell(n){if(n.enrich_state!=='已更新'||!n.exit_ip)return '<span class=dim>-</span>';"
    "return '<code>'+esc(n.exit_ip)+'</code>'}"
    "function loadNodes(){var q='/api/nodes?offset='+ndOff+'&limit='+NDN;return api(q).then(function(j){ndTotal=j.total;"
    "var rows=ndFilterRows(j.nodes),tb=$('#ndBody');"
    /* Only rows carry the enrich fields; a page with no row still learns the
     * switch state from /api/enrich, which the button and info line use. */
    "if(j.nodes.length)ndEnOn=j.nodes[0].enrich_state!==undefined;ndEnApply();"
    "$('#ndSortMark').textContent=ndSort==='desc'?'▼':(ndSort==='asc'?'▲':'');"
    "$('#ndInfo').textContent='有效 '+j.total+' 个（总代理 '+(j.all_total==null?j.total:j.all_total)+'）'"
    "+'，本页 '+(j.nodes.length?ndOff+1:0)+'-'"
    "+(ndOff+j.nodes.length)+(rows.length!==j.nodes.length?'，筛选出 '+rows.length+' 个':'')"
    ";tb.innerHTML='';rows.forEach(function(n){var tr=el('tr','','<td><code>'+esc(ndHost(n))+"
    "'</code><br><span class=dim>'+n.fp+'</span></td>'+'<td>'+esc(n.proto)+'</td>'"
    "+'<td>'+esc(n.source_name||('-'))+'</td>'"
    "+'<td>'+(n.latency_ms?n.latency_ms+' ms':'-')+'</td>'+'<td>'+n.success+'/'+n.fail+'</td>'"
    "+'<td class=enCol>'+enIpCell(n)+'</td>'+'<td class=enCol>'+enLocCell(n)+'</td>'"
    "+'<td class=enCol>'+enRiskCell(n)+'</td>'+'<td class=enCol>'+enLineCell(n)+'</td>'"
    "+'<td>'+tsAgo(n.last_check)+'</td>');"
    "var td=el('td','');var b1=el('button','act','重检');b1.onclick"
    "=function(){api('/api/nodes',{method:'POST',body:{action:'recheck',fp:n.fp}}).then(function(){to"
    "ast('已排队 '+n.fp,'ok')}).catch(function(e){toast(e.message,'bad')})};var b2=el('button','ac"
    "t danger','删除');b2.style.marginLeft='6px';b2.onclick=function(){if(!confirm('删除代理 '+"
    "n.fp+' ?'))return;api('/api/nodes',{method:'POST',body:{action:'delete',fp:n.fp}}).then(function"
    "(){toast('已删除','ok');loadNodes()}).catch(function(e){toast(e.message,'bad')})};td.appendCh"
    "ild(b1);td.appendChild(b2);tr.appendChild(td);tb.appendChild(tr)});$('#ndPrev').disabled=ndOff<="
    "0;$('#ndNext').disabled=ndOff+NDN>=j.total;if(!rows.length)tb.innerHTML='<tr><td colspan='"
    "+(ndEnOn?12:8)+' class=dim>没有匹配的有效代理（检测通过后才会出现在这里）</td></tr>'"
    "}).catch(function(e){toast('代理读取失败: '+e.message"
    ",'bad')})}"
    "/* 一键复制当前查询结果：按与表格相同的筛选/排序拉全部页，导出为每行一个 URI 的"
    " * 清单（无 URI 的行退化为协议+出口 IP），方便直接粘进客户端。 */"
    "function ndFetchAll(){var out=[],off=0,step=64;"
    "function page(){return api('/api/nodes?offset='+off+'&limit='+step).then(function(j){"
    "var ns=j.nodes||[];out=out.concat(ns);off+=step;"
    "if(off<j.total&&ns.length)return page();return out})}"
    "return page()}"
    "function ndLine(n){return n.uri||(n.proto+' '+n.fp+' '+(ST[n.state]||n.state))}"
    "function copyText(t){if(navigator.clipboard&&navigator.clipboard.writeText){"
    "return navigator.clipboard.writeText(t)}"
    "return new Promise(function(ok,bad){var a=document.createElement('textarea');a.value=t;"
    "a.style.position='fixed';a.style.opacity='0';document.body.appendChild(a);a.select();"
    "var done=false;try{done=document.execCommand('copy')}catch(e){}a.remove();"
    "done?ok():bad(new Error('浏览器不允许复制，请手动选择'))})}"
    "function copyNodes(){var btn=$('#btnCopyNd');btn.disabled=true;"
    "return ndFetchAll().then(function(all){var rows=ndFilterRows(all);"
    "if(!rows.length)throw new Error('当前筛选没有代理');"
    "return copyText(rows.map(ndLine).join('\\n')).then(function(){"
    "toast('已复制 '+rows.length+' 个代理','ok')})"
    "}).catch(function(e){toast('复制失败: '+e.message,'bad')})"
    ".then(function(){btn.disabled=false})}"
    "function hiHost(r){if(r.host)return r.host+(r.port?':'+r.port:'');return '-'}"
    "/* 结果列：pill(state) 只讲成功/失败；细分的结果（timeout / tls_error /"
    " * auth_failed 等都落在同一个 state 里）以小字跟在后面，失败时能直接看出卡在哪。"
    " * 成功时 result 恒为 ok，与 pill 重复，就不再重复一遍。 */"
    "function hiDetail(r){var d=(r.result&&r.result!=='ok')?(ST[r.result]||r.result):'';"
    "return d?'<br><span class=dim>'+esc(d)+'</span>':''}"
    "function loadHistory(){return api('/api/checks/history?offset='+hiOff+'&limit='+HIN)"
    ".then(function(j){hiTotal=j.total;var tb=$('#hiBody');tb.innerHTML='';"
    "var f=$('#hiFilter').value,items=j.items||[];"
    "var rows=items.filter(function(r){if(f==='ok')return r.state==='valid';"
    "if(f==='fail')return r.state!=='valid';return true});"
    "rows.forEach(function(r){var tr=el('tr','',"
    "'<td>'+tsFull(r.at)+'</td><td><code>'+esc(hiHost(r))+'</code><br><span class=dim>'+r.fp+'</span></td>'"
    "+'<td>'+esc(r.proto)+'</td><td>'+pill(r.state)+hiDetail(r)+'</td>'"
    "+'<td>L'+r.level+' / '+esc(REACH[r.reach]||r.reach)+'</td>'"
    "+'<td>'+(r.latency_ms||0)+' ms</td>'"
    "+'<td>'+esc(RSN[r.reason]||r.reason||'-')+'</td>'"
    "+'<td class=dim>'+esc(VIA[r.via]||r.via)+' · '+esc(r.checker)+'</td>');tb.appendChild(tr)});"
    "$('#hiInfo').textContent='共 '+j.total+' 条（成功 '+j.valid+' · 失败 '+j.fail+'）'"
    "+'，本页 '+(items.length?hiOff+1:0)+'-'+(hiOff+items.length)"
    "+(rows.length!==items.length?'，筛选出 '+rows.length+' 条':'');"
    "$('#hiPrev').disabled=hiOff<=0;$('#hiNext').disabled=hiOff+HIN>=j.total;"
    "if(!rows.length)tb.innerHTML='<tr><td colspan=8 class=dim>'+"
    "(j.total?'本页没有匹配的记录':'还没有完成的检测（运行后每次检测都会记录在这里）')+'</td></tr>'"
    "}).catch(function(e){toast('历史读取失败: '+e.message,'bad')})}"
    "function loadSources(){return api('/api/sources').then(function(j){var n=(j.sources||[]).length;$('#srLock').classList.toggl"
    "e('hide',!srcLocked);$('#btnAddSrc').disabled=srcLocked||n>=16;$('#btnSaveSrc').disabled=srcLock"
    "ed;/* Keep an unsaved new row: a refresh (probe poll, tab re-entry) must not * throw away what t"
    "he operator just typed. */var pending=srcRows.filter(function(r){return r.__new&&!(r.name||r.url"
    ")});srcRows=(j.sources||[]).map(function(s){return s}).concat(pending);renderSources();return lo"
    "adProbeStats()})}function loadProbeStats(){return api('/api/sources/probe').then(function(j){var"
    " s=j.stats;$('#srStat').textContent='检测统计 运行 '+s.runs+' · 通过 '+s.ok+' · 失败"
    " '+s.failed+' · 跳过 '+s.skipped+(s.last_at?' · 最后 '+ts(s.last_at):'')+(j.busy?' · 正"
    "在检测 #'+j.running_id+(j.queued?'（队列 '+j.queued+'）':''):'')+(j.online?'':' · 设备"
    "未联网')}).catch(function(){})}function probeRow(id,row){return api('/api/sources/probe',{met"
    "hod:'POST',body:row==null?{id:id}:{all:true}}).then(function(j){if(j.skipped){toast('本地数"
    "据源无需检测','warn');return}toast('已排队 '+j.queued+' 个数据源','ok');probePoll()"
    "}).catch(function(e){toast(e.message,'bad')})}var probeTimer=null;function probePoll(){if(probeT"
    "imer)clearTimeout(probeTimer);probeTimer=null;return loadProbeStats().then(function(){return api"
    "('/api/sources/probe').then(function(j){if(j.busy||j.queued){probeTimer=setTimeout(function(){lo"
    "adSources()},1200)}})})}function probeVerdict(s){var v=s.probe_verdict||'none';var GRP2={ok:'ok'"
    ",empty:'warn',http:'warn',network:'bad',tls:'bad',skipped:'dim',none:'dim'};var TXT={ok:'通过'"
    ",empty:'响应为空',http:'HTTP 错误',network:'连不上',tls:'证书错误',skipped:'未检"
    "测',none:'未检测'};return '<span class=\"pill '+(GRP2[v]||'dim')+'\">'+esc(TXT[v]||v)+'</spa"
    "n>';}function srcCard(s,i,n){var card=el('div','srcCard'+(s.__new?' new':''));"
    "var cb=document.createElement('input');cb.type='checkbox';cb.checked=!!s.enabled;"
    "cb.title='启用后运行时才会拉取';cb.disabled=srcLocked;"
    "cb.onchange=function(){s.enabled=cb.checked;renderSources()};card.appendChild(cb);"
    "var local=(s.local||s.type==='local');var lo=el('div','srcMain');"
    "var tl=el('div','srcTitle');tl.appendChild(el('span','',esc(s.name||('数据源 '+(i+1)))));"
    "tl.appendChild(el('span','pill dim',local?'本地':'在线'));"
    "if(!s.enabled)tl.appendChild(el('span','pill dim','已停用'));lo.appendChild(tl);"
    "lo.appendChild(el('div','dim srcSub',local?'本地粘贴，不入网':'每 '+(+s.fetch_interval_"
    "s||300)+' 秒拉取'));"
    "if(!local&&s.url)lo.appendChild(el('div','srcUrl','<code>'+esc(s.url)+'</code>'));"
    "var meta=[probeVerdict(s)];"
    "if(s.nodes_last)meta.push('<span class=dim>'+s.nodes_last+' 个代理</span>');"
    "if(s.probe_at)meta.push('<span class=dim>'+ago(s.probe_at)+'</span>');"
    "if(s.error)meta.push('<span class=dim>'+esc(s.error)+'</span>');"
    "lo.appendChild(el('div','srcMeta',meta.join(' ')));card.appendChild(lo);"
    "var bar=el('div','row srcOps'),ed=el('button','act mini','编辑');"
    "ed.disabled=srcLocked;ed.title=srcLocked?'运行中不可编辑':'修改名称、类型与地址"
    "';"
    "ed.onclick=function(){openSrcDlg(i)};"
    "var pv=el('button','act mini','检测');pv.disabled=srcLocked||!s.probe_eligible;"
    "pv.title=s.probe_eligible?'立即测试该数据源能否取到内容':'本地或未启用的数"
    "据源不发起请求';"
    "pv.onclick=function(){pv.disabled=true;probeRow(s.source_id,false)};"
    "var up=el('button','act mini','↑');up.disabled=srcLocked||i===0;up.title='上移';"
    "up.onclick=function(){moveSource(i,-1)};"
    "var dn=el('button','act mini','↓');dn.disabled=srcLocked||i>=n-1;dn.title='下移';"
    "dn.onclick=function(){moveSource(i,1)};"
    "var del=el('button','act mini danger','删除');del.disabled=srcLocked;"
    "del.onclick=function(){if(!confirm('删除数据源 '+(s.name||i+1)+' ?'))return;"
    "srcRows.splice(i,1);renderSources()};"
    "[ed,pv,up,dn,del].forEach(function(b){bar.appendChild(b)});card.appendChild(bar);"
    "s.__new=false;"
    /* The paste editor is a child of the card, not a sibling in #srList. As a
     * sibling it escaped the .srcCard flex row and was laid out as a zero-width
     * column of the list — the textarea was there but unusable, which is why a
     * local source's node list could never be pasted. */
    "if(local){var pw=el('div','srcPasteRow');pw.appendChild(srcPaste(s,srcLocked));card.appendChild(pw)}"
    "return [card]}"
    "function srcPaste(s,locked){var w=el('div','');w.style.marginTop='10px';"
    "w.appendChild(el('label','','粘贴代理列表（每行一个 http:// / socks5://，"
    "或 host:port）'));"
    "var ta=document.createElement('textarea');ta.rows=5;ta.style.width='100%';"
    "ta.style.fontFamily='ui-monospace,Menlo,Consolas,monospace';ta.placeholder='socks5://user:pass@1.2.3.4:1080#代理1'"
    ";"
    "ta.disabled=locked||!s.source_id;if(!s.source_id)ta.placeholder='先保存，再粘贴';w.append"
    "Child(ta);"
    "var bar=el('div','row');bar.style.marginTop='6px';"
    "var up2=el('button','act','上传');up2.disabled=locked||!s.source_id;"
    "var cl=el('button','act','清空');cl.disabled=locked||!s.source_id;"
    "var msg=el('span','dim','未加载');"
    "up2.onclick=function(){localPost(s.source_id,ta.value||'',msg)};"
    "cl.onclick=function(){if(!confirm('清空该本地数据源的内容？'))return;localPost(s.sou"
    "rce_id,'',msg)};"
    "bar.appendChild(up2);bar.appendChild(cl);bar.appendChild(msg);w.appendChild(bar);"
    "if(s.source_id)localGet(s.source_id,ta,msg);return w}"
    "function localGet(id,ta,msg){return api('/api/sources/local?id='+id).then(function(j){"
    "ta.value=j.body||'';msg.textContent=(j.len||0)+' 字节'}).catch(function(e){"
    "msg.textContent='读取失败: '+e.message})}"
    "function localPost(id,body,msg){msg.textContent='上传中…';"
    "return api('/api/sources/local?id='+id,{method:'POST',body:{body:body}}).then(function(j){"
    "msg.textContent='已保存 '+(j.len||0)+' 字节';toast(body?'已保存本地列表':'已清空"
    "本地列表','ok');"
    "if(!body)return;return api('/api/sources/local/ingest',{method:'POST'}).then(function(){"
    "loadSources()})}).catch(function(e){msg.textContent=e.message;toast(e.message,'bad')})}"
    "function srcField(label,val,type){var w=el('div','','<label>'+label+'</label>');"
    "var f=document.createElement('input');f.type=type||'text';"
    "if(type==='checkbox'){f.checked=!!val}else{f.value=val==null?'':val}"
    "w.appendChild(f);return w}"
    "function srcSelect(label,val,opts,onch){var w=el('div','','<label>'+label+'</label>');"
    "var se=document.createElement('select');"
    "opts.forEach(function(o){var op=document.createElement('option');op.value=o[0];"
    "op.textContent=o[1];if(o[0]===val)op.selected=true;se.appendChild(op)});"
    "se.onchange=function(){onch(se.value)};w.appendChild(se);return w}"
    "function renderSources(){var tb=$('#srList');if(!tb)return;tb.innerHTML='';"
    "srcRows.forEach(function(s,i){srcCard(s,i,srcRows.length).forEach(function(node){"
    "tb.appendChild(node)})});$('#srEmpty').classList.toggle('hide',srcRows.length>0)}"
    "function srcPayload(){return {sources:srcRows.map(function(s,i){return {"
    "source_id:s.source_id||0,enabled:!!s.enabled,priority:i,name:s.name||'',"
    "type:(s.local||s.type==='local')?'local':'online',url:s.url||'',"
    "fetch_interval_s:+s.fetch_interval_s||300}}).filter(function(r){"
    "return !(r.source_id===0&&!r.name&&!r.url&&r.type==='online')})}}"
    "var srcSaving=false;function saveSrcList(){if(srcLocked){toast('运行中，数据源不可编辑','bad')"
    ";return Promise.resolve()}if(srcSaving)return Promise.resolve();"
    "var body=srcPayload();srcSaving=true;$('#btnSaveSrc').disabled=true;"
    "var msg=$('#srStat');var old=msg.textContent;msg.textContent='保存中…';"
    "return api('/api/sources',{method:'POST',body:body}).then(function(j){"
    "msg.textContent='已保存 '+j.stored+' 个数据源';toast('数据源已保存','ok');"
    "return loadSources()}).catch(function(e){"
    "msg.textContent=old;toast('保存失败: '+e.message,'bad')}).then(function(){"
    "srcSaving=false;$('#btnSaveSrc').disabled=srcLocked})}"
    "function moveSource(i,d){var t=i+d;if(t<0||t>=srcRows.length)return;"
    "var x=srcRows[i];srcRows[i]=srcRows[t];srcRows[t]=x;renderSources()}"
    "function addSource(){if(srcLocked){toast('运行中，数据源不可编辑','bad');return}"
    "if(srcRows.length>=16){toast('最多 16 个数据源','bad');return}"
    "srcRows.unshift({source_id:0,enabled:true,name:'',url:'',type:'online',fetch_interval_s:300,"
    "status:'new',last_fetch:0,nodes_last:0,etag:'',__new:true});renderSources();openSrcDlg(0)}"
    "function openSrcDlg(i){var s=srcRows[i];if(!s||srcLocked)return;"
    "var draft={enabled:!!s.enabled,name:s.name||'',url:s.url||'',"
    "type:(s.local||s.type==='local')?'local':'online',fetch_interval_s:+s.fetch_interval_s||300};"
    "var body=$('#srcDlgBody');body.innerHTML='';"
    "$('#srcDlgT').textContent=s.__new?'新增数据源':'编辑数据源 '+(s.name||('#'+(i+1)));"
    "var g=el('div','grid2');"
    "g.appendChild(srcSelect('类型',draft.type,[['online','在线（远程拉取）'],['local','本"
    "地（粘贴列表）']],"
    "function(v){draft.type=v;togLocal(v==='local')}));"
    "var nw=srcField('名称',draft.name,'text');var ni=nw.querySelector('input');"
    "ni.placeholder='例如 主力订阅';ni.oninput=function(){draft.name=ni.value};g.appendChild(nw"
    ");"
    "var uw=srcField('URL',draft.url,'text');var ui=uw.querySelector('input');"
    "ui.placeholder='https://raw.githubusercontent.com/...';ui.oninput=function(){draft.url=ui.value}"
    ";"
    "g.appendChild(uw);"
    "var iw=srcField('拉取间隔（秒）',draft.fetch_interval_s,'number');var ii=iw.querySelector"
    "('input');"
    "ii.min=60;ii.oninput=function(){draft.fetch_interval_s=ii.value};g.appendChild(iw);"
    "var ew=srcField('启用',draft.enabled,'checkbox');var ei=ew.querySelector('input');"
    "ei.onchange=function(){draft.enabled=ei.checked};g.appendChild(ew);"
    "body.appendChild(g);var msg=el('div','dlgMsg','');body.appendChild(msg);"
    "function togLocal(on){uw.classList.toggle('hide',on);iw.classList.toggle('hide',on)}"
    "togLocal(draft.type==='local');"
    "$('#srcDlg').classList.remove('hide');ni.focus();"
    "$('#srcDlgOk').onclick=function(){var url=(draft.url||'').trim();"
    "if(draft.type==='online'&&!url){msg.textContent='在线数据源需要填写 URL';ui.focus();ret"
    "urn}"
    "if(draft.type==='online'&&!((url.slice(0,7)==='http://')||(url.slice(0,8)==='https://'))){msg.te"
    "xtContent='URL 必须以 http(s):// 开头';ui.focus();return}"
    "if(draft.type==='local'&&s.source_id&&s.type!=='local'){msg.textContent='已有的在线数据"
    "源不能改成本地源，请新增一个本地源';return}"
    "s.enabled=!!draft.enabled;s.name=(draft.name||'').trim();s.type=draft.type;"
    "s.url=draft.type==='local'?'':url;s.fetch_interval_s=+draft.fetch_interval_s||300;"
    "closeSrcDlg();renderSources()};"
    "$('#srcDlgCancel').onclick=closeSrcDlg}"
    "function closeSrcDlg(){$('#srcDlg').classList.add('hide')}"
    "function loadConfig(){return api('/api/config').then(function(j){var c=j.config;cfgSsid=c.wifi_ssid||'';$('#cfName').val"
    "ue=c.device_name||'';$('#cfSsid').value=c.wifi_ssid||'';$('#cfBatch').value=c.batch_size;$('#cfC"
    "onc').value=c.check_concurrency;$('#cfTo').value=c.check_timeout_ms;$('#cfRet').value=c.retest_i"
    "nterval_min;$('#cfUp').value=c.batch_upload_size;$('#cfRetry').value=c.max_retry;"
    "$('#cfEnEn').value=c.enrich_enabled?'1':'0';$('#cfEnKey').placeholder=c.enrich_key_set?"
    "'已设置，留空=不改':'ipinfo.dkly.net 的 API Key';cfEnKeySet=!!c.enrich_key_set;"
    /* 开关=开启但缺 Key 时过滤条件不完整，配置页直接把缺口说出来，而不是等检测跑完才在有效代理页提示。 */
    "cfEnHint();"
    "$('#cfCloud').val"
    "ue=c.cloud_enabled?'1':'0';$('#cfDb').value=c.sqlpub_db||'';$('#cfTable').value=c.sqlpub_table||'';$('#cfSync').value=c.sync_interval_s;$('#cfGap').value=c.upload_min_in"
    "terval_s;$('#cfHb').value=c.cloud_heartbeat_enabled?'1':'0';if(!$('#cfMsg').textContent)$('#cfMsg').textContent='Wi-Fi '+(c."
    "wifi_pass_set?'已设置':'未设置')})}function wifiHint(w,target){if(!w||typeof w!=='object')"
    "return {k:'warn',m:''};if(w.state==='connected'&&(!target||w.sta_ssid===target))return {k:'ok',m"
    ":'已连接到「'+(w.sta_ssid||target)+'」'+((w.ip&&w.ip!=='0.0.0.0')?'，IP '+w.ip:'')};if(w."
    "state==='connecting')return {k:'warn',m:'正在连接「'+(target||w.sta_ssid||'')+'」…'};if("
    "target&&w.configured&&w.sta_ssid&&w.sta_ssid!==target)return {k:'bad',m:'已保存，但设备"
    "仍连在「'+w.sta_ssid+'」，未连上「'+target+'」'};return {k:'warn',m:'已保存，设"
    "备当前未连上「'+(target||w.sta_ssid||'')+'」，请检查密码或信号'};}function poll"
    "Wifi(target,left){return api('/api/state').then(function(j){var h=wifiHint(j.wifi||{},target);if"
    "(h.k==='ok'){$('#cfMsg').textContent=h.m;toast(h.m,'ok');loadCloud();return}if(left<=0){$('#cfMs"
    "g').textContent=h.m;toast(h.m,'bad');return}$('#cfMsg').textContent=h.m;setTimeout(function(){po"
    "llWifi(target,left-1)},1500)}).catch(function(){if(left>0)setTimeout(function(){pollWifi(target,"
    "left-1)},1500)})}function saveConfig(){if(srcLocked){toast('运行中，配置不可修改','bad"
    "');return}var ssid=$('#cfSsid').value;var pass=$('#cfWifi').value;var wifiChanged=(!!ssid&&ssid!==cfgSsid)||!!pass;var b={batch_size:+$('#cfBatch').value,check_concurrency:+$('#cfConc').value,che"
    "ck_timeout_ms:+$('#cfTo').value,retest_interval_min:+$('#cfRet').value,batch_upload_size:+$('#cf"
    "Up').value,max_retry:+$('#cfRetry').value,cloud_enabled:$('#cfCloud').value==='1',sqlpub_db:$('#cfDb').value.trim(),sqlpub_table:$('#cfTable').value.trim(),sync_interval_s:+$("
    "'#cfSync').value,upload_min_interval_s:+$('#cfGap').value,cloud_heartbeat_enabled:$('#cfHb').val"
    "ue==='1'};/* Send the SSID only when the field actually holds one: an input that failed to refill must not wipe the stored network. */if(ssid)b.wifi_ssid=ssid;if($('#cfKey').value)b.sqlpub_key=$('#cfKey').value;if(pass)b.wifi_pass=pass;if($('#cfP"
    "ass').value)b.admin_pass=$('#cfPass').value;/* 二次信息更新：开关总是发送，Key 只在填了内容时发送（留空=保留旧值）。 */b.enrich_enabled=$('#cfEnEn').value==='1';if($('#cfEnKey').value)b.enrich_key=$('#cfEnKey').value.trim();"
    "/* A password containing surrounding spaces is almost always a paste error,"
    " * and it fails the handshake with no visible reason. */if(pass&&pass!==p"
    "ass.trim()){toast('Wi-Fi 密码首尾有空格，请检查','warn')}$('#btnSaveCf').disabled=tru"
    "e;$('#cfMsg').textContent='保存中…';return api('/api/config',{method:'POST',body:b}).then(f"
    "unction(){$('#cfMsg').textContent=wifiChanged?'已保存，正在连接 Wi-Fi…':'已保存';t"
    "oast('配置已保存','ok');$('#cfWifi').value='';$('#cfPass').value='';$('#cfKey').value='';$('#cfEnKey').value='';re"
    "turn loadConfig()}).then(function(){return wifiChanged?pollWifi(ssid,8):null}).catch(function(e"
    "){$('#cfMsg').textContent='保存失败: '+e.message;toast(e.message,'bad')}).then(function(){$("
    "'#btnSaveCf').disabled=false})}function refresh(){if(tab==='ov')return loadOverview();if(tab==='"
    "nd')return loadNodes();if(tab==='hi')return loadHistory();if(tab==='sr')return loadSources();ret"
    "urn Promise.all([loadConfig(),loadCloud()])}function loadCloud(){return api('/api/cloud').then(f"
    "unction(j){var s=j.cloud;$('#clMsg').textContent=s.enabled?(s.online?'云端已连接':'云端"
    "已配置（离线）'):'云同步已关闭（同步配置选 SQLPub 后生效）';$('#clStat').textContent="
    "'队列 '+s.queued+' 条 / 已上传 '+s.sent_records+' 条 / 失败 '+s.failed+' / 丢弃 '+s.d"
    "ropped+' / '+(s.last_status||'—')}).catch(function(){})}$('#btnCloudSync').onclick=function(){"
    "api('/api/cloud/sync',{method:'POST'}).then(function(){toast('已请求同步','ok');loadCloud()"
    "}).catch(function(e){toast(e.message,'bad')})};$('#cfHelpBtn').onclick=function(){$('#cfHelp')."
    "classList.toggle('hide')};$('#cfEnHelpBtn').onclick=function(){$('#cfEnHelp')."
    "classList.toggle('hide')};$('#cfEnHelpBtn2').onclick=function(){$('#cfEnHelp')."
    "classList.toggle('hide')};$('#btnScan').onclick=function(){scanWifi()};func"
    "tion scanWifi(){var inp=$('#cfSsid');var dl=$('#cfSsidList');var keep=inp.value;dl.innerHTML='';return api('/api/wifi/scan').then(function(j){var aps=j.aps||[];if(!aps.length){toast('未发现可用网络','warn');return}aps.forEach(function(a){var o=document.createElement('option');o.value=a.ssid;o.label=a.ssid+' ('+a.rssi+'dBm)';dl.appendChild(o)});if(!keep){inp.value=aps[0].ssid;toast('已填入信号最强的网络，点击输入框可改选','ok')}else if(!aps.some(function(a){return a.ssid===keep})){toast('当前 SSID 不在扫描结果中，已保留输入值','warn')}else{toast('已发现 '+aps.length+' 个网络，点击输入框可改选','ok')}}).catch(function(e){toast(e.message,'bad')})}function ctl(p){var r=(p==='stop'?api('/api/control/stop',{method:'POST'}).then(function(){toast('正在停止','ok');loadOverview()})"
    ":api('/api/preflight').then(function(j){if(!j.ready){toast('无法开始：'+(j.blockers||[]).join('；'),'bad');return}"
    "return api('/api/control/start',{method:'POST'}).then(function(){toast('已开始','ok');loadOverview()})}));"
    "return r.catch(function(e){toast(e.message,'bad')})}$('#btnStart').onclick=function(){toast('正在检查运行条件…','warn');ctl('start')};"
    "$('#btnStop').onclick=function(){ctl('stop')};$('#btnRunAll').onclick=functio"
    "n(){api('/api/checks/run',{method:'POST'}).then(function(){toast('已排队全部检测','ok')})"
    ".catch(function(e){toast(e.message,'bad')})};$('#btnRefNodes').onclick=function(){loadNodes()};$"
    "('#btnAddSrc').onclick=addSource;$('#btnSaveSrc').onclick=saveSrcList;$('#btnSaveCf').onclick=sa"
    "veConfig;$('#btnProbeAll').onclick=function(){probeRow(0,true)};$('#btnProbeClr').onclick=functi"
    "on(){if(!confirm('清空检测统计？'))return;api('/api/sources/probe',{method:'DELETE'}).the"
    "n(function(){toast('统计已清空','ok');loadProbeStats()}).catch(function(e){toast(e.message,"
    "'bad')})};$('#ndProto').onchange=function(){ndOff=0;loadNodes()};$('#ndFilter').oninput=function(){ndOff=0;loadNodes()};"
    "/* 最后检测列头点击排序：第三次点击回到设备默认顺序 */"
    "$('#thLastCheck').onclick=function(){ndSort=ndSort===''?'desc':(ndSort==='desc'?'asc':'');ndOff=0;loadNodes()};"
    "/* 分页：上一页/下一页按 NDN 步进，越界由 loadNodes 的 disabled 状态挡住 */"
    "$('#ndPrev').onclick=function(){if(ndOff>0){ndOff=Math.max(0,ndOff-NDN);loadNodes()}};"
    "$('#ndNext').onclick=function(){if(ndOff+NDN<ndTotal){ndOff+=NDN;loadNodes()}};"
    "$('#btnClrLog').onclick=function(){if(!confirm('清空状态变化日志？'))return;"
    "api('/api/checks/logs',{method:'DELETE'}).then(function(){toast('日志已清空','ok');loadOverview()"
    "}).catch(function(e){toast(e.message,'bad')})};"
    "$('#btnClrHi').onclick=function(){if(!confirm('清空检测历史？'))return;"
    "api('/api/checks/history',{method:'DELETE'}).then(function(){toast('历史已清空','ok');loadHistory()"
    "}).catch(function(e){toast(e.message,'bad')})};"
    "$('#hiFilter').onchange=function(){hiOff=0;loadHistory()};"
    "$('#hiPrev').onclick=function(){if(hiOff>0){hiOff=Math.max(0,hiOff-HIN);loadHistory()}};"
    "$('#hiNext').onclick=function(){if(hiOff+HIN<hiTotal){hiOff+=HIN;loadHistory()}};"
    "$('#btnCopyNd').onclick=copyNodes;"
    "$('#btnAuth').onclick=function(){if(!window.confirm){re"
    "turn}var p=prompt('管理密码（首次使用可留空）');if(p===null)return;api('/api/login'"
    ",{method:'POST',body:{password:p}}).then(function(){toast('已登录','ok');refresh()}).catch(fu"
    "nction(e){toast(e.message,'bad')})};$('#btnAuth').title='登录 / 刷新会话';renderNav();refr"
    "esh();setInterval(function(){if(tab==='ov')loadOverview()},5000);</script></body></html>"
    ;

static esp_err_t index_page(httpd_req_t *req)
{
    pi_diag_mark("http:/");
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    /* No caching: the page ships with the firmware, so a stale copy after an
     * OTA would talk to an API that no longer matches. */
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, PI_INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

void pi_web_start(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    /* 30 routes below (24 exact + 6 "/api/sources/" prefix rules); the IDF
     * default is 8. Each URI+method pair occupies one slot, and a slot that
     * runs out is a silent 404 for that endpoint, so this must never fall
     * below the table size. */
    config.max_uri_handlers = 32;
    /* The web task renders node/history JSON (multi-KB) and parses a source
     * table body, so it needs more stack than the default 4 KB. */
    config.stack_size = 10240;
    config.recv_wait_timeout = 10;
    config.send_wait_timeout = 10;
    config.lru_purge_enable = true;

    if (httpd_start(&s_server, &config) != ESP_OK) {
        ESP_LOGE(TAG, "httpd start failed");
        return;
    }
    /* C++ (before C++20) has no designated initialisers: plain positional
     * initialisation matches httpd_uri_t's member order
     * {uri, method, handler, user_ctx}. */
    static const httpd_uri_t routes[] = {
        {"/", HTTP_GET, index_page},
        {"/api/login", HTTP_POST, api_login},
        {"/api/logout", HTTP_POST, api_logout},
        {"/api/state", HTTP_GET, api_state},
        {"/api/preflight", HTTP_GET, api_preflight},
        {"/api/control/start", HTTP_POST, api_control_start},
        {"/api/control/stop", HTTP_POST, api_control_stop},
        {"/api/config", HTTP_GET, api_config_get},
        {"/api/config", HTTP_POST, api_config_post},
        /* Unauthenticated on purpose: one curl names the burned image. */
        {"/api/version", HTTP_GET, api_version},
        {"/api/sources", HTTP_GET, api_sources_get},
        {"/api/sources", HTTP_POST, api_sources_post},
        {"/api/sources/probe", HTTP_GET, api_sources_probe},
        {"/api/sources/probe", HTTP_POST, api_sources_probe_run},
        {"/api/sources/probe", HTTP_DELETE, api_sources_probe_clear},
        {"/api/sources/local/ingest", HTTP_POST, api_sources_local_ingest},
        /* Exact match, id in the query string: /api/sources/local?id=<n>.
         * The previous form put the id in the path and needed a wildcard
         * route; on real hardware the IDF matcher answered the built-in 404
         * for every one of these three endpoints, so the paste feature never
         * worked. An exact URI cannot be mis-matched by any IDF version. */
        {"/api/sources/local", HTTP_GET, api_sources_local_get},
        {"/api/sources/local", HTTP_POST, api_sources_local_post},
        {"/api/sources/local", HTTP_DELETE, api_sources_local_del},
        {"/api/collect", HTTP_GET, api_collect},
        {"/api/nodes", HTTP_GET, api_nodes_get},
        {"/api/nodes", HTTP_POST, api_nodes_post},
        {"/api/checks", HTTP_GET, api_checks},
        {"/api/checks/run", HTTP_POST, api_checks_run},
        {"/api/checks/logs", HTTP_DELETE, api_checks_log_clear},
        {"/api/checks/history", HTTP_GET, api_checks_history_get},
        {"/api/checks/history", HTTP_DELETE, api_checks_history_clear},
        {"/api/enrich", HTTP_GET, api_enrich_get},
        {"/api/enrich", HTTP_POST, api_enrich_post},
        {"/api/cloud", HTTP_GET, api_cloud_get},
        {"/api/cloud/sync", HTTP_POST, api_cloud_sync},
        {"/api/wifi/scan", HTTP_GET, api_wifi_scan},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        if (httpd_register_uri_handler(s_server, &routes[i]) != ESP_OK) {
            ESP_LOGE(TAG, "register %s failed", routes[i].uri);
        }
    }
    ESP_LOGI(TAG, "http server on port 80 (session ttl %u s)",
             (unsigned)(PI_SESSION_TTL_MS / 1000));
}
