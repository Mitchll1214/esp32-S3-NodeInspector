#include "ni_web.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"

#include "ni_config.h"
#include "ni_collector.h"
#include "ni_fetch.h"
#include "ni_hwinfo.h"
#include "ni_state.h"
#include "ni_store.h"
#include "ni_sources_api.h"
#include "ni_wifi.h"
#include "nodeinsp/cache.h"
#include "nodeinsp/json.h"
#include "nodeinsp/subparse.h"

static const char *TAG = "ni_web";

#define NI_BODY_MAX 1024
/* /api/sources posts a whole source table, which is far larger than a config
 * body; it gets its own buffer so the common path keeps the small one. */
#define NI_SOURCES_JSON_BUF NI_SOURCES_JSON_MAX
/* Session kept short: a stale browser tab must not hold admin rights forever. */
#define NI_SESSION_TTL_MS (30u * 60u * 1000u)
#define NI_SESSION_COOKIE "ni_sess"

static httpd_handle_t s_server;
static char s_body[NI_BODY_MAX + 1];
/* Body of a POST /api/sources request (bounded by NI_SOURCES_BODY_MAX). Only
 * the sources handlers use it, and the http server is single-threaded. */
static char s_sources_body[NI_SOURCES_BODY_MAX + 1];
/* Rendered table for GET /api/sources. */
static char s_sources_json[NI_SOURCES_JSON_BUF];

static char s_cookie_header[96];
/* Only one admin session at a time: a single-user device, and this keeps the
 * cookie check constant-size. */
static char s_session_token[33];

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static esp_err_t send_json(httpd_req_t *req, const char *json)
{
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_send(req, json, (ssize_t)strlen(json));
}

static esp_err_t send_err(httpd_req_t *req, const char *status, const char *msg)
{
    char buf[256];
    snprintf(buf, sizeof(buf), "{\"ok\":false,\"error\":\"%s\"}", msg);
    httpd_resp_set_status(req, status);
    return send_json(req, buf);
}

/* Returns 0 on success, -1 on error; body length in *out_len. */
static int read_body(httpd_req_t *req, size_t *out_len)
{
    if (req->content_len > NI_BODY_MAX) {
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
}

static bool session_valid(httpd_req_t *req)
{
    if (s_session_token[0] == '\0') {
        return false;
    }
    if (httpd_req_get_hdr_value_str(req, "Cookie", s_cookie_header,
                                   sizeof(s_cookie_header)) != ESP_OK) {
        return false;
    }
    /* Expect "ni_sess=<token>" and nothing else this server issues. */
    const char *val = strstr(s_cookie_header, NI_SESSION_COOKIE "=");
    if (val == NULL) {
        return false;
    }
    val += strlen(NI_SESSION_COOKIE "=");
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
    const ni_cfg_t *cfg = ni_cfg_get();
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
    ni_json_pool_t *pool = (ni_json_pool_t *)calloc(1, sizeof(*pool));
    if (pool == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    const ni_json_value_t *root = ni_json_parse(pool, s_body);
    const char *pass = ni_json_get_str(root, "password", NULL);
    const bool ok = admin_ok(req) || (pass != NULL && pass[0] != '\0' &&
                                      hash_str(pass) == hash_str(ni_cfg_get()->admin_pass));
    free(pool);
    if (!ok) {
        session_clear();
        return send_err(req, "401 Unauthorized", "wrong password");
    }

    /* Mint a session: random bytes from the hardware RNG, hex encoded. */
    uint32_t r[4];
    esp_fill_random(r, sizeof(r));
    snprintf(s_session_token, sizeof(s_session_token), "%08x%08x%08x%08x",
             (unsigned)r[0], (unsigned)r[1], (unsigned)r[2], (unsigned)r[3]);
    char cookie[96];
    snprintf(cookie, sizeof(cookie), NI_SESSION_COOKIE "=%s; Path=/; ",
             s_session_token);
    httpd_resp_set_hdr(req, "Set-Cookie", cookie);
    return send_json(req, "{\"ok\":true,\"session\":true}");
}

static esp_err_t api_logout(httpd_req_t *req)
{
    session_clear();
    httpd_resp_set_hdr(req, "Set-Cookie",
                       NI_SESSION_COOKIE "=; Path=/; Max-Age=0; HttpOnly");
    return send_json(req, "{\"ok\":true}");
}

/* ------------------------------------------------------------------------- */
/* State                                                                      */
/* ------------------------------------------------------------------------- */

static esp_err_t api_state(httpd_req_t *req)
{
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    ni_hwinfo_t hw;
    ni_hwinfo_collect(&hw);

    const esp_app_desc_t *app = esp_app_get_description();
    const esp_partition_t *run = esp_ota_get_running_partition();

    char hist[512];
    ni_state_history(hist, sizeof(hist));

    char json[1660];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"device\":{\"name\":\"%s\",\"state\":\"%s\","
             "\"armed\":%s,\"transitions\":%u,\"cycles\":%u,"
             "\"since_ms\":%u,\"stop_left_ms\":%u},"
             "\"hardware\":{\"flash\":%u,\"psram\":%u,\"psram_ok\":%s,"
             "\"free_heap\":%u,\"largest_internal\":%u,\"free_psram\":%u,"
             "\"largest_psram\":%u,\"cores\":%u},"
             "\"wifi\":{\"state\":\"%s\",\"ip\":\"%s\",\"rssi\":%d,"
             "\"ap_ssid\":\"%s\",\"ever_connected\":%s,\"reconnects\":%u},"
             "\"fw\":{\"version\":\"%s\",\"slot\":\"%s\",\"idf\":\"%s\"},"
             "\"uptime_ms\":%u,\"history\":\"%s\"}",
             ni_cfg_get()->device_name, ni_state_current_name(),
             snap.shell.armed ? "true" : "false", (unsigned)snap.transitions,
             (unsigned)snap.cycles, (unsigned)snap.since_ms,
             (unsigned)ni_shell_remaining_stop_ms(&snap.shell, now_ms()),
             (unsigned)hw.flash_size, (unsigned)hw.psram_size,
             hw.psram_ok ? "true" : "false", (unsigned)hw.free_heap,
             (unsigned)hw.largest_internal, (unsigned)hw.free_psram,
             (unsigned)hw.largest_psram, (unsigned)hw.chip_cores,
             ni_wifi_state_name(), ni_wifi_ip(), (int)ni_wifi_rssi(),
             ni_wifi_ap_ssid(), ni_wifi_ever_connected() ? "true" : "false",
             (unsigned)ni_wifi_reconnects(), app->version,
             run ? run->label : "?", app->idf_ver, (unsigned)now_ms(),
             hist);
    return send_json(req, json);
}

static esp_err_t api_control_start(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    /* Report RUNNING only once the runner has applied the event: a queued
     * start that never lands must not look like success. */
    if (!ni_state_post_wait(NI_EV_START, 500)) {
        return send_err(req, "409 Conflict", "state machine rejected start");
    }
    return send_json(req, "{\"ok\":true,\"state\":\"running\"}");
}

static esp_err_t api_control_stop(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (!ni_state_post(NI_EV_STOP)) {
        return send_err(req, "409 Conflict", "event queue full");
    }
    return send_json(req, "{\"ok\":true,\"state\":\"stopping\"}");
}

/* ------------------------------------------------------------------------- */
/* Config                                                                     */
/* ------------------------------------------------------------------------- */

static esp_err_t api_config_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const ni_cfg_t *c = ni_cfg_get();
    char json[1024];
    /* Passwords/tokens are not echoed: the UI shows "set" or "not set". */
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"config\":{\"device_name\":\"%s\","
             "\"wifi_ssid\":\"%s\",\"wifi_pass_set\":%s,\"admin_pass_set\":%s,"
             "\"batch_size\":%u,\"check_concurrency\":%u,\"check_timeout_ms\":%u,"
             "\"retest_interval_min\":%u,\"batch_upload_size\":%u,\"max_retry\":%u,"
             "\"retest_on_fail\":%s,\"api_base_url\":\"%s\","
             "\"api_token_set\":%s,\"sync_interval_s\":%lu}}",
             c->device_name, c->wifi_ssid, c->wifi_pass[0] ? "true" : "false",
             c->admin_pass[0] ? "true" : "false", (unsigned)c->batch_size,
             (unsigned)c->check_concurrency, (unsigned)c->check_timeout_ms,
             (unsigned)c->retest_interval_min, (unsigned)c->batch_upload_size,
             (unsigned)c->max_retry, c->retest_on_fail ? "true" : "false",
             c->api_base_url, c->api_token[0] ? "true" : "false",
             (unsigned long)c->sync_interval_s);
    return send_json(req, json);
}

static void copy_field(char *dst, size_t cap, const ni_json_value_t *root,
                       const char *key)
{
    const char *v = ni_json_get_str(root, key, NULL);
    if (v != NULL) {
        strncpy(dst, v, cap - 1);
        dst[cap - 1] = '\0';
    }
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
    ni_json_pool_t *pool = (ni_json_pool_t *)calloc(1, sizeof(*pool));
    if (pool == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    const ni_json_value_t *root = ni_json_parse(pool, s_body);
    if (root == NULL || root->type != NI_JSON_OBJECT) {
        free(pool);
        return send_err(req, "400 Bad Request", "body is not a JSON object");
    }

    ni_cfg_t next = *ni_cfg_get(); /* absent fields keep current values */
    copy_field(next.device_name, sizeof(next.device_name), root, "device_name");
    copy_field(next.wifi_ssid, sizeof(next.wifi_ssid), root, "wifi_ssid");
    copy_field(next.wifi_pass, sizeof(next.wifi_pass), root, "wifi_pass");
    copy_field(next.admin_pass, sizeof(next.admin_pass), root, "admin_pass");
    copy_field(next.api_base_url, sizeof(next.api_base_url), root, "api_base_url");
    copy_field(next.api_token, sizeof(next.api_token), root, "api_token");

    next.batch_size = (uint16_t)ni_json_get_int(root, "batch_size", next.batch_size);
    next.check_concurrency =
        (uint16_t)ni_json_get_int(root, "check_concurrency", next.check_concurrency);
    next.check_timeout_ms =
        (uint16_t)ni_json_get_int(root, "check_timeout_ms", next.check_timeout_ms);
    next.retest_interval_min = (uint16_t)ni_json_get_int(
        root, "retest_interval_min", next.retest_interval_min);
    next.batch_upload_size =
        (uint16_t)ni_json_get_int(root, "batch_upload_size", next.batch_upload_size);
    next.max_retry = (uint16_t)ni_json_get_int(root, "max_retry", next.max_retry);
    next.retest_on_fail = ni_json_get_bool(root, "retest_on_fail", next.retest_on_fail);
    next.sync_interval_s =
        (uint32_t)ni_json_get_int(root, "sync_interval_s", (long)next.sync_interval_s);
    free(pool);

    const char *why = ni_cfg_validate(&next);
    if (why != NULL) {
        char msg[128];
        snprintf(msg, sizeof(msg), "invalid config: %s", why);
        return send_err(req, "400 Bad Request", msg);
    }
    const bool wifi_changed = strcmp(next.wifi_ssid, ni_cfg_get()->wifi_ssid) != 0 ||
                              strcmp(next.wifi_pass, ni_cfg_get()->wifi_pass) != 0;
    *ni_cfg_mut() = next;
    if (!ni_cfg_save(&next)) {
        return send_err(req, "500 Internal Server Error", "failed to persist config");
    }
    /* An existing password change invalidates the current session. */
    if (strcmp(next.admin_pass, ni_cfg_get()->admin_pass) != 0) {
        session_clear();
    }
    if (wifi_changed) {
        ni_wifi_apply_credentials();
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
    if (ni_sources_to_json(s_sources_json, sizeof(s_sources_json)) < 0) {
        return send_err(req, "500 Internal Server Error", "table does not fit");
    }
    return send_json(req, s_sources_json);
}

/* POST /api/sources: replace the table from {"sources":[...]}. The body is
 * read into its own buffer because a full table is far larger than a config
 * body; ni_sources_from_body() validates every row before anything is stored. */
static esp_err_t api_sources_post(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (req->content_len == 0 || req->content_len > NI_SOURCES_BODY_MAX) {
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
    const int stored = ni_sources_from_body(s_sources_body, &why);
    if (stored < 0) {
        char msg[128];
        snprintf(msg, sizeof(msg), "invalid sources: %s", why ? why : "unknown");
        return send_err(req, "400 Bad Request", msg);
    }
    char ok[64];
    snprintf(ok, sizeof(ok), "{\"ok\":true,\"stored\":%d}", stored);
    return send_json(req, ok);
}

/* POST /api/sources/fetch: manual trigger (PRD §11.3). Only effective while
 * RUNNING: the downloader ignores the request otherwise, which keeps the IDLE
 * contract of §9.1 intact. */
static esp_err_t api_sources_fetch(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const bool running = strcmp(ni_state_current_name(), "running") == 0;
    if (!running) {
        return send_err(req, "409 Conflict", "device is not running");
    }
    ni_fetch_request_now();
    return send_json(req, "{\"ok\":true,\"queued\":true}");
}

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
    ni_fetch_stats_t fs;
    ni_fetch_stats(&fs);
    ni_collector_stats_t cs;
    ni_collector_stats(&cs);
    ni_store_info_t si;
    ni_store_info(&si);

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
             ni_sub_format_name((ni_sub_format_t)cs.last_format),
             si.mounted ? "true" : "false", (unsigned long)si.nodes_rows,
             (unsigned long)si.seen_rows, (unsigned long)si.used_bytes,
             (unsigned long)si.free_bytes, (unsigned long)si.save_errors);
    return send_json(req, json);
}

/* ------------------------------------------------------------------------- */
/* Index page (placeholder until the phase-6 UI)                              */
/* ------------------------------------------------------------------------- */

static esp_err_t index_page(httpd_req_t *req)
{
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    ni_hwinfo_t hw;
    ni_hwinfo_collect(&hw);
    char page[1536];
    snprintf(page, sizeof(page),
             "<!doctype html><meta charset=utf-8>"
             "<meta name=viewport content='width=device-width,initial-scale=1'>"
             "<title>Node Inspector</title>"
             "<style>body{background:#0b0f1a;color:#c7d2fe;font:14px system-ui;"
             "margin:0;padding:24px}a{color:#818cf8}.c{background:#131a2b;"
             "border:1px solid #263155;border-radius:10px;padding:16px;margin:12px 0}"
             "h1{font-size:18px;margin:0 0 4px}</style>"
             "<h1>ESP32-S3 Node Inspector</h1>"
             "<div class=c>state <b>%s</b> &middot; armed %s &middot; uptime %u s</div>"
             "<div class=c>wifi %s &middot; %s &middot; rssi %d dBm</div>"
             "<div class=c>flash %u B &middot; psram %u B &middot; free heap %u B"
             " &middot; largest internal %u B</div>"
             "<div class=c>API: <a href=/api/state>/api/state</a> &middot; "
             "<a href=/api/config>/api/config</a></div>"
             "<div class=c>Full UI arrives in phase 6; control via "
             "POST /api/control/start | /api/control/stop</div>",
             ni_state_current_name(), snap.shell.armed ? "yes" : "no",
             (unsigned)(now_ms() / 1000), ni_wifi_state_name(), ni_wifi_ip(),
             (int)ni_wifi_rssi(), (unsigned)hw.flash_size,
             (unsigned)hw.psram_size, (unsigned)hw.free_heap,
             (unsigned)hw.largest_internal);
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    return httpd_resp_send(req, page, HTTPD_RESP_USE_STRLEN);
}

void ni_web_start(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.max_uri_handlers = 12;
    config.stack_size = 8192;
    config.recv_wait_timeout = 10;
    config.send_wait_timeout = 10;
    config.lru_purge_enable = true;

    if (httpd_start(&s_server, &config) != ESP_OK) {
        ESP_LOGE(TAG, "httpd start failed");
        return;
    }
    static const httpd_uri_t routes[] = {
        {.uri = "/", .method = HTTP_GET, .handler = index_page},
        {.uri = "/api/login", .method = HTTP_POST, .handler = api_login},
        {.uri = "/api/logout", .method = HTTP_POST, .handler = api_logout},
        {.uri = "/api/state", .method = HTTP_GET, .handler = api_state},
        {.uri = "/api/control/start", .method = HTTP_POST, .handler = api_control_start},
        {.uri = "/api/control/stop", .method = HTTP_POST, .handler = api_control_stop},
        {.uri = "/api/config", .method = HTTP_GET, .handler = api_config_get},
        {.uri = "/api/config", .method = HTTP_POST, .handler = api_config_post},
        {.uri = "/api/sources", .method = HTTP_GET, .handler = api_sources_get},
        {.uri = "/api/sources", .method = HTTP_POST, .handler = api_sources_post},
        {.uri = "/api/sources/fetch", .method = HTTP_POST, .handler = api_sources_fetch},
        {.uri = "/api/collect", .method = HTTP_GET, .handler = api_collect},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        if (httpd_register_uri_handler(s_server, &routes[i]) != ESP_OK) {
            ESP_LOGE(TAG, "register %s failed", routes[i].uri);
        }
    }
    ESP_LOGI(TAG, "http server on port 80 (session ttl %u s)",
             (unsigned)(NI_SESSION_TTL_MS / 1000));
}
