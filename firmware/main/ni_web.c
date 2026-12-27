#include "ni_web.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"

#include "ni_checker.h"
#include "ni_cloud.h"
#include "ni_config.h"
#include "ni_collector.h"
#include "ni_diag.h"
#include "ni_fetch.h"
#include "ni_hwinfo.h"
#include "ni_probe.h"
#include "ni_state.h"
#include "ni_store.h"
#include "ni_sources_api.h"
#include "ni_wifi.h"
#include "nodeinsp/cache.h"
#include "nodeinsp/json.h"
#include "nodeinsp/probe.h"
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
/* Rendered table for GET /api/sources: ~12 KB of JSON, written and drained
 * inside one request. PSRAM (.ext_ram_bss) keeps it off internal DRAM. */
static EXT_RAM_BSS_ATTR char s_sources_json[NI_SOURCES_JSON_BUF];

static char s_cookie_header[96];
/* Only one admin session at a time: a single-user device, and this keeps the
 * cookie check constant-size. s_session_mint_ms is when the token was issued;
 * a session older than NI_SESSION_TTL_MS is refused (and dropped). */
static char s_session_token[33];
static uint32_t s_session_mint_ms;

/* Probe status snapshot for GET /api/sources/probe. Refreshed once per
 * request, so the JSON built from it is internally consistent. */
static ni_probe_stats_t s_probe_stats;
static ni_probe_runtime_t s_probe_rt;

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
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    return snap.shell.armed;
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
    s_session_mint_ms = 0;
}

static bool session_valid(httpd_req_t *req)
{
    if (s_session_token[0] == '\0') {
        return false;
    }
    /* Unsigned 32-bit difference is wraparound-safe for a 30-minute TTL on a
     * counter that wraps every ~49.7 days. */
    if ((uint32_t)(now_ms() - s_session_mint_ms) > NI_SESSION_TTL_MS) {
        session_clear();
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
    /* ni_json_pool_t only *points* at value/arena storage, so a bare calloc
     * leaves nodes == NULL and every parse fails. ni_json_buf_t carries the
     * storage inline; ni_json_init() wires the pool to it. */
    ni_json_buf_t *bufp = (ni_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    ni_json_init(bufp);
    const ni_json_value_t *root = ni_json_parse(&bufp->pool, s_body);
    const char *pass = ni_json_get_str(root, "password", NULL);
    const bool ok = admin_ok(req) || (pass != NULL && pass[0] != '\0' &&
                                      hash_str(pass) == hash_str(ni_cfg_get()->admin_pass));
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
    /* The poller hits this every second: the last mark written before a crash
     * names the handler that was running when the heap blew up. */
    ni_diag_mark("http:/api/state");
    ni_state_snapshot_t snap;
    ni_state_snapshot(&snap);
    ni_hwinfo_t hw;
    ni_hwinfo_collect(&hw);

    const esp_app_desc_t *app = esp_app_get_description();
    const esp_partition_t *run = esp_ota_get_running_partition();

    char hist[512];
    ni_state_history(hist, sizeof(hist));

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
             ni_cfg_get()->wifi_ssid[0] ? "true" : "false",
             ni_cfg_get()->wifi_ssid, ni_wifi_sta_ssid(),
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
             "\"api_upload_url\":\"%s\","
             "\"api_token_set\":%s,\"sync_interval_s\":%lu,"
             "\"upload_min_interval_s\":%lu,\"cloud_heartbeat_enabled\":%s}}",
             c->device_name, c->wifi_ssid, c->wifi_pass[0] ? "true" : "false",
             c->admin_pass[0] ? "true" : "false", (unsigned)c->batch_size,
             (unsigned)c->check_concurrency, (unsigned)c->check_timeout_ms,
             (unsigned)c->retest_interval_min, (unsigned)c->batch_upload_size,
             (unsigned)c->max_retry, c->retest_on_fail ? "true" : "false",
             c->api_base_url, c->api_upload_url,
             c->api_token[0] ? "true" : "false",
             (unsigned long)c->sync_interval_s,
             (unsigned long)c->upload_min_interval_s,
             c->cloud_heartbeat_enabled ? "true" : "false");
    return send_json(req, json);
}

/* Copy one string member into a fixed field. Truncation is refused rather than
 * performed: a silently shortened URL or password would be stored as if it were
 * what the user typed, and the failure would only show up much later as an
 * unreachable cloud endpoint. `cap` includes the terminator, so a value of
 * cap-1 bytes or more cannot fit and is reported through `overflow`. */
static bool copy_field(char *dst, size_t cap, const ni_json_value_t *root,
                       const char *key, bool *overflow)
{
    const char *v = ni_json_get_str(root, key, NULL);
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
    ni_json_buf_t *bufp = (ni_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    ni_json_init(bufp);
    const ni_json_value_t *root = ni_json_parse(&bufp->pool, s_body);
    if (root == NULL || root->type != NI_JSON_OBJECT) {
        free(bufp);
        return send_err(req, "400 Bad Request", "body is not a JSON object");
    }

    ni_cfg_t next = *ni_cfg_get(); /* absent fields keep current values */
    bool overflow = false;
    copy_field(next.device_name, sizeof(next.device_name), root, "device_name",
               &overflow);
    copy_field(next.wifi_ssid, sizeof(next.wifi_ssid), root, "wifi_ssid", &overflow);
    copy_field(next.wifi_pass, sizeof(next.wifi_pass), root, "wifi_pass", &overflow);
    copy_field(next.admin_pass, sizeof(next.admin_pass), root, "admin_pass",
               &overflow);
    copy_field(next.api_base_url, sizeof(next.api_base_url), root, "api_base_url",
               &overflow);
    copy_field(next.api_upload_url, sizeof(next.api_upload_url), root,
               "api_upload_url", &overflow);
    copy_field(next.api_token, sizeof(next.api_token), root, "api_token", &overflow);
    if (overflow) {
        free(bufp);
        /* Report the offending field instead of silently shortening it. */
        return send_err(req, "400 Bad Request", "field too long");
    }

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
    next.upload_min_interval_s = (uint32_t)ni_json_get_int(
        root, "upload_min_interval_s", (long)next.upload_min_interval_s);
    next.cloud_heartbeat_enabled = ni_json_get_bool(root, "cloud_heartbeat_enabled",
                                                   next.cloud_heartbeat_enabled);
    free(bufp);

    const char *why = ni_cfg_validate(&next);
    if (why != NULL) {
        char msg[128];
        snprintf(msg, sizeof(msg), "invalid config: %s", why);
        return send_err(req, "400 Bad Request", msg);
    }
    const bool wifi_changed = strcmp(next.wifi_ssid, ni_cfg_get()->wifi_ssid) != 0 ||
                              strcmp(next.wifi_pass, ni_cfg_get()->wifi_pass) != 0;
    /* Compare BEFORE the assignment: once *ni_cfg_mut() = next runs, the two
     * admin_pass fields are the same string and the change is undetectable. */
    const bool pass_changed =
        strcmp(next.admin_pass, ni_cfg_get()->admin_pass) != 0;
    *ni_cfg_mut() = next;
    if (!ni_cfg_save(&next)) {
        return send_err(req, "500 Internal Server Error", "failed to persist config");
    }
    /* An existing password change invalidates the current session. */
    if (pass_changed) {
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
 * body; ni_sources_from_body() validates every row before anything is stored.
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

/* GET /api/sources/<id>/local: the pasted body of a local source.
 * POST with {"body":"..."}: replace it (an empty body clears it).
 * DELETE: drop it.
 *
 * The paste is posted on its own because it can reach NI_SOURCE_PASTE_MAX
 * (64 KB), far past a whole source table, so it cannot ride in /api/sources.
 * Editing is refused while armed for the same reason the table is. */
static int parse_local_id(httpd_req_t *req, uint16_t *out)
{
    /* Accept "/api/sources/<id>/local" only; anything else is a 404 so a
     * typo cannot silently address another source. */
    static const char prefix[] = "/api/sources/";
    static const char suffix[] = "/local";
    const char *uri = req->uri;
    const size_t plen = sizeof(prefix) - 1;
    const size_t slen = sizeof(suffix) - 1;
    const size_t ulen = strlen(uri);
    if (ulen <= plen + slen || strncmp(uri, prefix, plen) != 0 ||
        strcmp(uri + ulen - slen, suffix) != 0) {
        return -1;
    }
    const char *num = uri + plen;
    const size_t nlen = ulen - plen - slen;
    if (nlen == 0 || nlen > 5) {
        return -1;
    }
    long v = 0;
    for (size_t i = 0; i < nlen; i++) {
        if (num[i] < '0' || num[i] > '9') {
            return -1;
        }
        v = v * 10 + (num[i] - '0');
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
    ni_store_local_get(id, &body, &len);
    /* A local source may legitimately have no body yet: 200 with len 0 keeps
     * the UI from treating "nothing pasted" as an error. The reply is built
     * in a PSRAM buffer: the escaped worst case adds one byte per control
     * character, and the source itself is capped at NI_SOURCE_PASTE_MAX. */
    const size_t need = len * 2u + 64u;
    char *out = malloc(need);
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
     * than s_body: one escaped 64 KB list is well past NI_BODY_MAX. */
    static EXT_RAM_BSS_ATTR char paste[NI_SOURCE_PASTE_MAX + 16];
    if (req->content_len == 0 || req->content_len > NI_SOURCE_PASTE_MAX + 8) {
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

    ni_json_value_t nodes[8];
    char arena[64];
    ni_json_pool_t pool;
    ni_json_init_ex(&pool, nodes, 8, arena, sizeof(arena));
    const ni_json_value_t *root = ni_json_parse(&pool, paste);
    if (root == NULL || root->type != NI_JSON_OBJECT) {
        return send_err(req, "400 Bad Request", "body is not valid JSON");
    }
    const char *text = ni_json_get_str(root, "body", NULL);
    const size_t len = text != NULL ? strlen(text) : 0;
    if (len > NI_SOURCE_PASTE_MAX) {
        return send_err(req, "413 Payload Too Large", "paste too large");
    }
    if (!ni_store_local_set(id, text, len)) {
        return send_err(req, "500 Internal Server Error", "paste not saved");
    }
    ni_store_flush();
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
    ni_store_local_del(id);
    ni_store_flush();
    return send_json(req, "{\"ok\":true,\"len\":0}");
}

/* POST /api/sources/local/ingest: feed every stored paste through the
 * collector again. A local source has no fetch path (the scheduler never picks
 * it), so this is the only way a saved paste reaches the node table after the
 * operator clears the table or changes the parser. It is refused while the
 * device is armed, like every other table edit, because it writes node rows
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
    const int fed = ni_collector_ingest_local(0);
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
/* Nodes + check status (PRD §6, §10.1)                                       */
/* ------------------------------------------------------------------------- */

/* Longest URIs /api/nodes returns per row. Longer rows are truncated and
 * flagged, never dropped: the UI can still show the node. */
#define NI_WEB_NODE_URI_MAX 512
#define NI_WEB_NODES_BODY_MAX (16 * 1024)
/* Body of /api/nodes POST (delete / recheck requests). */
#define NI_NODES_REQ_MAX 256

/* Large response buffers for /api/sources and /api/nodes, plus the row scratch
 * behind them: everything is written and drained within one request. Both are
 * 16 KB and 4096 x sizeof(ni_known_node_t) (~112 KB), which internal DRAM on the
 * S3 cannot spare next to the TLS and Wi-Fi stacks, so they go to .ext_ram_bss
 * via EXT_RAM_BSS_ATTR (expands to nothing without PSRAM: still links in DRAM). */
static EXT_RAM_BSS_ATTR char s_nodes_json[NI_WEB_NODES_BODY_MAX];
static char s_nodes_req[NI_NODES_REQ_MAX + 1];
static EXT_RAM_BSS_ATTR ni_known_node_t s_nodes_rows[NI_CHECKER_QUEUE_MAX];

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

static esp_err_t api_nodes_get(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const int total = ni_store_nodes(s_nodes_rows, NI_CHECKER_QUEUE_MAX);
    int offset = parse_query_int(req, "offset", 0);
    int limit = parse_query_int(req, "limit", 64);
    if (limit <= 0) {
        limit = 64;
    }
    if (limit > 128) {
        limit = 128;
    }
    if (offset > total) {
        offset = total;
    }
    int end = offset + limit;
    if (end > total) {
        end = total;
    }

    /* The URI is what makes a row actionable (it carries the server, port and
     * transport); it is returned only to an authenticated admin. */
    size_t used = 0;
    int emitted = 0;
    used += (size_t)snprintf(s_nodes_json + used, sizeof(s_nodes_json) - used,
                             "{\"ok\":true,\"total\":%d,\"offset\":%d,"
                             "\"limit\":%d,\"nodes\":[",
                             total, offset, limit);
    for (int i = offset; i < end && used + 1 < sizeof(s_nodes_json); i++) {
        const ni_known_node_t *k = &s_nodes_rows[i];
        char uri[NI_WEB_NODE_URI_MAX + 1];
        size_t uri_len = 0;
        const bool has_uri =
            ni_store_seen_uri(k->fingerprint, uri, sizeof(uri), &uri_len);
        /* Escape the URI for JSON; it can contain '"' in a #fragment name. */
        char esc[NI_WEB_NODE_URI_MAX * 2 + 8];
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
        const int n = snprintf(
            s_nodes_json + used, sizeof(s_nodes_json) - used,
            "%s{\"fp\":\"%08x\",\"proto\":\"%s\",\"state\":\"%s\","
            "\"latency_ms\":%u,\"success\":%u,\"fail\":%u,\"source\":%u,"
            "\"first_seen\":%u,\"last_seen\":%u,\"last_check\":%u,"
            "\"has_uri\":%s,\"uri\":\"%s\"}",
            emitted ? "," : "", (unsigned)k->fingerprint,
            ni_protocol_name((ni_protocol_t)k->protocol),
            ni_check_state_name((ni_check_state_t)k->state),
            (unsigned)k->latency_ms, (unsigned)k->success_count,
            (unsigned)k->fail_count, (unsigned)k->source_id,
            (unsigned)k->first_seen, (unsigned)k->last_seen,
            (unsigned)k->last_check, has_uri ? "true" : "false", esc);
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
    if (req->content_len == 0 || req->content_len > NI_NODES_REQ_MAX) {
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
    ni_json_buf_t *bufp = (ni_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return send_err(req, "500 Internal Server Error", "out of memory");
    }
    ni_json_init(bufp);
    const ni_json_value_t *root = ni_json_parse(&bufp->pool, s_nodes_req);
    if (root == NULL || root->type != NI_JSON_OBJECT) {
        free(bufp);
        return send_err(req, "400 Bad Request", "body is not a JSON object");
    }
    char action[16];
    const char *a = ni_json_get_str(root, "action", "");
    snprintf(action, sizeof(action), "%s", a);
    /* Fingerprint travels as 8 hex chars so JSON number precision cannot
     * mangle it (a 32-bit value is fine, but hex matches the UI and logs). */
    const char *fps = ni_json_get_str(root, "fp", "");
    free(bufp);

    if (strcmp(action, "recheck_all") == 0) {
        ni_checker_request_all();
        return send_json(req, "{\"ok\":true,\"queued\":\"all\"}");
    }
    char *endp = NULL;
    const unsigned long fp = strtoul(fps, &endp, 16);
    if (fps[0] == '\0' || endp == NULL || *endp != '\0' || fp == 0 ||
        fp > 0xFFFFFFFFul) {
        return send_err(req, "400 Bad Request", "missing or invalid fp");
    }
    if (strcmp(action, "delete") == 0) {
        const bool gone = ni_store_node_del((uint32_t)fp);
        ni_store_flush();
        ni_checker_reload();
        return send_json(req, gone ? "{\"ok\":true,\"deleted\":true}"
                                   : "{\"ok\":false,\"error\":\"not found\"}");
    }
    if (strcmp(action, "recheck") == 0) {
        if (!ni_checker_request((uint32_t)fp)) {
            return send_err(req, "404 Not Found", "unknown node");
        }
        return send_json(req, "{\"ok\":true,\"queued\":true}");
    }
    return send_err(req, "400 Bad Request", "unknown action");
}

/* GET /api/checks: scheduler state, counters and the recent history ring. */
static esp_err_t api_checks(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    ni_checker_stats_t cs;
    ni_checker_stats(&cs);
    /* esp_http_server serves requests on a single worker, so one request runs
     * at a time: static keeps these ~12 KB off the 10 KB httpd stack, and PSRAM
     * (.ext_ram_bss) keeps them off internal DRAM. */
    static EXT_RAM_BSS_ATTR char hist[4096];
    static EXT_RAM_BSS_ATTR char json[8192];
    const int n = ni_checker_history_json(hist, sizeof(hist));
    const int used = snprintf(
        json, sizeof(json),
        "{\"ok\":true,\"sched\":{\"status\":\"%s\",\"queue\":%lu,\"due\":%lu},"
        "\"runs\":{\"claims\":%lu,\"valid\":%lu,\"invalid\":%lu,\"retest\":%lu,"
        "\"unsupported\":%lu,\"network_error\":%lu,\"timeout\":%lu,"
        "\"other\":%lu,\"device_offline\":%lu,\"oom\":%lu},"
        "\"last\":{\"at\":%lu,\"latency_ms\":%lu,\"result\":\"%s\","
        "\"reason\":\"%s\"},\"history\":%s}",
        cs.status, (unsigned long)cs.queue_len, (unsigned long)cs.due,
        (unsigned long)cs.claims, (unsigned long)cs.valid,
        (unsigned long)cs.invalid, (unsigned long)cs.retest,
        (unsigned long)cs.unsupported, (unsigned long)cs.network_error,
        (unsigned long)cs.timed_out, (unsigned long)cs.other,
        (unsigned long)cs.device_offline, (unsigned long)cs.oom,
        (unsigned long)cs.last_ms, (unsigned long)cs.last_latency_ms,
        cs.last_result[0] != '\0' ? cs.last_result : "none", cs.last_reason,
        n >= 0 ? hist : "[]");
    if (used < 0 || (size_t)used >= sizeof(json)) {
        return send_err(req, "500 Internal Server Error", "response too large");
    }
    return send_json(req, json);
}

/* POST /api/checks/run: re-check everything now (admin "检测全部"). */
static esp_err_t api_checks_run(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    if (strcmp(ni_state_current_name(), "running") != 0) {
        /* The checker only claims work while RUNNING (§9.1); say so instead of
         * reporting a queued run that would never happen. */
        return send_err(req, "409 Conflict", "device is not running");
    }
    ni_checker_request_all();
    return send_json(req, "{\"ok\":true,\"queued\":\"all\"}");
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
    ni_probe_stats(&s_probe_stats);
    ni_probe_runtime(&s_probe_rt);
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
        (unsigned)s_probe_rt.last_id, ni_wifi_is_connected() ? "true" : "false");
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
        ni_json_value_t nodes[16];
        char arena[128];
        ni_json_pool_t pool;
        ni_json_init_ex(&pool, nodes, 16, arena, sizeof(arena));
        const ni_json_value_t *root = ni_json_parse(&pool, s_body);
        if (root == NULL || root->type != NI_JSON_OBJECT) {
            return send_err(req, "400 Bad Request", "body is not valid JSON");
        }
        const ni_json_value_t *v = ni_json_get(root, "all");
        if (v != NULL && ((v->type == NI_JSON_BOOL && v->number != 0) ||
                          (v->type == NI_JSON_STRING && strcmp(v->str, "true") == 0))) {
            all = true;
        } else {
            id = ni_json_get_int(root, "id", 0);
        }
    }
    if (all) {
        queued = ni_probe_request_all();
    } else {
        /* A local source is accepted but answered with "not dialed": the
         * click is a no-op instead of an error the UI has to special-case. */
        ni_source_t row;
        if (id <= 0 || !ni_store_source_get((uint16_t)id, &row)) {
            return send_err(req, "404 Not Found", "no such source");
        }
        if (!ni_probe_eligible(&row)) {
            return send_json(req, "{\"ok\":true,\"queued\":0,\"skipped\":true}");
        }
        queued = ni_probe_request((uint16_t)id) ? 1 : 0;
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
    ni_probe_stats_clear();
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
    ni_cloud_stats_t cs;
    ni_cloud_stats(&cs);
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
    char url[NI_CLOUD_URL_MAX];
    if (!ni_cfg_upload_url(url, sizeof(url))) {
        return send_err(req, "409 Conflict", "cloud disabled: set api_upload_url");
    }
    ni_cloud_kick();
    return send_json(req, "{\"ok\":true,\"queued\":\"sync\"}");
}

/* GET /api/wifi/scan: list the 2.4 GHz APs in range so the config form can
 * offer them instead of making the user type an SSID blind. Results are
 * sorted by RSSI; at most NI_SCAN_MAX entries are returned. */
#define NI_SCAN_MAX 16

static esp_err_t api_wifi_scan(httpd_req_t *req)
{
    if (!admin_ok(req)) {
        return send_err(req, "401 Unauthorized", "admin password required");
    }
    const char *err = NULL;
    if (!ni_wifi_scan_start(&err)) {
        return send_err(req, "409 Conflict", err != NULL ? err : "scan failed");
    }
    static wifi_ap_record_t recs[NI_SCAN_MAX];
    uint16_t n = NI_SCAN_MAX;
    if (!ni_wifi_scan_collect(recs, &n, 8000)) {
        return send_err(req, "504 Gateway Timeout", "scan timed out");
    }
    char json[1200];
    size_t off = (size_t)snprintf(json, sizeof(json), "{\"ok\":true,\"aps\":[");
    bool first = true;
    uint16_t seen = 0;
    for (uint16_t i = 0; i < n && seen < NI_SCAN_MAX; i++) {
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
static const char NI_INDEX_HTML[] =
    "<!doctype html><html lang=zh><head><meta charset=utf-8>"
    "<meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>ESP32-S3 Node Inspector</title><style>"
    ":root{--bg:#0b0f1a;--card:#131a2b;--line:#263155;--fg:#c7d2fe;--dim:#7185b8;"
    "--ok:#34d399;--warn:#fbbf24;--bad:#f87171;--acc:#818cf8}"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);"
    "font:14px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}"
    "header{display:flex;gap:12px;align-items:center;padding:12px 18px;"
    "border-bottom:1px solid var(--line);position:sticky;top:0;background:var(--bg);"
    "z-index:5;flex-wrap:wrap}h1{font-size:15px;margin:0;font-weight:600}"
    "main{padding:18px;max-width:1200px;margin:0 auto}"
    "nav{display:flex;gap:6px;flex-wrap:wrap}"
    "nav button{background:none;border:1px solid transparent;color:var(--dim);"
    "padding:5px 10px;border-radius:7px;cursor:pointer;font:inherit}"
    "nav button.on{background:var(--card);border-color:var(--line);color:var(--fg)}"
    ".card{background:var(--card);border:1px solid var(--line);border-radius:10px;"
    "padding:14px 16px;margin:0 0 14px}.row{display:flex;gap:10px;flex-wrap:wrap;"
    "align-items:center}.grow{flex:1 1 220px}.dim{color:var(--dim)}"
    ".kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}"
    ".kv div{background:#0f1725;border-radius:8px;padding:8px 10px}"
    ".kv b{display:block;font-size:16px;font-weight:600}"
    ".kv span{font-size:11px;color:var(--dim);letter-spacing:.4px;text-transform:uppercase}"
    "button.act{background:#1e2740;border:1px solid var(--line);color:var(--fg);"
    "padding:7px 12px;border-radius:8px;cursor:pointer;font:inherit}"
    "button.act:hover{border-color:var(--acc)}button.act:disabled{opacity:.45;"
    "cursor:not-allowed}button.pri{background:var(--acc);border-color:var(--acc);"
    "color:#0b0f1a;font-weight:600}button.danger{color:var(--bad);"
    "border-color:#4b2233}button.big{padding:11px 20px;font-size:15px;min-width:150px}"
    "button.mini{padding:2px 8px;font-size:12px}"
    "input[type=checkbox]{width:auto;accent-color:var(--acc)}"
    "input,select,textarea{background:#0f1725;color:var(--fg);"
    "border:1px solid var(--line);border-radius:8px;padding:7px 9px;font:inherit;"
    "width:100%}label{display:block;font-size:11px;color:var(--dim);margin:0 0 4px;"
    "letter-spacing:.4px;text-transform:uppercase}.grid2{display:grid;"
    "grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}"
    "table{width:100%;border-collapse:collapse;font-size:13px}"
    "th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #1d2740;"
    "vertical-align:top}th{font-size:11px;color:var(--dim);text-transform:uppercase;"
    "letter-spacing:.4px;font-weight:600}tr:last-child td{border-bottom:none}"
    ".pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;"
    "border:1px solid var(--line)}.pill.ok{color:var(--ok);border-color:#14532d}"
    ".pill.warn{color:var(--warn);border-color:#4a3a10}"
    ".pill.bad{color:var(--bad);border-color:#4b2233}"
    ".pill.dim{color:var(--dim)}code{font-family:ui-monospace,Menlo,Consolas,"
    "monospace;font-size:12px;word-break:break-all;color:#9db2e8}"
    ".log{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;"
    "max-height:210px;overflow:auto;white-space:pre-wrap;color:var(--dim)}"
    "#toast{position:fixed;right:16px;bottom:16px;display:flex;flex-direction:column;"
    "gap:8px;z-index:50}#toast div{background:#1b2540;border:1px solid var(--line);"
    "border-left:3px solid var(--acc);padding:9px 12px;border-radius:8px;"
    "box-shadow:0 6px 22px #0008;max-width:340px}"
    "#toast div.bad{border-left-color:var(--bad)}#toast div.ok{border-left-color:var(--ok)}"
    ".hide{display:none!important}@media(max-width:560px){main{padding:12px}"
    "th:nth-child(6),td:nth-child(6){display:none}}"
    "</style></head><body>"
    "<header><h1>&#128225; Node Inspector</h1>"
    "<nav id=nav></nav><span class=grow></span>"
    "<span class=dim id=hdr></span>"
    "<button class=act id=btnAuth>登录</button></header>"
    "<main>"
    /* --- overview --- */
    /* Start/stop live here and nowhere else: the run is the one action worth
     * being deliberate about, so it sits at the top of the landing tab in a
     * full-width button pair instead of the always-visible header. */
    "<section id=p-ov><div class=card><div class=row>"
    "<button class='act pri big' id=btnStart>&#9654; 开始运行</button>"
    "<button class='act danger big' id=btnStop>&#9632; 停止运行</button>"
    "<span class=dim id=ovRunMsg>设备未运行</span></div></div>"
    "<div class=card><h3 style='margin:0 0 8px'>无线网络</h3>"
    "<div class=kv id=ovWifi></div></div>"
    "<div class=card><div class=kv id=ovKv></div></div>"
    "<div class=card><h3 style='margin:0 0 8px'>检测</h3><div class=kv id=ckKv></div>"
    "<div class=row style='margin-top:12px'>"
    "<button class=act id=btnRunAll>全部重新检测</button>"
    "<button class=act id=btnRefNodes>刷新节点</button>"
    "<span class=dim id=ckStatus></span></div></div>"
    "<div class=card><h3 style='margin:0 0 8px'>状态变化</h3>"
    "<div class=log id=ovLog></div></div></section>"
    /* --- nodes --- */
    "<section id=p-nd class=hide><div class=card><div class=row>"
    "<div class=grow><label>筛选（服务器 / 指纹 / 协议）</label>"
    "<input id=ndFilter placeholder='例如 1.2.3.4 或 vless'></div>"
    "<div><label>状态</label><select id=ndState><option value=''>全部</option>"
    "<option>valid</option><option>retest</option><option>invalid</option>"
    "<option>pending</option><option>unsupported</option>"
    "<option>config_error</option><option>timeout</option>"
    "<option>auth_failed</option></select></div></div>"
    "<div class=row style='margin-top:10px'><span class=dim id=ndInfo></span>"
    "<span class=grow></span><button class=act id=ndPrev>上一页</button>"
    "<button class=act id=ndNext>下一页</button></div></div>"
    "<div class=card><table><thead><tr><th>服务器</th><th>协议</th><th>状态</th>"
    "<th>延迟</th><th>成败</th><th>最后检测</th><th></th></tr></thead>"
    "<tbody id=ndBody></tbody></table></div></section>"
    /* --- history --- */
    "<section id=p-hi class=hide><div class=card><table><thead><tr>"
    "<th>时间</th><th>指纹</th><th>协议</th><th>结果</th><th>阶段</th>"
    "<th>延迟</th><th>原因</th><th>检测器</th></tr></thead>"
    "<tbody id=hiBody></tbody></table></div></section>"
    /* --- sources --- */
    /* Each row is a checkbox (enabled) plus up/down buttons; the table order
     * is the fetch order, saved as the row's priority. There is no "fetch
     * now" button: while running, the downloader owns the schedule. */
    "<section id=p-sr class=hide><div class=card><div class=row>"
    "<span class=dim id=srHint>勾选要启用的数据源，用 ↑↓ 调整顺序；只有启用的数据源会在运行时被拉取。</span>"
    "<span class=grow></span><button class=act id=btnProbeAll>检测全部</button>"
    "<button class=act id=btnProbeClr>清空统计</button>"
    "<button class=act id=btnAddSrc>&#43; 新增</button>"
    "<button class='act pri' id=btnSaveSrc>保存</button></div>"
    "<div id=srLock class='dim hide' style='margin-top:8px;color:var(--warn)'>"
    "运行中，数据源不可编辑。请先在首页概览停止运行。</div>"
    /* Probe counters: facts about this boot, cleared by 清空统计. */
    "<div class='dim' id=srStat style='margin-top:8px'></div>"
    "<div id=srList style='margin-top:12px'></div></div></section>"
    /* --- config --- */
    "<section id=p-cf class=hide><div class=card><div class=grid2>"
    "<div><label>设备名</label><input id=cfName></div>"
    "<div><label>Wi-Fi SSID</label><div class=row>"
    "<select id=cfSsid style='flex:1'><option value=''>扫描中…</option></select>"
    "<button class=act id=btnScan type=button>扫描</button></div></div>"
    "<div><label>Wi-Fi 密码（留空=不改）</label><input id=cfWifi type=password></div>"
    "<div><label>管理密码（留空=不改）</label><input id=cfPass type=password></div>"
    "<div><label>批量大小 50-500</label><input id=cfBatch type=number></div>"
    "<div><label>并发 1-2</label><input id=cfConc type=number></div>"
    "<div><label>单节点超时 ms</label><input id=cfTo type=number></div>"
    "<div><label>复检间隔 分钟</label><input id=cfRet type=number></div>"
    "<div><label>上传条数阈值 1-100</label><input id=cfUp type=number></div>"
    "<div><label>最大重试 0-5</label><input id=cfRetry type=number></div>"
    "<div><label>云 写入地址（保存+删除）</label><input id=cfUpUrl placeholder='https://.../ingest'></div>"
    "<div><label>云 API 令牌（留空=不改）</label><input id=cfTok type=password></div>"
    "<div><label>同步间隔 秒</label><input id=cfSync type=number></div>"
    "<div><label>最小上传间隔 秒（0=不限）</label><input id=cfGap type=number></div>"
    "<div><label>上报心跳</label><select id=cfHb><option value=0>关闭</option>"
    "<option value=1>开启</option></select></div></div>"
    "<div class=row style='margin-top:14px'><button class='act pri' id=btnSaveCf>"
    "保存配置</button><span class=dim id=cfMsg></span></div>"
    "<div class=row style='margin-top:10px'><button class=act id=btnCloudSync>"
    "立即同步</button>"
    "<span class=dim id=clMsg>云端状态加载中…</span></div>"
    "<div class=dim id=clStat style='margin-top:8px'></div></div></section>"
    "</main><div id=toast></div><script>\"use strict\";"
    "var $=function(s){return document.querySelector(s)};"
    "var GRP={valid:'ok',ok:'ok',retest:'warn',pending:'warn',timeout:'warn',"
    "unsupported:'dim',config_error:'bad',invalid:'bad',auth_failed:'bad',"
    "tls_error:'bad',remote_error:'bad',network_error:'dim'};"
    "function el(t,c,h){var e=document.createElement(t);if(c)e.className=c;"
    "if(h!=null)e.innerHTML=h;return e}"
    /* HTML-escape built entirely from code-unit comparisons: no markup
     * character and no backslash escape appears in the source, so the C
     * literal, the embedded <script> and any validator cannot disagree about
     * where the string ends. */
    "function esc(v){var s=String(v==null?'':v);var o='';"
    "for(var i=0;i<s.length;i++){var c=s.charCodeAt(i);"
    "if(c===38)o+='&amp;';else if(c===60)o+='&lt;';else if(c===62)o+='&gt;';"
    "else if(c===34)o+='&quot;';else if(c===39)o+='&#39;';else o+=s.charAt(i)}return o}"
    "function toast(m,k){var d=el('div',k||'',esc(m));$('#toast').appendChild(d);"
    "setTimeout(function(){d.remove()},4200)}"
    /* No password is kept in JS: login exchanges it for an HttpOnly-free but
     * session-bound cookie, which the browser sends on its own. */
    "var tab='ov',ndOff=0,NDN=20,ndTotal=0;"
    /* Data-source editor state: rows are held client-side so the checkbox and
     * the up/down buttons can reorder them without a round trip. srcLocked
     * mirrors the server-side 409 while a run is armed. */
    "var srcRows=[],srcLocked=false;"
    "function api(path,opt){opt=opt||{};var h={'Content-Type':'application/json'};"
    "return fetch(path,{method:opt.method||'GET',"
    "headers:h,body:opt.body?JSON.stringify(opt.body):undefined,"
    "credentials:'same-origin'}).then(function(r){return r.json().catch(function(){"
    "return {ok:false,error:'HTTP '+r.status}}).then(function(j){"
    "if(!r.ok||j.ok===false)throw new Error(j.error||('HTTP '+r.status));return j})})}"
    "function pill(s){return '<span class=\"pill '+(GRP[s]||'dim')+'\">'+esc(s)+'</span>'}"
    "function ts(u){if(!u)return '-';var d=new Date(u*1000);"
    "return d.toLocaleString('zh-CN',{hour12:false})}"
    "function ago(u){if(!u)return '-';var s=Math.max(0,Math.floor(Date.now()/1000-u));"
    "if(s<60)return s+' 秒前';if(s<3600)return Math.floor(s/60)+' 分钟前';"
    "if(s<86400)return Math.floor(s/3600)+' 小时前';return Math.floor(s/86400)+' 天前'}"
    "var TABS=[['ov','概览'],['nd','节点'],['hi','检测历史'],['sr','数据源'],['cf','配置']];"
    "function renderNav(){var n=$('#nav');n.innerHTML='';TABS.forEach(function(t){"
    "var b=el('button',t[0]===tab?'on':'',t[1]);b.onclick=function(){tab=t[0];"
    "renderNav();TABS.forEach(function(x){$('#p-'+x[0]).classList.toggle('hide',"
    "x[0]!==tab)});refresh()};n.appendChild(b)})}"
    "function loadOverview(){return api('/api/state').then(function(j){"
    "var d=j.device,h=j.hardware,w=j.wifi,f=j.fw;"
    "$('#hdr').textContent=f.version+' / '+d.state;"
    "/* d.armed is true from an accepted START until STOP; it drives both run"
    " * buttons and the read-only lock on the data-source tab. */"
    "var armed=!!d.armed;"
    "$('#btnStart').disabled=armed;$('#btnStop').disabled=!armed;"
    "$('#ovRunMsg').textContent=(armed?'运行中 · ':'未运行 · ')+d.state;"
    "srcLocked=armed;"
    "$('#ovWifi').innerHTML=["
    "[w.configured?'已配置':'未配置','是否配置'],"
    "[w.configured?(w.sta_ssid||'未连接'):'—','当前无线网络'],"
    "[w.state,'连接状态'],[w.ip||'-','IP'],"
    "[w.rssi+' dBm','信号'],[w.reconnects,'重连次数']]"
    ".map(function(x){return '<div><span>'+x[1]+'</span><b>'+esc(x[0])+'</b></div>'}).join('');"
    "$('#ovKv').innerHTML=[[d.state,'状态'],"
    "[Math.floor(j.uptime_ms/1e3)+' s','运行时长'],"
    "[f.version+' @'+f.slot,'固件'],"
    "[(h.free_heap/1024).toFixed(0)+' KB','可用堆'],"
    "[(h.free_psram/1024).toFixed(0)+' KB','可用 PSRAM']]"
    ".map(function(x){return '<div><span>'+x[1]+'</span><b>'+esc(x[0])+'</b></div>'}).join('');"
    "$('#ovLog').textContent=j.history||'(无)';"
    "return api('/api/checks').then(function(k){var r=k.runs,l=k.last;"
    "$('#ckKv').innerHTML=[['valid','有效'],['invalid','失效'],['retest','复检'],"
    "['unsupported','不支持'],['network_error','网络错误'],['timeout','超时']]"
    ".map(function(x){return '<div><span>'+x[1]+'</span><b>'+r[x[0]]+'</b></div>'}).join('')"
    "+'<div><span>队列</span><b>'+k.sched.queue+'</b></div>';"
    "$('#ckStatus').textContent='调度: '+k.sched.status+' · 上次: '+l.result+' '+"
    "l.reason+' ('+l.latency_ms+' ms)'})"
    "}).catch(function(e){toast('读取失败: '+e.message,'bad')})}"
    "function loadNodes(){var q='/api/nodes?offset='+ndOff+'&limit='+NDN;"
    "return api(q).then(function(j){ndTotal=j.total;var f=($('#ndFilter')"
    ".value||'').toLowerCase(),st=$('#ndState').value;var rows=j.nodes.filter(function(n){"
    "if(st&&n.state!==st)return false;if(!f)return true;"
    "return (n.uri||'').toLowerCase().indexOf(f)>=0||n.fp.indexOf(f)>=0||"
    "n.proto.indexOf(f)>=0});$('#ndInfo').textContent='共 '+j.total+' 个节点，显示 '+"
    "(j.nodes.length?ndOff+1:0)+'-'+(ndOff+j.nodes.length);"
    "var tb=$('#ndBody');tb.innerHTML='';"
    "rows.forEach(function(n){var host=n.uri?((n.uri.split('://')[1]||'').split(/[?#]/)[0]):'-';"
    "var tr=el('tr','','<td><code>'+esc(host)+'</code><br><span class=dim>'+n.fp+'</span></td>'"
    "+'<td>'+esc(n.proto)+'</td><td>'+pill(n.state)+'</td>'"
    "+'<td>'+(n.latency_ms?n.latency_ms+' ms':'-')+'</td>'"
    "+'<td>'+n.success+'/'+n.fail+'</td><td>'+ago(n.last_check)+'</td>');"
    "var td=el('td','');var b1=el('button','act','重检');b1.onclick=function(){"
    "api('/api/nodes',{method:'POST',body:{action:'recheck',fp:n.fp}}).then(function(){"
    "toast('已排队 '+n.fp,'ok')}).catch(function(e){toast(e.message,'bad')})};"
    "var b2=el('button','act danger','删除');b2.style.marginLeft='6px';"
    "b2.onclick=function(){if(!confirm('删除节点 '+n.fp+' ?'))return;"
    "api('/api/nodes',{method:'POST',body:{action:'delete',fp:n.fp}}).then(function(){"
    "toast('已删除','ok');loadNodes()}).catch(function(e){toast(e.message,'bad')})};"
    "td.appendChild(b1);td.appendChild(b2);tr.appendChild(td);tb.appendChild(tr)});"
    "$('#ndPrev').disabled=ndOff<=0;$('#ndNext').disabled=ndOff+NDN>=j.total;"
    "if(!rows.length)tb.innerHTML='<tr><td colspan=7 class=dim>没有匹配的节点</td></tr>'})"
    ".catch(function(e){toast('节点读取失败: '+e.message,'bad')})}"
    "function loadHistory(){return api('/api/checks').then(function(j){"
    "var tb=$('#hiBody');tb.innerHTML='';"
    "var h=(j.history||[]).slice().reverse();"
    "h.forEach(function(r){var tr=el('tr','','<td>'+ts(r.at)+'</td><td><code>'+r.fp+"
    "'</code></td><td>'+esc(r.proto)+'</td><td>'+pill(r.state)+'</td><td>L'+r.level+"
    "' / '+esc(r.reach)+'</td><td>'+(r.latency_ms||0)+' ms</td><td>'+esc(r.reason)+"
    "'</td><td class=dim>'+esc(r.checker)+'</td>');tb.appendChild(tr)});"
    "if(!h.length)tb.innerHTML='<tr><td colspan=8 class=dim>还没有完成的检测</td></tr>'})}"
    "function loadSources(){return api('/api/sources').then(function(j){"
    "var locked=srcLocked;var n=(j.sources||[]).length;"
    "$('#srLock').classList.toggle('hide',!locked);"
    "$('#btnAddSrc').disabled=locked||n>=16;$('#btnSaveSrc').disabled=locked;"
    "var box=$('#srList');box.innerHTML='';"
    "(j.sources||[]).forEach(function(s,i){box.appendChild(srcRow(s,i,locked,n))});"
    "if(!n)box.innerHTML='<div class=dim>还没有数据源，点“新增”添加一个。</div>';"
    "return loadProbeStats()})}"
    /* Probe counters live in RAM and belong to the boot, not to a source, so
     * they are rendered into the tab header rather than into a row. */
    "function loadProbeStats(){return api('/api/sources/probe').then(function(j){"
    "var s=j.stats;"
    "$('#srStat').textContent='检测统计 运行 '+s.runs+' · 通过 '+s.ok+' · 失败 '+"
    "s.failed+' · 跳过 '+s.skipped+(s.last_at?' · 最后 '+ts(s.last_at):'')+"
    "(j.busy?' · 正在检测 #'+j.running_id+(j.queued?'（队列 '+j.queued+'）':''):'')+"
    "(j.online?'':' · 设备未联网')}).catch(function(){})}"
    "function probeRow(id,row){return api('/api/sources/probe',{method:'POST',"
    "body:row==null?{id:id}:{all:true}}).then(function(j){"
    "if(j.skipped){toast('本地数据源无需检测','warn');return}"
    "toast('已排队 '+j.queued+' 个数据源','ok');probePoll()})"
    ".catch(function(e){toast(e.message,'bad')})}"
    "var probeTimer=null;"
    "function probePoll(){if(probeTimer)clearTimeout(probeTimer);probeTimer=null;"
    "return loadProbeStats().then(function(){return api('/api/sources/probe')"
    ".then(function(j){if(j.busy||j.queued){probeTimer=setTimeout(function(){"
    "loadSources()},1200)}})})}"
    "function probeVerdict(s){"
    "var v=s.probe_verdict||'none';"
    "var GRP2={ok:'ok',empty:'warn',http:'warn',network:'bad',tls:'bad',"
    "skipped:'dim',none:'dim'};"
    "var TXT={ok:'通过',empty:'响应为空',http:'HTTP 错误',network:'连不上',"
    "tls:'证书错误',skipped:'未检测',none:'未检测'};"
    "return '<span class=\"pill '+(GRP2[v]||'dim')+'\">'+esc(TXT[v]||v)+'</span>';}"
    "function srcRow(s,i,locked,n){"
    "var d=el('div','card');"
    "var head=el('div','row');"
    "var cb=document.createElement('input');cb.type='checkbox';cb.checked=!!s.enabled;"
    "cb.title='启用后运行时才会拉取';cb.disabled=locked;"
    "cb.onchange=function(){s.enabled=cb.checked;"
    "d.querySelector('.srNo').textContent=(cb.checked?'#':'—');};"
    "var lab=el('label','','启用');lab.style.margin='0';lab.appendChild(cb);"
    "head.appendChild(lab);"
    "var ttl=el('b','grow',esc(s.name||('数据源 '+(i+1))));head.appendChild(ttl);"
    /* Local/online badge: a local source has no address to dial, so the
     * checkbox above only decides whether it feeds a run. */
    "head.appendChild(el('span',s.local?'pill dim':'pill ok',"
    "s.local?'本地':'在线'));"
    "var no=el('span','dim srNo',s.enabled?'#':'—');head.appendChild(no);"
    "var pb=el('button','act mini','检测');pb.disabled=locked||!s.probe_eligible;"
    "pb.title=s.probe_eligible?'立即测试该数据源能否取到内容':"
    "'本地或未启用的数据源不发起请求';"
    "pb.onclick=function(){pb.disabled=true;probeRow(s.source_id,false)};"
    "var up=el('button','act mini','↑');up.disabled=locked||i===0;"
    "up.title='上移';up.onclick=function(){moveSource(i,-1)};"
    "var dn=el('button','act mini','↓');dn.disabled=locked||i>=n-1;"
    "dn.title='下移';dn.onclick=function(){moveSource(i,1)};"
    "var del=el('button','act mini danger','删除');del.disabled=locked;"
    "del.onclick=function(){if(!confirm('删除数据源 '+(s.name||i+1)+' ?'))return;"
    "srcRows.splice(i,1);renderSources()};"
    "head.appendChild(pb);head.appendChild(up);head.appendChild(dn);"
    "head.appendChild(del);"
    "d.appendChild(head);"
    "var grid=el('div','grid2');"
    "grid.appendChild(srcField('名称','name',s.name,'text',locked));"
    /* A local source keeps its synthetic local:// marker in the URL field so
     * the type/parse path stays uniform; the operator edits only the type. */
    "if(!s.local)grid.appendChild(srcField('URL（https）','url',s.url,'text',locked));"
    "grid.appendChild(srcSelect('类型','type',s.type,"
    "['raw','repo','api','http','local'],locked));"
    "grid.appendChild(srcSelect('解析器','parser',s.parser||'auto',['auto','txt','base64','json','yaml'],locked));"
    "grid.appendChild(srcField('间隔 秒','fetch_interval_s',s.fetch_interval_s,'number',locked));"
    "d.appendChild(grid);"
    "d.appendChild(el('div','dim','状态 '+esc(s.status)+' · 上次 '+ts(s.last_fetch)+"
    "' · 解析 '+esc(s.nodes_last||0)+' · '+(s.etag?'有 ETag':'无缓存')));"
    "d.appendChild(el('div','dim','检测 '+probeVerdict(s)+"
    "(s.probe_at?' · '+ago(s.probe_at):'')+"
    "(s.probe_http_status?' · HTTP '+s.probe_http_status:'')+"
    "(s.probe_latency_ms?' · '+s.probe_latency_ms+' ms':'')+"
    "(s.probe_reason?' · '+esc(s.probe_reason):'')));"
    "if(s.local)d.appendChild(srcPaste(s,locked));"
    "['name','url','type','parser','fetch_interval_s'].forEach(function(k){"
    "var f=grid.querySelector('[data-k='+k+']');"
    "if(f)f.style.marginTop='0';"
    "});"
    "d.oninput=function(e){if(e.target.dataset.k)srcRows[i][e.target.dataset.k]=e.target.value};"
    "d.onchange=function(e){if(e.target.dataset.k)srcRows[i][e.target.dataset.k]=e.target.value};"
    "return d}"
    /* Paste box for a local source. The text is posted separately (it can be
     * 64 KB, far past a whole source table), so it never rides in saveSources. */
    "function srcPaste(s,locked){"
    "var w=el('div','');w.style.marginTop='10px';"
    "w.appendChild(el('label','','粘贴节点列表（每行一个，或 vless:// / ss:// 订阅原文）'));"
    "var ta=document.createElement('textarea');ta.rows=5;"
    "ta.style.width='100%';ta.style.fontFamily='ui-monospace,Menlo,Consolas,monospace';"
    "ta.placeholder='vless://...#节点1';ta.disabled=locked||!s.source_id;"
    "if(!s.source_id)ta.placeholder='先保存，再粘贴';"
    "w.appendChild(ta);"
    "var bar=el('div','row');bar.style.marginTop='6px';"
    "var up2=el('button','act','上传');up2.disabled=locked||!s.source_id;"
    "var cl=el('button','act','清空');cl.disabled=locked||!s.source_id;"
    "var msg=el('span','dim','未加载');"
    "up2.onclick=function(){localPost(s.source_id,ta.value||'',msg)};"
    "cl.onclick=function(){if(!confirm('清空该本地数据源的内容？'))return;"
    "localPost(s.source_id,'',msg)};"
    "bar.appendChild(up2);bar.appendChild(cl);bar.appendChild(msg);"
    "w.appendChild(bar);"
    "if(s.source_id)localGet(s.source_id,ta,msg);"
    "return w}"
    "function localGet(id,ta,msg){return api('/api/sources/'+id+'/local')"
    ".then(function(j){ta.value=j.body||'';msg.textContent=(j.len||0)+' 字节'})"
    ".catch(function(e){msg.textContent='读取失败: '+e.message})}"
    "function localPost(id,body,msg){msg.textContent='上传中…';"
    "return api('/api/sources/'+id+'/local',{method:'POST',body:{body:body}})"
    ".then(function(j){msg.textContent='已保存 '+(j.len||0)+' 字节';"
    "toast(body?'已保存本地列表':'已清空本地列表','ok')})"
    ".catch(function(e){msg.textContent=e.message;toast(e.message,'bad')})}"
    "function srcField(label,key,val,type,locked){"
    "var w=el('div','','<label>'+label+'</label>');"
    "var f=document.createElement('input');f.dataset.k=key;f.type=type||'text';"
    "f.value=val==null?'':val;f.disabled=locked;w.appendChild(f);return w}"
    "function srcSelect(label,key,val,opts,locked){"
    "var w=el('div','','<label>'+label+'</label>');"
    "var se=document.createElement('select');se.dataset.k=key;se.disabled=locked;"
    "opts.forEach(function(o){var op=document.createElement('option');"
    "op.value=o;op.textContent=o;if(o===val)op.selected=true;se.appendChild(op)});"
    "w.appendChild(se);return w}"
    "function renderSources(){var box=$('#srList');var keep=srcRows;box.innerHTML='';"
    "keep.forEach(function(s,i){box.appendChild(srcRow(s,i,srcLocked,keep.length))})}"
    "function moveSource(i,d){var t=i+d;if(t<0||t>=srcRows.length)return;"
    "var x=srcRows[i];srcRows[i]=srcRows[t];srcRows[t]=x;renderSources()}"
    "function addSource(){"
    "if(srcRows.length>=16){toast('最多 16 个数据源','bad');return}"
    "srcRows.push({source_id:0,enabled:true,name:'',url:'',type:'raw',parser:'auto',"
    "fetch_interval_s:300,status:'new',last_fetch:0,nodes_last:0,etag:''});"
    "renderSources()}"
    "function saveSources(){"
    "if(srcLocked){toast('运行中，数据源不可编辑','bad');return}"
    "var rows=[];"
    "var bad=0;"
    "srcRows.forEach(function(s,i){"
    "var r={source_id:s.source_id||0,enabled:!!s.enabled,"
    "name:(s.name||'').trim(),url:(s.url||'').trim(),"
    "type:s.type||'raw',parser:s.parser||'auto',"
    "fetch_interval_s:+s.fetch_interval_s||300,priority:i};"
    "if(!r.url){bad++}"
    "rows.push(r)});"
    "if(bad){toast(bad+' 个数据源缺少 URL','bad');return}"
    "return api('/api/sources',{method:'POST',body:{sources:rows}}).then(function(j){"
    "toast('已保存 '+j.stored+' 个数据源','ok');loadSources()})"
    ".catch(function(e){toast(e.message,'bad')})}"
    "function loadConfig(){return api('/api/config').then(function(j){var c=j.config;"
    "$('#cfName').value=c.device_name||'';$('#cfSsid').value=c.wifi_ssid||'';"
    "$('#cfBatch').value=c.batch_size;$('#cfConc').value=c.check_concurrency;"
    "$('#cfTo').value=c.check_timeout_ms;$('#cfRet').value=c.retest_interval_min;"
    "$('#cfUp').value=c.batch_upload_size;$('#cfRetry').value=c.max_retry;"
    "$('#cfUpUrl').value=c.api_upload_url||'';"
    "$('#cfSync').value=c.sync_interval_s;$('#cfGap').value=c.upload_min_interval_s;"
    "$('#cfHb').value=c.cloud_heartbeat_enabled?'1':'0';"
    "$('#cfMsg').textContent='Wi-Fi '+(c.wifi_pass_set?'已设置':'未设置')})}"
    "function saveConfig(){var b={device_name:$('#cfName').value,"
    "wifi_ssid:$('#cfSsid').value,batch_size:+$('#cfBatch').value,"
    "check_concurrency:+$('#cfConc').value,check_timeout_ms:+$('#cfTo').value,"
    "retest_interval_min:+$('#cfRet').value,batch_upload_size:+$('#cfUp').value,"
    "max_retry:+$('#cfRetry').value,api_upload_url:$('#cfUpUrl').value,"
    "sync_interval_s:+$('#cfSync').value,"
    "upload_min_interval_s:+$('#cfGap').value,"
    "cloud_heartbeat_enabled:$('#cfHb').value==='1'};"
    "if($('#cfWifi').value)b.wifi_pass=$('#cfWifi').value;"
    "if($('#cfPass').value)b.admin_pass=$('#cfPass').value;"
    "return api('/api/config',{method:'POST',body:b}).then(function(){"
    "toast('配置已保存','ok');$('#cfMsg').textContent='已保存'})"
    ".catch(function(e){toast(e.message,'bad')})}"
    "function refresh(){if(tab==='ov')return loadOverview();"
    "if(tab==='nd')return loadNodes();if(tab==='hi')return loadHistory();"
    "if(tab==='sr')return loadSources();return Promise.all([loadConfig(),loadCloud()])}"
    "function loadCloud(){return api('/api/cloud').then(function(j){var s=j.cloud;"
    "$('#clMsg').textContent=s.enabled?(s.online?'云端已连接':'云端已配置（离线）'):'云端未启用（填 API 地址后生效）';"
    "$('#clStat').textContent='队列 '+s.queued+' 条 / 已上传 '+s.sent_records"
    "+' 条 / 失败 '+s.failed+' / 丢弃 '+s.dropped"
    "+' / '+(s.last_status||'—')}).catch(function(){})}"
    "$('#btnCloudSync').onclick=function(){api('/api/cloud/sync',{method:'POST'})"
    ".then(function(){toast('已请求同步','ok');loadCloud()})"
    ".catch(function(e){toast(e.message,'bad')})};"
    "$('#btnScan').onclick=function(){scanWifi()};"
    "function scanWifi(){var sel=$('#cfSsid');var keep=sel.value;"
    "sel.innerHTML='<option value=\"\">扫描中…</option>';"
    "return api('/api/wifi/scan').then(function(j){var aps=j.aps||[];"
    "sel.innerHTML='';if(!aps.length){sel.innerHTML='<option value=\"\">未发现网络</option>';return}"
    "aps.forEach(function(a){var o=document.createElement('option');"
    "o.value=a.ssid;o.textContent=a.ssid+' ('+a.rssi+'dBm)';sel.appendChild(o)});"
    "if(keep){var hit=aps.some(function(a){return a.ssid===keep});"
    "if(hit){sel.value=keep}else{var o=document.createElement('option');"
    "o.value=keep;o.textContent=keep+' (当前)';sel.insertBefore(o,sel.firstChild);sel.value=keep}}"
    "}).catch(function(e){sel.innerHTML='<option value=\"\">扫描失败</option>'"
    ";toast(e.message,'bad')})}"
    "function ctl(p){return api('/api/control/'+p,{method:'POST'})"
    ".then(function(){toast(p==='start'?'已开始':'正在停止','ok');loadOverview()})"
    ".catch(function(e){toast(e.message,'bad')})}"
    "$('#btnStart').onclick=function(){ctl('start')};"
    "$('#btnStop').onclick=function(){ctl('stop')};"
    "$('#btnRunAll').onclick=function(){api('/api/checks/run',{method:'POST'})"
    ".then(function(){toast('已排队全部检测','ok')})"
    ".catch(function(e){toast(e.message,'bad')})};"
    "$('#btnRefNodes').onclick=function(){loadNodes()};"
    "$('#btnAddSrc').onclick=addSource;"
    "$('#btnSaveSrc').onclick=saveSources;$('#btnSaveCf').onclick=saveConfig;"
    "$('#btnProbeAll').onclick=function(){probeRow(0,true)};"
    "$('#btnProbeClr').onclick=function(){if(!confirm('清空检测统计？'))return;"
    "api('/api/sources/probe',{method:'DELETE'}).then(function(){"
    "toast('统计已清空','ok');loadProbeStats()})"
    ".catch(function(e){toast(e.message,'bad')})};"
    "$('#ndPrev').onclick=function(){ndOff=Math.max(0,ndOff-NDN);loadNodes()};"
    "$('#ndNext').onclick=function(){ndOff+=NDN;loadNodes()};"
    "$('#ndFilter').oninput=function(){loadNodes()};"
    "$('#ndState').onchange=function(){loadNodes()};"
    "$('#btnAuth').onclick=function(){"
    "if(!window.confirm){return}"
    "var p=prompt('管理密码（首次使用可留空）');"
    "if(p===null)return;"
    "api('/api/login',{method:'POST',body:{password:p}}).then(function(){"
    "toast('已登录','ok');refresh()}).catch(function(e){toast(e.message,'bad')})};"
    "$('#btnAuth').title='登录 / 刷新会话';"
    "renderNav();refresh();setInterval(function(){if(tab==='ov')loadOverview()},5000);"
    "</script></body></html>";

static esp_err_t index_page(httpd_req_t *req)
{
    ni_diag_mark("http:/");
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    /* No caching: the page ships with the firmware, so a stale copy after an
     * OTA would talk to an API that no longer matches. */
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, NI_INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

void ni_web_start(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    /* 26 routes below (20 exact + 6 "/api/sources/" prefix rules); the IDF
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
        {.uri = "/api/sources/probe", .method = HTTP_GET, .handler = api_sources_probe},
        {.uri = "/api/sources/probe", .method = HTTP_POST, .handler = api_sources_probe_run},
        {.uri = "/api/sources/probe", .method = HTTP_DELETE, .handler = api_sources_probe_clear},
        /* Prefix match: /api/sources/<id>/local (pasted body of a local source). */
        {.uri = "/api/sources/", .method = HTTP_GET, .handler = api_sources_local_get},
        {.uri = "/api/sources/", .method = HTTP_POST, .handler = api_sources_local_post},
        {.uri = "/api/sources/", .method = HTTP_DELETE, .handler = api_sources_local_del},
        /* Exact match, so it must be registered on its own before the prefix
         * rule would ever see it (the prefix handler 404s on it anyway). */
        {.uri = "/api/sources/local/ingest", .method = HTTP_POST,
         .handler = api_sources_local_ingest},
        {.uri = "/api/collect", .method = HTTP_GET, .handler = api_collect},
        {.uri = "/api/nodes", .method = HTTP_GET, .handler = api_nodes_get},
        {.uri = "/api/nodes", .method = HTTP_POST, .handler = api_nodes_post},
        {.uri = "/api/checks", .method = HTTP_GET, .handler = api_checks},
        {.uri = "/api/checks/run", .method = HTTP_POST, .handler = api_checks_run},
        {.uri = "/api/cloud", .method = HTTP_GET, .handler = api_cloud_get},
        {.uri = "/api/cloud/sync", .method = HTTP_POST, .handler = api_cloud_sync},
        {.uri = "/api/wifi/scan", .method = HTTP_GET, .handler = api_wifi_scan},
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        if (httpd_register_uri_handler(s_server, &routes[i]) != ESP_OK) {
            ESP_LOGE(TAG, "register %s failed", routes[i].uri);
        }
    }
    ESP_LOGI(TAG, "http server on port 80 (session ttl %u s)",
             (unsigned)(NI_SESSION_TTL_MS / 1000));
}
