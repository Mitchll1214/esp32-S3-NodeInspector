/*
 * ProxyInspector — persistent device configuration.
 *
 * Stored as one JSON object in NVS (namespace "pxicfg", key "config"). The
 * version tag is checked on load so a blob written by an older firmware is
 * discarded instead of misread.
 */
#include "pi_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "nvs.h"
#include "nvs_flash.h"

#include "proxyinsp/cache.h"
#include "proxyinsp/json.h"

static const char *TAG = "pi_config";

/* Fixed device name (= the hotspot it broadcasts).
 *
 * The name is derived from the factory MAC as `ProxyInspector-XXXX` (base-36
 * of an FNV-1a hash of the six MAC bytes). It is no longer operator-editable:
 * the hotspot SSID, the admin page and the cloud `device` key must be the same
 * string, so one source (the MAC) feeds all three instead of a typed value the
 * firmware would have to keep in sync. */
#define PI_DEVICE_NAME_PREFIX "ProxyInspector-"

static uint32_t mac_seed(void)
{
    uint8_t mac[6] = {0};
    if (esp_read_mac(mac, ESP_MAC_WIFI_STA) != ESP_OK) {
        return 0;
    }
    uint32_t h = 2166136261u;
    for (int i = 0; i < 6; i++) {
        h ^= (uint32_t)mac[i];
        h *= 16777619u;
    }
    return h;
}

static void suffix36(uint32_t v, char *out, size_t cap)
{
    static const char alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (cap < 5) {
        if (cap > 0) {
            out[0] = '\0';
        }
        return;
    }
    const uint32_t mod = 36u * 36u * 36u * 36u;
    uint32_t n = v % mod;
    out[0] = alpha[n / (36u * 36u * 36u)];
    out[1] = alpha[(n / (36u * 36u)) % 36u];
    out[2] = alpha[(n / 36u) % 36u];
    out[3] = alpha[n % 36u];
    out[4] = '\0';
}

static void device_name_from_mac(char *out, size_t cap)
{
    char sfx[5];
    suffix36(mac_seed(), sfx, sizeof(sfx));
    snprintf(out, cap, PI_DEVICE_NAME_PREFIX "%s", sfx);
}

static pi_cfg_t s_cfg;

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (cap == 0) {
        return;
    }
    if (src == NULL) {
        src = "";
    }
    /* Bounded scan without strnlen(): it is POSIX-only and stays undeclared
     * under strict `-std=c11` on glibc. */
    size_t n = 0;
    while (n < cap - 1 && src[n] != '\0') {
        n++;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void pi_cfg_defaults(pi_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    device_name_from_mac(c->device_name, sizeof(c->device_name));
    c->batch_size = 100;
    c->check_concurrency = 1;
    c->check_timeout_ms = 3000;
    /* 0 = 即时关闭：a proxy is checked once and never retested, so a finished
     * run does not keep spending radio time on nodes that already passed. */
    c->retest_interval_min = 0;
    c->batch_upload_size = 20;
    /* Consecutive node faults allowed before the node is dropped from the
     * store (see pi_checker.c). 3 is the documented default. */
    c->max_retry = 3;
    c->retest_on_fail = true;
    /* Cloud sync is off until the operator switches it on and fills in the
     * SQLPub key + database name. A half-configured sync must never send. */
    c->cloud_enabled = false;
    copy_str(c->sqlpub_table, sizeof(c->sqlpub_table), PI_SQLPUB_TABLE_DEFAULT);
    c->sync_interval_s = 300;
    c->upload_min_interval_s = 60;
    c->cloud_heartbeat_enabled = false;
    /* 二次信息更新 is opt-in: with no switch and no api key the device must not
     * call the lookup service at all. */
    c->enrich_enabled = false;
    c->enrich_state = 0;
}

/* A bare MySQL identifier: letters, digits and underscore, not starting with a
 * digit. The table name is interpolated into SQL, so anything else is refused
 * at validate time rather than escaped at query time. */
static bool cfg_ident_ok(const char *s)
{
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    if (s[0] >= '0' && s[0] <= '9') {
        return false;
    }
    for (const char *p = s; *p; p++) {
        const bool ok = (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
                        (*p >= '0' && *p <= '9') || *p == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

/* Clamp one unsigned value and report whether it moved. */
static bool clamp_u16(uint16_t *v, uint32_t lo, uint32_t hi)
{
    if (*v < lo) {
        *v = (uint16_t)lo;
        return true;
    }
    if (*v > hi) {
        *v = (uint16_t)hi;
        return true;
    }
    return false;
}

bool pi_cfg_sanitize(pi_cfg_t *c)
{
    bool changed = false;
    if (c == NULL) {
        return false;
    }
    /* Force termination of every fixed-size string field. */
    c->device_name[sizeof(c->device_name) - 1] = '\0';
    c->wifi_ssid[sizeof(c->wifi_ssid) - 1] = '\0';
    c->wifi_pass[sizeof(c->wifi_pass) - 1] = '\0';
    c->admin_pass[sizeof(c->admin_pass) - 1] = '\0';
    c->sqlpub_key[sizeof(c->sqlpub_key) - 1] = '\0';
    c->sqlpub_db[sizeof(c->sqlpub_db) - 1] = '\0';
    c->sqlpub_table[sizeof(c->sqlpub_table) - 1] = '\0';
    c->enrich_key[sizeof(c->enrich_key) - 1] = '\0';

    /* The device name is not operator-editable: it is the hotspot the device
     * broadcasts, so it is always re-derived from the factory MAC. A stored
     * blob (or a POSTed field) that disagrees is overwritten rather than kept:
     * the admin page, the SSID and the cloud `device` key must never drift. */
    char want_name[sizeof(c->device_name)];
    device_name_from_mac(want_name, sizeof(want_name));
    if (strcmp(c->device_name, want_name) != 0) {
        copy_str(c->device_name, sizeof(c->device_name), want_name);
        changed = true;
    }
    changed |= clamp_u16(&c->batch_size, PI_BATCH_MIN, PI_BATCH_MAX);
    changed |= clamp_u16(&c->check_concurrency, PI_CONCURRENCY_MIN, PI_CONCURRENCY_MAX);
    changed |= clamp_u16(&c->check_timeout_ms, PI_TIMEOUT_MIN_MS, PI_TIMEOUT_MAX_MS);
    changed |= clamp_u16(&c->retest_interval_min, PI_RETEST_MIN, PI_RETEST_MAX);
    changed |= clamp_u16(&c->batch_upload_size, PI_UPLOAD_MIN, PI_UPLOAD_MAX);
    if (c->max_retry > 5) {
        c->max_retry = 5;
        changed = true;
    }
    if (c->sync_interval_s < PI_SYNC_MIN) {
        c->sync_interval_s = PI_SYNC_MIN;
        changed = true;
    }
    if (c->sync_interval_s > PI_SYNC_MAX) {
        c->sync_interval_s = PI_SYNC_MAX;
        changed = true;
    }
    if (c->upload_min_interval_s > PI_UPLOAD_GAP_MAX) {
        c->upload_min_interval_s = PI_UPLOAD_GAP_MAX;
        changed = true;
    }
    if (c->enrich_state > 3) {
        c->enrich_state = 0;
        changed = true;
    }
    return changed;
}

const char *pi_cfg_validate(const pi_cfg_t *c)
{
    if (c == NULL) {
        return "config is null";
    }
    /* Length checks are implicit: the parser never writes past the fields. */
    if (c->batch_size < PI_BATCH_MIN || c->batch_size > PI_BATCH_MAX) {
        return "batch_size must be 50..500";
    }
    if (c->check_concurrency < PI_CONCURRENCY_MIN ||
        c->check_concurrency > PI_CONCURRENCY_MAX) {
        return "check_concurrency must be 1 or 2";
    }
    if (c->check_timeout_ms < PI_TIMEOUT_MIN_MS ||
        c->check_timeout_ms > PI_TIMEOUT_MAX_MS) {
        return "check_timeout_ms must be 3000..30000";
    }
    if (c->retest_interval_min > PI_RETEST_MAX) {
        return "retest_interval_min must be 0..1440";
    }
    if (c->batch_upload_size < PI_UPLOAD_MIN ||
        c->batch_upload_size > PI_UPLOAD_MAX) {
        return "batch_upload_size must be 1..100";
    }
    if (c->sync_interval_s < PI_SYNC_MIN || c->sync_interval_s > PI_SYNC_MAX) {
        return "sync_interval_s must be 30..86400";
    }
    if (c->sqlpub_db[0] != '\0' && !cfg_ident_ok(c->sqlpub_db)) {
        return "database_name may contain only letters, digits and _";
    }
    if (!cfg_ident_ok(c->sqlpub_table)) {
        return "table name may contain only letters, digits and _";
    }
    if (c->cloud_enabled) {
        /* A switch that is on with nothing to talk to is a silent no-op; say
         * so at save time instead. */
        if (c->sqlpub_key[0] == '\0') {
            return "cloud sync is on but api key is empty";
        }
        if (c->sqlpub_db[0] == '\0') {
            return "cloud sync is on but database_name is empty";
        }
    }
    if (c->upload_min_interval_s > PI_UPLOAD_GAP_MAX) {
        return "upload_min_interval_s must be 0..3600";
    }
    if (c->enrich_enabled && c->enrich_key[0] == '\0') {
        /* The switch on with no key would make every lookup answer 401 and
         * look like "the service is down". Refuse at save time instead. */
        return "二次信息更新已开启，但 API Key 为空";
    }
    return NULL;
}

const pi_cfg_t *pi_cfg_get(void)
{
    return &s_cfg;
}

pi_cfg_t *pi_cfg_mut(void)
{
    return &s_cfg;
}

static bool cfg_to_json(const pi_cfg_t *c, char *out, size_t cap)
{
    /* Keys match the field names so the web UI can round-trip the object. */
    int n = snprintf(
        out, cap,
        "{\"v\":%d,\"device_name\":\"%s\",\"wifi_ssid\":\"%s\","
        "\"wifi_pass\":\"%s\",\"admin_pass\":\"%s\",\"batch_size\":%u,"
        "\"check_concurrency\":%u,\"check_timeout_ms\":%u,"
        "\"retest_interval_min\":%u,\"batch_upload_size\":%u,"
        "\"max_retry\":%u,\"retest_on_fail\":%s,"
        "\"cloud_enabled\":%s,\"sqlpub_key\":\"%s\",\"sqlpub_db\":\"%s\","
        "\"sqlpub_table\":\"%s\","
        "\"sync_interval_s\":%lu,\"upload_min_interval_s\":%lu,"
        "\"cloud_heartbeat_enabled\":%s,"
        "\"enrich_enabled\":%s,\"enrich_key\":\"%s\","
        "\"enrich_state\":%u,\"enrich_at\":%lu,\"enrich_done\":%u,"
        "\"enrich_total\":%u}",
        PI_CFG_VERSION, c->device_name, c->wifi_ssid, c->wifi_pass,
        c->admin_pass, (unsigned)c->batch_size, (unsigned)c->check_concurrency,
        (unsigned)c->check_timeout_ms, (unsigned)c->retest_interval_min,
        (unsigned)c->batch_upload_size, (unsigned)c->max_retry,
        c->retest_on_fail ? "true" : "false",
        c->cloud_enabled ? "true" : "false",
        c->sqlpub_key, c->sqlpub_db, c->sqlpub_table,
        (unsigned long)c->sync_interval_s,
        (unsigned long)c->upload_min_interval_s,
        c->cloud_heartbeat_enabled ? "true" : "false",
        c->enrich_enabled ? "true" : "false", c->enrich_key,
        (unsigned)c->enrich_state, (unsigned long)c->enrich_at,
        (unsigned)c->enrich_done, (unsigned)c->enrich_total);
    if (n < 0 || (size_t)n >= cap) {
        return false;
    }
    /* The strings are not escaped; a quote or backslash in a field would break
     * the JSON on reload, so cfg_strings_safe() rejects them before saving. */
    return true;
}

/* Reject quotes/backslashes in stored strings: the JSON writer is minimal and
 * does not escape, so a field containing them would corrupt the blob. */
static bool cfg_strings_safe(const pi_cfg_t *c)
{
    const char *fields[] = {c->device_name, c->wifi_ssid, c->wifi_pass,
                            c->admin_pass, c->sqlpub_key, c->sqlpub_db,
                            c->sqlpub_table, c->enrich_key};
    for (size_t f = 0; f < sizeof(fields) / sizeof(fields[0]); f++) {
        for (const char *p = fields[f]; *p; p++) {
            if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20) {
                return false;
            }
        }
    }
    return true;
}

static void cfg_from_json(pi_cfg_t *c, const pi_json_value_t *root)
{
    const pi_json_value_t *v = pi_json_get(root, "v");
    if (v == NULL || v->type != PI_JSON_NUMBER ||
        (int)v->number != PI_CFG_VERSION) {
        ESP_LOGW(TAG, "stored config version mismatch, using defaults");
        return;
    }
    copy_str(c->device_name, sizeof(c->device_name),
             pi_json_get_str(root, "device_name", c->device_name));
    copy_str(c->wifi_ssid, sizeof(c->wifi_ssid),
             pi_json_get_str(root, "wifi_ssid", c->wifi_ssid));
    copy_str(c->wifi_pass, sizeof(c->wifi_pass),
             pi_json_get_str(root, "wifi_pass", c->wifi_pass));
    copy_str(c->admin_pass, sizeof(c->admin_pass),
             pi_json_get_str(root, "admin_pass", c->admin_pass));
    copy_str(c->sqlpub_key, sizeof(c->sqlpub_key),
             pi_json_get_str(root, "sqlpub_key", c->sqlpub_key));
    copy_str(c->sqlpub_db, sizeof(c->sqlpub_db),
             pi_json_get_str(root, "sqlpub_db", c->sqlpub_db));
    copy_str(c->sqlpub_table, sizeof(c->sqlpub_table),
             pi_json_get_str(root, "sqlpub_table", c->sqlpub_table));
    c->cloud_enabled = pi_json_get_bool(root, "cloud_enabled", c->cloud_enabled);
    /* A blob written with an empty table would make every insert fail; fall
     * back to the documented default instead of storing an unusable value. */
    if (c->sqlpub_table[0] == '\0') {
        copy_str(c->sqlpub_table, sizeof(c->sqlpub_table), PI_SQLPUB_TABLE_DEFAULT);
    }

    c->batch_size = (uint16_t)pi_json_get_int(root, "batch_size", c->batch_size);
    c->check_concurrency =
        (uint16_t)pi_json_get_int(root, "check_concurrency", c->check_concurrency);
    c->check_timeout_ms =
        (uint16_t)pi_json_get_int(root, "check_timeout_ms", c->check_timeout_ms);
    c->retest_interval_min = (uint16_t)pi_json_get_int(
        root, "retest_interval_min", c->retest_interval_min);
    c->batch_upload_size =
        (uint16_t)pi_json_get_int(root, "batch_upload_size", c->batch_upload_size);
    c->max_retry = (uint16_t)pi_json_get_int(root, "max_retry", c->max_retry);
    c->retest_on_fail = pi_json_get_bool(root, "retest_on_fail", c->retest_on_fail);
    c->sync_interval_s =
        (uint32_t)pi_json_get_int(root, "sync_interval_s", (long)c->sync_interval_s);
    c->upload_min_interval_s = (uint32_t)pi_json_get_int(
        root, "upload_min_interval_s", (long)c->upload_min_interval_s);
    c->cloud_heartbeat_enabled = pi_json_get_bool(root, "cloud_heartbeat_enabled",
                                                 c->cloud_heartbeat_enabled);
    copy_str(c->enrich_key, sizeof(c->enrich_key),
             pi_json_get_str(root, "enrich_key", c->enrich_key));
    c->enrich_enabled = pi_json_get_bool(root, "enrich_enabled", c->enrich_enabled);
    c->enrich_state = (uint8_t)pi_json_get_int(root, "enrich_state", c->enrich_state);
    c->enrich_at = (uint32_t)pi_json_get_int(root, "enrich_at", (long)c->enrich_at);
    c->enrich_done =
        (uint16_t)pi_json_get_int(root, "enrich_done", c->enrich_done);
    c->enrich_total =
        (uint16_t)pi_json_get_int(root, "enrich_total", c->enrich_total);
}

void pi_cfg_load(void)
{
    pi_cfg_defaults(&s_cfg);
    nvs_handle_t h;
    if (nvs_open(PI_CFG_NS, NVS_READONLY, &h) != ESP_OK) {
        return;
    }
    char buf[PI_CFG_JSON_MAX];
    size_t len = sizeof(buf);
    esp_err_t err = nvs_get_str(h, PI_CFG_KEY, buf, &len);
    nvs_close(h);
    if (err != ESP_OK || len > sizeof(buf)) {
        return;
    }
    pi_json_buf_t *bufp = (pi_json_buf_t *)malloc(sizeof(*bufp));
    if (bufp == NULL) {
        return;
    }
    pi_json_init(bufp);
    const pi_json_value_t *root = pi_json_parse(&bufp->pool, buf);
    if (root != NULL) {
        cfg_from_json(&s_cfg, root);
    }
    free(bufp);
    if (pi_cfg_sanitize(&s_cfg)) {
        ESP_LOGW(TAG, "stored config was clamped to valid ranges");
    }
}

bool pi_cfg_save(const pi_cfg_t *c)
{
    if (c == NULL || !cfg_strings_safe(c)) {
        ESP_LOGE(TAG, "refusing to save config with unsafe characters");
        return false;
    }
    char buf[PI_CFG_JSON_MAX];
    if (!cfg_to_json(c, buf, sizeof(buf))) {
        ESP_LOGE(TAG, "config too large to serialize");
        return false;
    }
    nvs_handle_t h;
    esp_err_t err = nvs_open(PI_CFG_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open failed: %s", esp_err_to_name(err));
        return false;
    }
    err = nvs_set_str(h, PI_CFG_KEY, buf);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "config save failed: %s", esp_err_to_name(err));
        return false;
    }
    return true;
}

/* Firmware version as reported to the cloud heartbeat. The IDF app description
 * carries the value from CMakeLists (PROJECT_VER) or, when that is unset, from
 * the git tag used by the GitHub build. */
const char *pi_fw_version(void)
{
    const esp_app_desc_t *app = esp_app_get_description();
    return app != NULL ? app->version : "unknown";
}

/* Build identity. `version` alone cannot tell two builds apart: the CI
 * workflow defaults it to "1" when no version is passed, so a stale bin and a
 * fresh one both answered "0.0.020". The git commit (injected by the workflow
 * as PI_GIT_COMMIT, "unknown" for local builds) plus the app description's
 * compile time make every image identifiable from the serial log and from
 * /api/version. */
const char *pi_build_git(void)
{
#ifdef PI_GIT_COMMIT
    return PI_GIT_COMMIT;
#else
    return "unknown";
#endif
}

const char *pi_build_time(void)
{
    const esp_app_desc_t *app = esp_app_get_description();
    /* esp_app_desc carries the app compile time; the NUL-terminated 16-char
     * fields are "MMM DD YYYY" / "HH:MM:SS". */
    return app != NULL ? app->time : "unknown";
}

bool pi_cfg_cloud_ready(void)
{
    return s_cfg.cloud_enabled && s_cfg.sqlpub_key[0] != '\0' &&
           s_cfg.sqlpub_db[0] != '\0' && s_cfg.sqlpub_table[0] != '\0';
}

bool pi_cfg_enrich_ready(void)
{
    return s_cfg.enrich_enabled && s_cfg.enrich_key[0] != '\0';
}
