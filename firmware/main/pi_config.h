/*
 * ProxyInspector — persistent device configuration (stage 1).
 *
 * One JSON blob in NVS, versioned so a stored copy from an older firmware is
 * discarded rather than misread. Every field has a documented default: a fresh
 * device boots with no Wi-Fi credentials, no sources and in IDLE.
 */
#ifndef PI_CONFIG_H
#define PI_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_CFG_VERSION 1
#define PI_CFG_NS "pxicfg"
#define PI_CFG_KEY "config"

/* Bytes reserved for the serialised config blob (cfg_to_json) and for the copy
 * read back from NVS (pi_cfg_load). Worst case with every string field at its
 * maximum — device_name 31 + wifi_ssid 32 + wifi_pass 64 + admin_pass 64 +
 * sqlpub_key 128 + sqlpub_db 63 + sqlpub_table 47 = 429 — plus the JSON
 * skeleton and the numeric fields, is far under 1024. The old 1024 buffer made
 * a fully-populated config unsaveable ("config too large to serialize"), so
 * this leaves headroom above the real ceiling instead of sitting just under. */
#define PI_CFG_JSON_MAX 1280

/* Limits (PRD 2.2 / 4.5 / 6.4). The batch and concurrency numbers are the
 * documented defaults, not hardware ceilings. The batch bounds live in
 * proxyinsp/cache.h (shared with the on-flash source rows); everything here
 * is device-only. */
#define PI_TIMEOUT_MIN_MS 3000
#define PI_TIMEOUT_MAX_MS 30000
#define PI_RETEST_MIN 0
#define PI_RETEST_MAX 1440
#define PI_CONCURRENCY_MIN 1
#define PI_CONCURRENCY_MAX 2
#define PI_UPLOAD_MIN 1
#define PI_UPLOAD_MAX 100
#define PI_SYNC_MIN 30
#define PI_SYNC_MAX 86400
#define PI_UPLOAD_GAP_MAX 3600
#define PI_URL_MAX 254
/* SQLPub limits. database_name is the console's database name (letters,
 * digits, underscore); the table name is validated as a bare identifier
 * because it is interpolated into SQL, so anything outside [A-Za-z0-9_] is
 * refused rather than escaped (§八 安全). */
#define PI_SQLPUB_KEY_MAX 128
#define PI_SQLPUB_DB_MAX 64
#define PI_SQLPUB_TABLE_MAX 48
#define PI_SQLPUB_TABLE_DEFAULT "node_checks"
/* Enrichment (二次信息更新): the api key for ipinfo.dkly.net. Same shape as the
 * SQLPub key — 128 bytes is more than the service ever issues. */
#define PI_ENRICH_KEY_MAX 128

typedef struct {
    /* identity */
    char device_name[32];
    /* Wi-Fi station */
    char wifi_ssid[33];
    char wifi_pass[65];
    /* local web admin */
    char admin_pass[65];
    /* detection parameters (persisted now, consumed from stage 3) */
    uint16_t batch_size;          /* 50..500 */
    uint16_t check_concurrency;   /* 1..2 */
    uint16_t check_timeout_ms;    /* 3000..30000 */
    uint16_t retest_interval_min; /* 0..1440: 0 = 即时关闭（只查一次，不复检） */
    uint16_t batch_upload_size;   /* 1..100: records per upload (threshold) */
    uint16_t max_retry;           /* 0..5: consecutive node faults before the
                                   * node is deleted from the store (0 = keep
                                   * failures forever, never delete) */
    bool retest_on_fail;
    /* cloud sync: SQLPub MySQL shared database over its REST API.
     * The switch is explicit (the operator picks "关闭" or "SQLPub" in the UI);
     * everything else is just the key, the database name and the table name.
     * No URL is configured: SQLPub's API path is fixed (see pi_cloud.c). */
    bool cloud_enabled;
    char sqlpub_key[PI_SQLPUB_KEY_MAX + 1];
    char sqlpub_db[PI_SQLPUB_DB_MAX];
    char sqlpub_table[PI_SQLPUB_TABLE_MAX];
    uint32_t sync_interval_s;     /* 30..86400 */
    uint32_t upload_min_interval_s; /* 0..3600: gap between two uploads */
    bool cloud_heartbeat_enabled; /* send the heartbeat with sync */
    /* 二次信息更新 (enrichment): once a proxy passes L3, look up its exit IP
     * at ipinfo.dkly.net and store country / city / risk / line type next to
     * the check counters. Off by default: while the switch is off nothing is
     * requested and the 有效代理 page hides those columns. */
    bool enrich_enabled;
    char enrich_key[PI_ENRICH_KEY_MAX + 1]; /* never logged, never echoed back */
    /* Runtime progress, persisted so the UI can show what happened:
     *   0 = nothing done yet this config, 1 = run in progress, 2 = finished,
     *   3 = stopped because the api key was rejected / quota exhausted. */
    uint8_t enrich_state;
    uint32_t enrich_at; /* unix seconds of the last enrichment pass */
    uint16_t enrich_done; /* lookups completed in the last pass */
    uint16_t enrich_total; /* lookups queued in the last pass */
} pi_cfg_t;

void pi_cfg_defaults(pi_cfg_t *c);

/* Bounds checks on untrusted values (NVS content, web form input). Clamps in
 * place and returns true when anything was changed. */
bool pi_cfg_sanitize(pi_cfg_t *c);

/* Human-readable validation of a candidate config; NULL when acceptable. */
const char *pi_cfg_validate(const pi_cfg_t *c);

/* Load from NVS; falls back to defaults. Never fails. */
void pi_cfg_load(void);
bool pi_cfg_save(const pi_cfg_t *c);

pi_cfg_t *pi_cfg_mut(void);
const pi_cfg_t *pi_cfg_get(void);

/* Firmware version string (esp_app_desc), for the cloud heartbeat. */
const char *pi_fw_version(void);

/* Build identity for /api/version and the boot log: the git commit the
 * image was built from ("unknown" outside CI) and the app compile time. */
const char *pi_build_git(void);
const char *pi_build_time(void);

/* True when cloud sync is switched on AND has everything it needs (key +
 * database name + table name). The sync task stays idle otherwise. */
bool pi_cfg_cloud_ready(void);

/* True when 二次信息更新 is switched on AND has an api key. The enrichment task
 * stays idle otherwise — and the 有效代理 page hides its columns when
 * pi_cfg_get()->enrich_enabled is false, so nothing is requested or shown. */
bool pi_cfg_enrich_ready(void);

#ifdef __cplusplus
}
#endif

#endif /* PI_CONFIG_H */
