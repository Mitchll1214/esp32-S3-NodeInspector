/*
 * Node Inspector — persistent device configuration (stage 1).
 *
 * One JSON blob in NVS, versioned so a stored copy from an older firmware is
 * discarded rather than misread. Every field has a documented default: a fresh
 * device boots with no Wi-Fi credentials, no sources and in IDLE.
 */
#ifndef NI_CONFIG_H
#define NI_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NI_CFG_VERSION 1
#define NI_CFG_NS "nicfg"
#define NI_CFG_KEY "config"

/* Bytes reserved for the serialised config blob (cfg_to_json) and for the copy
 * read back from NVS (ni_cfg_load). Worst case with every string field at its
 * maximum — device_name 31 + wifi_ssid 32 + wifi_pass 64 + admin_pass 64 +
 * api_base_url 127 + api_upload_url 254 + api_token 128 = 700 — plus the JSON
 * skeleton and the numeric fields, is 1084 bytes. The old 1024 buffer made a
 * fully-populated config unsaveable ("config too large to serialize"), so this
 * leaves headroom above the real ceiling instead of sitting just under it. */
#define NI_CFG_JSON_MAX 1280

/* Limits (PRD 2.2 / 4.5 / 6.4). The batch and concurrency numbers are the
 * documented defaults, not hardware ceilings. The batch bounds live in
 * nodeinsp/cache.h (shared with the on-flash source rows); everything here
 * is device-only. */
#define NI_TIMEOUT_MIN_MS 3000
#define NI_TIMEOUT_MAX_MS 30000
#define NI_RETEST_MIN 5
#define NI_RETEST_MAX 1440
#define NI_CONCURRENCY_MIN 1
#define NI_CONCURRENCY_MAX 2
#define NI_UPLOAD_MIN 1
#define NI_UPLOAD_MAX 100
#define NI_SYNC_MIN 30
#define NI_SYNC_MAX 86400
#define NI_UPLOAD_GAP_MAX 3600
#define NI_URL_MAX 254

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
    uint16_t retest_interval_min; /* 5..1440 */
    uint16_t batch_upload_size;   /* 1..100: records per upload (threshold) */
    uint16_t max_retry;           /* 0..5: consecutive node faults before the
                                   * node is deleted from the store (0 = keep
                                   * failures forever, never delete) */
    bool retest_on_fail;
    /* cloud API. Empty url = that direction of the cloud layer is disabled. */
    char api_base_url[128];       /* legacy v1 base; derives both urls when set */
    char api_upload_url[255];     /* write endpoint: save + delete (v2) */
    char api_token[129];
    uint32_t sync_interval_s;     /* 30..86400 */
    uint32_t upload_min_interval_s; /* 0..3600: gap between two uploads */
    bool cloud_heartbeat_enabled; /* send the heartbeat with sync */
} ni_cfg_t;

void ni_cfg_defaults(ni_cfg_t *c);

/* Bounds checks on untrusted values (NVS content, web form input). Clamps in
 * place and returns true when anything was changed. */
bool ni_cfg_sanitize(ni_cfg_t *c);

/* Human-readable validation of a candidate config; NULL when acceptable. */
const char *ni_cfg_validate(const ni_cfg_t *c);

/* Load from NVS; falls back to defaults. Never fails. */
void ni_cfg_load(void);
bool ni_cfg_save(const ni_cfg_t *c);

ni_cfg_t *ni_cfg_mut(void);
const ni_cfg_t *ni_cfg_get(void);

/* Firmware version string (esp_app_desc), for the cloud heartbeat. */
const char *ni_fw_version(void);

/* Build identity for /api/version and the boot log: the git commit the
 * image was built from ("unknown" outside CI) and the app compile time. */
const char *ni_build_git(void);
const char *ni_build_time(void);

/* Resolve the write endpoint. Prefers `api_upload_url`; falls back to the
 * legacy `api_base_url` + "/upload". Returns false when neither is set. */
bool ni_cfg_upload_url(char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* NI_CONFIG_H */
