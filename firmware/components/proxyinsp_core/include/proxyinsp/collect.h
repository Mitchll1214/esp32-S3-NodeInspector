/* Collection pipeline glue (stage 2, p2_api).
 *
 * Turns one downloaded source body into accepted-node rows:
 *
 *   body bytes ──► pi_subparse (container: TXT/BASE64/JSON/YAML, streaming)
 *                 └─► pi_node_parse_line (URI → pi_node_t)
 *                     └─► ingest callback (dedup against what we already saw,
 *                          then one pi_proxy_row_t row)
 *
 * Everything here is pure C and allocation-free: the caller owns the body, the
 * line buffer and the sink, so the device layer can put all three in PSRAM and
 * reuse them across sources/fetches. The rules that must not vary between the
 * host tests and the device live here:
 *
 *   - only PI_NODE_OK nodes are ingested; UNSUPPORTED/NOT_TARGET/CONFIG_ERROR
 *     are counted and dropped (never stored, never marked invalid: §6.3)
 *   - a node already present in the dedup ring is not re-ingested unless its
 *     config changed (config_crc differs), so a re-fetch is cheap and a node
 *     that changed behind the same endpoint is still refreshed
 *   - the ingest callback decides the row; this module never writes storage
 */
#ifndef PROXYINSP_COLLECT_H
#define PROXYINSP_COLLECT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proxyinsp/cache.h"
#include "proxyinsp/node.h"
#include "proxyinsp/subparse.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Line buffer the container parser needs (incl. NUL). The line buffer lives
 * with the caller; `buf_cap` must be at least this. */
#define PI_COLLECT_LINE_MAX (PI_SUBPARSE_LINE_MAX + 1u)
/* Per-source intra-body dedup table size: 8k entries covers a typical
 * 5–10k line subscription without collisions worth worrying about. */
#define PI_COLLECT_DEDUP_LIMIT 8192u

/* What the caller wants told apart after one body. */
typedef struct {
    pi_subparse_stats_t parse; /* every entry the container parser saw */
    uint32_t ingested;         /* rows the ingest callback accepted */
    uint32_t known;            /* OK nodes already in the ring, same config */
    uint32_t changed;          /* OK nodes already seen, config differs */
    uint32_t rejected;         /* ingest callback returned false (table full) */
} pi_collect_stats_t;

/*
 * Sink contract: called once per PI_NODE_OK node.
 *   `node`   parsed identity/config (fingerprint + status already set)
 *   `uri`    raw entry text, not NUL-terminated, valid only during the call
 *   `is_new` false when the ring already had this fingerprint
 *   `changed` false when the stored config_crc matches this URI
 * Return false to reject the row (counted as `rejected`); the walk continues so
 * one full table cannot abort the rest of the source.
 */
typedef bool (*pi_collect_sink_t)(void *ud, const pi_node_t *node, const char *uri,
                                  size_t uri_len, bool is_new, bool changed);

typedef struct {
    /* Memo of fingerprints already known to the caller, and their config_crc.
     * NULL disables the check (every node is reported is_new/unchanged=false). */
    bool (*known)(void *ud, uint32_t fingerprint, uint32_t config_crc, bool *is_new,
                  bool *changed);
    void *known_ud;
    pi_collect_sink_t sink;
    void *sink_ud;
    /* Caller-owned line buffer of PI_COLLECT_LINE_MAX bytes; may be shared
     * with other work as long as it is free for the duration of the call. */
    char *line;
    size_t line_cap;
    /* 0 = AUTO. Otherwise the container format to assume (parser hint). */
    uint8_t format;
} pi_collect_cfg_t;

/*
 * Walks one body. Returns true when the body was fully consumed (also when
 * individual entries were rejected or malformed: that is normal for a real
 * subscription). Returns false only on a programming error (NULL cfg/line,
 * line too small) — never because of content.
 */
bool pi_collect_body(const pi_collect_cfg_t *cfg, const char *body, size_t len,
                     pi_collect_stats_t *out);

/* Fingerprint of one parsed node (stable: same node, same fingerprint). */
uint32_t pi_collect_fingerprint(const pi_node_t *node);

/* config_crc: CRC-32 of the exact entry text, so a URI that changes its
 * transport/path behind the same fingerprint is picked up as `changed`. */
uint32_t pi_collect_config_crc(const char *uri, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_COLLECT_H */
