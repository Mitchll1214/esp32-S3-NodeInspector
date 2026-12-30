#include "ni_collector.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_log.h"

#include "nodeinsp/collect.h"
#include "nodeinsp/cache.h"
#include "nodeinsp/node.h"
#include "ni_store.h"

static const char *TAG = "ni_col";

/* Line buffer for the container parser, PSRAM first and reused across sources.
 * The collector only runs on the fetch task, so one instance is enough and the
 * device never holds two bodies at once. ni_collect_body walks the body in
 * place, so no second copy of the subscription is made. */
static char *s_line;

static ni_collector_stats_t s_stats;

static uint32_t stamp(void)
{
    const time_t t = time(NULL);
    /* Before SNTP sync the clock is near zero; 0 means "unknown" upstream. */
    return t > 1600000000 ? (uint32_t)t : 0;
}

/* Per-body context: the source id reaches the sink, and the last config_crc
 * the walker asked about is remembered so the sink can persist it on the row
 * (the two callbacks are invoked back to back for each node). */
typedef struct {
    uint16_t source_id;
    uint32_t last_crc;
} ctx_t;

/* Dedup memo: the seen ring decides membership, the node row decides change.
 * A ring hit whose stored config_crc differs means the endpoint kept its
 * identity but changed its config: report `changed` so the row is refreshed. */
static bool known_cb(void *ud, uint32_t fingerprint, uint32_t config_crc,
                     bool *is_new, bool *changed)
{
    ctx_t *c = (ctx_t *)ud;
    c->last_crc = config_crc;
    if (!ni_store_seen_has(fingerprint)) {
        *is_new = true;
        *changed = true;
        return true;
    }
    ni_known_node_t row;
    if (ni_store_node_get(fingerprint, &row)) {
        *is_new = false;
        /* A row whose URI never reached the ring cannot be re-checked at all;
         * reporting it as changed makes the walker call the sink again so
         * ni_store_seen_add() can backfill the URI after an upgrade. */
        *changed = row.config_crc != config_crc ||
                   !ni_store_seen_has_uri(fingerprint);
        return true;
    }
    /* Seen before but the row never landed (table was full then): offer it
     * again, still reported as known so the counters stay honest. */
    *is_new = false;
    *changed = true;
    return true;
}

/* Accepted node: one statistics row keyed by fingerprint, plus the raw URI in
 * the dedup ring. The ring is the only place a node's full config lives, so a
 * later check re-parses it from there; without the URI every re-check can only
 * report "uri evicted". */
static bool sink_cb(void *ud, const ni_node_t *node, const char *uri,
                    size_t uri_len, bool is_new, bool changed)
{
    ctx_t *c = (ctx_t *)ud;
    const uint32_t fp = node->fingerprint;
    if (fp == 0) {
        return false;
    }
    if (uri != NULL && uri_len > 0) {
        ni_store_seen_add(fp, uri, uri_len);
    }

    ni_known_node_t row;
    const bool existed = ni_store_node_get(fp, &row);
    const uint32_t t = stamp();
    if (!existed) {
        memset(&row, 0, sizeof(row));
        row.fingerprint = fp;
        row.first_seen = t;
        row.state = NI_CHECK_PENDING;
    }
    row.endpoint = node->endpoint;
    row.protocol = (uint8_t)node->protocol;
    row.last_seen = t;
    row.source_id = c->source_id;
    row.config_crc = c->last_crc;
    /* A changed config invalidates the old verdict: re-arm the check. An
     * unchanged re-see keeps the check state and its counters (§6.5). */
    if (changed && existed) {
        row.state = NI_CHECK_PENDING;
        row.fail_count = 0;
    }
    if (!ni_store_node_put(&row)) {
        return false; /* table full: the walker counts it as rejected */
    }
    (void)is_new;
    return true;
}

void ni_collector_ingest(uint16_t source_id, uint8_t format_hint, const char *body,
                         size_t len, uint32_t hash)
{
    (void)hash;
    if (body == NULL || len == 0) {
        return;
    }
    if (s_line == NULL) {
        s_line = heap_caps_malloc(NI_COLLECT_LINE_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_line == NULL) {
            s_line = heap_caps_malloc(NI_COLLECT_LINE_MAX, MALLOC_CAP_8BIT);
        }
        if (s_line == NULL) {
            ESP_LOGW(TAG, "no room for line buffer, source %u skipped",
                     (unsigned)source_id);
            return;
        }
    }

    ctx_t ctx = {.source_id = source_id, .last_crc = 0};
    const ni_collect_cfg_t cfg = {
        .known = known_cb,
        .known_ud = &ctx,
        .sink = sink_cb,
        .sink_ud = &ctx,
        .line = s_line,
        .line_cap = NI_COLLECT_LINE_MAX,
        .format = format_hint,
    };

    ni_collect_stats_t st;
    if (!ni_collect_body(&cfg, body, len, &st)) {
        ESP_LOGW(TAG, "source %u: pipeline refused body", (unsigned)source_id);
        return;
    }

    s_stats.bodies++;
    s_stats.entries += st.parse.candidates;
    s_stats.ok += st.parse.ok;
    s_stats.unsupported += st.parse.unsupported;
    s_stats.config_error += st.parse.config_error;
    s_stats.not_target += st.parse.not_target;
    s_stats.unknown += st.parse.unknown;
    s_stats.accepted += st.ingested;
    s_stats.known += st.known;
    s_stats.changed += st.changed;
    s_stats.rejected += st.rejected;
    s_stats.last_source = source_id;
    s_stats.last_entries = st.parse.candidates;
    s_stats.last_accepted = st.ingested;
    s_stats.last_ms = stamp();
    s_stats.last_format = (uint8_t)st.parse.format;

    ESP_LOGI(TAG, "src %u %s: %u entries, %u ok, %u new, %u changed, %u unsup",
             (unsigned)source_id, ni_sub_format_name(st.parse.format),
             (unsigned)st.parse.candidates, (unsigned)st.parse.ok,
             (unsigned)st.ingested, (unsigned)st.changed,
             (unsigned)st.parse.unsupported);
}

void ni_collector_stats(ni_collector_stats_t *out)
{
    if (out != NULL) {
        *out = s_stats;
    }
}

/* `skip_id` is 0 for "nothing to skip". A paste is stored before this runs, so
 * the row it belongs to is already in the table; skipping by id is not needed
 * by the current callers, but the parameter keeps a re-ingest of one id from
 * being repeated by accident. */
int ni_collector_ingest_local(uint16_t skip_id)
{
    /* Heap, not stack: 16 rows x ~460 B (~7.4 KB) would blow the caller's
     * 8 KB stack (app_main / httpd task). See ni_sources_from_body. */
    ni_source_t *rows = malloc(NI_MAX_SOURCES * sizeof(ni_source_t));
    if (rows == NULL) {
        return 0;
    }
    const int n = ni_store_sources(rows, NI_MAX_SOURCES);
    int fed = 0;
    for (int i = 0; i < n; i++) {
        if (!ni_source_is_local(&rows[i]) || !rows[i].enabled) {
            continue;
        }
        if (skip_id != 0 && rows[i].source_id == skip_id) {
            continue;
        }
        char *body = NULL;
        size_t len = 0;
        if (!ni_store_local_get(rows[i].source_id, &body, &len)) {
            continue; /* nothing pasted yet: not an error */
        }
        /* The body stays owned here; the pipeline walks it in place and does
         * not keep a pointer past the call. */
        const uint32_t crc = ni_crc32(body, len);
        ni_collector_ingest(rows[i].source_id, rows[i].parser, body, len, crc);
        free(body);
        /* A local row has no fetch path, so this is the only place its
         * "nodes parsed" count can come from. Without it the page would show
         * a pasted source as having produced nothing. The CRC is taken before
         * the buffer is released. */
        ni_source_t upd = rows[i];
        upd.content_hash = crc;
        upd.nodes_last = s_stats.last_entries;
        upd.last_fetch = stamp();
        upd.status = NI_SRC_STATUS_OK;
        upd.error[0] = '\0';
        ni_store_source_update(upd.source_id, &upd);
        fed++;
    }
    if (fed > 0) {
        ni_store_flush();
    }
    free(rows);
    return fed;
}
