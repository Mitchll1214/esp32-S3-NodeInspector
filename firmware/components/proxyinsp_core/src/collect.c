#include "proxyinsp/collect.h"

#include <string.h>

#include "proxyinsp/node.h"

uint32_t pi_collect_fingerprint(const pi_node_t *node)
{
    if (node == NULL) {
        return 0;
    }
    /* fingerprint is computed by pi_node_parse_line() over the identity fields
     * (protocol|server|port|credential|transport|security|path). Never
     * recompute it differently here: the ring and the node table must agree. */
    return node->fingerprint;
}

uint32_t pi_collect_config_crc(const char *uri, size_t len)
{
    if (uri == NULL || len == 0) {
        return 0;
    }
    return pi_crc32(uri, len);
}

typedef struct {
    const pi_collect_cfg_t *cfg;
    pi_collect_stats_t *stats;
} walk_t;

static bool ingest(void *ud, const pi_node_t *node, const char *line, size_t len)
{
    walk_t *w = (walk_t *)ud;
    /* The container parser forwards every PI_NODE_OK entry. Anything else was
     * already counted in the parse stats and is deliberately not ingested. */
    if (node->status != PI_NODE_OK) {
        return true;
    }
    const uint32_t fp = pi_collect_fingerprint(node);
    const uint32_t crc = pi_collect_config_crc(line, len);
    bool is_new = true;
    bool changed = true;
    if (w->cfg->known != NULL &&
        !w->cfg->known(w->cfg->known_ud, fp, crc, &is_new, &changed)) {
        /* Caller had no opinion (lookup failed): treat as new so the node is
         * still offered; a duplicate is harmless, a missed node is not. */
        is_new = true;
        changed = true;
    }
    if (!is_new && !changed) {
        w->stats->known++;
        return true;
    }
    if (!is_new && changed) {
        w->stats->changed++;
    }
    if (w->cfg->sink != NULL &&
        !w->cfg->sink(w->cfg->sink_ud, node, line, len, is_new, changed)) {
        w->stats->rejected++;
        return true; /* keep walking: a full table must not abort the body */
    }
    w->stats->ingested++;
    return true;
}

bool pi_collect_body(const pi_collect_cfg_t *cfg, const char *body, size_t len,
                     pi_collect_stats_t *out)
{
    if (cfg == NULL || cfg->line == NULL || out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    pi_subparse_cfg_t sc;
    memset(&sc, 0, sizeof(sc));
    if (cfg->format > 0 && cfg->format <= PI_SUB_FMT_YAML) {
        sc.format = (pi_sub_format_t)cfg->format;
    } else {
        sc.format = PI_SUB_FMT_UNKNOWN; /* AUTO */
    }
    /* JSON/YAML bodies are collected into a single buffer whose cap must be
     * the whole body. The caller sizes it (device: PSRAM, same cap as the
     * download); here it is the body itself, so nothing is silently cut. */
    size_t body_max = len;
    if (body_max < 8192u) {
        body_max = 8192u;
    }
    sc.body_max = (unsigned)body_max;

    pi_subparse_t sp;
    walk_t w = {.cfg = cfg, .stats = out};
    if (!pi_subparse_init(&sp, &sc, cfg->line, cfg->line_cap, PI_COLLECT_DEDUP_LIMIT,
                          ingest, &w)) {
        pi_subparse_close(&sp);
        return false;
    }

    /* Feed in chunks so a large body never needs a second full copy: the
     * parser buffers at most one line (or the JSON/YAML body) itself. */
    size_t off = 0;
    while (off < len) {
        const size_t n = (len - off) > 4096u ? 4096u : (len - off);
        if (!pi_subparse_feed(&sp, body + off, n)) {
            break; /* sink never stops us, but honour it if it ever does */
        }
        off += n;
    }
    pi_subparse_finish(&sp);
    out->parse = sp.stats;
    pi_subparse_close(&sp);
    return true;
}
