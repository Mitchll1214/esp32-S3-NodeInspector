/*
 * ProxyInspector — collector glue (stage 2, p2_api).
 *
 * Bridges the downloader (pi_fetch) to the parse/dedup pipeline:
 *
 *   pi_fetch ──body──► pi_collect_body (core, host-tested)
 *                          └─► ingest: dedup ring + node stats + progress
 *
 * All policy that is not body-content lives here: which buffers the pipeline
 * gets, when the accepted-node table is written, and the per-source counters
 * the web API reports. The content rules (what is a node, what is
 * UNSUPPORTED) are in proxyinsp_core and do not vary between host and device.
 *
 * Memory (PRD §2.2): the line buffer (4 KiB) and the optional JSON/YAML body
 * buffer (48 KiB) come from PSRAM and are allocated lazily on first use, then
 * reused for every source. Nothing grows with the number of sources or nodes.
 */
#ifndef PI_COLLECTOR_H
#define PI_COLLECTOR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Cumulative counters since boot plus the last body, for /api/collect. */
typedef struct {
    /* cumulative over every body parsed */
    uint32_t bodies;          /* bodies handed to the pipeline */
    uint32_t entries;         /* entries the node parser looked at */
    uint32_t ok;              /* parsed as a target-protocol node */
    uint32_t unsupported;     /* target scheme, mode not implemented (§6.3) */
    uint32_t config_error;
    uint32_t not_target;      /* other schemes (ss://, ...) */
    uint32_t unknown;         /* unparseable lines */
    uint32_t accepted;        /* rows written to the node table */
    uint32_t known;           /* already present, config unchanged */
    uint32_t changed;         /* already present, config differs */
    uint32_t rejected;        /* node table full */
    /* last body */
    uint16_t last_source;
    uint32_t last_entries;
    uint32_t last_accepted;
    uint32_t last_ms;         /* unix seconds of the last body */
    uint8_t last_format;      /* pi_sub_format_t */
} pi_collector_stats_t;

void pi_collector_stats(pi_collector_stats_t *out);

/*
 * Feed one source body through parse + dedup + store. Called by pi_fetch on
 * its task, or by the web handler for a pasted list; the body buffer is valid
 * only for the call. Never fails the caller: a parse problem is a counter, a
 * full table is `rejected`.
 */
void pi_collector_ingest(uint16_t source_id, uint8_t format_hint,
                         const char *body, size_t len, uint32_t hash);

/*
 * Ingest every stored local (pasted) source, optionally skipping `skip_id`.
 * A local row has no fetch path at all — the scheduler never picks it — so
 * this is what turns a paste into node rows. Called by the web handler right
 * after a paste is stored, and once at boot so a paste survives a reboot.
 *
 * The bulletin is read from flash into a PSRAM buffer and released before
 * returning, so the peak cost is one list (64 KB cap), never one per source.
 * Returns how many bodies were fed to the pipeline.
 */
int pi_collector_ingest_local(uint16_t skip_id);

#ifdef __cplusplus
}
#endif

#endif /* PI_COLLECTOR_H */
