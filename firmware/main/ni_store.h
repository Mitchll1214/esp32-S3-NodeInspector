/*
 * Node Inspector — LittleFS persistence layer (stage 2, p2_store).
 *
 * The on-flash record formats live in nodeinsp_core (cache.h, host-tested).
 * This module owns the filesystem side: mounting the `storage` partition,
 * atomic replacement (write `.tmp` then rename), and keeping bounded RAM
 * copies of the tables the collector and the web API read.
 *
 * Files under /lfs:
 *   sources.dat   GitHub data sources (PRD §4.3), header + one line each
 *   nodes.dat     accepted-node statistics (fingerprint -> counters)
 *   seen.dat      fingerprints ever parsed + raw URI (bounded ring)
 *   progress.dat  per-source resume state
 *
 * Bounds (PRD §12.3): every table has a hard cap. When a table is full the
 * layer refuses new rows (or drops the oldest `seen` row) instead of growing.
 * A mount failure never blocks the device: all tables then operate in RAM
 * with `ni_store_ready() == false`, and the web UI reports storage offline.
 */
#ifndef NI_STORE_H
#define NI_STORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/cache.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NI_STORE_MOUNT_POINT "/lfs"
#define NI_STORE_MAX_NODES 4096u   /* accepted-node statistics rows */
#define NI_STORE_SEEN_CAP 8192u    /* dedup ring (fingerprints + URI) */

typedef struct {
    bool mounted;
    uint32_t total_bytes;
    uint32_t used_bytes;
    uint32_t free_bytes;
    uint32_t nodes_rows;
    uint32_t seen_rows;
    uint32_t save_errors;
} ni_store_info_t;

/* Mount LittleFS and load all tables. Safe to call once at boot. Never fails
 * the boot: on a mount error the tables work in RAM and nothing persists. */
void ni_store_init(void);
bool ni_store_ready(void);
void ni_store_info(ni_store_info_t *out);

/* Force a flush of every dirty table (called on STOP and periodically).
 * Returns false when any write failed. */
bool ni_store_flush(void);

/* ------------------------------------------------------------------------- */
/* Data sources                                                               */
/* ------------------------------------------------------------------------- */

/* Snapshot of all configured sources in priority order (enabled first).
 * Returns the number of rows written (<= max). */
int ni_store_sources(ni_source_t *out, int max);

/* Replace the whole source table from `srcs[n]` (web UI edits the list and
 * posts it back). Ids must be unique and non-zero; rows are sanitised.
 * Returns the number stored, or -1 on invalid input / full table. */
int ni_store_sources_replace(const ni_source_t *srcs, int n);

/* Find by id and copy the row out. (The table lives in PSRAM behind a mutex,
 * so handing out pointers into it is not safe; callers take a copy.) */
bool ni_store_source_get(uint16_t id, ni_source_t *out);

/* Find + update one source (status, etag, last_fetch, ...). Persists lazily
 * (flushed by ni_store_flush or after a batch of updates). */
bool ni_store_source_update(uint16_t id, const ni_source_t *s);

/* Allocate the next free source id (1..65535) or 0 when full. */
uint16_t ni_store_source_next_id(void);

/* How many nodes / sources the store currently holds. Used by the heartbeat. */
uint32_t ni_store_node_count(void);
uint32_t ni_store_node_count_valid(void);
uint32_t ni_store_source_count(void);

/* Nodes the checker can still work on: everything whose state is not terminal
 * (UNSUPPORTED / CONFIG_ERROR). The run preflight uses this to answer "is
 * there anything left to detect" without walking the table itself. */
uint32_t ni_store_node_count_checkable(void);

/* ------------------------------------------------------------------------- */
/* Accepted nodes + dedup ring                                                */
/* ------------------------------------------------------------------------- */

/* Insert or update a node's statistics row keyed by fingerprint. Returns false
 * only when the table is full and the fingerprint is new. Marks dirty. */
bool ni_store_node_put(const ni_proxy_row_t *k);

/* Look up one node's statistics. */
bool ni_store_node_get(uint32_t fingerprint, ni_proxy_row_t *out);

/* Iterate stored node rows (insertion order). Returns the number copied. */
int ni_store_nodes(ni_proxy_row_t *out, int max);

/* Remove a row (web "delete node"). Returns true when it existed. */
bool ni_store_node_del(uint32_t fingerprint);

/* Dedup ring query/insert. `uri` may be NULL/0 for a pure membership test.
 * Inserting a new fingerprint that makes the ring full drops the oldest row. */
bool ni_store_seen_has(uint32_t fingerprint);
/* True when the ring holds a URI for this fingerprint, not just the
 * fingerprint itself. Rows written by an older build have no URI, and such a
 * node can never be re-checked: the collector uses this to re-offer those rows
 * so ni_store_seen_add() can backfill the URI. */
bool ni_store_seen_has_uri(uint32_t fingerprint);
void ni_store_seen_add(uint32_t fingerprint, const char *uri, size_t uri_len);

/* Fetch a stored URI by fingerprint (needed to re-check a node later).
 * Returns false when absent or the buffer is too small. */
bool ni_store_seen_uri(uint32_t fingerprint, char *out, size_t cap, size_t *out_len);

/* ------------------------------------------------------------------------- */
/* Progress                                                                   */
/* ------------------------------------------------------------------------- */

bool ni_store_progress_get(uint16_t source_id, ni_progress_t *out);
bool ni_store_progress_put(const ni_progress_t *p);

/* ------------------------------------------------------------------------- */
/* Local (pasted) node lists                                                  */
/* ------------------------------------------------------------------------- */

/* A local source (NI_SRC_TYPE_LOCAL) has no URL: its body is pasted into the
 * web UI and kept in /lfs/local_<id>.txt so a reboot still re-ingests it.
 * Writing an empty / NULL body removes the file. The same RAM cap and the
 * same flash budget bound every list, so sixteen local sources cannot fill
 * the partition. Marks the progress table dirty so ni_store_flush persists
 * the change (the caller decides when to flush). Returns false when the
 * input exceeds the cap or the write failed. */
#define NI_SOURCE_PASTE_MAX (64u * 1024u)
bool ni_store_local_set(uint16_t source_id, const char *body, size_t len);
/* Removes orphaned local lists: a `local_<id>.txt` whose source row no longer
 * exists can never be read again, so it would hold flash forever. Called after
 * a table replace (the only path that can drop a row). */
void ni_store_local_gc(void);
/* Reads the stored list into a malloc'd, NUL-terminated buffer (caller frees)
 * via *out / *out_len. Returns false when there is no list for that id. */
bool ni_store_local_get(uint16_t source_id, char **out, size_t *out_len);
/* Drops the stored list (an empty paste is the same thing). */
bool ni_store_local_del(uint16_t source_id);

#ifdef __cplusplus
}
#endif

#endif /* NI_STORE_H */
