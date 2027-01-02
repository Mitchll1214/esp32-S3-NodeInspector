#include "pi_store.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_littlefs.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "proxyinsp/check.h"
#include "proxyinsp/node.h"

static const char *TAG = "pi_store";

#define PI_PATH_SOURCES PI_STORE_MOUNT_POINT "/sources.dat"
#define PI_PATH_NODES PI_STORE_MOUNT_POINT "/nodes.dat"
#define PI_PATH_SEEN PI_STORE_MOUNT_POINT "/seen.dat"
#define PI_PATH_PROGRESS PI_STORE_MOUNT_POINT "/progress.dat"
#define PI_PATH_TMP PI_STORE_MOUNT_POINT "/write.tmp"
/* Largest table file we are willing to read back. The tables are far smaller;
 * this stops a corrupt file from driving a huge allocation. */
#define PI_TABLE_FILE_MAX (2u * 1024u * 1024u)

#define SEEN_BUCKETS 4096
#define SEEN_ARENA_MAX (512u * 1024u)

/* Degraded capacities when PSRAM is unavailable: the tables still work in
 * internal RAM at a reduced size instead of failing the boot. */
#define PI_NODES_FALLBACK 256
#define PI_SEEN_FALLBACK 512

typedef struct {
    uint32_t fp;
    uint32_t uri_off; /* into s_seen_arena */
    uint16_t uri_len; /* 0 = fingerprint only (no room / oversized URI) */
} seen_row_t;

static bool s_mounted;
static uint32_t s_save_errors;

/* Table storage. The big tables (nodes 4096 x ~40 B, seen ring 8192 rows,
 * bucket index) live in PSRAM, allocated at init. On allocation failure the
 * layer degrades to a small internal-RAM table instead of dying. */
static pi_source_t *s_sources;   /* PI_MAX_SOURCES rows */
static int s_source_n;

static pi_proxy_row_t *s_nodes; /* s_node_cap rows (PSRAM preferred) */
static int s_node_cap;           /* allocated capacity, <= PI_STORE_MAX_NODES */
static int s_node_n;

/* Ring of seen fingerprints. `head` is the oldest row once the ring is full. */
static seen_row_t *s_seen;       /* s_seen_cap rows */
static int s_seen_cap;           /* <= PI_STORE_SEEN_CAP */
static int s_seen_n;
static int s_seen_head;
static int16_t *s_seen_bucket;   /* SEEN_BUCKETS entries */

/* URIs live back to back in PSRAM; the arena only grows until the cap, after
 * which a full ring is compacted (dead URIs dropped) before growing again. */
static char *s_seen_arena;
static size_t s_seen_arena_used;
static size_t s_seen_arena_cap;

static pi_progress_t *s_progress; /* PI_MAX_SOURCES rows */
static int s_progress_n;

/* Staging copy for pi_store_sources_replace(): validated as a whole before
 * the live table is touched, so a rejected post never half-updates it. */
static pi_source_t *s_src_staging; /* PI_MAX_SOURCES rows */

static bool s_dirty_sources;
static bool s_dirty_nodes;
static bool s_dirty_seen;
static bool s_dirty_progress;

/* Mutation generations: a flush snapshots the table, encodes it, then writes
 * the file. The dirty flag may only be cleared if nobody mutated the table in
 * between — the generation counter tells that without holding the lock across
 * the (slow) flash write. */
static uint32_t s_gen_sources;
static uint32_t s_gen_nodes;
static uint32_t s_gen_seen;
static uint32_t s_gen_progress;

/* Table mutex. Every RAM access to the tables (sources / nodes / seen /
 * progress, including the URI arena) runs under this lock. It is a FreeRTOS
 * mutex, not a critical section, because the guarded code may realloc the
 * arena and copies up to a few hundred KB (PSRAM bandwidth, ~4 ms worst
 * case) — preemption must stay possible while that runs. */
static SemaphoreHandle_t s_tbl_mux;

/* Flush mutex. pi_store_flush() can be called from the web task (STOP) and
 * the fetch task (periodic) at the same time; both would write the same
 * write.tmp and corrupt it. This mutex serialises whole flushes. */
static SemaphoreHandle_t s_flush_mux;

static void tbl_lock(void)
{
    if (s_tbl_mux != NULL) {
        xSemaphoreTake(s_tbl_mux, portMAX_DELAY);
    }
}

static void tbl_unlock(void)
{
    if (s_tbl_mux != NULL) {
        xSemaphoreGive(s_tbl_mux);
    }
}

static void flush_lock(void)
{
    if (s_flush_mux != NULL) {
        xSemaphoreTake(s_flush_mux, portMAX_DELAY);
    }
}

static void flush_unlock(void)
{
    if (s_flush_mux != NULL) {
        xSemaphoreGive(s_flush_mux);
    }
}

/* ------------------------------------------------------------------------- */
/* file helpers                                                               */
/* ------------------------------------------------------------------------- */

/* Write `data` to `path` atomically: `.tmp` + rename. A power cut leaves the
 * previous file in place rather than a truncated one. */
static bool write_atomic(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(PI_PATH_TMP, "wb");
    if (f == NULL) {
        ESP_LOGW(TAG, "open tmp failed");
        return false;
    }
    bool ok = (fwrite(data, 1, len, f) == len) && (fflush(f) == 0);
    if (fclose(f) != 0) {
        ok = false;
    }
    if (!ok) {
        remove(PI_PATH_TMP);
        return false;
    }
    if (rename(PI_PATH_TMP, path) != 0) {
        ESP_LOGW(TAG, "rename onto %s failed", path);
        remove(PI_PATH_TMP);
        return false;
    }
    return true;
}

/* Read a whole table file (caller frees). Returns the size, or 0 when missing,
 * unreadable or larger than PI_TABLE_FILE_MAX. */
static size_t read_whole(const char *path, char **out)
{
    *out = NULL;
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return 0;
    }
    const long size = ftell(f);
    if (size <= 0 || (unsigned long)size > PI_TABLE_FILE_MAX) {
        fclose(f);
        return 0;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    char *buf = static_cast<char *>(malloc((size_t)size));
    if (buf == NULL) {
        fclose(f);
        return 0;
    }
    const size_t got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) {
        free(buf);
        return 0;
    }
    *out = buf;
    return got;
}

typedef bool (*line_cb_t)(void *ud, const char *line, size_t len);

static void for_each_line(const char *buf, size_t len, line_cb_t cb, void *ud)
{
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || buf[i] == '\n') {
            size_t end = i;
            if (end > start && buf[end - 1] == '\r') {
                end--;
            }
            if (end > start && !cb(ud, buf + start, end - start)) {
                return;
            }
            start = i + 1;
        }
    }
}

/* Shared loader driver: checks the header line first, then calls `row_cb` for
 * each following line until the table is full. A foreign or older header makes
 * the whole file be discarded, so unrelated records never enter a table. */
typedef struct {
    const char *tag;
    int max;
    int rows;
    bool header_ok;
    int header_bad_lines;
    line_cb_t row_cb;
    void *ud;
} load_ctx_t;

static bool load_line(void *vctx, const char *line, size_t len)
{
    load_ctx_t *c = (load_ctx_t *)vctx;
    if (c->rows == 0 && c->header_bad_lines == 0 && !c->header_ok) {
        c->header_ok = pi_cache_header_ok(line, len, c->tag);
        if (!c->header_ok) {
            c->header_bad_lines = 1;
        }
        return c->header_ok;
    }
    if (!c->header_ok || c->rows >= c->max) {
        return false;
    }
    if (c->row_cb != NULL && !c->row_cb(c->ud, line, len)) {
        return false;
    }
    c->rows++;
    return c->rows < c->max;
}

/* Returns true when the file existed and had a valid header. */
static bool load_table(const char *path, const char *tag, int max,
                       line_cb_t row_cb, void *ud, int *out_rows)
{
    char *buf = NULL;
    const size_t len = read_whole(path, &buf);
    if (out_rows) {
        *out_rows = 0;
    }
    if (len == 0) {
        return false;
    }
    /* C++ (unlike C) has no designated initialisers before C++20: zero-init,
     * then assign. The omitted members (rows, header_ok, header_bad_lines)
     * must start at 0, which `= {}` guarantees. */
    load_ctx_t ctx = {};
    ctx.tag = tag;
    ctx.max = max;
    ctx.row_cb = row_cb;
    ctx.ud = ud;
    for_each_line(buf, len, load_line, &ctx);
    free(buf);
    if (out_rows) {
        *out_rows = ctx.rows;
    }
    if (!ctx.header_ok) {
        ESP_LOGW(TAG, "%s: header mismatch, file ignored", path);
    }
    return ctx.header_ok;
}

/* ------------------------------------------------------------------------- */
/* seen ring                                                                  */
/* ------------------------------------------------------------------------- */

static unsigned seen_bucket_of(uint32_t fp)
{
    return (unsigned)((fp ^ (fp >> 11) ^ (fp >> 22)) % SEEN_BUCKETS);
}

static int seen_find(uint32_t fp)
{
    if (s_seen_bucket != NULL) {
        const int16_t hint = s_seen_bucket[seen_bucket_of(fp)];
        if (hint >= 0 && hint < s_seen_n && s_seen[hint].fp == fp) {
            return hint;
        }
    }
    /* Bucket collision, stale hint or no bucket index (degraded mode): the
     * ring holds at most s_seen_cap rows, so one bounded scan finds the row
     * (or proves absence). */
    for (int i = 0; i < s_seen_n; i++) {
        if (s_seen[i].fp == fp) {
            return i;
        }
    }
    return -1;
}

static void seen_rebuild(void)
{
    if (s_seen_bucket == NULL) {
        return; /* degraded: no bucket index, linear lookups only */
    }
    for (int i = 0; i < SEEN_BUCKETS; i++) {
        s_seen_bucket[i] = -1;
    }
    for (int i = 0; i < s_seen_n; i++) {
        const unsigned b = seen_bucket_of(s_seen[i].fp);
        if (s_seen_bucket[b] < 0) {
            s_seen_bucket[b] = (int16_t)i;
        }
    }
}

/* Drop URIs the ring no longer references and compact the live rows in order. */
static void seen_compact(void)
{
    size_t used = 0;
    int live = 0;
    for (int i = 0; i < s_seen_n; i++) {
        if (s_seen[i].fp == 0) {
            continue;
        }
        if (s_seen[i].uri_len > 0) {
            if ((size_t)s_seen[i].uri_off != used) {
                memmove(s_seen_arena + used, s_seen_arena + s_seen[i].uri_off,
                        s_seen[i].uri_len);
            }
            s_seen[i].uri_off = (uint32_t)used;
            used += s_seen[i].uri_len;
        }
        s_seen[live++] = s_seen[i];
    }
    s_seen_n = live;
    s_seen_head = 0;
    s_seen_arena_used = used;
    seen_rebuild();
}

static bool seen_reserve(size_t need)
{
    if (s_seen_arena_used + need <= s_seen_arena_cap) {
        return true;
    }
    if (s_seen_arena_cap < SEEN_ARENA_MAX) {
        size_t cap = s_seen_arena_cap ? s_seen_arena_cap : 16384u;
        while (cap < s_seen_arena_used + need) {
            cap *= 2;
        }
        if (cap > SEEN_ARENA_MAX) {
            cap = SEEN_ARENA_MAX;
        }
        char *grown = static_cast<char *>(heap_caps_realloc(s_seen_arena, cap, MALLOC_CAP_SPIRAM));
        if (grown != NULL) {
            s_seen_arena = grown;
            s_seen_arena_cap = cap;
        }
        if (s_seen_arena_used + need <= s_seen_arena_cap) {
            return true;
        }
    }
    /* Arena cap reached: reclaim dead URIs, then the URI is kept only if it
     * fits; the fingerprint is always recorded. */
    seen_compact();
    return s_seen_arena_used + need <= s_seen_arena_cap;
}

bool pi_store_seen_has(uint32_t fingerprint)
{
    if (fingerprint == 0) {
        return false;
    }
    tbl_lock();
    const bool found = seen_find(fingerprint) >= 0;
    tbl_unlock();
    return found;
}

bool pi_store_seen_has_uri(uint32_t fingerprint)
{
    if (fingerprint == 0) {
        return false;
    }
    tbl_lock();
    const int idx = seen_find(fingerprint);
    const bool has = idx >= 0 && s_seen[idx].uri_len > 0;
    tbl_unlock();
    return has;
}

void pi_store_seen_add(uint32_t fingerprint, const char *uri, size_t uri_len)
{
    if (fingerprint == 0 || s_seen_cap == 0) {
        return;
    }
    tbl_lock();
    if (seen_find(fingerprint) >= 0) {
        /* A row written by an older build carries no URI (that build never
         * called this function), and without one the node can never be
         * re-checked: every attempt would report "uri evicted" forever.
         * Backfill the URI here so an upgrade repairs the existing table
         * instead of forcing the operator to delete and re-add every node. */
        const int before = seen_find(fingerprint);
        if (before >= 0 && s_seen[before].uri_len == 0 && uri != NULL &&
            uri_len > 0 && uri_len <= 0xFFFFu && seen_reserve(uri_len)) {
            /* seen_reserve() may compact the ring, and the compact reorders
             * rows and rewrites their URI offsets: look the row up again. */
            const int idx = seen_find(fingerprint);
            if (idx >= 0 && s_seen[idx].uri_len == 0) {
                memcpy(s_seen_arena + s_seen_arena_used, uri, uri_len);
                s_seen[idx].uri_off = (uint32_t)s_seen_arena_used;
                s_seen[idx].uri_len = (uint16_t)uri_len;
                s_seen_arena_used += uri_len;
                s_dirty_seen = true;
                s_gen_seen++;
            }
        }
        tbl_unlock();
        return;
    }
    int slot;
    if (s_seen_n < s_seen_cap) {
        slot = s_seen_n++;
    } else {
        slot = s_seen_head;
        s_seen_head = (s_seen_head + 1) % s_seen_cap;
    }
    /* The whole insert, arena growth included, runs under the mutex: the
     * arena may realloc, so no other task may hold an offset into it while
     * this runs. The mutex (not a critical section) makes that legal. */
    s_seen[slot].fp = fingerprint;
    s_seen[slot].uri_off = 0;
    s_seen[slot].uri_len = 0;
    if (uri != NULL && uri_len > 0 && uri_len <= 0xFFFFu && seen_reserve(uri_len)) {
        memcpy(s_seen_arena + s_seen_arena_used, uri, uri_len);
        s_seen[slot].uri_off = (uint32_t)s_seen_arena_used;
        s_seen[slot].uri_len = (uint16_t)uri_len;
        s_seen_arena_used += uri_len;
    }
    if (s_seen_bucket != NULL) {
        const unsigned b = seen_bucket_of(fingerprint);
        if (s_seen_bucket[b] < 0) {
            s_seen_bucket[b] = (int16_t)slot;
        }
    }
    s_dirty_seen = true;
    s_gen_seen++;
    tbl_unlock();
}

bool pi_store_seen_uri(uint32_t fingerprint, char *out, size_t cap, size_t *out_len)
{
    tbl_lock();
    const int idx = seen_find(fingerprint);
    if (idx < 0 || s_seen[idx].uri_len == 0 || out == NULL) {
        tbl_unlock();
        return false;
    }
    const size_t n = s_seen[idx].uri_len;
    const uint32_t off = s_seen[idx].uri_off;
    if (n + 1 > cap) {
        tbl_unlock();
        return false;
    }
    memcpy(out, s_seen_arena + off, n);
    tbl_unlock();
    out[n] = '\0';
    if (out_len) {
        *out_len = n;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* flush                                                                      */
/* ------------------------------------------------------------------------- */

/* Encode a table into a malloc'd buffer under the table lock, then write it
 * to flash with the lock released — a flush never holds the mutex across
 * file I/O. Returns the buffer (caller frees) and its length via *out_len,
 * or NULL when nothing was dirty at snapshot time / allocation failed.
 * *gen_out receives the table's generation at snapshot time; the caller only
 * clears the dirty flag when the generation still matches after the write. */
static bool flush_sources(uint32_t *gen_out)
{
    const size_t cap = (size_t)PI_MAX_SOURCES * (PI_CACHE_LINE_MAX + 8u) + 64u;
    char *buf = static_cast<char *>(malloc(cap));
    if (buf == NULL) {
        return false;
    }
    size_t off = 0;
    bool dirty = false;
    bool ok = false;
    tbl_lock();
    dirty = s_dirty_sources;
    if (dirty) {
        const int h = pi_cache_header(buf, cap, PI_CACHE_TAG_SOURCES, NULL);
        ok = h > 0;
        if (ok) {
            off = (size_t)h;
            buf[off++] = '\n';
            for (int i = 0; i < s_source_n && ok; i++) {
                const int wrote = pi_source_encode(&s_sources[i], buf + off, cap - off);
                if (wrote < 0 || off + (size_t)wrote + 2 > cap) {
                    ok = false;
                    break;
                }
                off += (size_t)wrote;
                buf[off++] = '\n';
            }
        }
        if (gen_out != NULL) {
            *gen_out = s_gen_sources;
        }
    }
    tbl_unlock();
    bool wrote_ok = false;
    if (!dirty) {
        wrote_ok = true; /* nothing to do is not a failure */
    } else if (ok && write_atomic(PI_PATH_SOURCES, buf, off)) {
        wrote_ok = true;
    }
    free(buf);
    return wrote_ok;
}

static bool flush_nodes(uint32_t *gen_out)
{
    tbl_lock();
    const int n = s_node_n;
    const uint32_t gen = s_gen_nodes;
    const bool dirty = s_dirty_nodes;
    tbl_unlock();
    if (!dirty) {
        return true; /* nothing to do is not a failure */
    }
    const size_t cap = (size_t)n * (PI_CACHE_LINE_MAX + 8u) + 64u;
    char *buf = static_cast<char *>(malloc(cap));
    if (buf == NULL) {
        return false;
    }
    size_t off = 0;
    bool ok = false;
    tbl_lock();
    if (s_dirty_nodes && s_node_n == n) {
        const int h = pi_cache_header(buf, cap, PI_CACHE_TAG_NODES, NULL);
        ok = h > 0;
        if (ok) {
            off = (size_t)h;
            buf[off++] = '\n';
            for (int i = 0; i < n && ok; i++) {
                const int wrote = pi_proxy_row_encode(&s_nodes[i], buf + off, cap - off);
                if (wrote < 0 || off + (size_t)wrote + 2 > cap) {
                    ok = false;
                    break;
                }
                off += (size_t)wrote;
                buf[off++] = '\n';
            }
        }
    }
    tbl_unlock();
    if (ok && write_atomic(PI_PATH_NODES, buf, off) && gen_out != NULL) {
        *gen_out = gen;
    }
    free(buf);
    return true; /* failure to snapshot is retried on the next flush */
}

static bool flush_seen(uint32_t *gen_out)
{
    tbl_lock();
    const bool dirty = s_dirty_seen;
    const uint32_t gen = s_gen_seen;
    const int n = s_seen_n;
    tbl_unlock();
    if (!dirty) {
        return true;
    }
    /* Streamed line by line: one line of RAM regardless of table size. The
     * lock is taken per line: a flush must not block the collector for the
     * whole flash write. Rows appended during the flush are picked up by the
     * next one (the generation check keeps the dirty flag set). */
    FILE *f = fopen(PI_PATH_TMP, "wb");
    if (f == NULL) {
        return false;
    }
    char line[PI_CACHE_LINE_MAX];
    bool ok = true;
    const int h = pi_cache_header(line, sizeof(line), PI_CACHE_TAG_SEEN, NULL);
    if (h < 0 || fprintf(f, "%s\n", line) < 0) {
        ok = false;
    }
    for (int i = 0; i < n && ok; i++) {
        tbl_lock();
        if (i >= s_seen_n) { /* rows never removed mid-run, but stay safe */
            tbl_unlock();
            break;
        }
        const seen_row_t *r = &s_seen[i];
        uint32_t fp = r->fp;
        uint16_t uri_len = r->uri_len;
        char uri_local[PI_CACHE_LINE_MAX];
        const char *uri = NULL;
        if (r->fp != 0 && r->uri_len > 0 && r->uri_len < sizeof(uri_local)) {
            memcpy(uri_local, s_seen_arena + r->uri_off, r->uri_len);
            uri = uri_local;
        }
        tbl_unlock();
        if (fp == 0) {
            continue;
        }
        if (pi_seen_encode(fp, uri, uri_len, line, sizeof(line)) < 0) {
            continue; /* cannot happen for a stored row (checked on insert) */
        }
        if (fprintf(f, "%s\n", line) < 0) {
            ok = false;
        }
    }
    if (fflush(f) != 0) {
        ok = false;
    }
    if (fclose(f) != 0) {
        ok = false;
    }
    if (ok && rename(PI_PATH_TMP, PI_PATH_SEEN) == 0 && gen_out != NULL) {
        *gen_out = gen;
        return true;
    }
    remove(PI_PATH_TMP);
    return false;
}

static bool flush_progress(uint32_t *gen_out)
{
    const size_t cap = (size_t)PI_MAX_SOURCES * 96u + 64u;
    char *buf = static_cast<char *>(malloc(cap));
    if (buf == NULL) {
        return false;
    }
    size_t off = 0;
    bool dirty = false;
    bool ok = false;
    tbl_lock();
    dirty = s_dirty_progress;
    if (dirty) {
        const int h = pi_cache_header(buf, cap, PI_CACHE_TAG_PROGRESS, NULL);
        ok = h > 0;
        if (ok) {
            off = (size_t)h;
            buf[off++] = '\n';
            for (int i = 0; i < s_progress_n && ok; i++) {
                const int wrote = pi_progress_encode(&s_progress[i], buf + off, cap - off);
                if (wrote < 0) {
                    ok = false;
                    break;
                }
                off += (size_t)wrote;
                buf[off++] = '\n';
            }
        }
        if (gen_out != NULL) {
            *gen_out = s_gen_progress;
        }
    }
    tbl_unlock();
    bool wrote_ok = false;
    if (!dirty) {
        wrote_ok = true; /* nothing to do is not a failure */
    } else if (ok && write_atomic(PI_PATH_PROGRESS, buf, off)) {
        wrote_ok = true;
    }
    free(buf);
    return wrote_ok;
}

bool pi_store_flush(void)
{
    if (!s_mounted || s_flush_mux == NULL) {
        /* Nothing to write to. Dirty flags stay set so a flush after a future
         * mount still persists the rows. */
        return true;
    }
    flush_lock();
    bool ok = true;
    if (s_dirty_sources) {
        uint32_t gen = 0;
        const bool wrote = flush_sources(&gen);
        tbl_lock();
        if (wrote && s_gen_sources == gen) {
            s_dirty_sources = false;
        }
        tbl_unlock();
        ok &= wrote;
    }
    if (s_dirty_nodes) {
        uint32_t gen = 0;
        const bool wrote = flush_nodes(&gen);
        tbl_lock();
        if (wrote && s_gen_nodes == gen) {
            s_dirty_nodes = false;
        }
        tbl_unlock();
        ok &= wrote;
    }
    if (s_dirty_seen) {
        uint32_t gen = 0;
        const bool wrote = flush_seen(&gen);
        tbl_lock();
        if (wrote && s_gen_seen == gen) {
            s_dirty_seen = false;
        }
        tbl_unlock();
        ok &= wrote;
    }
    if (s_dirty_progress) {
        uint32_t gen = 0;
        const bool wrote = flush_progress(&gen);
        tbl_lock();
        if (wrote && s_gen_progress == gen) {
            s_dirty_progress = false;
        }
        tbl_unlock();
        ok &= wrote;
    }
    if (!ok) {
        s_save_errors++;
        ESP_LOGW(TAG, "flush failed (errors %lu)", (unsigned long)s_save_errors);
    }
    flush_unlock();
    return ok;
}

/* ------------------------------------------------------------------------- */
/* load                                                                       */
/* ------------------------------------------------------------------------- */

static bool load_source_row(void *ud, const char *line, size_t len)
{
    int *n = (int *)ud;
    pi_source_t s;
    if (s_sources == NULL || *n >= PI_MAX_SOURCES ||
        !pi_source_decode(line, len, &s)) {
        return true; /* skip a corrupt row, keep the rest of the file */
    }
    s_sources[(*n)++] = s;
    return true;
}

static bool load_node_row(void *ud, const char *line, size_t len)
{
    int *n = (int *)ud;
    pi_proxy_row_t k;
    if (s_nodes == NULL || *n >= s_node_cap ||
        !pi_proxy_row_decode(line, len, &k)) {
        return true;
    }
    s_nodes[(*n)++] = k;
    return true;
}

static bool load_seen_row(void *ud, const char *line, size_t len)
{
    (void)ud;
    /* s_seen_bucket may be NULL (degraded mode): rows still load, lookups
     * just fall back to the linear scan inside seen_find(). */
    if (s_seen == NULL || s_seen_n >= s_seen_cap) {
        return true;
    }
    char buf[PI_CACHE_LINE_MAX];
    uint32_t fp = 0;
    const char *uri = NULL;
    size_t uri_len = 0;
    if (!pi_seen_decode(line, len, &fp, buf, sizeof(buf), &uri, &uri_len)) {
        /* A row whose URI exceeds one line still keeps its fingerprint. */
        unsigned long v = 0;
        size_t i = 0;
        while (i < len && i < 10 && line[i] >= '0' && line[i] <= '9') {
            v = v * 10 + (unsigned long)(line[i] - '0');
            i++;
        }
        if (i == 0 || i >= len || line[i] != '\t' || v == 0 || v > 0xFFFFFFFFul) {
            return true;
        }
        fp = (uint32_t)v;
        uri = NULL;
        uri_len = 0;
    }
    if (seen_find(fp) >= 0) {
        return true; /* the same fingerprint twice in one file */
    }
    s_seen[s_seen_n].fp = fp;
    s_seen[s_seen_n].uri_off = 0;
    s_seen[s_seen_n].uri_len = 0;
    if (uri != NULL && uri_len > 0 && seen_reserve(uri_len)) {
        memcpy(s_seen_arena + s_seen_arena_used, uri, uri_len);
        s_seen[s_seen_n].uri_off = (uint32_t)s_seen_arena_used;
        s_seen[s_seen_n].uri_len = (uint16_t)uri_len;
        s_seen_arena_used += uri_len;
    }
    s_seen_n++;
    return true;
}

static bool load_progress_row(void *ud, const char *line, size_t len)
{
    int *n = (int *)ud;
    pi_progress_t p;
    if (*n >= PI_MAX_SOURCES || !pi_progress_decode(line, len, &p)) {
        return true;
    }
    for (int i = 0; i < *n; i++) {
        if (s_progress[i].source_id == p.source_id) {
            s_progress[i] = p;
            return true;
        }
    }
    s_progress[(*n)++] = p;
    return true;
}

void pi_store_init(void)
{
    s_source_n = 0;
    s_node_n = 0;
    s_seen_n = 0;
    s_seen_head = 0;
    s_progress_n = 0;
    s_seen_arena = NULL;
    s_seen_arena_used = 0;
    s_seen_arena_cap = 0;
    s_save_errors = 0;
    s_dirty_sources = s_dirty_nodes = s_dirty_seen = s_dirty_progress = false;
    s_gen_sources = s_gen_nodes = s_gen_seen = s_gen_progress = 0;
    s_node_cap = 0;
    s_seen_cap = 0;

    s_tbl_mux = xSemaphoreCreateMutex();
    s_flush_mux = xSemaphoreCreateMutex();
    if (s_tbl_mux == NULL || s_flush_mux == NULL) {
        ESP_LOGE(TAG, "cannot create store mutexes; tables disabled");
        return;
    }

    /* Allocate the tables. The small fixed ones (sources / progress /
     * staging, 16 rows each) fall back to internal RAM on PSRAM failure;
     * the two big ones (nodes, seen ring) degrade to a smaller capacity
     * instead of failing the boot: the device boots, fetches and checks,
     * and the web UI reports the reduced capacity. */
    s_sources = static_cast<decltype(s_sources)>(
        heap_caps_calloc(PI_MAX_SOURCES, sizeof(pi_source_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_sources == NULL) {
        s_sources = static_cast<decltype(s_sources)>(calloc(PI_MAX_SOURCES, sizeof(pi_source_t)));
    }
    s_progress = static_cast<decltype(s_progress)>(
        heap_caps_calloc(PI_MAX_SOURCES, sizeof(pi_progress_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_progress == NULL) {
        s_progress = static_cast<decltype(s_progress)>(calloc(PI_MAX_SOURCES, sizeof(pi_progress_t)));
    }
    s_src_staging = static_cast<decltype(s_src_staging)>(
        heap_caps_calloc(PI_MAX_SOURCES, sizeof(pi_source_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_src_staging == NULL) {
        s_src_staging = static_cast<decltype(s_src_staging)>(calloc(PI_MAX_SOURCES, sizeof(pi_source_t)));
    }

    s_nodes = static_cast<decltype(s_nodes)>(
        heap_caps_calloc(PI_STORE_MAX_NODES, sizeof(pi_proxy_row_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_nodes != NULL) {
        s_node_cap = PI_STORE_MAX_NODES;
    } else {
        s_nodes = static_cast<decltype(s_nodes)>(calloc(PI_NODES_FALLBACK, sizeof(pi_proxy_row_t)));
        if (s_nodes != NULL) {
            s_node_cap = PI_NODES_FALLBACK;
        }
        ESP_LOGW(TAG, "nodes table degraded: %d rows (%s)",
                 s_node_cap, s_node_cap ? "internal RAM" : "disabled");
    }

    s_seen = static_cast<decltype(s_seen)>(
        heap_caps_calloc(PI_STORE_SEEN_CAP, sizeof(seen_row_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    int seen_cap = PI_STORE_SEEN_CAP;
    if (s_seen == NULL) {
        s_seen = static_cast<decltype(s_seen)>(calloc(PI_SEEN_FALLBACK, sizeof(seen_row_t)));
        seen_cap = s_seen != NULL ? PI_SEEN_FALLBACK : 0;
        ESP_LOGW(TAG, "seen ring degraded: %d rows (%s)",
                 seen_cap, seen_cap ? "internal RAM" : "disabled");
    }
    s_seen_cap = seen_cap;

    s_seen_bucket = static_cast<decltype(s_seen_bucket)>(
        heap_caps_calloc(SEEN_BUCKETS, sizeof(int16_t),
                         MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (s_seen_bucket == NULL) {
        s_seen_bucket = static_cast<decltype(s_seen_bucket)>(calloc(SEEN_BUCKETS, sizeof(int16_t)));
    }
    if (s_seen_bucket == NULL) {
        /* No bucket index: seen_find() degrades to the linear scan. */
        ESP_LOGW(TAG, "seen buckets unavailable: linear lookup only");
    }
    if (s_seen_bucket != NULL) {
        for (int i = 0; i < SEEN_BUCKETS; i++) {
            s_seen_bucket[i] = -1;
        }
    }

    esp_vfs_littlefs_conf_t conf = {};
    conf.base_path = PI_STORE_MOUNT_POINT;
    conf.partition_label = "storage";
    conf.format_if_mount_failed = true;
    conf.dont_mount = false;
    const esp_err_t err = esp_vfs_littlefs_register(&conf);
    s_mounted = (err == ESP_OK);
    if (!s_mounted) {
        ESP_LOGW(TAG, "littlefs mount failed: %s (RAM-only tables)",
                 esp_err_to_name(err));
        return;
    }

    /* A leftover temp file from a power cut during a flush is not a table. */
    remove(PI_PATH_TMP);

    int rows = 0;
    load_table(PI_PATH_SOURCES, PI_CACHE_TAG_SOURCES, PI_MAX_SOURCES,
               load_source_row, &s_source_n, &rows);
    rows = 0;
    load_table(PI_PATH_NODES, PI_CACHE_TAG_NODES, s_node_cap,
               load_node_row, &s_node_n, &rows);
    rows = 0;
    load_table(PI_PATH_SEEN, PI_CACHE_TAG_SEEN, s_seen_cap,
               load_seen_row, NULL, &rows);
    seen_rebuild();
    rows = 0;
    load_table(PI_PATH_PROGRESS, PI_CACHE_TAG_PROGRESS, PI_MAX_SOURCES,
               load_progress_row, &s_progress_n, &rows);

    pi_store_info_t info;
    pi_store_info(&info);
    ESP_LOGI(TAG, "mounted %u/%u bytes: %d sources, %d/%d nodes, %d/%d seen, %d progress",
             (unsigned)info.used_bytes, (unsigned)info.total_bytes, s_source_n,
             s_node_n, s_node_cap, s_seen_n, s_seen_cap, s_progress_n);
}

bool pi_store_ready(void)
{
    return s_mounted;
}

void pi_store_info(pi_store_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->mounted = s_mounted;
    out->nodes_rows = (uint32_t)s_node_n;
    out->seen_rows = (uint32_t)s_seen_n;
    out->save_errors = s_save_errors;
    if (!s_mounted) {
        return;
    }
    size_t total = 0;
    size_t used = 0;
    if (esp_littlefs_info("storage", &total, &used) == ESP_OK) {
        out->total_bytes = (uint32_t)total;
        out->used_bytes = (uint32_t)used;
        out->free_bytes = (total >= used) ? (uint32_t)(total - used) : 0;
    }
}

/* ------------------------------------------------------------------------- */
/* data sources                                                               */
/* ------------------------------------------------------------------------- */

/* Priority order: enabled first, then lower priority number, then id. */
static int src_cmp(const void *a, const void *b)
{
    const pi_source_t *x = (const pi_source_t *)a;
    const pi_source_t *y = (const pi_source_t *)b;
    if (x->enabled != y->enabled) {
        return x->enabled ? -1 : 1;
    }
    if (x->priority != y->priority) {
        return (int)x->priority - (int)y->priority;
    }
    return (int)x->source_id - (int)y->source_id;
}

int pi_store_sources(pi_source_t *out, int max)
{
    if (out == NULL || max <= 0 || s_sources == NULL || s_src_staging == NULL) {
        return 0;
    }
    tbl_lock();
    const int n = s_source_n < PI_MAX_SOURCES ? s_source_n : PI_MAX_SOURCES;
    memcpy(s_src_staging, s_sources, (size_t)n * sizeof(s_src_staging[0]));
    /* Insertion sort: at most 16 rows, cheap enough to run under the lock,
     * which keeps the shared staging buffer single-owner at all times. */
    for (int i = 1; i < n; i++) {
        pi_source_t key = s_src_staging[i];
        int j = i - 1;
        while (j >= 0 && src_cmp(&s_src_staging[j], &key) > 0) {
            s_src_staging[j + 1] = s_src_staging[j];
            j--;
        }
        s_src_staging[j + 1] = key;
    }
    const int count = n < max ? n : max;
    memcpy(out, s_src_staging, (size_t)count * sizeof(out[0]));
    tbl_unlock();
    return count;
}

int pi_store_sources_replace(const pi_source_t *srcs, int n)
{
    if (srcs == NULL && n > 0) {
        return -1;
    }
    if (n < 0 || n > PI_MAX_SOURCES) {
        return -1;
    }
    if (s_sources == NULL || s_src_staging == NULL) {
        return -1;
    }
    tbl_lock();
    /* Validate into the staging buffer first: a rejected post must never
     * half-update the live table. The whole validate+swap runs under the
     * lock so the staging buffer has one owner at a time. */
    bool valid = true;
    for (int i = 0; i < n && valid; i++) {
        s_src_staging[i] = srcs[i];
        if (s_src_staging[i].source_id == 0) {
            valid = false;
            break;
        }
        pi_source_sanitize(&s_src_staging[i]);
        /* Ids are the primary key of sources.dat and progress.dat. */
        for (int j = 0; j < i; j++) {
            if (s_src_staging[j].source_id == s_src_staging[i].source_id) {
                valid = false;
                break;
            }
        }
    }
    if (valid) {
        memcpy(s_sources, s_src_staging, (size_t)n * sizeof(s_sources[0]));
        s_source_n = n;
        s_dirty_sources = true;
        s_gen_sources++;
    }
    tbl_unlock();
    return valid ? n : -1;
}

bool pi_store_source_get(uint16_t id, pi_source_t *out)
{
    if (out == NULL || s_sources == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_source_n; i++) {
        if (s_sources[i].source_id == id) {
            *out = s_sources[i];
            tbl_unlock();
            return true;
        }
    }
    tbl_unlock();
    return false;
}

bool pi_store_source_update(uint16_t id, const pi_source_t *s)
{
    if (s == NULL || s_sources == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_source_n; i++) {
        if (s_sources[i].source_id == id) {
            s_sources[i] = *s;
            s_sources[i].source_id = id; /* identity never changes on update */
            pi_source_sanitize(&s_sources[i]);
            s_dirty_sources = true;
            s_gen_sources++;
            tbl_unlock();
            return true;
        }
    }
    tbl_unlock();
    return false;
}

uint16_t pi_store_source_next_id(void)
{
    tbl_lock();
    uint16_t id = 0;
    for (uint32_t cand = 1; cand <= 0xFFFFu; cand++) {
        bool used = false;
        for (int i = 0; i < s_source_n; i++) {
            if (s_sources[i].source_id == cand) {
                used = true;
                break;
            }
        }
        if (!used) {
            id = (uint16_t)cand;
            break;
        }
    }
    tbl_unlock();
    return id;
}

/* ------------------------------------------------------------------------- */
/* nodes + progress                                                           */
/* ------------------------------------------------------------------------- */

bool pi_store_node_put(const pi_proxy_row_t *k)
{
    if (k == NULL || k->fingerprint == 0 || s_nodes == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == k->fingerprint) {
            s_nodes[i] = *k;
            s_dirty_nodes = true;
            s_gen_nodes++;
            tbl_unlock();
            return true;
        }
    }
    if (s_node_n >= s_node_cap) {
        tbl_unlock();
        return false;
    }
    s_nodes[s_node_n++] = *k;
    s_dirty_nodes = true;
    s_gen_nodes++;
    tbl_unlock();
    return true;
}

bool pi_store_node_get(uint32_t fingerprint, pi_proxy_row_t *out)
{
    if (out == NULL || fingerprint == 0 || s_nodes == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == fingerprint) {
            *out = s_nodes[i];
            tbl_unlock();
            return true;
        }
    }
    tbl_unlock();
    return false;
}

int pi_store_nodes(pi_proxy_row_t *out, int max)
{
    if (out == NULL || max <= 0 || s_nodes == NULL) {
        return 0;
    }
    tbl_lock();
    const int count = s_node_n < max ? s_node_n : max;
    memcpy(out, s_nodes, (size_t)count * sizeof(out[0]));
    tbl_unlock();
    return count;
}

bool pi_store_node_del(uint32_t fingerprint)
{
    if (fingerprint == 0 || s_nodes == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == fingerprint) {
            memmove(&s_nodes[i], &s_nodes[i + 1],
                    (size_t)(s_node_n - i - 1) * sizeof(s_nodes[0]));
            s_node_n--;
            s_dirty_nodes = true;
            s_gen_nodes++;
            tbl_unlock();
            return true;
        }
    }
    tbl_unlock();
    return false;
}

bool pi_store_progress_get(uint16_t source_id, pi_progress_t *out)
{
    if (out == NULL || source_id == 0 || s_progress == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_progress_n; i++) {
        if (s_progress[i].source_id == source_id) {
            *out = s_progress[i];
            tbl_unlock();
            return true;
        }
    }
    tbl_unlock();
    return false;
}

bool pi_store_progress_put(const pi_progress_t *p)
{
    if (p == NULL || p->source_id == 0 || s_progress == NULL) {
        return false;
    }
    tbl_lock();
    for (int i = 0; i < s_progress_n; i++) {
        if (s_progress[i].source_id == p->source_id) {
            s_progress[i] = *p;
            s_dirty_progress = true;
            s_gen_progress++;
            tbl_unlock();
            return true;
        }
    }
    if (s_progress_n >= PI_MAX_SOURCES) {
        tbl_unlock();
        return false;
    }
    s_progress[s_progress_n++] = *p;
    s_dirty_progress = true;
    s_gen_progress++;
    tbl_unlock();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Counters for the heartbeat                                                  */
/* ------------------------------------------------------------------------- */

uint32_t pi_store_node_count(void)
{
    return (uint32_t)s_node_n;
}

/* "Valid" is the L3-passed state only (§6.2: 只有通过 L3 的节点才能进入有效节点库).
 * Counted with the same predicate the web UI uses, so the two never disagree. */
uint32_t pi_store_node_count_valid(void)
{
    if (s_nodes == NULL) {
        return 0;
    }
    tbl_lock();
    uint32_t n = 0;
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].state == PI_CHECK_VALID) {
            n++;
        }
    }
    tbl_unlock();
    return n;
}

uint32_t pi_store_source_count(void)
{
    return (uint32_t)s_source_n;
}

/* Nodes the scheduler may still claim: the same predicate pi_checker_reload()
 * uses to decide whether a row gets DONE_FAR, so the preflight's "anything to
 * detect" answer matches what a run would actually do. */
uint32_t pi_store_node_count_checkable(void)
{
    if (s_nodes == NULL) {
        return 0;
    }
    tbl_lock();
    uint32_t n = 0;
    for (int i = 0; i < s_node_n; i++) {
        if (!pi_check_state_terminal(s_nodes[i].state)) {
            n++;
        }
    }
    tbl_unlock();
    return n;
}

/* ------------------------------------------------------------------------- */
/* Local (pasted) node lists                                                  */
/* ------------------------------------------------------------------------- */

/* One file per local source, /lfs/local_<id>.txt. The body is stored verbatim
 * (no header: it is a subscription, not a table) and loaded back through the
 * same collector path as a downloaded one. Writes go through the shared
 * .tmp + rename so a power cut never leaves a half list behind. */
static bool local_path(uint16_t id, char *out, size_t cap)
{
    if (out == NULL || id == 0) {
        return false;
    }
    const int n = snprintf(out, cap, PI_STORE_MOUNT_POINT "/local_%u.txt",
                           (unsigned)id);
    return n > 0 && (size_t)n < cap;
}

/* Serialises local-list I/O against the fetcher and the web task: the .tmp
 * name is shared with the tables, so the flush lock is reused here. */
bool pi_store_local_set(uint16_t source_id, const char *body, size_t len)
{
    if (body == NULL) {
        len = 0;
    }
    if (len > PI_SOURCE_PASTE_MAX) {
        return false;
    }
    char path[64];
    if (!local_path(source_id, path, sizeof(path))) {
        return false;
    }
    if (!s_mounted || s_flush_mux == NULL) {
        /* RAM-only device: the list lives in the browser's editor only. */
        return true;
    }
    flush_lock();
    bool ok;
    if (len == 0) {
        remove(path);
        ok = true;
    } else {
        ok = write_atomic(path, body, len);
    }
    flush_unlock();
    return ok;
}

/* `local_<id>.txt` is keyed by source id, and an id is never reused (the table
 * keeps counting up), so a file whose id is no longer in the table is garbage.
 * Without this sweep, deleting and re-adding local sources over months would
 * leave up to 64 KB of unreachable list per deleted row, and only a full
 * format would reclaim it. Runs right after a table replace, which is the only
 * path that can drop a row. */
void pi_store_local_gc(void)
{
    if (!s_mounted || s_flush_mux == NULL || s_sources == NULL) {
        return;
    }
    static const char prefix[] = PI_STORE_MOUNT_POINT "/local_";
    const size_t plen = sizeof(prefix) - 1;
    /* Heap, not stack: 16 rows x ~460 B (~7.4 KB). See pi_sources_from_body. */
    pi_source_t *rows = static_cast<pi_source_t *>(malloc(PI_MAX_SOURCES * sizeof(pi_source_t)));
    if (rows == NULL) {
        return;
    }
    const int n = pi_store_sources(rows, PI_MAX_SOURCES);

    flush_lock();
    DIR *dir = opendir(PI_STORE_MOUNT_POINT);
    if (dir == NULL) {
        free(rows);
        flush_unlock();
        return;
    }
    for (;;) {
        struct dirent *de = readdir(dir);
        if (de == NULL) {
            break;
        }
        if (strncmp(de->d_name, "local_", plen) != 0 || de->d_name[plen] == '\0') {
            continue;
        }
        /* digits followed by ".txt" and nothing else */
        const char *p = de->d_name + plen;
        unsigned id = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9' && digits < 6) {
            id = id * 10u + (unsigned)(*p - '0');
            p++;
            digits++;
        }
        if (digits == 0 || strcmp(p, ".txt") != 0 || id == 0) {
            continue;
        }
        bool live = false;
        for (int i = 0; i < n; i++) {
            if (rows[i].source_id == (uint16_t)id) {
                live = true;
                break;
            }
        }
        if (!live) {
            char path[64];
            if (local_path((uint16_t)id, path, sizeof(path))) {
                remove(path);
            }
        }
    }
    closedir(dir);
    flush_unlock();
    free(rows);
}

bool pi_store_local_get(uint16_t source_id, char **out, size_t *out_len)
{
    if (out != NULL) {
        *out = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }
    char path[64];
    if (out == NULL || !local_path(source_id, path, sizeof(path))) {
        return false;
    }
    if (!s_mounted) {
        return false;
    }
    flush_lock();
    char *buf = NULL;
    size_t len = read_whole(path, &buf);
    flush_unlock();
    if (len == 0 || len > PI_SOURCE_PASTE_MAX) {
        free(buf);
        return false;
    }
    /* Callers treat the body as text: give it a terminator. read_whole() has
     * no spare byte, so the copy is one byte longer. */
    char *text = static_cast<char *>(malloc(len + 1));
    if (text == NULL) {
        free(buf);
        return false;
    }
    memcpy(text, buf, len);
    text[len] = '\0';
    free(buf);
    *out = text;
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

bool pi_store_local_del(uint16_t source_id)
{
    return pi_store_local_set(source_id, NULL, 0);
}
