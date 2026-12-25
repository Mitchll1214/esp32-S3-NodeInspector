#include "ni_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_littlefs.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"

#include "nodeinsp/node.h"

static const char *TAG = "ni_store";

#define NI_PATH_SOURCES NI_STORE_MOUNT_POINT "/sources.dat"
#define NI_PATH_NODES NI_STORE_MOUNT_POINT "/nodes.dat"
#define NI_PATH_SEEN NI_STORE_MOUNT_POINT "/seen.dat"
#define NI_PATH_PROGRESS NI_STORE_MOUNT_POINT "/progress.dat"
#define NI_PATH_TMP NI_STORE_MOUNT_POINT "/write.tmp"
/* Largest table file we are willing to read back. The tables are far smaller;
 * this stops a corrupt file from driving a huge allocation. */
#define NI_TABLE_FILE_MAX (2u * 1024u * 1024u)

#define SEEN_BUCKETS 4096
#define SEEN_ARENA_MAX (512u * 1024u)

typedef struct {
    uint32_t fp;
    uint32_t uri_off; /* into s_seen_arena */
    uint16_t uri_len; /* 0 = fingerprint only (no room / oversized URI) */
} seen_row_t;

static bool s_mounted;
static uint32_t s_save_errors;

static ni_source_t s_sources[NI_MAX_SOURCES];
static int s_source_n;

static ni_known_node_t s_nodes[NI_STORE_MAX_NODES];
static int s_node_n;

/* Ring of seen fingerprints. `head` is the oldest row once the ring is full. */
static seen_row_t s_seen[NI_STORE_SEEN_CAP];
static int s_seen_n;
static int s_seen_head;
static int16_t s_seen_bucket[SEEN_BUCKETS];

/* URIs live back to back in PSRAM; the arena only grows until the cap, after
 * which a full ring is compacted (dead URIs dropped) before growing again. */
static char *s_seen_arena;
static size_t s_seen_arena_used;
static size_t s_seen_arena_cap;

static ni_progress_t s_progress[NI_MAX_SOURCES];
static int s_progress_n;

static bool s_dirty_sources;
static bool s_dirty_nodes;
static bool s_dirty_seen;
static bool s_dirty_progress;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

/* Table lock. The web server task edits `sources` while the collector task
 * (from p2_fetch on) reads it and bumps `progress`; `seen` is written by the
 * collector and read by the web UI. The critical sections guard only RAM
 * index/flag updates — no malloc, file I/O or logging inside — so they stay
 * short. Functions that write files take the lock only to copy the rows out. */
static inline void store_lock(void)
{
    taskENTER_CRITICAL(&s_mux);
}

static inline void store_unlock(void)
{
    taskEXIT_CRITICAL(&s_mux);
}

/* ------------------------------------------------------------------------- */
/* file helpers                                                               */
/* ------------------------------------------------------------------------- */

/* Write `data` to `path` atomically: `.tmp` + rename. A power cut leaves the
 * previous file in place rather than a truncated one. */
static bool write_atomic(const char *path, const char *data, size_t len)
{
    FILE *f = fopen(NI_PATH_TMP, "wb");
    if (f == NULL) {
        ESP_LOGW(TAG, "open tmp failed");
        return false;
    }
    bool ok = (fwrite(data, 1, len, f) == len) && (fflush(f) == 0);
    if (fclose(f) != 0) {
        ok = false;
    }
    if (!ok) {
        remove(NI_PATH_TMP);
        return false;
    }
    if (rename(NI_PATH_TMP, path) != 0) {
        ESP_LOGW(TAG, "rename onto %s failed", path);
        remove(NI_PATH_TMP);
        return false;
    }
    return true;
}

/* Read a whole table file (caller frees). Returns the size, or 0 when missing,
 * unreadable or larger than NI_TABLE_FILE_MAX. */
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
    if (size <= 0 || (unsigned long)size > NI_TABLE_FILE_MAX) {
        fclose(f);
        return 0;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    char *buf = malloc((size_t)size);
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
        c->header_ok = ni_cache_header_ok(line, len, c->tag);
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
    load_ctx_t ctx = {.tag = tag, .max = max, .row_cb = row_cb, .ud = ud};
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
    const int16_t hint = s_seen_bucket[seen_bucket_of(fp)];
    if (hint >= 0 && hint < s_seen_n && s_seen[hint].fp == fp) {
        return hint;
    }
    /* Bucket collision or stale hint: the ring holds at most NI_STORE_SEEN_CAP
     * rows, so one bounded scan finds the row (or proves absence). */
    for (int i = 0; i < s_seen_n; i++) {
        if (s_seen[i].fp == fp) {
            return i;
        }
    }
    return -1;
}

static void seen_rebuild(void)
{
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
        char *grown = heap_caps_realloc(s_seen_arena, cap, MALLOC_CAP_SPIRAM);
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

bool ni_store_seen_has(uint32_t fingerprint)
{
    if (fingerprint == 0) {
        return false;
    }
    store_lock();
    const bool found = seen_find(fingerprint) >= 0;
    store_unlock();
    return found;
}

void ni_store_seen_add(uint32_t fingerprint, const char *uri, size_t uri_len)
{
    if (fingerprint == 0) {
        return;
    }
    store_lock();
    if (seen_find(fingerprint) >= 0) {
        store_unlock();
        return;
    }
    int slot;
    if (s_seen_n < (int)NI_STORE_SEEN_CAP) {
        slot = s_seen_n++;
    } else {
        slot = s_seen_head;
        s_seen_head = (s_seen_head + 1) % (int)NI_STORE_SEEN_CAP;
    }
    store_unlock();
    /* The arena may reallocate, so it is handled outside the critical section;
     * a concurrent insert of the same fingerprint would have to wait for
     * s_mux anyway, and each writer owns its own slot. */
    s_seen[slot].fp = fingerprint;
    s_seen[slot].uri_off = 0;
    s_seen[slot].uri_len = 0;
    if (uri != NULL && uri_len > 0 && uri_len <= 0xFFFFu && seen_reserve(uri_len)) {
        memcpy(s_seen_arena + s_seen_arena_used, uri, uri_len);
        s_seen[slot].uri_off = (uint32_t)s_seen_arena_used;
        s_seen[slot].uri_len = (uint16_t)uri_len;
        s_seen_arena_used += uri_len;
    }
    store_lock();
    const unsigned b = seen_bucket_of(fingerprint);
    if (s_seen_bucket[b] < 0) {
        s_seen_bucket[b] = (int16_t)slot;
    }
    s_dirty_seen = true;
    store_unlock();
}

bool ni_store_seen_uri(uint32_t fingerprint, char *out, size_t cap, size_t *out_len)
{
    store_lock();
    const int idx = seen_find(fingerprint);
    if (idx < 0 || s_seen[idx].uri_len == 0 || out == NULL) {
        store_unlock();
        return false;
    }
    const size_t n = s_seen[idx].uri_len;
    const uint32_t off = s_seen[idx].uri_off;
    if (n + 1 > cap) {
        store_unlock();
        return false;
    }
    memcpy(out, s_seen_arena + off, n);
    store_unlock();
    out[n] = '\0';
    if (out_len) {
        *out_len = n;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* flush                                                                      */
/* ------------------------------------------------------------------------- */

static bool flush_sources(void)
{
    const size_t cap = (size_t)NI_MAX_SOURCES * (NI_CACHE_LINE_MAX + 8u) + 64u;
    char *buf = malloc(cap);
    if (buf == NULL) {
        return false;
    }
    const int h = ni_cache_header(buf, cap, NI_CACHE_TAG_SOURCES, NULL);
    size_t off = 0;
    bool ok = h > 0;
    if (ok) {
        off = (size_t)h;
        buf[off++] = '\n';
        for (int i = 0; i < s_source_n && ok; i++) {
            const int wrote = ni_source_encode(&s_sources[i], buf + off, cap - off);
            if (wrote < 0 || off + (size_t)wrote + 2 > cap) {
                ok = false;
                break;
            }
            off += (size_t)wrote;
            buf[off++] = '\n';
        }
    }
    if (ok && write_atomic(NI_PATH_SOURCES, buf, off)) {
        s_dirty_sources = false;
    }
    free(buf);
    return ok;
}

static bool flush_nodes(void)
{
    const size_t cap = (size_t)s_node_n * (NI_CACHE_LINE_MAX + 8u) + 64u;
    char *buf = malloc(cap);
    if (buf == NULL) {
        return false;
    }
    const int h = ni_cache_header(buf, cap, NI_CACHE_TAG_NODES, NULL);
    size_t off = 0;
    bool ok = h > 0;
    if (ok) {
        off = (size_t)h;
        buf[off++] = '\n';
        for (int i = 0; i < s_node_n && ok; i++) {
            const int wrote = ni_known_node_encode(&s_nodes[i], buf + off, cap - off);
            if (wrote < 0 || off + (size_t)wrote + 2 > cap) {
                ok = false;
                break;
            }
            off += (size_t)wrote;
            buf[off++] = '\n';
        }
    }
    if (ok && write_atomic(NI_PATH_NODES, buf, off)) {
        s_dirty_nodes = false;
    }
    free(buf);
    return ok;
}

static bool flush_seen(void)
{
    /* Streamed line by line: one line of RAM regardless of table size. */
    FILE *f = fopen(NI_PATH_TMP, "wb");
    if (f == NULL) {
        return false;
    }
    char line[NI_CACHE_LINE_MAX];
    bool ok = true;
    const int h = ni_cache_header(line, sizeof(line), NI_CACHE_TAG_SEEN, NULL);
    if (h < 0 || fprintf(f, "%s\n", line) < 0) {
        ok = false;
    }
    for (int i = 0; i < s_seen_n && ok; i++) {
        const seen_row_t *r = &s_seen[i];
        if (r->fp == 0) {
            continue;
        }
        const char *uri = r->uri_len ? s_seen_arena + r->uri_off : NULL;
        if (ni_seen_encode(r->fp, uri, r->uri_len, line, sizeof(line)) < 0) {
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
    if (ok && rename(NI_PATH_TMP, NI_PATH_SEEN) == 0) {
        s_dirty_seen = false;
        return true;
    }
    remove(NI_PATH_TMP);
    return false;
}

static bool flush_progress(void)
{
    const size_t cap = (size_t)NI_MAX_SOURCES * 96u + 64u;
    char *buf = malloc(cap);
    if (buf == NULL) {
        return false;
    }
    const int h = ni_cache_header(buf, cap, NI_CACHE_TAG_PROGRESS, NULL);
    size_t off = 0;
    bool ok = h > 0;
    if (ok) {
        off = (size_t)h;
        buf[off++] = '\n';
        for (int i = 0; i < s_progress_n && ok; i++) {
            const int wrote = ni_progress_encode(&s_progress[i], buf + off, cap - off);
            if (wrote < 0) {
                ok = false;
                break;
            }
            off += (size_t)wrote;
            buf[off++] = '\n';
        }
    }
    if (ok && write_atomic(NI_PATH_PROGRESS, buf, off)) {
        s_dirty_progress = false;
    }
    free(buf);
    return ok;
}

bool ni_store_flush(void)
{
    if (!s_mounted) {
        /* Nothing to write to. Dirty flags stay set so a flush after a future
         * mount still persists the rows. */
        return true;
    }
    bool ok = true;
    if (s_dirty_sources) ok &= flush_sources();
    if (s_dirty_nodes) ok &= flush_nodes();
    if (s_dirty_seen) ok &= flush_seen();
    if (s_dirty_progress) ok &= flush_progress();
    if (!ok) {
        s_save_errors++;
        ESP_LOGW(TAG, "flush failed (errors %lu)", (unsigned long)s_save_errors);
    }
    return ok;
}

/* ------------------------------------------------------------------------- */
/* load                                                                       */
/* ------------------------------------------------------------------------- */

static bool load_source_row(void *ud, const char *line, size_t len)
{
    int *n = (int *)ud;
    ni_source_t s;
    if (*n >= NI_MAX_SOURCES || !ni_source_decode(line, len, &s)) {
        return true; /* skip a corrupt row, keep the rest of the file */
    }
    s_sources[(*n)++] = s;
    return true;
}

static bool load_node_row(void *ud, const char *line, size_t len)
{
    int *n = (int *)ud;
    ni_known_node_t k;
    if (*n >= (int)NI_STORE_MAX_NODES || !ni_known_node_decode(line, len, &k)) {
        return true;
    }
    s_nodes[(*n)++] = k;
    return true;
}

static bool load_seen_row(void *ud, const char *line, size_t len)
{
    (void)ud;
    if (s_seen_n >= (int)NI_STORE_SEEN_CAP) {
        return true;
    }
    char buf[NI_CACHE_LINE_MAX];
    uint32_t fp = 0;
    const char *uri = NULL;
    size_t uri_len = 0;
    if (!ni_seen_decode(line, len, &fp, buf, sizeof(buf), &uri, &uri_len)) {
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
    ni_progress_t p;
    if (*n >= NI_MAX_SOURCES || !ni_progress_decode(line, len, &p)) {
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

void ni_store_init(void)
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
    for (int i = 0; i < SEEN_BUCKETS; i++) {
        s_seen_bucket[i] = -1;
    }

    esp_vfs_littlefs_conf_t conf = {
        .base_path = NI_STORE_MOUNT_POINT,
        .partition_label = "storage",
        .format_if_mount_failed = true,
        .dont_mount = false,
    };
    const esp_err_t err = esp_vfs_littlefs_register(&conf);
    s_mounted = (err == ESP_OK);
    if (!s_mounted) {
        ESP_LOGW(TAG, "littlefs mount failed: %s (RAM-only tables)",
                 esp_err_to_name(err));
        return;
    }

    /* A leftover temp file from a power cut during a flush is not a table. */
    remove(NI_PATH_TMP);

    int rows = 0;
    load_table(NI_PATH_SOURCES, NI_CACHE_TAG_SOURCES, NI_MAX_SOURCES,
               load_source_row, &s_source_n, &rows);
    rows = 0;
    load_table(NI_PATH_NODES, NI_CACHE_TAG_NODES, (int)NI_STORE_MAX_NODES,
               load_node_row, &s_node_n, &rows);
    rows = 0;
    load_table(NI_PATH_SEEN, NI_CACHE_TAG_SEEN, (int)NI_STORE_SEEN_CAP,
               load_seen_row, NULL, &rows);
    seen_rebuild();
    rows = 0;
    load_table(NI_PATH_PROGRESS, NI_CACHE_TAG_PROGRESS, NI_MAX_SOURCES,
               load_progress_row, &s_progress_n, &rows);

    ni_store_info_t info;
    ni_store_info(&info);
    ESP_LOGI(TAG, "mounted %u/%u bytes: %d sources, %d nodes, %d seen, %d progress",
             (unsigned)info.used_bytes, (unsigned)info.total_bytes, s_source_n,
             s_node_n, s_seen_n, s_progress_n);
}

bool ni_store_ready(void)
{
    return s_mounted;
}

void ni_store_info(ni_store_info_t *out)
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
    const ni_source_t *x = (const ni_source_t *)a;
    const ni_source_t *y = (const ni_source_t *)b;
    if (x->enabled != y->enabled) {
        return x->enabled ? -1 : 1;
    }
    if (x->priority != y->priority) {
        return (int)x->priority - (int)y->priority;
    }
    return (int)x->source_id - (int)y->source_id;
}

int ni_store_sources(ni_source_t *out, int max)
{
    if (out == NULL || max <= 0) {
        return 0;
    }
    ni_source_t tmp[NI_MAX_SOURCES];
    const int n = s_source_n < NI_MAX_SOURCES ? s_source_n : NI_MAX_SOURCES;
    memcpy(tmp, s_sources, (size_t)n * sizeof(tmp[0]));
    /* Insertion sort: at most 16 rows, no heap needed on this path. */
    for (int i = 1; i < n; i++) {
        ni_source_t key = tmp[i];
        int j = i - 1;
        while (j >= 0 && src_cmp(&tmp[j], &key) > 0) {
            tmp[j + 1] = tmp[j];
            j--;
        }
        tmp[j + 1] = key;
    }
    const int count = n < max ? n : max;
    memcpy(out, tmp, (size_t)count * sizeof(out[0]));
    return count;
}

int ni_store_sources_replace(const ni_source_t *srcs, int n)
{
    if (srcs == NULL && n > 0) {
        return -1;
    }
    if (n < 0 || n > NI_MAX_SOURCES) {
        return -1;
    }
    ni_source_t staged[NI_MAX_SOURCES];
    for (int i = 0; i < n; i++) {
        staged[i] = srcs[i];
        if (staged[i].source_id == 0) {
            return -1;
        }
        ni_source_sanitize(&staged[i]);
        /* Ids are the primary key of sources.dat and progress.dat. */
        for (int j = 0; j < i; j++) {
            if (staged[j].source_id == staged[i].source_id) {
                return -1;
            }
        }
    }
    memcpy(s_sources, staged, (size_t)n * sizeof(s_sources[0]));
    s_source_n = n;
    s_dirty_sources = true;
    return n;
}

const ni_source_t *ni_store_source_get(uint16_t id)
{
    for (int i = 0; i < s_source_n; i++) {
        if (s_sources[i].source_id == id) {
            return &s_sources[i];
        }
    }
    return NULL;
}

bool ni_store_source_update(uint16_t id, const ni_source_t *s)
{
    if (s == NULL) {
        return false;
    }
    for (int i = 0; i < s_source_n; i++) {
        if (s_sources[i].source_id == id) {
            s_sources[i] = *s;
            s_sources[i].source_id = id; /* identity never changes on update */
            ni_source_sanitize(&s_sources[i]);
            s_dirty_sources = true;
            return true;
        }
    }
    return false;
}

uint16_t ni_store_source_next_id(void)
{
    for (uint32_t cand = 1; cand <= 0xFFFFu; cand++) {
        bool used = false;
        for (int i = 0; i < s_source_n; i++) {
            if (s_sources[i].source_id == cand) {
                used = true;
                break;
            }
        }
        if (!used) {
            return (uint16_t)cand;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* nodes + progress                                                           */
/* ------------------------------------------------------------------------- */

bool ni_store_node_put(const ni_known_node_t *k)
{
    if (k == NULL || k->fingerprint == 0) {
        return false;
    }
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == k->fingerprint) {
            s_nodes[i] = *k;
            s_dirty_nodes = true;
            return true;
        }
    }
    if (s_node_n >= (int)NI_STORE_MAX_NODES) {
        return false;
    }
    s_nodes[s_node_n++] = *k;
    s_dirty_nodes = true;
    return true;
}

bool ni_store_node_get(uint32_t fingerprint, ni_known_node_t *out)
{
    if (out == NULL || fingerprint == 0) {
        return false;
    }
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == fingerprint) {
            *out = s_nodes[i];
            return true;
        }
    }
    return false;
}

int ni_store_nodes(ni_known_node_t *out, int max)
{
    if (out == NULL || max <= 0) {
        return 0;
    }
    const int count = s_node_n < max ? s_node_n : max;
    memcpy(out, s_nodes, (size_t)count * sizeof(out[0]));
    return count;
}

bool ni_store_node_del(uint32_t fingerprint)
{
    if (fingerprint == 0) {
        return false;
    }
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].fingerprint == fingerprint) {
            memmove(&s_nodes[i], &s_nodes[i + 1],
                    (size_t)(s_node_n - i - 1) * sizeof(s_nodes[0]));
            s_node_n--;
            s_dirty_nodes = true;
            return true;
        }
    }
    return false;
}

bool ni_store_progress_get(uint16_t source_id, ni_progress_t *out)
{
    if (out == NULL || source_id == 0) {
        return false;
    }
    for (int i = 0; i < s_progress_n; i++) {
        if (s_progress[i].source_id == source_id) {
            *out = s_progress[i];
            return true;
        }
    }
    return false;
}

bool ni_store_progress_put(const ni_progress_t *p)
{
    if (p == NULL || p->source_id == 0) {
        return false;
    }
    for (int i = 0; i < s_progress_n; i++) {
        if (s_progress[i].source_id == p->source_id) {
            s_progress[i] = *p;
            s_dirty_progress = true;
            return true;
        }
    }
    if (s_progress_n >= NI_MAX_SOURCES) {
        return false;
    }
    s_progress[s_progress_n++] = *p;
    s_dirty_progress = true;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Counters for the heartbeat                                                  */
/* ------------------------------------------------------------------------- */

uint32_t ni_store_node_count(void)
{
    return (uint32_t)s_node_n;
}

/* "Valid" is the L3-passed state only (§6.2: 只有通过 L3 的节点才能进入有效节点库).
 * Counted with the same predicate the web UI uses, so the two never disagree. */
uint32_t ni_store_node_count_valid(void)
{
    uint32_t n = 0;
    for (int i = 0; i < s_node_n; i++) {
        if (s_nodes[i].state == NI_CHECK_VALID) {
            n++;
        }
    }
    return n;
}

uint32_t ni_store_source_count(void)
{
    return (uint32_t)s_source_n;
}
