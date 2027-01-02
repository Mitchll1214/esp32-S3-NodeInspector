#include "pi_sources_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "pi_store.h"
#include "proxyinsp/json.h"
#include "proxyinsp/probe.h"

/* ------------------------------------------------------------------------- */
/* serialisation                                                              */
/* ------------------------------------------------------------------------- */

/* JSON string escaping. Node names and URLs are ASCII in practice; control
 * characters are dropped rather than escaped because the web UI cannot show
 * them anyway. A quote or backslash is escaped. Returns the new offset or -1. */
static int put_json_str(char *out, size_t cap, size_t o, const char *s)
{
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '"';
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char esc[8];
        size_t n = 0;
        if (*p == '"' || *p == '\\') {
            esc[n++] = '\\';
            esc[n++] = (char)*p;
        } else if (*p == '\n') {
            esc[n++] = '\\';
            esc[n++] = 'n';
        } else if (*p == '\t') {
            esc[n++] = '\\';
            esc[n++] = 't';
        } else if (*p < 0x20) {
            continue;
        } else {
            esc[n++] = (char)*p;
        }
        if (o + n + 2 > cap) {
            return -1;
        }
        memcpy(out + o, esc, n);
        o += n;
    }
    if (o + 2 > cap) {
        return -1;
    }
    out[o++] = '"';
    out[o] = '\0';
    return (int)o;
}

/* One source object. `first` controls the separating comma. */
static int put_source(char *out, size_t cap, size_t o, const pi_source_t *s, bool first)
{
    int w = snprintf(out + o, cap - o,
                     "%s{\"source_id\":%u,\"enabled\":%s,\"priority\":%u,"
                     "\"type\":\"%s\",\"parser\":\"%s\",\"name\":",
                     first ? "" : ",", (unsigned)s->source_id,
                     s->enabled ? "true" : "false", (unsigned)s->priority,
                     pi_src_type_name(s->type), pi_src_parser_name(s->parser));
    if (w < 0 || (size_t)w >= cap - o) {
        return -1;
    }
    o += (size_t)w;
    w = put_json_str(out, cap, o, s->name);
    if (w < 0) return -1;
    o = (size_t)w;
    w = snprintf(out + o, cap - o, ",\"url\":");
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
    w = put_json_str(out, cap, o, s->url);
    if (w < 0) return -1;
    o = (size_t)w;
    /* `fetch_interval_s` matches the field the cloud side and the web form
     * both use. It was emitted as `fetch_interval` while the editor read and
     * posted `fetch_interval_s`, so the box showed blank and every save fell
     * back to the default instead of the number the operator typed. */
    w = snprintf(out + o, cap - o, ",\"fetch_interval_s\":%lu,\"max_download\":%lu,"
                                   "\"batch_size\":%u,\"status\":\"%s\","
                                   "\"last_fetch\":%lu,\"last_modified\":%lu,"
                                   "\"http_status\":%lu,\"nodes_last\":%lu,\"etag\":",
                 (unsigned long)s->fetch_interval_s,
                 (unsigned long)s->max_download, (unsigned)s->batch_size,
                 pi_src_status_name(s->status), (unsigned long)s->last_fetch,
                 (unsigned long)s->last_modified, (unsigned long)s->http_status,
                 (unsigned long)s->nodes_last);
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
    w = put_json_str(out, cap, o, s->etag);
    if (w < 0) return -1;
    o = (size_t)w;
    w = snprintf(out + o, cap - o, ",\"error\":");
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
    w = put_json_str(out, cap, o, s->error);
    if (w < 0) return -1;
    o = (size_t)w;
    /* Probe verdict (ds_03). The UI uses `probe_verdict` for the badge and
     * `probe_eligible` to decide whether the 检测 button is live: a local
     * source is marked local, not online, and never dialed. */
    w = snprintf(out + o, cap - o,
                 ",\"probe_verdict\":\"%s\",\"probe_http_status\":%u,"
                 "\"probe_latency_ms\":%u,\"probe_at\":%lu,\"probe_reason\":",
                 pi_probe_verdict_name(s->probe_verdict),
                 (unsigned)s->probe_http_status, (unsigned)s->probe_latency_ms,
                 (unsigned long)s->probe_at);
    if (w < 0 || (size_t)w >= cap - o) return -1;
    o += (size_t)w;
    w = put_json_str(out, cap, o, s->probe_reason);
    if (w < 0) return -1;
    o = (size_t)w;
    w = snprintf(out + o, cap - o, ",\"local\":%s,\"probe_eligible\":%s}",
                 pi_source_is_local(s) ? "true" : "false",
                 pi_probe_eligible(s) ? "true" : "false");
    if (w < 0 || (size_t)w >= cap - o) return -1;
    return (int)(o + (size_t)w);
}

int pi_sources_to_json(char *out, size_t cap)
{
    if (out == NULL || cap < 32) {
        return -1;
    }
    const int head = snprintf(out, cap, "{\"ok\":true,\"storage\":%s,\"sources\":[",
                              pi_store_ready() ? "true" : "false");
    if (head < 0 || (size_t)head >= cap) {
        return -1;
    }
    size_t o = (size_t)head;

    /* Heap, not stack: 16 rows x ~460 B would take ~7.4 KB off the httpd
     * task stack (see pi_sources_from_body). */
    pi_source_t *rows = malloc(PI_MAX_SOURCES * sizeof(pi_source_t));
    if (rows == NULL) {
        return -1;
    }
    const int n = pi_store_sources(rows, PI_MAX_SOURCES);
    for (int i = 0; i < n; i++) {
        const int w = put_source(out, cap, o, &rows[i], i == 0);
        if (w < 0) {
            free(rows);
            return -1;
        }
        o = (size_t)w;
    }
    free(rows);
    if (o + 3 > cap) {
        return -1;
    }
    memcpy(out + o, "]}", 3); /* includes the NUL */
    return (int)(o + 2);
}

/* ------------------------------------------------------------------------- */
/* parsing                                                                    */
/* ------------------------------------------------------------------------- */

/* The JSON reader uses one fixed pool and a shared text arena (json.h), which
 * is too small for a 16-row source table: every decoded string is copied into
 * that arena. Rows are therefore parsed one object at a time, each through its
 * own pool, which keeps memory predictable and bounded. */
/* The reader here is strict about types: a checkbox arrives as the string
 * "true"/"false" (or "1"/"0") rather than a JSON boolean, and a numeric field
 * arrives as "" when the operator cleared the box. Coercing both keeps a typo
 * from silently resetting the whole stored row. */
static bool parse_bool(const char *s)
{
    if (s == NULL) {
        return false;
    }
    return strcmp(s, "true") == 0 || strcmp(s, "1") == 0 ||
           strcmp(s, "on") == 0 || strcmp(s, "yes") == 0;
}

static long parse_long(const pi_json_value_t *obj, const char *key, long dflt)
{
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL) {
        return dflt;
    }
    if (v->type == PI_JSON_NUMBER) {
        return (long)v->number;
    }
    if (v->type == PI_JSON_STRING && v->str != NULL && v->str[0] != '\0') {
        return strtol(v->str, NULL, 10);
    }
    return dflt;
}

/* `row_index` is the position in the POSTed array: the array order *is* the
 * operator's order, so it becomes the stored priority unless the request also
 * carries an explicit one. */
static int parse_row(const pi_json_value_t *obj, pi_source_t *s, int row_index)
{
    /* id 0 means "new row": pi_sources_from_body() assigns a table-unique id
     * after every row is parsed. A row that posts its own id keeps it. */
    pi_source_defaults(s, 0);
    const pi_json_value_t *v = pi_json_get(obj, "source_id");
    long sid = 0;
    if (v != NULL && v->type == PI_JSON_NUMBER) {
        sid = (long)v->number;
    } else if (v != NULL && v->type == PI_JSON_STRING && v->str != NULL &&
               v->str[0] != '\0') {
        sid = strtol(v->str, NULL, 10);
    }
    if (sid > 0 && sid <= 0xFFFF) {
        s->source_id = (uint16_t)sid;
    }
    const pi_json_value_t *en = pi_json_get(obj, "enabled");
    if (en == NULL) {
        /* absent: keep the default (a new row is on by default) */
    } else if (en->type == PI_JSON_BOOL) {
        /* The parser stores literals in .boolean (json.c), not .number —
         * reading .number here made every explicit "enabled":true save as
         * enabled=false. */
        s->enabled = en->boolean;
    } else if (en->type == PI_JSON_STRING) {
        s->enabled = parse_bool(en->str);
    } else if (en->type == PI_JSON_NUMBER) {
        s->enabled = en->number != 0;
    }
    s->priority = (uint8_t)parse_long(obj, "priority", row_index);
    s->type = pi_src_type_parse(pi_json_get_str(obj, "type", "online"));
    /* The container format is always sniffed; any posted parser hint is
     * ignored so only the two source kinds remain user-visible. */
    s->parser = 0;
    const char *name = pi_json_get_str(obj, "name", "");
    const char *url = pi_json_get_str(obj, "url", "");
    snprintf(s->name, sizeof(s->name), "%s", name);
    snprintf(s->url, sizeof(s->url), "%s", url);
    /* The editor and the cloud config both name this field `fetch_interval_s`;
     * the older `fetch_interval` is still read so a stored body from an older
     * build is not rewritten with the default interval. */
    s->fetch_interval_s = (uint32_t)pi_json_get_int(
        obj, "fetch_interval_s",
        pi_json_get_int(obj, "fetch_interval", (long)s->fetch_interval_s));
    s->max_download =
        (uint32_t)pi_json_get_int(obj, "max_download", (long)s->max_download);
    s->batch_size = (uint16_t)pi_json_get_int(obj, "batch_size", s->batch_size);
    return 0;
}

/* True when one of the first `n` staged rows already claims `id`. New rows are
 * assigned ids in request order, so a row staged earlier must be skipped. */
static bool staged_has_id(const pi_source_t *staged, int n, uint16_t id)
{
    for (int i = 0; i < n; i++) {
        if (staged[i].source_id == id) {
            return true;
        }
    }
    return false;
}

int pi_sources_from_body(const char *body, const char **err)
{
    if (err) {
        *err = "internal";
    }
    if (body == NULL) {
        if (err) *err = "empty body";
        return -1;
    }
    /* The table is parsed through a pool sized for the worst case: one value
     * per key and per array slot, plus a text arena holding every decoded
     * string once. Both live in internal RAM for the duration of the request
     * and are freed before returning, so a huge or hostile body cannot pin
     * memory. */
    const size_t cap = PI_SOURCES_BODY_MAX;
    if (strlen(body) > cap) {
        if (err) *err = "source table too large";
        return -1;
    }
    pi_json_value_t *nodes = calloc(PI_SOURCES_JSON_NODES, sizeof(*nodes));
    char *arena = malloc(PI_SOURCES_ARENA_BYTES);
    pi_json_pool_t pool;
    if (nodes == NULL || arena == NULL) {
        free(nodes);
        free(arena);
        if (err) *err = "out of memory";
        return -1;
    }
    pi_json_init_ex(&pool, nodes, PI_SOURCES_JSON_NODES, arena,
                    PI_SOURCES_ARENA_BYTES);

    /* {"sources": [...]} is the documented shape; a bare array is accepted so
     * scripts can post the table directly. */
    const pi_json_value_t *root = pi_json_parse(&pool, body);
    if (root == NULL) {
        free(nodes);
        free(arena);
        if (err) *err = "body is not valid JSON";
        return -1;
    }
    const pi_json_value_t *arr = root;
    if (root->type == PI_JSON_OBJECT) {
        arr = pi_json_get(root, "sources");
    }
    if (arr == NULL || arr->type != PI_JSON_ARRAY) {
        free(nodes);
        free(arena);
        if (err) *err = "missing sources array";
        return -1;
    }

    /* Rows are staged first: the stored table is only replaced once every row
     * validated, so a bad edit cannot wipe a working configuration.
     * The staging array is heap-allocated, not stack: 16 rows x ~460 B is
     * ~7.4 KB, which blew the 10 KB httpd task stack on the first save and
     * corrupted whatever lived next to it (crash in esp_partition_next when
     * the following pi_store_flush wrote flash). */
    pi_source_t *staged = heap_caps_malloc(PI_MAX_SOURCES * sizeof(pi_source_t),
                                           MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (staged == NULL) {
        staged = malloc(PI_MAX_SOURCES * sizeof(pi_source_t));
    }
    if (staged == NULL) {
        free(nodes);
        free(arena);
        if (err) *err = "out of memory";
        return -1;
    }
    int n = 0;
    const char *why = NULL;
    for (const pi_json_value_t *row = arr->first_child; row != NULL;
         row = row->next_sibling, n++) {
        if (row->type != PI_JSON_OBJECT) {
            why = "row is not an object";
            break;
        }
        if (n >= PI_MAX_SOURCES) {
            why = "too many sources";
            break;
        }
        parse_row(row, &staged[n], n);
    }
    /* Ids are handed out only after every id the request itself carries is
     * known. A new row posts id 0 and gets the next id free in the stored table
     * *and* unused by any row of this same request. (The old code asked
     * pi_store_source_next_id() inside the parse loop, which answered with the
     * same value for every new row — the stored table is only replaced after
     * the loop — so the replace then failed as "duplicate source id". That is
     * the error the operator saw when adding a local source.) */
    if (why == NULL) {
        uint16_t next_id = pi_store_source_next_id();
        if (next_id == 0) {
            next_id = 1;
        }
        for (int i = 0; i < n; i++) {
            if (staged[i].source_id != 0) {
                continue;
            }
            /* At most PI_MAX_SOURCES ids are in use, so this cannot wrap. */
            while (staged_has_id(staged, n, next_id)) {
                next_id++;
            }
            staged[i].source_id = next_id++;
        }
        for (int i = 0; i < n; i++) {
            pi_source_sanitize(&staged[i]);
            why = pi_source_validate(&staged[i]);
            if (why != NULL) {
                break;
            }
        }
    }
    free(nodes);
    free(arena);
    if (why != NULL) {
        free(staged);
        if (err) *err = why;
        return -1;
    }

    const int stored = pi_store_sources_replace(staged, n);
    free(staged);
    if (stored < 0) {
        if (err) *err = "duplicate source id";
        return -1;
    }
    /* A row that was just dropped may have left a local_<id>.txt behind; ids
     * are never reused, so that file could never be read again. */
    pi_store_local_gc();
    if (!pi_store_flush()) {
        if (err) *err = "failed to write storage";
        return -1;
    }
    if (err) {
        *err = NULL;
    }
    return stored;
}

int pi_source_summary_json(const pi_source_t *s, char *out, size_t cap)
{
    if (s == NULL || out == NULL) {
        return -1;
    }
    const int n = snprintf(out, cap,
                           "{\"source_id\":%u,\"name\":\"%s\",\"status\":\"%s\","
                           "\"http_status\":%lu,\"nodes_last\":%lu,\"error\":\"%s\"}",
                           (unsigned)s->source_id, s->name,
                           pi_src_status_name(s->status),
                           (unsigned long)s->http_status,
                           (unsigned long)s->nodes_last, s->error);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}
