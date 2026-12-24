/* Subscription container parsing (stage 2).
 *
 * A data source body arrives as one of:
 *   TXT/LIST  one node URI per line, '#' profile headers ignored
 *   BASE64    the whole body is base64 of a TXT body (whitespace/padding ok)
 *   JSON      an array of URIs, {"nodes": [...]} or {"outbounds": [{...}]}
 *   YAML      "proxies:" / "proxy:" list (or a bare list), '-' per entry
 *   AUTO      sniff the above: Content-Type hint first, then the body
 *
 * Feeding is streaming and allocation-free in the steady state: the caller
 * pushes body chunks with ni_subparse_feed() and finishes with
 * ni_subparse_finish(). Lines are buffered up to NI_SUBPARSE_LINE_MAX bytes;
 * a longer entry is truncated and counted as one CONFIG_ERROR instead of
 * aborting the whole source. JSON/YAML bodies are collected in a larger
 * buffer (NI_SUBPARSE_BODY_MAX) because Clash-style entries span several
 * physical lines; on the device that buffer lives in PSRAM.
 *
 * Counters mirror PRD §10.1 "累计解析节点": every entry the parser looked at
 * lands in exactly one status bucket, and the buckets sum to `candidates`.
 */
#ifndef NODEINSP_SUBPARSE_H
#define NODEINSP_SUBPARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/node.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NI_SUBPARSE_LINE_MAX 4096
/* Body cap for JSON/YAML only. */
#define NI_SUBPARSE_BODY_MAX (48u * 1024u)
/* Bytes buffered before deciding the format when no line break showed up. */
#define NI_SUBPARSE_SNIFF_MAX 256u

typedef enum {
    NI_SUB_FMT_UNKNOWN = 0, /* AUTO: sniff */
    NI_SUB_FMT_TXT,
    NI_SUB_FMT_BASE64,
    NI_SUB_FMT_JSON,
    NI_SUB_FMT_YAML,
} ni_sub_format_t;

/* Entry classification, returned by ni_subparse_classify_line(). */
typedef enum {
    NI_SUB_ENTRY_DROP = 0, /* header, comment, blank, prose */
    NI_SUB_ENTRY_NODE,     /* scheme://... : hand to ni_node_parse_line */
} ni_sub_entry_t;

typedef struct {
    ni_sub_format_t format; /* UNKNOWN = AUTO */
    unsigned line_max;      /* 0 = NI_SUBPARSE_LINE_MAX */
    unsigned body_max;      /* 0 = NI_SUBPARSE_BODY_MAX (JSON/YAML only) */
    bool forward_unsupported; /* send UNSUPPORTED entries to the sink (off by
                               * default: they still count in the stats) */
} ni_subparse_cfg_t;

/* Called once per parsed node. `line` is the raw entry text (not
 * NUL-terminated) so it can be cached for later re-parsing. Returning false
 * stops the feed (a full batch). */
typedef bool (*ni_subparse_sink_t)(void *ud, const ni_node_t *node,
                                   const char *line, size_t len);

typedef struct {
    /* status buckets; these sum to `candidates` */
    uint32_t ok;
    uint32_t unsupported;
    uint32_t config_error;
    uint32_t not_target;
    uint32_t unknown;
    /* bookkeeping */
    uint32_t candidates;   /* entries the node parser saw */
    uint32_t too_long;     /* oversized entries (subset of config_error) */
    uint32_t duplicates;   /* identical raw line twice in this source */
    uint32_t ignored;      /* headers, comments, prose (not node entries) */
    uint32_t body_capped;  /* JSON/YAML body hit body_max */
    ni_sub_format_t format; /* detected/selected format */
    uint64_t bytes;        /* body bytes consumed */
} ni_subparse_stats_t;

/* Internal state; use the functions below. */
typedef struct {
    ni_subparse_cfg_t cfg;
    ni_sub_format_t format;
    bool head_done;
    /* AUTO detection waits for a full first line (or the limit below) so a
     * chunk boundary in the middle of "proxies:" cannot mislead the sniffer. */
    char head[NI_SUBPARSE_SNIFF_MAX];
    size_t head_len;
    bool done;
    bool stopped;
    ni_subparse_sink_t sink;
    void *sink_ud;
    ni_subparse_stats_t stats;
    uint32_t *seen;        /* open-addressed CRC-32 set */
    uint32_t seen_cap;     /* power of two; 0 = disabled */
    uint32_t seen_used;
    uint32_t dedup_limit;
    char *buf;             /* caller-owned line buffer */
    size_t buf_len;
    size_t buf_cap;
    bool buf_overflow;
    char *body;            /* JSON/YAML collector (malloc, lazy) */
    size_t body_len;
    size_t body_cap;
    uint32_t b64_acc;      /* streaming base64 decoder */
    int b64_bits;
    bool in_fence;         /* inside a ``` / ~~~ markdown code block (TXT) */
} ni_subparse_t;

/* Prepare for a new body. `buf`/`buf_cap` must hold cfg.line_max (or
 * NI_SUBPARSE_LINE_MAX) bytes. `dedup_limit` 0 disables intra-source
 * duplicate detection; a non-zero limit sizes the hash table (rounded up to a
 * power of two). Returns false when `buf` is too small. */
bool ni_subparse_init(ni_subparse_t *s, const ni_subparse_cfg_t *cfg, char *buf,
                      size_t buf_cap, uint32_t dedup_limit,
                      ni_subparse_sink_t sink, void *ud);

/* Feed a chunk. Returns false only when the sink asked to stop; malformed or
 * unsupported data never fails the feed. */
bool ni_subparse_feed(ni_subparse_t *s, const char *data, size_t len);

/* Flush the trailing entry and parse the collected JSON/YAML body.
 * Idempotent; call before reading the stats. */
void ni_subparse_finish(ni_subparse_t *s);

/* Release allocations. Safe on a zeroed struct; the line buffer belongs to
 * the caller and is not freed. */
void ni_subparse_close(ni_subparse_t *s);

const char *ni_sub_format_name(ni_sub_format_t f);

/* Map a Content-Type header onto a body format; UNKNOWN lets the body decide. */
ni_sub_format_t ni_sub_format_from_content_type(const char *ct);

/* One-shot classification of a single line, sharing the exact rules the feed
 * uses. Used by tests and by callers that walk a body themselves. On
 * NI_SUB_ENTRY_NODE the trimmed text is in out / out_len. */
ni_sub_entry_t ni_subparse_classify_line(const char *line, size_t len,
                                         const char **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_SUBPARSE_H */
