/*
 * ProxyInspector — cloud sync core (stage 4, p4).
 *
 * Pure C, no allocation, no ESP-IDF: the queue policy and the payload encoding
 * are host-tested (test_cloud.c). See cloud.h for the contracts.
 */
#include "proxyinsp/cloud.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "proxyinsp/json.h"

/* Shared JSON scratch for the three parse functions below. A pi_json_buf_t is
 * ~6.2 KB (128 value nodes + 2 KB text arena) — far too large for the task
 * stacks these parsers run on, so it lives in .bss once instead of on every
 * stack frame. The functions are only ever called from the single cloud task
 * (and, sequentially, from the host tests), so one shared buffer is enough;
 * pi_json_init() resets it on every entry. Not thread-safe by design: cloud.h
 * documents the whole module as single-task. */
static pi_json_buf_t s_json_scratch;

/* ------------------------------------------------------------------------- */
/* Queue                                                                      */
/* ------------------------------------------------------------------------- */

void pi_cloud_queue_init(pi_cloud_queue_t *q)
{
    if (q == NULL) {
        return;
    }
    memset(q, 0, sizeof(*q));
}

uint16_t pi_cloud_queue_len(const pi_cloud_queue_t *q)
{
    return q != NULL ? q->count : 0;
}

static pi_cloud_rec_t *slot_at(pi_cloud_queue_t *q, uint16_t offset)
{
    if (q == NULL || offset >= q->count) {
        return NULL;
    }
    return &q->recs[(q->head + offset) % PI_CLOUD_QUEUE_LEN];
}

static const pi_cloud_rec_t *cslot_at(const pi_cloud_queue_t *q, uint16_t offset)
{
    if (q == NULL || offset >= q->count) {
        return NULL;
    }
    return &q->recs[(q->head + offset) % PI_CLOUD_QUEUE_LEN];
}

/* Remove one record by index, preserving the order of the rest. The ring is
 * small enough that shifting in place is cheaper than a second buffer. */
static void remove_at(pi_cloud_queue_t *q, uint16_t offset)
{
    if (q == NULL || offset >= q->count) {
        return;
    }
    for (uint16_t i = offset; i + 1 < q->count; i++) {
        *slot_at(q, i) = *cslot_at(q, i + 1);
    }
    q->count--;
}

/* Drop every queued node record for `fp`: the cloud only needs the latest
 * statistics for a node, so a fresh record supersedes the pending one. */
static void drop_stats_records(pi_cloud_queue_t *q, uint32_t fp)
{
    for (uint16_t i = 0; i < q->count;) {
        const pi_cloud_rec_t *r = cslot_at(q, i);
        if (r != NULL && r->kind == PI_CLOUD_REC_STATS &&
            r->stats.fingerprint == fp) {
            remove_at(q, i);
            continue; /* the shifted record now sits at i */
        }
        i++;
    }
}

static bool push(pi_cloud_queue_t *q, const pi_cloud_rec_t *rec)
{
    if (q == NULL || rec == NULL) {
        return false;
    }
    if (q->count >= PI_CLOUD_QUEUE_LEN) {
        /* Full: drop the oldest record rather than the new one. The oldest is
         * the least interesting to the cloud, and dropping it keeps the queue
         * moving instead of pinning a stale backlog forever. */
        q->head = (uint16_t)((q->head + 1) % PI_CLOUD_QUEUE_LEN);
        q->count--;
        q->dropped++;
    }
    const uint16_t tail = (uint16_t)((q->head + q->count) % PI_CLOUD_QUEUE_LEN);
    q->recs[tail] = *rec;
    q->count++;
    return true;
}

bool pi_cloud_queue_stats(pi_cloud_queue_t *q, const pi_proxy_row_t *row,
                          uint32_t now_s)
{
    if (q == NULL || row == NULL) {
        return false;
    }
    drop_stats_records(q, row->fingerprint);
    pi_cloud_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.kind = PI_CLOUD_REC_STATS;
    rec.queued_at = now_s;
    rec.seq = ++q->seq;
    rec.stats = *row;
    return push(q, &rec);
}

bool pi_cloud_queue_check(pi_cloud_queue_t *q, const pi_check_record_t *r,
                          uint32_t now_s)
{
    if (q == NULL || r == NULL) {
        return false;
    }
    pi_cloud_rec_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.kind = PI_CLOUD_REC_CHECK;
    rec.queued_at = now_s;
    rec.seq = ++q->seq;
    rec.check = *r;
    return push(q, &rec);
}

bool pi_cloud_queue_has(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind)
{
    for (uint16_t i = 0; i < pi_cloud_queue_len(q); i++) {
        const pi_cloud_rec_t *r = cslot_at(q, i);
        if (r != NULL && r->kind == (uint8_t)kind) {
            return true;
        }
    }
    return false;
}

uint16_t pi_cloud_batch_ready(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                             uint16_t threshold, uint32_t min_interval_s,
                             uint32_t now_s)
{
    if (q == NULL) {
        return 0;
    }
    /* Threshold gate: with a 10-record setting the device must not talk to the
     * server at all until the 10th record exists. That is the whole point of
     * the setting (free-tier quota), so it is checked before anything else. */
    uint16_t th = threshold;
    if (th < PI_CLOUD_BATCH_MIN) {
        th = PI_CLOUD_BATCH_MIN;
    }
    if (th > PI_CLOUD_BATCH_MAX) {
        th = PI_CLOUD_BATCH_MAX;
    }
    const uint16_t have = pi_cloud_batch_size(q, kind, PI_CLOUD_BATCH_MAX, now_s);
    if (have < th) {
        return 0;
    }
    /* Interval gate: whichever the operator set (threshold or minimum gap)
     * holds the request back. */
    uint32_t gap = min_interval_s;
    if (gap > PI_CLOUD_MIN_INTERVAL_MAX_S) {
        gap = PI_CLOUD_MIN_INTERVAL_MAX_S;
    }
    if (gap > 0 && q->sent_once && (int32_t)(now_s - (q->last_ok + gap)) < 0) {
        return 0;
    }
    /* Send the whole backlog in one request, never more than the server's
     * per-request maximum. */
    return have;
}

uint32_t pi_cloud_backoff_s(uint8_t failed)
{
    if (failed == 0) {
        return 0;
    }
    uint32_t s = PI_CLOUD_BACKOFF_BASE_S;
    for (uint8_t i = 1; i < failed && s < PI_CLOUD_BACKOFF_MAX_S; i++) {
        s *= 2u;
    }
    return s > PI_CLOUD_BACKOFF_MAX_S ? PI_CLOUD_BACKOFF_MAX_S : s;
}

uint16_t pi_cloud_batch_size(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                             uint16_t configured, uint32_t now_s)
{
    if (q == NULL) {
        return 0;
    }
    /* Backoff is queue-wide: while the server is failing there is no point in
     * walking every record of both kinds. */
    if ((int32_t)(now_s - q->next_due) < 0) {
        return 0;
    }
    uint16_t cap = configured;
    if (cap < PI_CLOUD_BATCH_MIN) {
        cap = PI_CLOUD_BATCH_MIN;
    }
    if (cap > PI_CLOUD_BATCH_MAX) {
        cap = PI_CLOUD_BATCH_MAX;
    }
    uint16_t n = 0;
    for (uint16_t i = 0; i < q->count && n < cap; i++) {
        const pi_cloud_rec_t *r = cslot_at(q, i);
        if (r != NULL && r->kind == (uint8_t)kind) {
            n++;
        }
    }
    return n;
}

uint16_t pi_cloud_queue_result(pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                               uint16_t sent, bool ok, bool retryable,
                               uint32_t now_s)
{
    if (q == NULL || sent == 0) {
        return 0;
    }
    uint16_t removed = 0;

    if (ok || !retryable) {
        /* Sent, or permanently rejected: both leave the queue. A rejected
         * payload is dropped rather than retried forever (the server said no,
         * and a malformed row must not block every record behind it). */
        for (uint16_t i = 0; i < q->count && removed < sent;) {
            const pi_cloud_rec_t *r = cslot_at(q, i);
            if (r != NULL && r->kind == (uint8_t)kind) {
                remove_at(q, i);
                removed++;
                continue;
            }
            i++;
        }
        if (ok) {
            q->streak = 0;
            q->next_due = 0;
            q->last_ok = now_s;
            q->sent_once = true;
        }
        return removed;
    }

    /* Transient failure: count an attempt on the records we tried to send and
     * drop those that exhausted the budget. */
    for (uint16_t i = 0; i < q->count && removed < sent;) {
        pi_cloud_rec_t *r = slot_at(q, i);
        if (r == NULL || r->kind != (uint8_t)kind) {
            i++;
            continue;
        }
        if (r->attempts < 0xFF) {
            r->attempts++;
        }
        if (r->attempts >= PI_CLOUD_MAX_ATTEMPTS) {
            remove_at(q, i);
            removed++;
            q->dropped++;
            continue;
        }
        i++;
    }
    if (q->streak < 0xFF) {
        q->streak++;
    }
    q->next_due = now_s + pi_cloud_backoff_s(q->streak);
    return removed;
}

/* ------------------------------------------------------------------------- */
/* Encoding                                                                   */
/* ------------------------------------------------------------------------- */

/* Append a decoded JSON string, escaping only what JSON requires. Names and
 * reasons are short and ASCII-safe by construction, but a protocol name or a
 * reason string reaching the payload from a future source must never break it. */
static int put_str(char *out, size_t cap, size_t at, const char *s)
{
    size_t o = at;
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '"';
    for (const char *p = s != NULL ? s : ""; *p; p++) {
        const unsigned char c = (unsigned char)*p;
        const char *esc = NULL;
        char buf[8];
        if (c == '"') {
            esc = "\\\"";
        } else if (c == '\\') {
            esc = "\\\\";
        } else if (c < 0x20 || c == 0x7F) {
            snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)c);
            esc = buf;
        }
        if (esc != NULL) {
            const size_t n = strlen(esc);
            if (o + n + 2 >= cap) {
                return -1;
            }
            memcpy(out + o, esc, n);
            o += n;
            continue;
        }
        if (o + 2 >= cap) {
            return -1;
        }
        out[o++] = (char)c;
    }
    if (o + 1 >= cap) {
        return -1;
    }
    out[o++] = '"';
    out[o] = '\0';
    return (int)o;
}

static int put_fmt(char *out, size_t cap, size_t at, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static int put_fmt(char *out, size_t cap, size_t at, const char *fmt, ...)
{
    if (at >= cap) {
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(out + at, cap - at, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - at) {
        return -1;
    }
    return (int)(at + (size_t)n);
}

static int encode_stats(char *out, size_t cap, size_t at,
                       const pi_cloud_rec_t *r, bool first)
{
    const pi_proxy_row_t *k = &r->stats;
    int o = put_fmt(out, cap, at,
                    "%s{\"fingerprint\":\"%08x\",\"protocol\":\"%s\","
                    "\"state\":\"%s\",\"latency_ms\":%u,\"success\":%u,"
                    "\"fail\":%u,\"source_id\":%u,\"first_seen\":%u,"
                    "\"last_seen\":%u,\"last_check\":%u,\"config_crc\":\"%08x\","
                    "\"seq\":%u}",
                    first ? "" : ",", (unsigned)k->fingerprint,
                    pi_protocol_name((pi_protocol_t)k->kind),
                    pi_check_state_name((pi_check_state_t)k->state),
                    (unsigned)k->latency_ms, (unsigned)k->success_count,
                    (unsigned)k->fail_count, (unsigned)k->source_id,
                    (unsigned)k->first_seen, (unsigned)k->last_seen,
                    (unsigned)k->last_check, (unsigned)k->config_crc,
                    (unsigned)r->seq);
    return o;
}

static int encode_check(char *out, size_t cap, size_t at,
                        const pi_cloud_rec_t *r, bool first)
{
    const pi_check_record_t *c = &r->check;
    int o = put_fmt(out, cap, at,
                    "%s{\"fingerprint\":\"%08x\",\"protocol\":\"%s\","
                    "\"checked_at\":%u,\"latency_ms\":%u,\"state\":\"%s\","
                    "\"level\":%u,\"reach\":\"%s\",\"via\":\"%s\","
                    "\"checker\":",
                    first ? "" : ",", (unsigned)c->fingerprint,
                    pi_protocol_name((pi_protocol_t)c->protocol),
                    (unsigned)c->checked_at, (unsigned)c->latency_ms,
                    pi_check_state_name((pi_check_state_t)c->state),
                    (unsigned)c->level,
                    pi_check_reach_name((pi_check_reach_t)c->reach),
                    pi_check_via_name((pi_check_via_t)c->via));
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, c->checker_version);
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"reason\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, c->reason);
    if (o < 0) {
        return -1;
    }
    return put_fmt(out, cap, (size_t)o, ",\"seq\":%u}", (unsigned)r->seq);
}

int pi_cloud_encode_batch(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                          uint16_t max_records, const char *device,
                          char *out, size_t cap, uint16_t *sent)
{
    if (sent != NULL) {
        *sent = 0;
    }
    if (q == NULL || out == NULL || cap < 64) {
        return -1;
    }

    const char *key = kind == PI_CLOUD_REC_STATS ? "nodes" : "checks";
    int o = put_fmt(out, cap, 0, "{\"device\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, device != NULL ? device : "");
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"kind\":\"%s\",\"%s\":[", key, key);
    if (o < 0) {
        return -1;
    }

    uint16_t n = 0;
    for (uint16_t i = 0; i < q->count && n < max_records; i++) {
        const pi_cloud_rec_t *r = cslot_at(q, i);
        if (r == NULL || r->kind != (uint8_t)kind) {
            continue;
        }
        const int w = kind == PI_CLOUD_REC_STATS ? encode_stats(out, cap, (size_t)o, r, n == 0)
                                                : encode_check(out, cap, (size_t)o, r, n == 0);
        if (w < 0) {
            /* This record does not fit. Stop here and send what we have; the
             * caller repeats with the remainder on the next pass. */
            break;
        }
        o = w;
        n++;
    }

    if (n == 0) {
        /* Nothing fit: report "-1" so the caller can grow the buffer (or
         * shrink the batch) instead of posting an empty array forever. */
        return -1;
    }

    o = put_fmt(out, cap, (size_t)o, "]}");
    if (o < 0) {
        return -1;
    }
    if (sent != NULL) {
        *sent = n;
    }
    return o;
}

/* ------------------------------------------------------------------------- */
/* Upload payload v2 (save + delete in one request)                           */
/* ------------------------------------------------------------------------- */

int pi_cloud_encode_write(const pi_cloud_queue_t *q, pi_cloud_rec_kind_t kind,
                          uint16_t max_records, const char *device,
                          uint32_t request_seq, const pi_cloud_del_t *del,
                          uint16_t del_count, char *out, size_t cap,
                          uint16_t *sent)
{
    if (sent != NULL) {
        *sent = 0;
    }
    if (q == NULL || out == NULL || cap < 96) {
        return -1;
    }

    /* Two-pass on purpose: the record array is rendered into the tail of the
     * buffer so that the delete list can be appended after it without knowing
     * its size up front. The list is bounded (PI_CLOUD_DEL_MAX x ~40 B), so a
     * fixed reservation keeps this allocation-free. */
    const size_t del_cap = (size_t)PI_CLOUD_DEL_MAX * 48u + 16u;
    if (cap <= del_cap + 64u) {
        return -1;
    }
    const size_t rec_cap = cap - del_cap;

    const char *key = kind == PI_CLOUD_REC_STATS ? "nodes" : "checks";
    int o = put_fmt(out, rec_cap, 0,
                    "{\"v\":2,\"device\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, rec_cap, (size_t)o, device != NULL ? device : "");
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, rec_cap, (size_t)o,
                ",\"seq\":%u,\"kind\":\"%s\",\"count\":",
                (unsigned)request_seq, key);
    if (o < 0) {
        return -1;
    }
    /* `count` is written after the records are rendered; remember where. */
    const size_t count_at = (size_t)o;
    o = put_fmt(out, rec_cap, count_at, "0,\"records\":[");
    if (o < 0) {
        return -1;
    }

    uint16_t n = 0;
    for (uint16_t i = 0; i < q->count && n < max_records; i++) {
        const pi_cloud_rec_t *r = cslot_at(q, i);
        if (r == NULL || r->kind != (uint8_t)kind) {
            continue;
        }
        const int w = kind == PI_CLOUD_REC_STATS ? encode_stats(out, rec_cap, (size_t)o, r, n == 0)
                                                : encode_check(out, rec_cap, (size_t)o, r, n == 0);
        if (w < 0) {
            break; /* this record does not fit; send what we have */
        }
        o = w;
        n++;
    }
    if (n == 0) {
        return -1;
    }

    /* Patch the count: it is what lets the server validate before parsing. */
    char cnt[8];
    const int cl = snprintf(cnt, sizeof(cnt), "%u", (unsigned)n);
    if (cl <= 0 || count_at + (size_t)cl > (size_t)o) {
        return -1;
    }
    memmove(out + count_at + (size_t)cl, out + count_at,
            (size_t)o - count_at);
    memcpy(out + count_at, cnt, (size_t)cl);
    o += cl;

    o = put_fmt(out, cap, (size_t)o, "]");
    if (o < 0) {
        return -1;
    }

    uint16_t d = 0;
    if (del != NULL) {
        for (uint16_t i = 0; i < del_count && d < PI_CLOUD_DEL_MAX; i++) {
            o = put_fmt(out, cap, (size_t)o,
                        "%s{\"fingerprint\":\"%08x\",\"before\":%u}",
                        d == 0 ? ",\"delete\":[" : ",",
                        (unsigned)del[i].fingerprint, (unsigned)del[i].before);
            if (o < 0) {
                return -1;
            }
            d++;
        }
        if (d > 0) {
            o = put_fmt(out, cap, (size_t)o, "]");
            if (o < 0) {
                return -1;
            }
        }
    }

    o = put_fmt(out, cap, (size_t)o, "}");
    if (o < 0) {
        return -1;
    }
    if (sent != NULL) {
        *sent = n;
    }
    return o;
}

/* Find `"ok"` at the top level of a response object. Deliberately narrow: the
 * only thing the device needs from a write response is the confirmation bit,
 * so it does not pull in the JSON parser (and its 6 KB scratch buffer) for it. */
bool pi_cloud_resp_ok(const char *body)
{
    if (body == NULL) {
        return false;
    }
    for (const char *p = body; *p != '\0'; p++) {
        if (*p != '"') {
            continue;
        }
        if (strncmp(p, "\"ok\"", 4) != 0) {
            continue;
        }
        const char *q = p + 4;
        while (*q == ' ' || *q == '\t') {
            q++;
        }
        if (*q != ':') {
            continue;
        }
        q++;
        while (*q == ' ' || *q == '\t') {
            q++;
        }
        /* Only an explicit `true` confirms; `false`, `1`, `"true"` and a
         * truncated body all mean "not confirmed". */
        return strncmp(q, "true", 4) == 0;
    }
    return false;
}

pi_cloud_send_t pi_cloud_classify_response(int http_status, bool network_ok,
                                           const char *body)
{
    const pi_cloud_send_t base = pi_cloud_classify_status(http_status, network_ok);
    if (base != PI_CLOUD_SEND_OK) {
        return base;
    }
    /* 2xx: the body decides. An unconfirmed 200 is treated as a permanent
     * refusal so a server that never answers `ok:true` cannot wedge the queue
     * with a batch it silently keeps rejecting. */
    return pi_cloud_resp_ok(body) ? PI_CLOUD_SEND_OK : PI_CLOUD_SEND_DROP;
}

/* ------------------------------------------------------------------------- */
/* Status classification                                                      */
/* ------------------------------------------------------------------------- */

pi_cloud_send_t pi_cloud_classify_status(int http_status, bool network_ok)
{
    if (!network_ok) {
        return PI_CLOUD_SEND_RETRY;
    }
    if (http_status >= 200 && http_status < 300) {
        return PI_CLOUD_SEND_OK;
    }
    if (http_status == 408 || http_status == 425 || http_status == 429) {
        return PI_CLOUD_SEND_RETRY;
    }
    if (http_status >= 500 && http_status < 600) {
        return PI_CLOUD_SEND_RETRY;
    }
    if (http_status == 0) {
        return PI_CLOUD_SEND_RETRY;
    }
    return PI_CLOUD_SEND_DROP;
}

const char *pi_cloud_send_name(pi_cloud_send_t r)
{
    switch (r) {
    case PI_CLOUD_SEND_OK:
        return "ok";
    case PI_CLOUD_SEND_RETRY:
        return "retry";
    case PI_CLOUD_SEND_DROP:
        return "drop";
    }
    return "?";
}

/* ------------------------------------------------------------------------- */
/* Configuration pull                                                         */
/* ------------------------------------------------------------------------- */

void pi_cloud_cfg_init(pi_cloud_cfg_t *c)
{
    if (c == NULL) {
        return;
    }
    memset(c, 0, sizeof(*c));
    c->retest_on_fail = 0xFF;
}

static uint32_t clamp_u32(long v, uint32_t lo, uint32_t hi)
{
    if (v <= 0) {
        return lo;
    }
    const uint32_t u = (uint32_t)v;
    return u < lo ? lo : (u > hi ? hi : u);
}

/* Reads an optional unsigned field: absent or non-numeric leaves `*out`
 * untouched and does not count as applied. */
static bool take_u32(const pi_json_value_t *obj, const char *key, uint32_t lo,
                     uint32_t hi, uint32_t *out, size_t *applied)
{
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_NUMBER) {
        return false;
    }
    const long n = (long)v->number;
    if (n <= 0 && lo > 0) {
        /* An explicit 0 means "leave it alone" for the zeroable fields; a
         * field with a non-zero floor is clamped up instead of ignored. */
        *out = lo;
    } else {
        *out = clamp_u32(n, lo, hi);
    }
    if (applied != NULL) {
        (*applied)++;
    }
    return true;
}

bool pi_cloud_parse_config(const char *body, pi_cloud_cfg_t *cfg,
                           size_t *applied)
{
    if (applied != NULL) {
        *applied = 0;
    }
    if (body == NULL || cfg == NULL) {
        return false;
    }

    pi_json_init(&s_json_scratch);
    pi_json_value_t *root = pi_json_parse(&s_json_scratch.pool, body);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        return false;
    }

    /* A server that says "ok":false is a refusal, not a config. Treating it as
     * one would silently apply a defaulted struct. */
    const pi_json_value_t *ok = pi_json_get(root, "ok");
    if (ok != NULL && ok->type == PI_JSON_BOOL && !ok->boolean) {
        return false;
    }

    size_t n = 0;
    const pi_json_value_t *conf = pi_json_get(root, "config");
    if (conf != NULL && conf->type == PI_JSON_OBJECT) {
        uint32_t v = 0;
        if (take_u32(conf, "batch_size", PI_BATCH_MIN, PI_BATCH_MAX, &v, &n)) {
            cfg->batch_size = (uint16_t)v;
        }
        if (take_u32(conf, "check_concurrency", PI_CLOUD_CONCURRENCY_MIN,
                     PI_CLOUD_CONCURRENCY_MAX, &v, &n)) {
            cfg->check_concurrency = (uint16_t)v;
        }
        if (take_u32(conf, "check_timeout_ms", PI_CLOUD_TIMEOUT_MIN_MS,
                     PI_CLOUD_TIMEOUT_MAX_MS, &v, &n)) {
            cfg->check_timeout_ms = (uint16_t)v;
        }
        if (take_u32(conf, "retest_interval_min", PI_CLOUD_RETEST_MIN_S / 60u,
                     PI_CLOUD_RETEST_MAX_S / 60u, &v, &n)) {
            cfg->retest_interval_min = (uint16_t)v;
        }
        if (take_u32(conf, "batch_upload_size", PI_CLOUD_UPLOAD_MIN,
                     PI_CLOUD_UPLOAD_MAX, &v, &n)) {
            cfg->batch_upload_size = (uint16_t)v;
        }
        if (take_u32(conf, "sync_interval_s", PI_CLOUD_SYNC_MIN_S,
                     PI_CLOUD_SYNC_MAX_S, &v, &n)) {
            cfg->sync_interval_s = v;
        }
        if (take_u32(conf, "max_retry", 0, PI_CLOUD_RETRY_MAX, &v, &n)) {
            cfg->max_retry = (uint16_t)v;
        }
        const pi_json_value_t *rof = pi_json_get(conf, "retest_on_fail");
        if (rof != NULL && rof->type == PI_JSON_BOOL) {
            cfg->retest_on_fail = rof->boolean ? 1u : 0u;
            n++;
        }
    }

    const pi_json_value_t *ver = pi_json_get(root, "version");
    if (ver != NULL && ver->type == PI_JSON_NUMBER && ver->number > 0) {
        cfg->version = (uint32_t)ver->number;
    }
    /* An empty config block ("config":{}) still applies (nothing changes),
     * which is different from a body we could not understand. */
    if (applied != NULL) {
        *applied = n;
    }
    return true;
}

int pi_cloud_parse_sources(const char *body, pi_source_t *out, size_t max)
{
    if (body == NULL || out == NULL || max == 0) {
        return -1;
    }

    pi_json_init(&s_json_scratch);
    pi_json_value_t *root = pi_json_parse(&s_json_scratch.pool, body);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        return -1;
    }
    const pi_json_value_t *arr = pi_json_get(root, "sources");
    if (arr == NULL || arr->type != PI_JSON_ARRAY) {
        return -1; /* "leave the table alone" */
    }

    int written = 0;
    for (const pi_json_value_t *it = arr->first_child; it != NULL;
         it = it->next_sibling) {
        if ((size_t)written >= max) {
            break; /* the device table has a documented size; extra rows lost */
        }
        if (it->type != PI_JSON_OBJECT) {
            continue;
        }

        const char *url = pi_json_get_str(it, "url", NULL);
        if (url == NULL || url[0] == '\0') {
            continue; /* a source without a URL is unusable by construction */
        }

        pi_source_t s;
        const long id = pi_json_get_int(it, "source_id", 0);
        /* Ids must be 1..65535 and unique: a duplicate is skipped, so the table
         * never holds two rows that the fetch loop would both walk. */
        uint16_t sid = (id > 0 && id <= 0xFFFF) ? (uint16_t)id : 0;
        if (sid == 0) {
            uint16_t next = 1;
            for (int i = 0; i < written; i++) {
                if (out[i].source_id >= next) {
                    next = (uint16_t)(out[i].source_id + 1);
                }
            }
            sid = next;
        } else {
            bool dup = false;
            for (int i = 0; i < written; i++) {
                if (out[i].source_id == sid) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                continue;
            }
        }

        pi_source_defaults(&s, sid);
        snprintf(s.name, sizeof(s.name), "%s",
                 pi_json_get_str(it, "name", "cloud"));
        snprintf(s.url, sizeof(s.url), "%s", url);
        s.enabled = pi_json_get_bool(it, "enabled", true);
        const char *type = pi_json_get_str(it, "type", "online");
        s.type = pi_src_type_parse(type);
        s.parser = 0; /* format is always auto-detected */
        const long prio = pi_json_get_int(it, "priority", 0);
        s.priority = (uint8_t)(prio < 0 ? 0 : (prio > 255 ? 255 : prio));
        const long fi = pi_json_get_int(it, "fetch_interval_s", 0);
        if (fi > 0) {
            s.fetch_interval_s = (uint32_t)fi;
        }
        const long md = pi_json_get_int(it, "max_download", 0);
        if (md > 0) {
            s.max_download = (uint32_t)md;
        }
        const long bs = pi_json_get_int(it, "batch_size", 0);
        if (bs > 0) {
            s.batch_size = (uint16_t)clamp_u32(bs, PI_BATCH_MIN, PI_BATCH_MAX);
        }

        pi_source_sanitize(&s);
        if (pi_source_validate(&s) != NULL) {
            continue; /* a bad row is skipped, never fatal for the rest */
        }
        out[written++] = s;
    }
    return written;
}

/* ------------------------------------------------------------------------- */
/* Cloud-side check results                                                   */
/* ------------------------------------------------------------------------- */

pi_result_t pi_cloud_result_from_name(const char *name)
{
    if (name == NULL) {
        return PI_RESULT_REMOTE_ERROR;
    }
    /* The worker reports the device vocabulary back (`state`), so this is a
     * straight name lookup; an unknown name must never read as success. */
    static const struct {
        const char *name;
        pi_result_t r;
    } MAP[] = {
        {"ok", PI_RESULT_OK},
        {"valid", PI_RESULT_OK},
        {"unsupported", PI_RESULT_UNSUPPORTED},
        {"config_error", PI_RESULT_CONFIG_ERROR},
        {"dns_error", PI_RESULT_DNS_ERROR},
        {"connect_error", PI_RESULT_CONNECT_ERROR},
        {"network_error", PI_RESULT_CONNECT_ERROR},
        {"device_offline", PI_RESULT_DEVICE_OFFLINE},
        {"timeout", PI_RESULT_TIMEOUT},
        {"tls_error", PI_RESULT_TLS_ERROR},
        {"tls_untrusted", PI_RESULT_TLS_UNTRUSTED},
        {"auth_failed", PI_RESULT_AUTH_FAILED},
        {"protocol_error", PI_RESULT_PROTOCOL_ERROR},
        {"proxy_error", PI_RESULT_PROXY_ERROR},
        {"remote_error", PI_RESULT_REMOTE_ERROR},
        {"invalid", PI_RESULT_PROXY_ERROR},
        {"retest", PI_RESULT_PROXY_ERROR},
        {"out_of_memory", PI_RESULT_TOO_MANY},
    };
    for (size_t i = 0; i < sizeof(MAP) / sizeof(MAP[0]); i++) {
        if (strcmp(MAP[i].name, name) == 0) {
            return MAP[i].r;
        }
    }
    return PI_RESULT_REMOTE_ERROR;
}

int pi_cloud_parse_results(const char *body, pi_cloud_result_t *out, size_t max)
{
    if (body == NULL || out == NULL || max == 0) {
        return -1;
    }

    pi_json_init(&s_json_scratch);
    pi_json_value_t *root = pi_json_parse(&s_json_scratch.pool, body);
    if (root == NULL || root->type != PI_JSON_OBJECT) {
        return -1;
    }
    const pi_json_value_t *arr = pi_json_get(root, "results");
    if (arr == NULL || arr->type != PI_JSON_ARRAY) {
        return -1; /* "nothing to merge" is a well-formed empty array, not this */
    }

    int written = 0;
    for (const pi_json_value_t *it = arr->first_child; it != NULL;
         it = it->next_sibling) {
        if ((size_t)written >= max) {
            break; /* bounded like every other table on the device */
        }
        if (it->type != PI_JSON_OBJECT) {
            continue;
        }
        /* Only cloud-originated rows are merged: a result the device itself
         * produced would otherwise be applied a second time through this path. */
        const char *via = pi_json_get_str(it, "via", NULL);
        if (via == NULL || strcmp(via, "cloud") != 0) {
            continue;
        }
        /* The fingerprint is a full 32-bit CRC: its top bit is set for ~half
         * of all nodes. Route it through the JSON number (double) instead of
         * the signed long of pi_json_get_int, or every value >= 2^31 would
         * compare negative there and be silently dropped. */
        const pi_json_value_t *fpv = pi_json_get(it, "fingerprint");
        double fpnum = 0.0;
        if (fpv == NULL || fpv->type != PI_JSON_NUMBER) {
            continue; /* a row with no usable identity is not mergeable */
        }
        fpnum = fpv->number;
        if (fpnum < 1.0 || fpnum > 4294967295.0 ||
            fpnum != (double)(uint32_t)fpnum) {
            continue; /* not an integral uint32: cannot be a CRC */
        }

        pi_cloud_result_t r;
        memset(&r, 0, sizeof(r));
        r.fingerprint = (uint32_t)fpnum;
        r.via = PI_CHECK_VIA_CLOUD;
        r.result = pi_cloud_result_from_name(pi_json_get_str(it, "state", NULL));
        r.state = (uint8_t)pi_check_state_for(r.result);
        const long lat = pi_json_get_int(it, "latency_ms", 0);
        r.latency_ms = lat > 0 ? (uint32_t)lat : 0;
        const long at = pi_json_get_int(it, "checked_at", 0);
        r.checked_at = at > 0 ? (uint32_t)at : 0;
        snprintf(r.reason, sizeof(r.reason), "%s", pi_json_get_str(it, "reason", ""));
        out[written++] = r;
    }
    return written;
}

/* ------------------------------------------------------------------------- */
/* Heartbeat                                                                  */
/* ------------------------------------------------------------------------- */

int pi_cloud_encode_heartbeat(const pi_cloud_heartbeat_t *hb, char *out,
                              size_t cap)
{
    if (hb == NULL || out == NULL) {
        return -1;
    }
    int o = put_fmt(out, cap, 0, "{\"device\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, hb->device);
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"uptime_s\":%u", (unsigned)hb->uptime_s);
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"fw\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, hb->firmware);
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"ip\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, hb->ip);
    if (o < 0) {
        return -1;
    }
    o = put_fmt(out, cap, (size_t)o, ",\"state\":");
    if (o < 0) {
        return -1;
    }
    o = put_str(out, cap, (size_t)o, hb->state);
    if (o < 0) {
        return -1;
    }
    return put_fmt(out, cap, (size_t)o,
                   ",\"rssi\":%d,\"heap_kb\":%u,\"nodes_total\":%u,"
                   "\"nodes_valid\":%u,\"queue\":%u,\"sources\":%u,"
                   "\"cfg_version\":%u}",
                   hb->rssi, (unsigned)hb->heap_kb,
                   (unsigned)hb->nodes_total, (unsigned)hb->nodes_valid,
                   (unsigned)hb->queue, (unsigned)hb->sources,
                   (unsigned)hb->cfg_version);
}

