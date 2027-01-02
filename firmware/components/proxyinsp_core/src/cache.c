#include "proxyinsp/cache.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "proxyinsp/node.h"
#include "proxyinsp/subparse.h"

/* strnlen() is POSIX.1-2008, not ISO C11, so glibc keeps it undeclared under
 * `-std=c11` (no _POSIX_C_SOURCE); MinGW/w64devkit exposes it by default, which
 * is why the host build passed locally but failed on the Linux CI image. Provide
 * the bounded scan ourselves so the core stays strict-C11 clean everywhere. */
static size_t pi_strnlen(const char *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n] != '\0') {
        n++;
    }
    return n;
}

/* ------------------------------------------------------------------------- */
/* names                                                                      */
/* ------------------------------------------------------------------------- */

const char *pi_src_type_name(uint8_t t)
{
    switch (t) {
    case PI_SRC_TYPE_LOCAL: return "local";
    case PI_SRC_TYPE_ONLINE:
    default: return "online";
    }
}

const char *pi_src_status_name(uint8_t s)
{
    switch (s) {
    case PI_SRC_STATUS_OK: return "ok";
    case PI_SRC_STATUS_NOT_MODIFIED: return "not_modified";
    case PI_SRC_STATUS_HTTP_ERROR: return "http_error";
    case PI_SRC_STATUS_NETWORK_ERROR: return "network_error";
    case PI_SRC_STATUS_TLS_ERROR: return "tls_error";
    case PI_SRC_STATUS_TOO_LARGE: return "too_large";
    case PI_SRC_STATUS_PARSE_ERROR: return "parse_error";
    case PI_SRC_STATUS_EMPTY: return "empty";
    case PI_SRC_STATUS_NEW:
    default: return "new";
    }
}

const char *pi_src_parser_name(uint8_t p)
{
    /* p is pi_sub_format_t + 1; 0 means "let the sniffer decide". */
    return pi_sub_format_name((pi_sub_format_t)(p == 0 ? 0 : p - 1));
}

uint8_t pi_src_type_parse(const char *s)
{
    if (s == NULL) {
        return PI_SRC_TYPE_ONLINE;
    }
    if (strcmp(s, "local") == 0 || strcmp(s, "paste") == 0) return PI_SRC_TYPE_LOCAL;
    /* "online" and the legacy "raw"/"repo"/"api"/"http" all name a remote
     * source: the body format is sniffed, so the old split carries no meaning. */
    return PI_SRC_TYPE_ONLINE;
}

uint8_t pi_src_parser_parse(const char *s)
{
    if (s == NULL || s[0] == '\0' || strcmp(s, "auto") == 0) {
        return 0;
    }
    if (strcmp(s, "txt") == 0 || strcmp(s, "list") == 0) return PI_SUB_FMT_TXT + 1;
    if (strcmp(s, "base64") == 0 || strcmp(s, "b64") == 0) return PI_SUB_FMT_BASE64 + 1;
    if (strcmp(s, "json") == 0) return PI_SUB_FMT_JSON + 1;
    if (strcmp(s, "yaml") == 0 || strcmp(s, "yml") == 0) return PI_SUB_FMT_YAML + 1;
    return 0;
}

void pi_source_defaults(pi_source_t *s, uint16_t id)
{
    memset(s, 0, sizeof(*s));
    s->source_id = id;
    s->enabled = true;
    s->priority = 100;
    s->type = PI_SRC_TYPE_ONLINE;
    s->parser = 0;
    s->fetch_interval_s = 0;
    s->max_download = 512u * 1024u;
    s->batch_size = 0;
    s->status = PI_SRC_STATUS_NEW;
}

/* ------------------------------------------------------------------------- */
/* validation                                                                 */
/* ------------------------------------------------------------------------- */

static bool is_http_url(const char *u)
{
    return strncmp(u, "https://", 8) == 0 || strncmp(u, "http://", 7) == 0;
}

bool pi_source_sanitize(pi_source_t *s)
{
    if (s == NULL) {
        return false;
    }
    bool changed = false;
    char *fixed[] = {s->name, s->url, s->etag, s->error};
    const size_t caps[] = {sizeof(s->name), sizeof(s->url), sizeof(s->etag),
                           sizeof(s->error)};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        size_t n = pi_strnlen(fixed[i], caps[i]);
        if (n == caps[i]) {
            fixed[i][caps[i] - 1] = '\0';
            changed = true;
        }
    }
    /* Legacy rows may carry 1..3 (the old raw/repo/api/http split): fold them
     * into ONLINE so only the two supported kinds remain. */
    if (s->type != PI_SRC_TYPE_ONLINE && s->type != PI_SRC_TYPE_LOCAL) {
        s->type = PI_SRC_TYPE_ONLINE;
        changed = true;
    }
    /* The container format is always sniffed; any stored hint is cleared. */
    if (s->parser != 0) {
        s->parser = 0;
        changed = true;
    }
    /* 0 = 只做单次运行时拉取（不循环拉取），or 60 s .. 7 days. A non-zero
     * interval below a minute would hammer GitHub's rate limit. */
    if (s->fetch_interval_s != 0 && s->fetch_interval_s < 60) {
        s->fetch_interval_s = 60;
        changed = true;
    } else if (s->fetch_interval_s > 7u * 24u * 3600u) {
        s->fetch_interval_s = 7u * 24u * 3600u;
        changed = true;
    }
    /* 4 KB .. 4 MB: a subscription larger than this does not fit the parser. */
    if (s->max_download < 4096) {
        s->max_download = 4096;
        changed = true;
    } else if (s->max_download > 4u * 1024u * 1024u) {
        s->max_download = 4u * 1024u * 1024u;
        changed = true;
    }
    if (s->batch_size != 0 &&
        (s->batch_size < PI_BATCH_MIN || s->batch_size > PI_BATCH_MAX)) {
        s->batch_size = 0;
        changed = true;
    }
    if (s->source_id == 0) {
        s->source_id = 1;
        changed = true;
    }
    return changed;
}

const char *pi_source_validate(const pi_source_t *s)
{
    if (s == NULL) {
        return "missing";
    }
    if (s->source_id == 0) {
        return "id";
    }
    /* A local source has no address on purpose: its body is pasted into the
     * web UI. Anything else must carry a fetchable http(s) URL. */
    if (pi_source_is_local(s)) {
        if (s->max_download < 4096) {
            return "max_download too small";
        }
        return NULL;
    }
    if (s->url[0] == '\0') {
        return "url empty";
    }
    if (!is_http_url(s->url)) {
        return "url must be http(s)";
    }
    for (const char *p = s->url; *p; p++) {
        if ((unsigned char)*p <= 0x20) {
            return "url has control chars";
        }
    }
    if (s->max_download < 4096) {
        return "max_download too small";
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* escaping                                                                   */
/* ------------------------------------------------------------------------- */

int pi_cache_escape(const char *in, char *out, size_t cap)
{
    if (in == NULL || out == NULL || cap == 0) {
        return -1;
    }
    size_t o = 0;
    for (const char *p = in; *p; p++) {
        const char c = *p;
        const char *rep = NULL;
        switch (c) {
        case '\\': rep = "\\\\"; break;
        case '\t': rep = "\\t"; break;
        case '\n': rep = "\\n"; break;
        case '\r': rep = "\\r"; break;
        default: break;
        }
        const size_t need = rep ? 2u : 1u;
        if (o + need + 1 > cap) {
            return -1;
        }
        if (rep) {
            out[o++] = rep[0];
            out[o++] = rep[1];
        } else {
            out[o++] = c;
        }
    }
    out[o] = '\0';
    return (int)o;
}

int pi_cache_unescape(const char *in, size_t in_len, char *out, size_t cap)
{
    if (in == NULL || out == NULL || cap == 0) {
        return -1;
    }
    size_t o = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == '\\' && i + 1 < in_len) {
            const char e = in[++i];
            switch (e) {
            case '\\': c = '\\'; break;
            case 't': c = '\t'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            default: return -1; /* unknown escape: reject, do not guess */
            }
        } else if (c == '\\') {
            return -1; /* dangling backslash */
        }
        if (o + 1 >= cap) {
            return -1;
        }
        out[o++] = c;
    }
    out[o] = '\0';
    return (int)o;
}

/* ------------------------------------------------------------------------- */
/* header                                                                     */
/* ------------------------------------------------------------------------- */

/* Files that persist a node fingerprint use the v2 layout; the fingerprint-free
 * files keep v1. See PI_CACHE_VERSION_FP in cache.h for why. */
static unsigned cache_version_of(const char *tag)
{
    if (strcmp(tag, PI_CACHE_TAG_NODES) == 0) {
        return PI_CACHE_VERSION_NODES;
    }
    if (strcmp(tag, PI_CACHE_TAG_SEEN) == 0) {
        return PI_CACHE_VERSION_FP;
    }
    return PI_CACHE_VERSION;
}

int pi_cache_header(char *out, size_t cap, const char *tag, const char *extra)
{
    if (out == NULL || cap == 0 || tag == NULL) {
        return -1;
    }
    const unsigned ver = cache_version_of(tag);
    int n;
    if (extra != NULL && extra[0] != '\0') {
        n = snprintf(out, cap, "%s %u %s", tag, ver, extra);
    } else {
        n = snprintf(out, cap, "%s %u", tag, ver);
    }
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

bool pi_cache_header_ok(const char *line, size_t len, const char *tag)
{
    if (line == NULL || tag == NULL) {
        return false;
    }
    const size_t taglen = strlen(tag);
    if (len <= taglen || memcmp(line, tag, taglen) != 0 || line[taglen] != ' ') {
        return false;
    }
    /* Parse the version by hand: no need for strtoul on a bounded slice. */
    size_t i = taglen + 1;
    unsigned v = 0;
    size_t digits = 0;
    while (i < len && line[i] >= '0' && line[i] <= '9') {
        v = v * 10 + (unsigned)(line[i] - '0');
        i++;
        digits++;
        if (digits > 4) {
            return false;
        }
    }
    if (digits == 0 || (i < len && line[i] != ' ')) {
        return false;
    }
    return v == cache_version_of(tag);
}

/* ------------------------------------------------------------------------- */
/* field cursor: splits a line on tabs                                       */
/* ------------------------------------------------------------------------- */

typedef struct {
    const char *p;
    size_t left;
} cur_t;

/* Returns the next raw (still escaped) field. */
static bool cur_next(cur_t *c, const char **f, size_t *flen)
{
    if (c->left == 0) {
        return false;
    }
    const char *tab = memchr(c->p, '\t', c->left);
    if (tab == NULL) {
        *f = c->p;
        *flen = c->left;
        c->p += c->left;
        c->left = 0;
        return true;
    }
    *f = c->p;
    *flen = (size_t)(tab - c->p);
    c->left -= *flen + 1;
    c->p = tab + 1;
    return true;
}

/* Same as cur_next(), except that a missing field at the very end of the line
 * reads as an empty string. The writer always emits a leading tab per column
 * (see put_str), so a row whose last columns are empty ends with the
 * separators: "...\t\t\t\t". Refusing those would make a row with no
 * enrichment data undecodable, which is the normal state of every node while
 * 二次信息更新 is switched off. A row that stops *before* its last column is
 * still refused (cur_u32 keeps the strict form), so a truncated or v1 line is
 * never half-read. */
static bool cur_next_tail(cur_t *c, const char **f, size_t *flen)
{
    if (c->left == 0) {
        *f = c->p;
        *flen = 0;
        return true;
    }
    return cur_next(c, f, flen);
}

static bool cur_str(cur_t *c, char *out, size_t cap)
{
    const char *f;
    size_t flen;
    if (!cur_next(c, &f, &flen)) {
        return false;
    }
    return pi_cache_unescape(f, flen, out, cap) >= 0;
}

/* A string column that may legitimately be the last thing on the line. Only
 * the trailing enrichment strings need this; every numeric column keeps the
 * strict cur_u32(), so a line that stops early is still refused. */
static bool cur_str_tail(cur_t *c, char *out, size_t cap)
{
    const char *f;
    size_t flen;
    if (!cur_next_tail(c, &f, &flen)) {
        return false;
    }
    return pi_cache_unescape(f, flen, out, cap) >= 0;
}

static bool cur_u32(cur_t *c, uint32_t *out)
{
    const char *f;
    size_t flen;
    if (!cur_next(c, &f, &flen) || flen == 0 || flen > 10) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < flen; i++) {
        if (f[i] < '0' || f[i] > '9') {
            return false;
        }
        v = v * 10u + (uint32_t)(f[i] - '0');
    }
    *out = v;
    return true;
}

static bool cur_u16(cur_t *c, uint16_t *out)
{
    uint32_t v;
    if (!cur_u32(c, &v) || v > 0xFFFFu) {
        return false;
    }
    *out = (uint16_t)v;
    return true;
}

static bool cur_u8(cur_t *c, uint8_t *out)
{
    uint32_t v;
    if (!cur_u32(c, &v) || v > 0xFFu) {
        return false;
    }
    *out = (uint8_t)v;
    return true;
}

static bool cur_bool(cur_t *c, bool *out)
{
    uint32_t v;
    if (!cur_u32(c, &v) || v > 1u) {
        return false;
    }
    *out = (v == 1u);
    return true;
}

static bool cur_end(cur_t *c)
{
    return c->left == 0;
}

/* Appends "\t<escaped value>". Returns the new offset, or -1 when it does not
 * fit. Only the separator itself is written before the value, and the escape
 * helper accounts for its own NUL, so the tab needs one byte and nothing more:
 * requiring two here would reject the final, empty column of a row. */
static int put_str(char *out, size_t cap, size_t o, const char *val)
{
    if (o >= cap) {
        return -1;
    }
    out[o++] = '\t';
    const int n = pi_cache_escape(val, out + o, cap - o);
    if (n < 0) {
        return -1;
    }
    return (int)(o + (size_t)n);
}

/* Formats "\t<v>" at `out + o`. Returns the new offset, or -1 when it does not
 * fit. `snprintf` reports the length it *would* have written, so the check on
 * `cap - o` is what guarantees the whole field landed. */
static int put_u32(char *out, size_t cap, size_t o, uint32_t v)
{
    const int n = snprintf(out + o, cap - o, "\t%lu", (unsigned long)v);
    if (n < 0 || (size_t)n >= cap - o) {
        return -1;
    }
    return (int)(o + (size_t)n);
}

/* ------------------------------------------------------------------------- */
/* sources.dat                                                                */
/* ------------------------------------------------------------------------- */
/* Order: id enabled priority type parser name url fetch_interval max_download
 *        batch_size status last_fetch last_modified content_hash http_status
 *        nodes_last etag error
 *        probe_verdict probe_http_status probe_latency_ms probe_at probe_reason
 *                                                                  (23 cols)
 * The probe block is the last five columns: an older firmware wrote 19, so a
 * reader detects it by "columns still left" (see pi_source_decode). */

int pi_source_encode(const pi_source_t *s, char *out, size_t cap)
{
    if (s == NULL || out == NULL || cap == 0) {
        return -1;
    }
    int pos = snprintf(out, cap, "%u\t%u\t%u\t%u\t%u", (unsigned)s->source_id,
                       s->enabled ? 1u : 0u, (unsigned)s->priority,
                       (unsigned)s->type, (unsigned)s->parser);
    if (pos < 0 || (size_t)pos >= cap) {
        return -1;
    }
    int w;
    /* name, url come before the numeric block; etag/error after it. */
    if ((w = put_str(out, cap, pos, s->name)) < 0) return -1;
    pos = (size_t)w;
    if ((w = put_str(out, cap, pos, s->url)) < 0) return -1;
    pos = (size_t)w;
    const uint32_t nums[] = {s->fetch_interval_s, s->max_download, s->batch_size,
                             s->status, s->last_fetch, s->last_modified,
                             s->content_hash, s->http_status, s->nodes_last};
    for (size_t i = 0; i < sizeof(nums) / sizeof(nums[0]); i++) {
        if ((w = put_u32(out, cap, pos, nums[i])) < 0) return -1;
        pos = (size_t)w;
    }
    if ((w = put_str(out, cap, pos, s->etag)) < 0) return -1;
    pos = (size_t)w;
    if ((w = put_str(out, cap, pos, s->error)) < 0) return -1;
    pos = (size_t)w;
    /* Probe block (ds_03): all five columns are written even when the source
     * was never probed — omitting the block would shift every later column.
     * Only the reader treats it as optional. */
    const uint32_t probe_nums[] = {(uint32_t)s->probe_verdict,
                                   (uint32_t)s->probe_http_status,
                                   (uint32_t)s->probe_latency_ms, s->probe_at};
    for (size_t i = 0; i < sizeof(probe_nums) / sizeof(probe_nums[0]); i++) {
        if ((w = put_u32(out, cap, pos, probe_nums[i])) < 0) return -1;
        pos = (size_t)w;
    }
    if ((w = put_str(out, cap, pos, s->probe_reason)) < 0) return -1;
    pos = (size_t)w;
    return (int)pos;
}

bool pi_source_decode(const char *line, size_t len, pi_source_t *out)
{
    if (line == NULL || out == NULL) {
        return false;
    }
    pi_source_t s;
    memset(&s, 0, sizeof(s));
    cur_t c = {line, len};
    uint16_t id;
    uint32_t interval, maxdl, batch, status, last_fetch, last_mod, hash, http,
        nodes;
    if (!cur_u16(&c, &id) || id == 0) return false;
    if (!cur_bool(&c, &s.enabled)) return false;
    if (!cur_u8(&c, &s.priority)) return false;
    if (!cur_u8(&c, &s.type) || s.type > PI_SRC_TYPE_LOCAL) return false;
    /* Codes 0..3 are the legacy online variants; only 4 means local. */
    if (s.type != PI_SRC_TYPE_LOCAL) {
        s.type = PI_SRC_TYPE_ONLINE;
    }
    if (!cur_u8(&c, &s.parser) || s.parser > PI_SUB_FMT_YAML + 1) return false;
    s.parser = 0; /* format is always auto-detected now */
    if (!cur_str(&c, s.name, sizeof(s.name))) return false;
    if (!cur_str(&c, s.url, sizeof(s.url))) return false;
    if (!cur_u32(&c, &interval)) return false;
    if (!cur_u32(&c, &maxdl)) return false;
    if (!cur_u32(&c, &batch)) return false;
    if (!cur_u32(&c, &status) || status > PI_SRC_STATUS_EMPTY) return false;
    if (!cur_u32(&c, &last_fetch)) return false;
    if (!cur_u32(&c, &last_mod)) return false;
    if (!cur_u32(&c, &hash)) return false;
    if (!cur_u32(&c, &http)) return false;
    if (!cur_u32(&c, &nodes)) return false;
    if (!cur_str(&c, s.etag, sizeof(s.etag))) return false;
    if (!cur_str(&c, s.error, sizeof(s.error))) return false;
    /* Probe block (ds_03). This firmware writes five more columns after
     * `error`; a row written by an older one stops there (19 columns). The
     * block is optional on read, so it is guarded by a separator count instead
     * of a hard column count: an old row has no separator left, this one has
     * five (the last one introduces a possibly-empty `probe_reason`, which then
     * has zero bytes but is still a column). Anything in between is a truncated
     * row, refused by `cur_end` below. */
    size_t tabs_left = 0;
    for (size_t i = 0; i < c.left; i++) {
        if (c.p[i] == '\t') {
            tabs_left++;
        }
    }
    if (tabs_left >= 4u) {
        /* Each column before the last one is introduced by its own separator,
         * so four are enough to reach a non-empty `probe_reason`. The fifth is
         * only there when the reason is empty (the row ends on its separator);
         * that is handled below. */
        uint32_t probe_verdict = 0, probe_http = 0, probe_lat = 0, probe_at = 0;
        if (!cur_u32(&c, &probe_verdict)) return false;
        if (!cur_u32(&c, &probe_http)) return false;
        if (!cur_u32(&c, &probe_lat)) return false;
        if (!cur_u32(&c, &probe_at)) return false;
        /* `probe_reason` is the last column. With `tabs_left == 4` the row ends
         * on the separator that introduces it, so it is empty: consume it to
         * leave the cursor at the end (cur_str cannot read a zero-byte field).
         * Anything after a fifth separator is the reason itself. */
        if (tabs_left > 4u) {
            if (!cur_str(&c, s.probe_reason, sizeof(s.probe_reason))) {
                return false;
            }
        }
        if (probe_verdict > 0xFFu || probe_http > 0xFFFFu || probe_lat > 0xFFFFu) {
            return false;
        }
        s.probe_verdict = (uint8_t)probe_verdict;
        s.probe_http_status = (uint16_t)probe_http;
        s.probe_latency_ms = (uint16_t)probe_lat;
        s.probe_at = probe_at;
    }
    if (!cur_end(&c)) return false;
    if (batch > 0xFFFFu) return false;
    s.source_id = id;
    s.fetch_interval_s = interval;
    s.max_download = maxdl;
    s.batch_size = (uint16_t)batch;
    s.status = (uint8_t)status;
    s.last_fetch = last_fetch;
    s.last_modified = last_mod;
    s.content_hash = hash;
    s.http_status = http;
    s.nodes_last = nodes;
    *out = s;
    return true;
}

/* ------------------------------------------------------------------------- */
/* nodes.dat                                                                  */
/* ------------------------------------------------------------------------- */
/* Order: fingerprint endpoint protocol first_seen last_seen last_check
 *        latency success fail state source_id config_crc           (11 cols) */

int pi_proxy_row_encode(const pi_proxy_row_t *k, char *out, size_t cap)
{
    if (k == NULL || out == NULL || cap == 0) {
        return -1;
    }
    const uint32_t nums[] = {k->fingerprint, k->endpoint, k->kind,
                             k->first_seen, k->last_seen, k->last_check,
                             k->latency_ms, k->success_count, k->fail_count,
                             k->state, k->source_id, k->config_crc,
                             /* 二次信息更新 tail: state, risk, conn, flags,
                              * lookup timestamp. The strings follow below. */
                             k->enrich_state, k->enrich_risk, k->enrich_conn,
                             (uint32_t)k->enrich_datacenter | (k->enrich_vpn ? 2u : 0u) |
                                 (k->enrich_proxy ? 4u : 0u) | (k->enrich_tor ? 8u : 0u) |
                                 (k->enrich_threat ? 16u : 0u),
                             k->enrich_at};
    int o = snprintf(out, cap, "%lu", (unsigned long)nums[0]);
    if (o < 0 || (size_t)o >= cap) {
        return -1;
    }
    size_t pos = (size_t)o;
    for (size_t i = 1; i < sizeof(nums) / sizeof(nums[0]); i++) {
        const int w = put_u32(out, cap, pos, nums[i]);
        if (w < 0) {
            return -1;
        }
        pos = (size_t)w;
    }
    const char *strs[] = {k->enrich_ip, k->enrich_country, k->enrich_cc,
                          k->enrich_city};
    for (size_t i = 0; i < sizeof(strs) / sizeof(strs[0]); i++) {
        const int w = put_str(out, cap, pos, strs[i]);
        if (w < 0) {
            return -1;
        }
        pos = (size_t)w;
    }
    return (int)pos;
}

bool pi_proxy_row_decode(const char *line, size_t len, pi_proxy_row_t *out)
{
    if (line == NULL || out == NULL) {
        return false;
    }
    cur_t c = {line, len};
    pi_proxy_row_t k;
    memset(&k, 0, sizeof(k));
    uint32_t fp, ep, proto, first, last, check, lat, ok, fail, st, src, crc;
    if (!cur_u32(&c, &fp) || fp == 0) return false;
    if (!cur_u32(&c, &ep)) return false;
    if (!cur_u32(&c, &proto) || proto > 0xFF) return false;
    if (!cur_u32(&c, &first)) return false;
    if (!cur_u32(&c, &last)) return false;
    if (!cur_u32(&c, &check)) return false;
    if (!cur_u32(&c, &lat)) return false;
    if (!cur_u32(&c, &ok) || ok > 0xFFFF) return false;
    if (!cur_u32(&c, &fail) || fail > 0xFFFF) return false;
    if (!cur_u32(&c, &st) || st > 0xFF) return false;
    if (!cur_u32(&c, &src) || src > 0xFFFF) return false;
    if (!cur_u32(&c, &crc)) return false;
    k.fingerprint = fp;
    k.endpoint = ep;
    k.kind = (uint8_t)proto;
    k.first_seen = first;
    k.last_seen = last;
    k.last_check = check;
    k.latency_ms = lat;
    k.success_count = (uint16_t)ok;
    k.fail_count = (uint16_t)fail;
    k.state = (uint8_t)st;
    k.source_id = (uint16_t)src;
    k.config_crc = crc;

    /* 二次信息更新 tail. Every column is required: a row that stops early is
     * a v1 record (discarded by the header check before it gets here) or a
     * truncated line, and either way it is refused rather than half-read. */
    uint32_t est, risk, conn, flags, at;
    if (!cur_u32(&c, &est) || est > 0xFF) return false;
    if (!cur_u32(&c, &risk) || risk > 0xFF) return false;
    if (!cur_u32(&c, &conn) || conn > 0xFF) return false;
    if (!cur_u32(&c, &flags) || flags > 0x1F) return false;
    if (!cur_u32(&c, &at)) return false;
    k.enrich_state = (uint8_t)est;
    k.enrich_risk = (uint8_t)risk;
    k.enrich_conn = (uint8_t)conn;
    k.enrich_datacenter = (flags & 1u) != 0;
    k.enrich_vpn = (flags & 2u) != 0;
    k.enrich_proxy = (flags & 4u) != 0;
    k.enrich_tor = (flags & 8u) != 0;
    k.enrich_threat = (flags & 16u) != 0;
    k.enrich_at = at;
    if (!cur_str_tail(&c, k.enrich_ip, sizeof(k.enrich_ip))) return false;
    if (!cur_str_tail(&c, k.enrich_country, sizeof(k.enrich_country))) return false;
    if (!cur_str_tail(&c, k.enrich_cc, sizeof(k.enrich_cc))) return false;
    if (!cur_str_tail(&c, k.enrich_city, sizeof(k.enrich_city))) return false;
    if (!cur_end(&c)) return false;
    *out = k;
    return true;
}

bool pi_proxy_row_is_enriched(const pi_proxy_row_t *k)
{
    return k != NULL && k->enrich_state == 1; /* PI_ENRICH_STATE_OK */
}


/* ------------------------------------------------------------------------- */
/* seen.dat                                                                   */
/* ------------------------------------------------------------------------- */
/* Order: fingerprint uri                                                     */

int pi_seen_encode(uint32_t fingerprint, const char *uri, size_t uri_len,
                   char *out, size_t cap)
{
    if (out == NULL || (uri == NULL && uri_len > 0)) {
        return -1;
    }
    int o = snprintf(out, cap, "%lu\t", (unsigned long)fingerprint);
    if (o < 0 || (size_t)o >= cap) {
        return -1;
    }
    size_t pos = (size_t)o;
    for (size_t i = 0; i < uri_len; i++) {
        const char c = uri[i];
        const char *rep = (c == '\\') ? "\\\\"
                          : (c == '\t') ? "\\t"
                          : (c == '\n') ? "\\n"
                          : (c == '\r') ? "\\r"
                                        : NULL;
        const size_t need = rep ? 2u : 1u;
        if (pos + need + 1 > cap) {
            return -1;
        }
        if (rep) {
            out[pos++] = rep[0];
            out[pos++] = rep[1];
        } else {
            out[pos++] = c;
        }
    }
    out[pos] = '\0';
    return (int)pos;
}

bool pi_seen_decode(const char *line, size_t len, uint32_t *fingerprint,
                    char *buf, size_t cap, const char **uri, size_t *uri_len)
{
    if (line == NULL || buf == NULL || cap == 0) {
        return false;
    }
    const char *tab = memchr(line, '\t', len);
    if (tab == NULL) {
        return false;
    }
    const size_t numlen = (size_t)(tab - line);
    if (numlen == 0 || numlen > 10) {
        return false;
    }
    uint32_t fp = 0;
    for (size_t i = 0; i < numlen; i++) {
        if (line[i] < '0' || line[i] > '9') {
            return false;
        }
        fp = fp * 10u + (uint32_t)(line[i] - '0');
    }
    if (fp == 0) {
        return false;
    }
    const char *raw = tab + 1;
    const size_t rawlen = len - numlen - 1;
    const int n = pi_cache_unescape(raw, rawlen, buf, cap);
    if (n < 0) {
        return false;
    }
    if (fingerprint) *fingerprint = fp;
    if (uri) *uri = buf;
    if (uri_len) *uri_len = (size_t)n;
    return true;
}

/* ------------------------------------------------------------------------- */
/* progress.dat                                                               */
/* ------------------------------------------------------------------------- */
/* Order: source_id cursor lines accepted finished_at done                    */

int pi_progress_encode(const pi_progress_t *p, char *out, size_t cap)
{
    if (p == NULL || out == NULL || cap == 0) {
        return -1;
    }
    const int n = snprintf(out, cap, "%u\t%lu\t%lu\t%lu\t%lu\t%u",
                           (unsigned)p->source_id, (unsigned long)p->cursor,
                           (unsigned long)p->lines, (unsigned long)p->accepted,
                           (unsigned long)p->finished_at, p->done ? 1u : 0u);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

bool pi_progress_decode(const char *line, size_t len, pi_progress_t *out)
{
    if (line == NULL || out == NULL) {
        return false;
    }
    cur_t c = {line, len};
    uint16_t id;
    uint32_t cursor, lines, accepted, finished;
    bool done;
    if (!cur_u16(&c, &id) || id == 0) return false;
    if (!cur_u32(&c, &cursor)) return false;
    if (!cur_u32(&c, &lines)) return false;
    if (!cur_u32(&c, &accepted)) return false;
    if (!cur_u32(&c, &finished)) return false;
    if (!cur_bool(&c, &done)) return false;
    if (!cur_end(&c)) return false;
    out->source_id = id;
    out->cursor = cursor;
    out->lines = lines;
    out->accepted = accepted;
    out->finished_at = finished;
    out->done = done ? 1 : 0;
    return true;
}
