#include "proxyinsp/subparse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* small helpers                                                              */
/* ------------------------------------------------------------------------- */

const char *pi_sub_format_name(pi_sub_format_t f)
{
    switch (f) {
    case PI_SUB_FMT_TXT: return "txt";
    case PI_SUB_FMT_BASE64: return "base64";
    case PI_SUB_FMT_JSON: return "json";
    case PI_SUB_FMT_YAML: return "yaml";
    default: return "auto";
    }
}

static char lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static bool contains_ci(const char *hay, const char *needle)
{
    if (hay == NULL || needle == NULL || needle[0] == '\0') {
        return false;
    }
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        for (; needle[i]; i++) {
            if (p[i] == '\0' || lower(p[i]) != needle[i]) {
                break;
            }
        }
        if (needle[i] == '\0') {
            return true;
        }
    }
    return false;
}

pi_sub_format_t pi_sub_format_from_content_type(const char *ct)
{
    if (ct == NULL) {
        return PI_SUB_FMT_UNKNOWN;
    }
    if (contains_ci(ct, "json")) {
        return PI_SUB_FMT_JSON;
    }
    if (contains_ci(ct, "yaml") || contains_ci(ct, "yml")) {
        return PI_SUB_FMT_YAML;
    }
    if (contains_ci(ct, "text/plain")) {
        return PI_SUB_FMT_TXT;
    }
    /* text/html, octet-stream, ...: the body decides. An HTML error page
     * sniffs as TXT, every line is ignored, the source reports zero nodes and
     * the UI shows it as a failing source (§4.6). */
    return PI_SUB_FMT_UNKNOWN;
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

/* True when `s` looks like the start of a YAML "key:" token: a plain ASCII key
 * (letters, digits, '_' or '-') that ends at either a ':' or a ':' followed by
 * a space. Line padding is tolerated. This recognises Clash/Clash.Meta heads
 * such as "port: 7890", "port:7890" and "proxies:". */
static bool yaml_key_colon(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    const size_t key_start = i;
    while (i < len) {
        const char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            break;
        }
        i++;
    }
    if (i == key_start || i >= len || s[i] != ':') {
        return false;
    }
    return true;
}

static bool b64_value(char c, uint8_t *out)
{
    if (c >= 'A' && c <= 'Z') { *out = (uint8_t)(c - 'A'); return true; }
    if (c >= 'a' && c <= 'z') { *out = (uint8_t)(c - 'a' + 26); return true; }
    if (c >= '0' && c <= '9') { *out = (uint8_t)(c - '0' + 52); return true; }
    if (c == '+' || c == '-') { *out = 62; return true; }
    if (c == '/' || c == '_') { *out = 63; return true; }
    return false;
}

/* Length of "scheme" in "scheme://", 0 when the text does not start with one. */
static size_t uri_scheme(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
                       (i > 0 && s[i] >= '0' && s[i] <= '9'))) {
        i++;
    }
    if (i < 2 || i + 2 >= len || s[i] != ':' || s[i + 1] != '/' || s[i + 2] != '/') {
        return 0;
    }
    return i;
}

/* ------------------------------------------------------------------------- */
/* statistics + dedup                                                         */
/* ------------------------------------------------------------------------- */

static void count_status(pi_subparse_stats_t *st, pi_node_status_t ns)
{
    switch (ns) {
    case PI_NODE_OK: st->ok++; break;
    case PI_NODE_UNSUPPORTED: st->unsupported++; break;
    case PI_NODE_CONFIG_ERROR: st->config_error++; break;
    case PI_NODE_NOT_TARGET: st->not_target++; break;
    default: st->unknown++; break;
    }
}

/* Intra-source duplicate detection: open addressing over the CRC-32 of the
 * raw entry. A collision could drop a distinct entry once; the fingerprint
 * table downstream still sees each node on its first occurrence. */
static bool dedup_seen(pi_subparse_t *s, const char *line, size_t len)
{
    if (s->dedup_limit == 0) {
        return false;
    }
    const uint32_t h = pi_crc32(line, len) | 1u; /* 0 marks an empty slot */
    if (s->seen_cap == 0) {
        uint32_t cap = 64;
        while (cap < s->dedup_limit * 2u) {
            cap <<= 1;
        }
        s->seen = (uint32_t *)calloc(cap, sizeof(uint32_t));
        if (s->seen == NULL) {
            s->dedup_limit = 0; /* degrade, never fail the source */
            return false;
        }
        s->seen_cap = cap;
    }
    if ((s->seen_used + 1u) * 2u > s->seen_cap) {
        memset(s->seen, 0, (size_t)s->seen_cap * sizeof(uint32_t));
        s->seen_used = 0;
    }
    const uint32_t mask = s->seen_cap - 1u;
    uint32_t at = h & mask;
    for (uint32_t n = 0; n <= mask; n++) {
        if (s->seen[at] == 0) {
            s->seen[at] = h;
            s->seen_used++;
            return false;
        }
        if (s->seen[at] == h) {
            return true;
        }
        at = (at + 1u) & mask;
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* entry classification and emission                                          */
/* ------------------------------------------------------------------------- */

pi_sub_entry_t pi_subparse_classify_line(const char *line, size_t len,
                                         const char **out, size_t *out_len)
{
    const char *l = line;
    size_t n = len;
    if (l == NULL) {
        return PI_SUB_ENTRY_DROP;
    }
    while (n > 0 && is_space(l[0])) {
        l++;
        n--;
    }
    while (n > 0 && is_space(l[n - 1])) {
        n--;
    }
    if (n >= 3 && (unsigned char)l[0] == 0xEF && (unsigned char)l[1] == 0xBB &&
        (unsigned char)l[2] == 0xBF) {
        l += 3;
        n -= 3;
    }
    if (out != NULL) {
        *out = l;
    }
    if (out_len != NULL) {
        *out_len = n;
    }
    if (n == 0 || l[0] == '#' || l[0] == ';' || l[0] == '!') {
        return PI_SUB_ENTRY_DROP;
    }
    /* A space before the '#' means the line is prose, not a URI: names live
     * after the fragment and the fragment is stripped by the node parser. */
    for (size_t i = 0; i < n && l[i] != '#'; i++) {
        if (l[i] == ' ' || l[i] == '\t') {
            return PI_SUB_ENTRY_DROP;
        }
    }
    if (uri_scheme(l, n) == 0) {
        return PI_SUB_ENTRY_DROP;
    }
    return PI_SUB_ENTRY_NODE;
}

/* A markdown fence line: ``` or ~~~ (optionally followed by an info string).
 * README files embed node URIs inside fenced blocks; those are documentation
 * examples, not subscription entries, so everything between fences is
 * ignored. */
static bool is_fence_line(const char *l, size_t n)
{
    if (n < 3) {
        return false;
    }
    const char c = l[0];
    if (c != '`' && c != '~') {
        return false;
    }
    size_t run = 0;
    while (run < n && l[run] == c) {
        run++;
    }
    if (run < 3) {
        return false;
    }
    for (size_t i = run; i < n; i++) {
        if (l[i] != c) {
            return true; /* info string after the fence */
        }
    }
    return true; /* closing fence */
}

static bool emit_entry(pi_subparse_t *s, const char *l, size_t n)
{
    const char *text;
    size_t len;
    while (n > 0 && is_space(l[n - 1])) {
        n--;
    }
    if (n == 0) {
        /* A blank line is read and deliberately not a node. Comment lines are
         * *not* counted here: a subscription's "#profile" header block is
         * boilerplate, not an ignored entry, and counting it would make
         * `ignored` depend on how chatty the publisher is. */
        s->stats.ignored++;
        return true;
    }
    if (is_fence_line(l, n)) {
        s->in_fence = !s->in_fence;
        s->stats.ignored++;
        return true;
    }
    if (s->in_fence) {
        s->stats.ignored++;
        return true;
    }
    /* classify_line() already counts the DROP path as `ignored`. */
    if (pi_subparse_classify_line(l, n, &text, &len) != PI_SUB_ENTRY_NODE) {
        s->stats.ignored++;
        return true;
    }
    if (dedup_seen(s, text, len)) {
        s->stats.duplicates++;
        s->stats.ignored++;
        return true;
    }
    s->stats.candidates++;
    pi_node_t node;
    const pi_node_status_t st = pi_node_parse_line(text, len, &node);
    count_status(&s->stats, st);
    if (st == PI_NODE_UNSUPPORTED && !s->cfg.forward_unsupported) {
        return true;
    }
    if (s->sink == NULL) {
        return true;
    }
    if (!s->sink(s->sink_ud, &node, text, len)) {
        s->stopped = true;
        return false;
    }
    return true;
}

static void buf_put(pi_subparse_t *s, char c)
{
    if (s->buf_len < s->buf_cap) {
        s->buf[s->buf_len++] = c;
    } else {
        s->buf_overflow = true; /* tail dropped; the entry is reported long */
    }
}

/* Feed the current line buffer as one complete entry. */
static bool flush_line(pi_subparse_t *s)
{
    const bool overflow = s->buf_overflow;
    const size_t n = s->buf_len;
    s->buf_overflow = false;
    s->buf_len = 0;
    if (n == 0) {
        return true;
    }
    if (overflow) {
        /* Truncated entry: one broken config, never parsed as half a URI. */
        s->stats.too_long++;
        s->stats.candidates++;
        s->stats.config_error++;
        return true;
    }
    return emit_entry(s, s->buf, n);
}

/* ------------------------------------------------------------------------- */
/* TXT / BASE64                                                               */
/* ------------------------------------------------------------------------- */

static bool feed_txt(pi_subparse_t *s, const char *d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (d[i] == '\n') {
            if (!flush_line(s)) {
                return false;
            }
        } else {
            buf_put(s, d[i]);
        }
    }
    if (s->buf_len >= s->buf_cap) {
        return flush_line(s); /* body without newlines cannot starve the buffer */
    }
    return true;
}

/* Decoded bytes become TXT lines. Every non-alphabet byte is skipped, so
 * broken '=' padding or wrapped strings decode fine. */
static bool feed_b64(pi_subparse_t *s, const char *d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        const char c = d[i];
        if (is_space(c)) {
            continue;
        }
        uint8_t v;
        if (!b64_value(c, &v)) {
            continue;
        }
        s->b64_acc = (s->b64_acc << 6) | v;
        s->b64_bits += 6;
        if (s->b64_bits >= 8) {
            s->b64_bits -= 8;
            const char ch = (char)((s->b64_acc >> s->b64_bits) & 0xFFu);
            if (ch == '\n') {
                if (!flush_line(s)) {
                    return false;
                }
            } else {
                buf_put(s, ch);
            }
            if (s->buf_len >= s->buf_cap) {
                if (!flush_line(s)) {
                    return false;
                }
            }
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* JSON: every string literal is an entry candidate                           */
/* ------------------------------------------------------------------------- */

/* Decode the JSON string starting at body[*p] (opening quote) into `out`.
 * Advances *p past the closing quote. */
static size_t json_string(const char *body, size_t len, size_t *p, char *out,
                          size_t cap)
{
    size_t i = *p;
    size_t w = 0;
    if (i >= len || body[i] != '"') {
        return 0;
    }
    i++;
    while (i < len && body[i] != '"') {
        char c = body[i++];
        if (c == '\\' && i < len) {
            const char e = body[i++];
            switch (e) {
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'u': {
                /* \uXXXX: only ASCII matters here (e.g. escaped '-'), the
                 * rest of a URI is never non-ASCII. */
                unsigned v = 0;
                int k = 0;
                for (; k < 4 && i < len; k++, i++) {
                    const char h = body[i];
                    unsigned d;
                    if (h >= '0' && h <= '9') d = (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A' + 10);
                    else break;
                    v = (v << 4) | d;
                }
                c = (k == 4 && v > 0 && v < 0x80) ? (char)v : '?';
                break;
            }
            default: c = '?'; break;
            }
        }
        if (w + 1 < cap) {
            out[w++] = c;
        }
    }
    if (i < len) {
        i++; /* closing quote */
    }
    *p = i;
    out[w] = '\0';
    return w;
}

static bool parse_json_body(pi_subparse_t *s)
{
    char entry[PI_SUBPARSE_LINE_MAX];
    size_t p = 0;
    while (p < s->body_len) {
        if (s->body[p] != '"') {
            p++;
            continue;
        }
        const size_t n = json_string(s->body, s->body_len, &p, entry, sizeof(entry));
        if (!emit_entry(s, entry, n)) {
            return false;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* YAML                                                                       */
/* ------------------------------------------------------------------------- */

/* A key-led line at the list's own indent ends the proxies list. */
static bool is_top_level_key(const char *l, size_t n, size_t indent)
{
    size_t k = 0;
    while (k < n && l[k] == ' ') {
        k++;
    }
    if (k != indent) {
        return false;
    }
    for (size_t x = k; x < n; x++) {
        if (l[x] == '#') {
            return false;
        }
        if (l[x] == ':') {
            return !(x + 1 < n && l[x + 1] != ' ' && l[x + 1] != '\t');
        }
    }
    return false;
}

typedef enum {
    YAML_OUTSIDE = 0,
    YAML_IN_LIST,
} yaml_state_t;

static bool yaml_begin_list(const char *l, size_t n, size_t indent)
{
    static const char *keys[] = {"proxies:", "proxy:"};
    if (indent + 8 > n) {
        return false;
    }
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        const size_t kl = strlen(keys[i]);
        size_t x = 0;
        bool ok = true;
        for (; x < kl; x++) {
            if (lower(l[indent + x]) != keys[i][x]) {
                ok = false;
                break;
            }
        }
        if (ok && (indent + x == n || is_space(l[indent + x]))) {
            return true;
        }
    }
    return false;
}

static bool parse_yaml_body(pi_subparse_t *s)
{
    const char *d = s->body;
    const size_t end = s->body_len;
    size_t i = 0;
    size_t indent = 0;
    yaml_state_t st = YAML_OUTSIDE;

    while (i < end) {
        size_t j = i;
        while (j < end && d[j] != '\n') {
            j++;
        }
        const char *l = d + i;
        size_t n = j - i;
        i = j + 1;
        if (n > 0 && l[n - 1] == '\r') {
            n--;
        }
        size_t k = 0;
        while (k < n && (l[k] == ' ' || l[k] == '\t')) {
            k++;
        }
        if (k == n || l[k] == '#') {
            continue; /* blank / comment */
        }
        if (st == YAML_OUTSIDE) {
            if (yaml_begin_list(l, n, k)) {
                st = YAML_IN_LIST;
                indent = k;
            }
            continue;
        }
        if (k < indent) {
            st = YAML_OUTSIDE; /* dedented: the list ended */
            continue;
        }
        if (is_top_level_key(l, n, indent)) {
            st = YAML_OUTSIDE;
            continue;
        }
        if (k == indent && l[k] != '-') {
            continue; /* continuation of the list key, e.g. an inline comment */
        }
        /* Strip the '- ' marker; sub-keys keep their indentation, which is
         * how a '- name: x' map entry is told apart from 'type: y'. */
        const char *body = l + k;
        size_t bl = n - k;
        if (bl > 0 && body[0] == '-') {
            body++;
            bl--;
            while (bl > 0 && is_space(body[0])) {
                body++;
                bl--;
            }
        }
        /* A quoted scalar ('- "vless://..."') is still a URI entry: YAML only
         * needs the quotes, the scheme starts right after them. */
        if (bl >= 2 && (body[0] == '"' || body[0] == '\'') && body[bl - 1] == body[0]) {
            body++;
            bl -= 2;
        }
        if (uri_scheme(body, bl) != 0) {
            if (!emit_entry(s, body, bl)) {
                return false;
            }
            continue;
        }
        /* Map entry inside a proxies list ("- {name: x, type: hysteria2}" or
         * a multi-line map). These carry no URI, so they can never be
         * re-checked from the cache; they are counted as UNSUPPORTED instead
         * of being silently dropped or misreported as broken. One map entry
         * is one candidate: the continuation lines of a "- name: x" map
         * ("    type: y") belong to the entry that started at the list's
         * indent, so only that first line is counted. */
        if (bl > 0 && body[0] == '{') {
            s->stats.candidates++;
            s->stats.unsupported++;
            continue;
        }
        if (k == indent) {
            s->stats.candidates++;
            s->stats.unsupported++;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* body sniffing                                                              */
/* ------------------------------------------------------------------------- */

static pi_sub_format_t sniff_body(const char *d, size_t n)
{
    size_t i = 0;
    if (n >= 3 && (unsigned char)d[0] == 0xEF && (unsigned char)d[1] == 0xBB &&
        (unsigned char)d[2] == 0xBF) {
        i = 3;
    }
    while (i < n && is_space(d[i])) {
        i++;
    }
    if (i >= n) {
        return PI_SUB_FMT_TXT;
    }
    size_t eol = i;
    while (eol < n && d[eol] != '\n') {
        eol++;
    }
    /* A leading '#' block is a comment block. It is never evidence of a
     * format: real TXT subscriptions open with "#profile" headers while real
     * Clash YAML can open with comments too, so the first non-comment line
     * decides. Remember whether a "#key: value" header was seen: that shape
     * only appears in subscription profiles and makes the body TXT. */
    bool hash_header = false;
    while (i < n && d[i] == '#') {
        for (size_t x = i + 1; x < eol; x++) {
            if (d[x] == ':') {
                hash_header = true;
                break;
            }
        }
        if (eol >= n) {
            return hash_header ? PI_SUB_FMT_TXT : PI_SUB_FMT_TXT;
        }
        i = eol + 1;
        while (i < n && is_space(d[i])) {
            i++;
        }
        eol = i;
        while (eol < n && d[eol] != '\n') {
            eol++;
        }
    }
    if (i >= n) {
        /* Only comments (or nothing) after the header block. */
        return PI_SUB_FMT_TXT;
    }
    if (hash_header) {
        return PI_SUB_FMT_TXT;
    }
    static const char *yaml_starts[] = {"proxies:", "proxy:", "---", "- {"};
    for (size_t y = 0; y < sizeof(yaml_starts) / sizeof(yaml_starts[0]); y++) {
        const char *want = yaml_starts[y];
        size_t x = 0;
        while (want[x] && i + x < eol && lower(d[i + x]) == want[x]) {
            x++;
        }
        if (want[x] == '\0') {
            return PI_SUB_FMT_YAML;
        }
    }
    if (d[i] == '[' || d[i] == '{') {
        return PI_SUB_FMT_JSON;
    }
    if (uri_scheme(d + i, eol - i) != 0) {
        return PI_SUB_FMT_TXT;
    }
    /* Clash-style configurations start with unrelated top-level keys
     * ("port: 7890", "mixed-port: ..."), so the list trigger is looked for at
     * the start of any of the first few lines before falling back. A selector
     * heuristic keeps real TXT subscriptions (URIs, #profile headers) out. */
    {
        size_t line_start = i;
        size_t lines = 0;
        while (line_start < n && lines < 12) {
            size_t le = line_start;
            while (le < n && d[le] != '\n') {
                le++;
            }
            for (size_t y = 0; y < sizeof(yaml_starts) / sizeof(yaml_starts[0]); y++) {
                const char *want = yaml_starts[y];
                size_t x = 0;
                while (want[x] && line_start + x < le &&
                       lower(d[line_start + x]) == want[x]) {
                    x++;
                }
                if (want[x] == '\0') {
                    return PI_SUB_FMT_YAML;
                }
            }
            /* A top-level "key: value" line (YAML) that is not a URI. The
             * colon may legitimately end the line ("proxies:"), have no space
             * after it ("port:7890") or have one ("mixed-port: 7890"). A line
             * starting with '#' is a comment in YAML but a profile header in
             * a TXT subscription, so it is never evidence either way (a
             * "#profile - 20 nodes" header must not turn a node list into
             * YAML). */
            size_t k = line_start;
            while (k < le && (d[k] == ' ' || d[k] == '\t')) {
                k++;
            }
            if (k < le && d[k] != '#' && d[k] != '-' && uri_scheme(d + k, le - k) == 0 &&
                yaml_key_colon(d + k, le - k)) {
                return PI_SUB_FMT_YAML;
            }
            line_start = le + 1;
            lines++;
        }
    }
    for (size_t x = i; x < eol; x++) {
        if (d[x] == ':' && x + 1 < n && is_space(d[x + 1])) {
            return PI_SUB_FMT_YAML;
        }
    }
    /* Ambiguous: a body made only of base64 alphabet characters is base64. */
    size_t alphabet = 0, other = 0;
    uint8_t v;
    for (size_t x = 0; x < n && x < 64; x++) {
        const char c = d[x];
        if (is_space(c) || c == '=') {
            continue;
        }
        if (b64_value(c, &v)) {
            alphabet++;
        } else {
            other++;
        }
    }
    if (alphabet >= 32 && other == 0) {
        return PI_SUB_FMT_BASE64;
    }
    return PI_SUB_FMT_TXT;
}

/* ------------------------------------------------------------------------- */
/* public API                                                                 */
/* ------------------------------------------------------------------------- */

bool pi_subparse_init(pi_subparse_t *s, const pi_subparse_cfg_t *cfg, char *buf,
                      size_t buf_cap, uint32_t dedup_limit,
                      pi_subparse_sink_t sink, void *ud)
{
    if (s == NULL) {
        return false;
    }
    memset(s, 0, sizeof(*s));
    if (cfg != NULL) {
        s->cfg = *cfg;
    }
    if (s->cfg.line_max == 0 || s->cfg.line_max > PI_SUBPARSE_LINE_MAX) {
        s->cfg.line_max = PI_SUBPARSE_LINE_MAX;
    }
    if (s->cfg.body_max == 0) {
        s->cfg.body_max = PI_SUBPARSE_BODY_MAX;
    }
    if (buf == NULL || buf_cap < s->cfg.line_max) {
        return false;
    }
    s->format = s->cfg.format;
    s->stats.format = s->cfg.format;
    s->buf = buf;
    s->buf_cap = s->cfg.line_max;
    s->dedup_limit = dedup_limit;
    s->sink = sink;
    s->sink_ud = ud;
    return true;
}

static bool collect_body(pi_subparse_t *s, const char *d, size_t n)
{
    if (s->body_len >= s->cfg.body_max) {
        s->stats.body_capped++;
        return true;
    }
    if (s->body == NULL) {
        size_t cap = s->cfg.body_max < 8192u ? s->cfg.body_max : 8192u;
        s->body = (char *)malloc(cap);
        if (s->body == NULL) {
            s->stats.body_capped++;
            s->body_len = s->cfg.body_max;
            return true;
        }
        s->body_cap = cap;
    }
    const size_t room = s->cfg.body_max - s->body_len;
    const size_t take = n < room ? n : room;
    if (s->body_len + take > s->body_cap) {
        size_t grow = s->body_cap;
        while (grow < s->body_len + take && grow < s->cfg.body_max) {
            grow *= 2u;
        }
        if (grow > s->cfg.body_max) {
            grow = s->cfg.body_max;
        }
        char *nb = (char *)realloc(s->body, grow);
        if (nb == NULL) {
            s->stats.body_capped++;
            s->body_len = s->cfg.body_max;
            return true;
        }
        s->body = nb;
        s->body_cap = grow;
    }
    memcpy(s->body + s->body_len, d, take);
    s->body_len += take;
    if (take < n) {
        s->stats.body_capped++;
    }
    return true;
}

bool pi_subparse_feed(pi_subparse_t *s, const char *d, size_t n)
{
    if (s == NULL) {
        return false;
    }
    if (d == NULL || n == 0 || s->done || s->stopped) {
        return true;
    }
    /* Bytes this chunk still owes to the body handler. */
    size_t consumed = 0;
    if (!s->head_done) {
        if (s->format != PI_SUB_FMT_UNKNOWN) {
            s->stats.format = s->format;
            s->head_done = true;
        } else {
            /* AUTO: decide on the first complete line. Waiting matters because
             * a download chunk may split "proxies:" (or "port: 7890") in two;
             * sniffing the partial chunk would classify a Clash config as TXT.
             * A body without any newline (a long base64 blob) decides once
             * PI_SUBPARSE_SNIFF_MAX bytes are buffered. While deciding, bytes
             * are held in `head` and nothing else is consumed. */
            const size_t room = sizeof(s->head) - s->head_len;
            const size_t take = n < room ? n : room;
            memcpy(s->head + s->head_len, d, take);
            s->head_len += take;
            consumed = take;
            bool have_line = false;
            for (size_t k = 0; k < s->head_len; k++) {
                if (s->head[k] == '\n') {
                    have_line = true;
                    break;
                }
            }
            if (!have_line && s->head_len < sizeof(s->head)) {
                s->stats.bytes += take;
                return true; /* more of the first line still to come */
            }
            s->format = sniff_body(s->head, s->head_len);
            s->stats.format = s->format;
            s->head_done = true;
            s->stats.bytes += s->head_len;
            bool ok = true;
            switch (s->format) {
            case PI_SUB_FMT_JSON:
            case PI_SUB_FMT_YAML:
                (void)collect_body(s, s->head, s->head_len);
                break;
            case PI_SUB_FMT_BASE64:
                ok = feed_b64(s, s->head, s->head_len);
                break;
            default:
                ok = feed_txt(s, s->head, s->head_len);
                break;
            }
            if (!ok) {
                return false;
            }
        }
    }
    d += consumed;
    n -= consumed;
    if (n == 0) {
        return true;
    }
    s->stats.bytes += n;
    switch (s->format) {
    case PI_SUB_FMT_JSON:
    case PI_SUB_FMT_YAML:
        return collect_body(s, d, n);
    case PI_SUB_FMT_BASE64:
        return feed_b64(s, d, n);
    default:
        return feed_txt(s, d, n);
    }
}

void pi_subparse_finish(pi_subparse_t *s)
{
    if (s == NULL || s->done) {
        return;
    }
    s->done = true;
    if (s->stopped) {
        return;
    }
    if (!s->head_done) {
        if (s->format == PI_SUB_FMT_UNKNOWN) {
            /* The body ended before a line break arrived (a body is often a
             * single base64/JSON line). Decide on what was buffered. */
            s->format = sniff_body(s->head, s->head_len);
        }
        s->stats.format = s->format;
        s->head_done = true;
        switch (s->format) {
        case PI_SUB_FMT_JSON:
        case PI_SUB_FMT_YAML:
            (void)collect_body(s, s->head, s->head_len);
            break;
        case PI_SUB_FMT_BASE64:
            (void)feed_b64(s, s->head, s->head_len);
            break;
        default:
            (void)feed_txt(s, s->head, s->head_len);
            break;
        }
    }
    switch (s->format) {
    case PI_SUB_FMT_JSON:
        (void)parse_json_body(s);
        break;
    case PI_SUB_FMT_YAML:
        (void)parse_yaml_body(s);
        break;
    default:
        (void)flush_line(s);
        break;
    }
}

void pi_subparse_close(pi_subparse_t *s)
{
    if (s == NULL) {
        return;
    }
    free(s->seen);
    free(s->body);
    s->seen = NULL;
    s->body = NULL;
    s->seen_cap = 0;
    s->body_cap = 0;
}
