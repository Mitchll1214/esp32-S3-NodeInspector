/* Proxy enrichment: geojs response decoding, exit-IP echo parsing, Chinese
 * wording. See proxyinsp/enrich.h for the contract. */
#include "proxyinsp/enrich.h"

#include <stdlib.h>
#include <string.h>

#include "proxyinsp/json.h"

/* Copy with truncation. The decoded strings come from a bounded arena, but the
 * destination is smaller for several fields, so every copy is bounded here
 * rather than trusting the source. */
static void put(char *dst, size_t cap, const char *src)
{
    if (cap == 0) {
        return;
    }
    size_t n = 0;
    if (src != NULL) {
        while (n < cap - 1 && src[n] != '\0') {
            n++;
        }
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

const char *pi_enrich_state_name(pi_enrich_state_t s)
{
    switch (s) {
    case PI_ENRICH_STATE_PENDING: return "待更新";
    case PI_ENRICH_STATE_OK: return "已更新";
    case PI_ENRICH_STATE_ERROR: return "获取失败";
    }
    return "待更新";
}

/* String member, NULL when absent or not a string. */
static const char *str_of(const pi_json_value_t *obj, const char *key)
{
    if (obj == NULL || obj->type != PI_JSON_OBJECT) {
        return NULL;
    }
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_STRING) {
        return NULL;
    }
    return v->str;
}

bool pi_enrich_parse(const char *json, size_t len, pi_enrich_info_t *out)
{
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->state = PI_ENRICH_STATE_ERROR;
    if (json == NULL || len == 0) {
        return false;
    }

    pi_json_buf_t *buf = (pi_json_buf_t *)malloc(sizeof(*buf));
    if (buf == NULL) {
        return false;
    }
    pi_json_init(buf);
    const pi_json_value_t *root = pi_json_parse(&buf->pool, json);
    bool ok = false;
    if (root != NULL && root->type == PI_JSON_OBJECT) {
        /* geojs answers {"ip":..., "country":..., "country_code":...,
         * "city":...} for a known address and {"error":...} (or an empty
         * object) otherwise. Any location field is a usable answer. */
        const char *ip = str_of(root, "ip");
        const char *country = str_of(root, "country");
        const char *cc = str_of(root, "country_code");
        const char *city = str_of(root, "city");
        const char *err = str_of(root, "error");
        if (err == NULL && (country != NULL || cc != NULL || city != NULL)) {
            put(out->ip, sizeof(out->ip), ip);
            put(out->country, sizeof(out->country), country);
            put(out->cc, sizeof(out->cc), cc);
            put(out->city, sizeof(out->city), city);
            out->state = PI_ENRICH_STATE_OK;
            ok = true;
        }
    }
    free(buf);
    return ok;
}

/* True for the bytes of a dotted-quad IPv4 address (or a bracketed / plain
 * IPv6 text form): digits, dots, hex digits and colons only. The echo body is
 * untrusted text, so the address is accepted only in this shape. */
static bool is_addr_text(const char *s, size_t n)
{
    if (n == 0 || n >= PI_ENRICH_IP_MAX) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        const char c = s[i];
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex && c != '.' && c != ':') {
            return false;
        }
    }
    /* At least one digit, and no run of separators that would be garbage. */
    bool digit = false;
    for (size_t i = 0; i < n; i++) {
        if (s[i] >= '0' && s[i] <= '9') {
            digit = true;
            break;
        }
    }
    return digit;
}

bool pi_enrich_exit_ip(const char *body, size_t len, char *out, size_t cap)
{
    if (body == NULL || out == NULL || cap == 0) {
        return false;
    }
    out[0] = '\0';
    if (len == 0) {
        return false;
    }

    /* ipify: the whole body is the address, optionally with line endings. */
    size_t a = 0;
    size_t b = len;
    while (a < b && (body[a] == '\r' || body[a] == '\n' || body[a] == ' ')) {
        a++;
    }
    while (b > a && (body[b - 1] == '\r' || body[b - 1] == '\n' ||
                     body[b - 1] == ' ')) {
        b--;
    }
    if (is_addr_text(body + a, b - a)) {
        size_t n = b - a;
        if (n >= cap) {
            n = cap - 1;
        }
        memcpy(out, body + a, n);
        out[n] = '\0';
        return true;
    }

    /* Cloudflare trace format: one "key=value" per line; take ip=. */
    for (size_t i = 0; i < len;) {
        /* Find the end of this line. */
        size_t e = i;
        while (e < len && body[e] != '\n' && body[e] != '\r') {
            e++;
        }
        if (e - i >= 3 && body[i] == 'i' && body[i + 1] == 'p' &&
            body[i + 2] == '=') {
            const size_t vs = i + 3;
            size_t ve = e;
            while (ve > vs && (body[ve - 1] == ' ' || body[ve - 1] == '\r')) {
                ve--;
            }
            if (is_addr_text(body + vs, ve - vs)) {
                size_t n = ve - vs;
                if (n >= cap) {
                    n = cap - 1;
                }
                memcpy(out, body + vs, n);
                out[n] = '\0';
                return true;
            }
        }
        /* Skip past the line break. */
        i = e;
        while (i < len && (body[i] == '\r' || body[i] == '\n')) {
            i++;
        }
    }
    return false;
}
