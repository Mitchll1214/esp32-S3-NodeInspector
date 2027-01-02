#include "proxyinsp/json.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    pi_json_pool_t *pool;
    const char *p;
    int depth;
} jctx_t;

static pi_json_value_t *j_node(jctx_t *c)
{
    if (c->pool->used >= c->pool->nodes_cap) {
        c->pool->ok = false;
        return NULL;
    }
    pi_json_value_t *v = &c->pool->nodes[c->pool->used++];
    memset(v, 0, sizeof(*v));
    return v;
}

static void j_ws(jctx_t *c)
{
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r') {
        c->p++;
    }
}

static bool j_lit(jctx_t *c, const char *lit)
{
    const size_t n = strlen(lit);
    if (strncmp(c->p, lit, n) != 0) {
        return false;
    }
    c->p += n;
    return true;
}

/* Decode a JSON string into the arena. Rejects unterminated input, bad
 * escapes and oversized strings without reading past the terminator. */
static bool j_string(jctx_t *c, char **out, size_t *out_len)
{
    if (*c->p != '"') {
        return false;
    }
    c->p++;
    char *dst = c->pool->text + c->pool->text_used;
    char *w = dst;
    while (*c->p != '\0') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch == '"') {
            *w = '\0';
            c->p++;
            if ((size_t)(w - c->pool->text) + 1u >= c->pool->text_cap) {
                c->pool->ok = false;
                return false;
            }
            *out = (char *)dst;
            *out_len = (size_t)(w - dst);
            c->pool->text_used = (size_t)(w - c->pool->text) + 1u;
            return true;
        }
        if (ch == '\\') {
            c->p++;
            char e = *c->p;
            if (e == '\0') {
                return false;
            }
            switch (e) {
            case '"': *w++ = '"'; break;
            case '\\': *w++ = '\\'; break;
            case '/': *w++ = '/'; break;
            case 'b': *w++ = '\b'; break;
            case 'f': *w++ = '\f'; break;
            case 'n': *w++ = '\n'; break;
            case 'r': *w++ = '\r'; break;
            case 't': *w++ = '\t'; break;
            case 'u': {
                unsigned v = 0;
                for (int i = 0; i < 4; i++) {
                    char h = c->p[1 + i];
                    if (!((h >= '0' && h <= '9') || (h >= 'a' && h <= 'f') ||
                          (h >= 'A' && h <= 'F'))) {
                        return false;
                    }
                    v = v * 16u + (unsigned)(h <= '9' ? h - '0'
                                                      : (h | 0x20) - 'a' + 10);
                }
                /* ASCII only: higher code points are rejected rather than
                 * silently mangled. */
                if (v == 0 || v > 0x7f) {
                    return false;
                }
                *w++ = (char)v;
                c->p += 4;
                break;
            }
            default:
                return false;
            }
            c->p++;
        } else {
            if (ch < 0x20) {
                return false;
            }
            *w++ = (char)ch;
            c->p++;
        }
        if ((size_t)(w - c->pool->text) + 1u >= c->pool->text_cap) {
            c->pool->ok = false;
            return false;
        }
    }
    return false;
}

static pi_json_value_t *j_value(jctx_t *c);

static pi_json_value_t *j_number(jctx_t *c)
{
    char *end = NULL;
    double v = strtod(c->p, &end);
    if (end == c->p) {
        return NULL;
    }
    c->p = end;
    pi_json_value_t *n = j_node(c);
    if (n == NULL) {
        return NULL;
    }
    n->type = PI_JSON_NUMBER;
    n->number = v;
    return n;
}

static pi_json_value_t *j_object(jctx_t *c)
{
    if (c->depth >= PI_JSON_MAX_DEPTH) {
        c->pool->ok = false;
        return NULL;
    }
    c->depth++;
    c->p++; /* '{' */
    pi_json_value_t *obj = j_node(c);
    if (obj == NULL) {
        return NULL;
    }
    obj->type = PI_JSON_OBJECT;
    pi_json_value_t *tail = NULL;
    j_ws(c);
    if (*c->p == '}') {
        c->p++;
        c->depth--;
        return obj;
    }
    for (;;) {
        j_ws(c);
        char *key = NULL;
        size_t key_len = 0;
        if (!j_string(c, &key, &key_len)) {
            return NULL;
        }
        j_ws(c);
        if (*c->p != ':') {
            return NULL;
        }
        c->p++;
        j_ws(c);
        pi_json_value_t *val = j_value(c);
        if (val == NULL) {
            return NULL;
        }
        val->key = key;
        val->key_len = key_len;
        if (tail == NULL) {
            obj->first_child = val;
        } else {
            tail->next_sibling = val;
        }
        tail = val;
        j_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == '}') {
            c->p++;
            c->depth--;
            return obj;
        }
        return NULL;
    }
}

static pi_json_value_t *j_array(jctx_t *c)
{
    if (c->depth >= PI_JSON_MAX_DEPTH) {
        c->pool->ok = false;
        return NULL;
    }
    c->depth++;
    c->p++; /* '[' */
    pi_json_value_t *arr = j_node(c);
    if (arr == NULL) {
        return NULL;
    }
    arr->type = PI_JSON_ARRAY;
    pi_json_value_t *tail = NULL;
    j_ws(c);
    if (*c->p == ']') {
        c->p++;
        c->depth--;
        return arr;
    }
    for (;;) {
        j_ws(c);
        pi_json_value_t *val = j_value(c);
        if (val == NULL) {
            return NULL;
        }
        if (tail == NULL) {
            arr->first_child = val;
        } else {
            tail->next_sibling = val;
        }
        tail = val;
        j_ws(c);
        if (*c->p == ',') {
            c->p++;
            continue;
        }
        if (*c->p == ']') {
            c->p++;
            c->depth--;
            return arr;
        }
        return NULL;
    }
}

static pi_json_value_t *j_value(jctx_t *c)
{
    j_ws(c);
    switch (*c->p) {
    case '{': return j_object(c);
    case '[': return j_array(c);
    case '"': {
        char *s = NULL;
        size_t len = 0;
        if (!j_string(c, &s, &len)) {
            return NULL;
        }
        pi_json_value_t *v = j_node(c);
        if (v == NULL) {
            return NULL;
        }
        v->type = PI_JSON_STRING;
        v->str = s;
        v->str_len = len;
        return v;
    }
    case 't':
        if (!j_lit(c, "true")) {
            return NULL;
        }
        goto boolean_true;
    case 'f':
        if (!j_lit(c, "false")) {
            return NULL;
        }
        goto boolean_false;
    case 'n':
        if (!j_lit(c, "null")) {
            return NULL;
        }
        {
            pi_json_value_t *v = j_node(c);
            if (v == NULL) {
                return NULL;
            }
            v->type = PI_JSON_NULL;
            return v;
        }
    default:
        if (*c->p == '-' || (*c->p >= '0' && *c->p <= '9')) {
            return j_number(c);
        }
        return NULL;
    }
boolean_true: {
    pi_json_value_t *v = j_node(c);
    if (v == NULL) {
        return NULL;
    }
    v->type = PI_JSON_BOOL;
    v->boolean = true;
    return v;
}
boolean_false: {
    pi_json_value_t *v = j_node(c);
    if (v == NULL) {
        return NULL;
    }
    v->type = PI_JSON_BOOL;
    v->boolean = false;
    return v;
}
}

void pi_json_init_ex(pi_json_pool_t *pool, pi_json_value_t *nodes, int nodes_cap,
                     char *text, size_t text_cap)
{
    if (pool == NULL) {
        return;
    }
    memset(pool, 0, sizeof(*pool));
    pool->nodes = nodes;
    pool->nodes_cap = nodes_cap;
    pool->text = text;
    pool->text_cap = text_cap;
    pool->ok = true;
}

void pi_json_init(pi_json_buf_t *buf)
{
    if (buf == NULL) {
        return;
    }
    pi_json_init_ex(&buf->pool, buf->nodes, PI_JSON_MAX_NODES, buf->text,
                    PI_JSON_TEXT_CAP);
}

pi_json_value_t *pi_json_parse(pi_json_pool_t *pool, const char *text)
{
    if (pool == NULL || text == NULL || pool->nodes == NULL ||
        pool->nodes_cap <= 0 || pool->text == NULL || pool->text_cap == 0) {
        return NULL;
    }
    /* Reset the counters but keep the caller's buffers and the ok flag. */
    pool->used = 0;
    pool->text_used = 0;
    pool->ok = true;
    jctx_t c;
    c.pool = pool;
    c.p = text;
    c.depth = 0;
    pi_json_value_t *root = j_value(&c);
    if (root == NULL || !pool->ok) {
        return NULL;
    }
    j_ws(&c);
    if (*c.p != '\0') {
        return NULL;
    }
    return root;
}

const pi_json_value_t *pi_json_get(const pi_json_value_t *obj, const char *key)
{
    if (obj == NULL || obj->type != PI_JSON_OBJECT || key == NULL) {
        return NULL;
    }
    for (const pi_json_value_t *v = obj->first_child; v != NULL;
         v = v->next_sibling) {
        if (v->key != NULL && strcmp(v->key, key) == 0) {
            return v;
        }
    }
    return NULL;
}

const char *pi_json_get_str(const pi_json_value_t *obj, const char *key,
                            const char *fallback)
{
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_STRING) {
        return fallback;
    }
    return v->str;
}

long pi_json_get_int(const pi_json_value_t *obj, const char *key, long fallback)
{
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_NUMBER) {
        return fallback;
    }
    return (long)v->number;
}

bool pi_json_get_bool(const pi_json_value_t *obj, const char *key, bool fallback)
{
    const pi_json_value_t *v = pi_json_get(obj, key);
    if (v == NULL || v->type != PI_JSON_BOOL) {
        return fallback;
    }
    return v->boolean;
}
