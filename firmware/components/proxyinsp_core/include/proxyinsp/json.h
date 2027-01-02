/* Minimal JSON reader for configuration and web request bodies.
 *
 * No allocation: one fixed pool plus an inline text arena. Only the subset the
 * firmware needs is supported (objects, arrays, strings, numbers, booleans,
 * null). Every function refuses malformed input and bounds the work.
 */
#ifndef PROXYINSP_JSON_H
#define PROXYINSP_JSON_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_JSON_MAX_NODES 128
#define PI_JSON_TEXT_CAP 2048
#define PI_JSON_MAX_DEPTH 12

typedef enum {
    PI_JSON_NULL = 0,
    PI_JSON_BOOL,
    PI_JSON_NUMBER,
    PI_JSON_STRING,
    PI_JSON_ARRAY,
    PI_JSON_OBJECT,
} pi_json_type_t;

typedef struct pi_json_value pi_json_value_t;

struct pi_json_value {
    pi_json_type_t type;
    bool boolean;
    double number;
    char *str;          /* decoded string (arena) */
    size_t str_len;
    char *key;          /* member key when this value is an object member */
    size_t key_len;
    pi_json_value_t *first_child;
    pi_json_value_t *next_sibling;
};

/* Storage for one parse: a caller-provided value array plus a string arena.
 * pi_json_init() points both at the inline buffers; pi_json_init_ex() lets a
 * caller with a larger document (the source table) supply its own, so the
 * parser never allocates and never grows a global cap. */
typedef struct {
    pi_json_value_t *nodes;
    int nodes_cap;
    char *text;
    size_t text_cap;
    size_t text_used;
    int used;
    bool ok;
} pi_json_pool_t;

/* Small-document pool (configs, request bodies): everything inline. */
typedef struct {
    pi_json_pool_t pool;
    pi_json_value_t nodes[PI_JSON_MAX_NODES];
    char text[PI_JSON_TEXT_CAP];
} pi_json_buf_t;

/* Point `pool` at caller-owned storage. Both buffers must outlive the values. */
void pi_json_init_ex(pi_json_pool_t *pool, pi_json_value_t *nodes, int nodes_cap,
                     char *text, size_t text_cap);

/* Point `buf->pool` at its inline buffers (what pi_json_parse assumes). */
void pi_json_init(pi_json_buf_t *buf);

/* Parse `text` into an initialised pool. Returns the root value, or NULL when
 * malformed, too large for the pool, or when the pool was never initialised.
 * The pool must outlive every value returned from it. */
pi_json_value_t *pi_json_parse(pi_json_pool_t *pool, const char *text);

const pi_json_value_t *pi_json_get(const pi_json_value_t *obj, const char *key);
const char *pi_json_get_str(const pi_json_value_t *obj, const char *key,
                            const char *fallback);
long pi_json_get_int(const pi_json_value_t *obj, const char *key, long fallback);
bool pi_json_get_bool(const pi_json_value_t *obj, const char *key, bool fallback);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_JSON_H */
