/* Minimal JSON reader for configuration and web request bodies.
 *
 * No allocation: one fixed pool plus an inline text arena. Only the subset the
 * firmware needs is supported (objects, arrays, strings, numbers, booleans,
 * null). Every function refuses malformed input and bounds the work.
 */
#ifndef NODEINSP_JSON_H
#define NODEINSP_JSON_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NI_JSON_MAX_NODES 128
#define NI_JSON_TEXT_CAP 2048
#define NI_JSON_MAX_DEPTH 12

typedef enum {
    NI_JSON_NULL = 0,
    NI_JSON_BOOL,
    NI_JSON_NUMBER,
    NI_JSON_STRING,
    NI_JSON_ARRAY,
    NI_JSON_OBJECT,
} ni_json_type_t;

typedef struct ni_json_value ni_json_value_t;

struct ni_json_value {
    ni_json_type_t type;
    bool boolean;
    double number;
    char *str;          /* decoded string (arena) */
    size_t str_len;
    char *key;          /* member key when this value is an object member */
    size_t key_len;
    ni_json_value_t *first_child;
    ni_json_value_t *next_sibling;
};

/* Storage for one parse: a caller-provided value array plus a string arena.
 * ni_json_init() points both at the inline buffers; ni_json_init_ex() lets a
 * caller with a larger document (the source table) supply its own, so the
 * parser never allocates and never grows a global cap. */
typedef struct {
    ni_json_value_t *nodes;
    int nodes_cap;
    char *text;
    size_t text_cap;
    size_t text_used;
    int used;
    bool ok;
} ni_json_pool_t;

/* Small-document pool (configs, request bodies): everything inline. */
typedef struct {
    ni_json_pool_t pool;
    ni_json_value_t nodes[NI_JSON_MAX_NODES];
    char text[NI_JSON_TEXT_CAP];
} ni_json_buf_t;

/* Point `pool` at caller-owned storage. Both buffers must outlive the values. */
void ni_json_init_ex(ni_json_pool_t *pool, ni_json_value_t *nodes, int nodes_cap,
                     char *text, size_t text_cap);

/* Point `buf->pool` at its inline buffers (what ni_json_parse assumes). */
void ni_json_init(ni_json_buf_t *buf);

/* Parse `text` into an initialised pool. Returns the root value, or NULL when
 * malformed, too large for the pool, or when the pool was never initialised.
 * The pool must outlive every value returned from it. */
ni_json_value_t *ni_json_parse(ni_json_pool_t *pool, const char *text);

const ni_json_value_t *ni_json_get(const ni_json_value_t *obj, const char *key);
const char *ni_json_get_str(const ni_json_value_t *obj, const char *key,
                            const char *fallback);
long ni_json_get_int(const ni_json_value_t *obj, const char *key, long fallback);
bool ni_json_get_bool(const ni_json_value_t *obj, const char *key, bool fallback);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_JSON_H */
