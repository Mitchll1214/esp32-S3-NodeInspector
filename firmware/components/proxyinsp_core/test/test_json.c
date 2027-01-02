/* Host test: JSON parser for configuration and request bodies. */
#include <stdlib.h>
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/json.h"

static void test_parse_object(void)
{
    pi_json_buf_t buf;
    pi_json_init(&buf);
    pi_json_pool_t *pool = &buf.pool;
    pi_json_value_t *root = pi_json_parse(
        pool, "{\"name\":\"ni\",\"n\":42,\"ok\":true,\"x\":null,"
               "\"arr\":[1,2,3],\"sub\":{\"k\":\"v\"}}");
    PI_CHECK(root != NULL);
    if (root == NULL) {
        return;
    }
    PI_CHECK(root->type == PI_JSON_OBJECT);
    PI_CHECK_STR_EQ(pi_json_get_str(root, "name", "?"), "ni");
    PI_CHECK(pi_json_get_int(root, "n", -1) == 42);
    PI_CHECK(pi_json_get_bool(root, "ok", false) == true);

    const pi_json_value_t *x = pi_json_get(root, "x");
    PI_CHECK(x != NULL);
    if (x != NULL) {
        PI_CHECK(x->type == PI_JSON_NULL);
    }
    const pi_json_value_t *arr = pi_json_get(root, "arr");
    PI_CHECK(arr != NULL);
    if (arr != NULL) {
        PI_CHECK(arr->type == PI_JSON_ARRAY);
        PI_CHECK(arr->first_child != NULL && arr->first_child->number == 1.0);
    }
    const pi_json_value_t *sub = pi_json_get(root, "sub");
    PI_CHECK(sub != NULL);
    if (sub != NULL) {
        PI_CHECK_STR_EQ(pi_json_get_str(sub, "k", "?"), "v");
    }
    PI_CHECK_STR_EQ(pi_json_get_str(root, "missing", "fallback"), "fallback");
    PI_CHECK(pi_json_get_int(root, "missing", -7) == -7);
    PI_CHECK(pi_json_get_bool(root, "missing", true) == true);
}

static void test_rejects_malformed(void)
{
    pi_json_buf_t buf;
    pi_json_init(&buf);
    pi_json_pool_t *pool = &buf.pool;
    PI_CHECK(pi_json_parse(pool, "") == NULL);
    PI_CHECK(pi_json_parse(pool, "{") == NULL);
    PI_CHECK(pi_json_parse(pool, "{\"a\":}") == NULL);
    PI_CHECK(pi_json_parse(pool, "{\"a\":1,}") == NULL);
    PI_CHECK(pi_json_parse(pool, "{\"a\":\"unterminated}") == NULL);
    PI_CHECK(pi_json_parse(pool, "not json") == NULL);
    PI_CHECK(pi_json_parse(pool, "{} trailing") == NULL);
    PI_CHECK(pi_json_parse(NULL, "{}") == NULL);
    PI_CHECK(pi_json_parse(pool, NULL) == NULL);
}

static void test_escapes(void)
{
    pi_json_buf_t buf;
    pi_json_init(&buf);
    pi_json_pool_t *pool = &buf.pool;
    pi_json_value_t *root = pi_json_parse(pool, "{\"s\":\"a\\nb\\t\\\"c\\\\d\"}");
    PI_CHECK(root != NULL);
    if (root != NULL) {
        PI_CHECK_STR_EQ(pi_json_get_str(root, "s", "?"), "a\nb\t\"c\\d");
    }
}

static void test_limits(void)
{
    pi_json_buf_t buf;
    pi_json_init(&buf);
    pi_json_pool_t *pool = &buf.pool;

    /* Oversized string is refused, not overrun (heap: the input is 2.6 KB). */
    char *big = (char *)malloc(2600);
    PI_CHECK(big != NULL);
    if (big != NULL) {
        big[0] = '{';
        big[1] = '"';
        big[2] = 'k';
        big[3] = '"';
        big[4] = ':';
        big[5] = '"';
        memset(big + 6, 'x', 2588);
        big[2594] = '"';
        big[2595] = '}';
        big[2596] = '\0';
        PI_CHECK(pi_json_parse(pool, big) == NULL);
        free(big);
    }

    /* Deep nesting is refused by the depth limit. */
    PI_CHECK(pi_json_parse(pool, "[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]") == NULL);
}

int main(void)
{
    test_parse_object();
    test_rejects_malformed();
    test_escapes();
    test_limits();
    return pi_test_summary("json");
}
