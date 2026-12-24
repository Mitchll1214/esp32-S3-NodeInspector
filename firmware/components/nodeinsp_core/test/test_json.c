/* Host test: JSON parser for configuration and request bodies. */
#include <stdlib.h>
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/json.h"

static void test_parse_object(void)
{
    ni_json_buf_t buf;
    ni_json_init(&buf);
    ni_json_pool_t *pool = &buf.pool;
    ni_json_value_t *root = ni_json_parse(
        pool, "{\"name\":\"ni\",\"n\":42,\"ok\":true,\"x\":null,"
               "\"arr\":[1,2,3],\"sub\":{\"k\":\"v\"}}");
    NI_CHECK(root != NULL);
    if (root == NULL) {
        return;
    }
    NI_CHECK(root->type == NI_JSON_OBJECT);
    NI_CHECK_STR_EQ(ni_json_get_str(root, "name", "?"), "ni");
    NI_CHECK(ni_json_get_int(root, "n", -1) == 42);
    NI_CHECK(ni_json_get_bool(root, "ok", false) == true);

    const ni_json_value_t *x = ni_json_get(root, "x");
    NI_CHECK(x != NULL);
    if (x != NULL) {
        NI_CHECK(x->type == NI_JSON_NULL);
    }
    const ni_json_value_t *arr = ni_json_get(root, "arr");
    NI_CHECK(arr != NULL);
    if (arr != NULL) {
        NI_CHECK(arr->type == NI_JSON_ARRAY);
        NI_CHECK(arr->first_child != NULL && arr->first_child->number == 1.0);
    }
    const ni_json_value_t *sub = ni_json_get(root, "sub");
    NI_CHECK(sub != NULL);
    if (sub != NULL) {
        NI_CHECK_STR_EQ(ni_json_get_str(sub, "k", "?"), "v");
    }
    NI_CHECK_STR_EQ(ni_json_get_str(root, "missing", "fallback"), "fallback");
    NI_CHECK(ni_json_get_int(root, "missing", -7) == -7);
    NI_CHECK(ni_json_get_bool(root, "missing", true) == true);
}

static void test_rejects_malformed(void)
{
    ni_json_buf_t buf;
    ni_json_init(&buf);
    ni_json_pool_t *pool = &buf.pool;
    NI_CHECK(ni_json_parse(pool, "") == NULL);
    NI_CHECK(ni_json_parse(pool, "{") == NULL);
    NI_CHECK(ni_json_parse(pool, "{\"a\":}") == NULL);
    NI_CHECK(ni_json_parse(pool, "{\"a\":1,}") == NULL);
    NI_CHECK(ni_json_parse(pool, "{\"a\":\"unterminated}") == NULL);
    NI_CHECK(ni_json_parse(pool, "not json") == NULL);
    NI_CHECK(ni_json_parse(pool, "{} trailing") == NULL);
    NI_CHECK(ni_json_parse(NULL, "{}") == NULL);
    NI_CHECK(ni_json_parse(pool, NULL) == NULL);
}

static void test_escapes(void)
{
    ni_json_buf_t buf;
    ni_json_init(&buf);
    ni_json_pool_t *pool = &buf.pool;
    ni_json_value_t *root = ni_json_parse(pool, "{\"s\":\"a\\nb\\t\\\"c\\\\d\"}");
    NI_CHECK(root != NULL);
    if (root != NULL) {
        NI_CHECK_STR_EQ(ni_json_get_str(root, "s", "?"), "a\nb\t\"c\\d");
    }
}

static void test_limits(void)
{
    ni_json_buf_t buf;
    ni_json_init(&buf);
    ni_json_pool_t *pool = &buf.pool;

    /* Oversized string is refused, not overrun (heap: the input is 2.6 KB). */
    char *big = (char *)malloc(2600);
    NI_CHECK(big != NULL);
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
        NI_CHECK(ni_json_parse(pool, big) == NULL);
        free(big);
    }

    /* Deep nesting is refused by the depth limit. */
    NI_CHECK(ni_json_parse(pool, "[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]") == NULL);
}

int main(void)
{
    test_parse_object();
    test_rejects_malformed();
    test_escapes();
    test_limits();
    return ni_test_summary("json");
}
