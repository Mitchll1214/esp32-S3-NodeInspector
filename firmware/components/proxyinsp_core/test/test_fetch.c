/* Host tests for the fetch policy (stage 2, p2_fetch). */
#include <stdio.h>
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/cache.h"
#include "proxyinsp/fetch.h"

static pi_source_t make_src(uint16_t id, uint32_t interval)
{
    pi_source_t s;
    pi_source_defaults(&s, id);
    s.enabled = true;
    s.priority = (uint8_t)id;
    s.fetch_interval_s = interval;
    snprintf(s.url, sizeof(s.url), "https://example.invalid/%u.txt", (unsigned)id);
    return s;
}

static void test_due_rules(void)
{
    pi_source_t s = make_src(1, 600);
    s.status = PI_SRC_STATUS_NEW;
    s.last_fetch = 0;
    /* Never fetched: due immediately regardless of `now`. */
    PI_CHECK(pi_source_due(&s, 0));
    PI_CHECK(pi_source_wait_s(&s, 0) == 0);

    /* Fresh success waits the whole interval. */
    s.status = PI_SRC_STATUS_OK;
    s.last_fetch = 1000;
    PI_CHECK(!pi_source_due(&s, 1000));
    PI_CHECK(pi_source_wait_s(&s, 1000) == 600);
    PI_CHECK(!pi_source_due(&s, 1599));
    PI_CHECK(pi_source_wait_s(&s, 1599) == 1);
    PI_CHECK(pi_source_due(&s, 1600));

    /* 304 is a success: same interval. */
    s.status = PI_SRC_STATUS_NOT_MODIFIED;
    PI_CHECK(pi_source_wait_s(&s, 1000) == 600);

    /* Failure backs off by the factor (600 * 4 = 2400). */
    s.status = PI_SRC_STATUS_NETWORK_ERROR;
    PI_CHECK(pi_source_wait_s(&s, 1000) == 2400);
    PI_CHECK(!pi_source_due(&s, 3399));
    PI_CHECK(pi_source_due(&s, 3400));

    /* Backoff is capped at PI_FETCH_BACKOFF_MAX_S. */
    s.fetch_interval_s = 100000;
    s.status = PI_SRC_STATUS_HTTP_ERROR;
    PI_CHECK(pi_source_wait_s(&s, 1000) == PI_FETCH_BACKOFF_MAX_S);

    /* Disabled source is never due. */
    s.status = PI_SRC_STATUS_NEW;
    s.enabled = false;
    PI_CHECK(!pi_source_due(&s, 999999));
    PI_CHECK(pi_source_wait_s(&s, 0) == 0);

    /* 0 = 不循环拉取：the source is fetched once per run, so it must never
     * become due again after that first attempt. */
    s.enabled = true;
    s.fetch_interval_s = 0;
    s.status = PI_SRC_STATUS_OK;
    s.last_fetch = 100;
    PI_CHECK(!pi_source_due(&s, 100));
    PI_CHECK(!pi_source_due(&s, 1000000));
    /* A failed first attempt is still retried: the operator asked for one pull
     * per run, not for a source that silently stays empty forever. */
    s.status = PI_SRC_STATUS_NETWORK_ERROR;
    PI_CHECK(pi_source_wait_s(&s, 100) == 60u * PI_FETCH_BACKOFF_FACTOR);
    PI_CHECK(pi_source_due(&s, 100 + 60u * PI_FETCH_BACKOFF_FACTOR));

    /* A stored stamp in the future must not park the source. */
    s.fetch_interval_s = 600;
    s.last_fetch = 5000;
    PI_CHECK(pi_source_due(&s, 1000));

    /* Wrap across 2^32: last_fetch near max, now just past wrap. */
    s.last_fetch = 0xFFFFFF00u;
    PI_CHECK(!pi_source_due(&s, 0xFFFFFF00u + 10u));
    PI_CHECK(pi_source_due(&s, 0xFFFFFF00u + 600u));
}

static void test_pick_order(void)
{
    pi_source_t rows[4];
    for (int i = 0; i < 4; i++) {
        rows[i] = make_src((uint16_t)(i + 1), 600);
        rows[i].status = PI_SRC_STATUS_NEW;
        rows[i].last_fetch = 0;
    }
    /* All due: rotation from last_index+1, wrapping. */
    PI_CHECK(pi_source_pick(rows, 4, 100, -1) == 0);
    PI_CHECK(pi_source_pick(rows, 4, 100, 0) == 1);
    PI_CHECK(pi_source_pick(rows, 4, 100, 2) == 3);
    PI_CHECK(pi_source_pick(rows, 4, 100, 3) == 0);

    /* Only row 2 due: picked regardless of rotation. */
    rows[0].status = PI_SRC_STATUS_OK;
    rows[0].last_fetch = 100;
    rows[1].status = PI_SRC_STATUS_OK;
    rows[1].last_fetch = 100;
    rows[3].status = PI_SRC_STATUS_OK;
    rows[3].last_fetch = 100;
    PI_CHECK(pi_source_pick(rows, 4, 100, 3) == 2);
    PI_CHECK(pi_source_pick(rows, 4, 100, 1) == 2);

    /* Disabled rows are skipped even when their timer elapsed. */
    rows[2].enabled = false;
    PI_CHECK(pi_source_pick(rows, 4, 100, 1) == -1);

    /* A failed row with a long backoff loses to a freshly due row. */
    rows[2].enabled = true;
    rows[2].status = PI_SRC_STATUS_NETWORK_ERROR;
    rows[2].last_fetch = 100; /* due at 100 + 2400 */
    rows[0].status = PI_SRC_STATUS_NEW;
    rows[0].last_fetch = 0;
    PI_CHECK(pi_source_pick(rows, 4, 200, 3) == 0);
    /* And once the backoff elapses it is picked again (rows[0] has long been
     * due too, so rotation order decides: last=3 -> row 0 comes first). */
    PI_CHECK(pi_source_pick(rows, 4, 2500, 3) == 0);
    PI_CHECK(pi_source_pick(rows, 4, 2500, 1) == 2);

    /* Empty table. */
    PI_CHECK(pi_source_pick(rows, 0, 0, -1) == -1);
    PI_CHECK(pi_source_pick(NULL, 4, 0, -1) == -1);
}

static void test_result_mapping(void)
{
    const char *err = NULL;
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_OK, 200, false, &err) == PI_SRC_STATUS_OK);
    PI_CHECK_STR_EQ(err, "");
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_OK, 200, true, &err) == PI_SRC_STATUS_OK);
    PI_CHECK(strstr(err, "truncat") != NULL);
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_NOT_MODIFIED, 304, false, &err) ==
             PI_SRC_STATUS_NOT_MODIFIED);
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_HTTP_ERROR, 404, false, &err) ==
             PI_SRC_STATUS_HTTP_ERROR);
    PI_CHECK_STR_EQ(err, "http 404");
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_HTTP_ERROR, 429, false, &err) ==
             PI_SRC_STATUS_HTTP_ERROR);
    PI_CHECK_STR_EQ(err, "rate limited");
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_NETWORK, 0, false, &err) ==
             PI_SRC_STATUS_NETWORK_ERROR);
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_TLS, 0, false, &err) == PI_SRC_STATUS_TLS_ERROR);
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_TOO_LARGE, 0, false, &err) ==
             PI_SRC_STATUS_TOO_LARGE);
    PI_CHECK(pi_fetch_map(PI_FETCH_RES_EMPTY, 200, false, &err) == PI_SRC_STATUS_EMPTY);

    /* Retry policy: permanent client errors are not retried, transient are. */
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 404));
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 403));
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 400));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 429));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 500));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 503));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_HTTP_ERROR, 408));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_NETWORK, 0));
    PI_CHECK(pi_fetch_retryable(PI_FETCH_RES_TLS, 0));
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_OK, 200));
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_NOT_MODIFIED, 304));
    PI_CHECK(!pi_fetch_retryable(PI_FETCH_RES_EMPTY, 200));
}

static void test_conditional_headers(void)
{
    pi_source_t s = make_src(1, 600);
    char buf[256];
    unsigned off[4];
    unsigned used = 0;

    /* Never fetched: no validators. */
    s.status = PI_SRC_STATUS_NEW;
    snprintf(s.etag, sizeof(s.etag), "\"abc\"");
    s.last_modified = 1700000000u;
    PI_CHECK(pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 0);
    PI_CHECK(used == 0);

    /* After a failed attempt the stale validators are not sent. */
    s.status = PI_SRC_STATUS_HTTP_ERROR;
    PI_CHECK(pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 0);

    /* After success both headers are produced, NUL separated, offsets recorded. */
    s.status = PI_SRC_STATUS_OK;
    const int n = pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT",
                                                buf, sizeof(buf), off, 4, &used);
    PI_CHECK(n == 2);
    PI_CHECK_STR_EQ(buf + off[0], "If-None-Match: \"abc\"");
    PI_CHECK_STR_EQ(buf + off[1], "If-Modified-Since: Tue, 14 Nov 2023 22:13:20 GMT");
    PI_CHECK(used == strlen(buf + off[0]) + 1 + strlen(buf + off[1]) + 1);

    /* 304 keeps the validators usable. */
    s.status = PI_SRC_STATUS_NOT_MODIFIED;
    PI_CHECK(pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 2);

    /* max_headers limits the count; etag only when there is no LM date. */
    s.status = PI_SRC_STATUS_OK;
    PI_CHECK(pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 1, &used) == 1);
    PI_CHECK_STR_EQ(buf, "If-None-Match: \"abc\"");
    s.etag[0] = '\0';
    const int one = pi_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT",
                                                  buf, sizeof(buf), off, 4, &used);
    PI_CHECK(one == 1);
    PI_CHECK_STR_EQ(buf, "If-Modified-Since: Tue, 14 Nov 2023 22:13:20 GMT");
    /* No LM date supplied by the clock: only the etag header (none here). */
    PI_CHECK(pi_source_conditional_headers(&s, NULL, buf, sizeof(buf), off, 4,
                                           &used) == 0);

    /* Buffer too small for the etag header: error, nothing partial. */
    snprintf(s.etag, sizeof(s.etag), "\"%s\"", "0123456789");
    char tiny[16];
    PI_CHECK(pi_source_conditional_headers(&s, NULL, tiny, sizeof(tiny), off, 4,
                                           &used) == -1);
    PI_CHECK(used == 0);
}

static void test_body_cap(void)
{
    pi_source_t s = make_src(1, 600);
    s.max_download = 8192;
    PI_CHECK(pi_source_body_cap(&s) == 8192);
    s.max_download = 64u * 1024u * 1024u;
    PI_CHECK(pi_source_body_cap(&s) == PI_FETCH_BODY_MAX);
    PI_CHECK(pi_source_body_cap(NULL) == 0);
}

int main(void)
{
    test_due_rules();
    test_pick_order();
    test_result_mapping();
    test_conditional_headers();
    test_body_cap();
    return pi_test_summary("fetch");
}
