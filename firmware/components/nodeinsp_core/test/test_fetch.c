/* Host tests for the fetch policy (stage 2, p2_fetch). */
#include <stdio.h>
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/cache.h"
#include "nodeinsp/fetch.h"

static ni_source_t make_src(uint16_t id, uint32_t interval)
{
    ni_source_t s;
    ni_source_defaults(&s, id);
    s.enabled = true;
    s.priority = (uint8_t)id;
    s.fetch_interval_s = interval;
    snprintf(s.url, sizeof(s.url), "https://example.invalid/%u.txt", (unsigned)id);
    return s;
}

static void test_due_rules(void)
{
    ni_source_t s = make_src(1, 600);
    s.status = NI_SRC_STATUS_NEW;
    s.last_fetch = 0;
    /* Never fetched: due immediately regardless of `now`. */
    NI_CHECK(ni_source_due(&s, 0));
    NI_CHECK(ni_source_wait_s(&s, 0) == 0);

    /* Fresh success waits the whole interval. */
    s.status = NI_SRC_STATUS_OK;
    s.last_fetch = 1000;
    NI_CHECK(!ni_source_due(&s, 1000));
    NI_CHECK(ni_source_wait_s(&s, 1000) == 600);
    NI_CHECK(!ni_source_due(&s, 1599));
    NI_CHECK(ni_source_wait_s(&s, 1599) == 1);
    NI_CHECK(ni_source_due(&s, 1600));

    /* 304 is a success: same interval. */
    s.status = NI_SRC_STATUS_NOT_MODIFIED;
    NI_CHECK(ni_source_wait_s(&s, 1000) == 600);

    /* Failure backs off by the factor (600 * 4 = 2400). */
    s.status = NI_SRC_STATUS_NETWORK_ERROR;
    NI_CHECK(ni_source_wait_s(&s, 1000) == 2400);
    NI_CHECK(!ni_source_due(&s, 3399));
    NI_CHECK(ni_source_due(&s, 3400));

    /* Backoff is capped at NI_FETCH_BACKOFF_MAX_S. */
    s.fetch_interval_s = 100000;
    s.status = NI_SRC_STATUS_HTTP_ERROR;
    NI_CHECK(ni_source_wait_s(&s, 1000) == NI_FETCH_BACKOFF_MAX_S);

    /* Disabled source is never due. */
    s.status = NI_SRC_STATUS_NEW;
    s.enabled = false;
    NI_CHECK(!ni_source_due(&s, 999999));
    NI_CHECK(ni_source_wait_s(&s, 0) == 0);

    /* Zero interval from a foreign file behaves as the 60 s floor. */
    s.enabled = true;
    s.fetch_interval_s = 0;
    s.status = NI_SRC_STATUS_OK;
    s.last_fetch = 100;
    NI_CHECK(ni_source_wait_s(&s, 100) == 60);

    /* A stored stamp in the future must not park the source. */
    s.fetch_interval_s = 600;
    s.last_fetch = 5000;
    NI_CHECK(ni_source_due(&s, 1000));

    /* Wrap across 2^32: last_fetch near max, now just past wrap. */
    s.last_fetch = 0xFFFFFF00u;
    NI_CHECK(!ni_source_due(&s, 0xFFFFFF00u + 10u));
    NI_CHECK(ni_source_due(&s, 0xFFFFFF00u + 600u));
}

static void test_pick_order(void)
{
    ni_source_t rows[4];
    for (int i = 0; i < 4; i++) {
        rows[i] = make_src((uint16_t)(i + 1), 600);
        rows[i].status = NI_SRC_STATUS_NEW;
        rows[i].last_fetch = 0;
    }
    /* All due: rotation from last_index+1, wrapping. */
    NI_CHECK(ni_source_pick(rows, 4, 100, -1) == 0);
    NI_CHECK(ni_source_pick(rows, 4, 100, 0) == 1);
    NI_CHECK(ni_source_pick(rows, 4, 100, 2) == 3);
    NI_CHECK(ni_source_pick(rows, 4, 100, 3) == 0);

    /* Only row 2 due: picked regardless of rotation. */
    rows[0].status = NI_SRC_STATUS_OK;
    rows[0].last_fetch = 100;
    rows[1].status = NI_SRC_STATUS_OK;
    rows[1].last_fetch = 100;
    rows[3].status = NI_SRC_STATUS_OK;
    rows[3].last_fetch = 100;
    NI_CHECK(ni_source_pick(rows, 4, 100, 3) == 2);
    NI_CHECK(ni_source_pick(rows, 4, 100, 1) == 2);

    /* Disabled rows are skipped even when their timer elapsed. */
    rows[2].enabled = false;
    NI_CHECK(ni_source_pick(rows, 4, 100, 1) == -1);

    /* A failed row with a long backoff loses to a freshly due row. */
    rows[2].enabled = true;
    rows[2].status = NI_SRC_STATUS_NETWORK_ERROR;
    rows[2].last_fetch = 100; /* due at 100 + 2400 */
    rows[0].status = NI_SRC_STATUS_NEW;
    rows[0].last_fetch = 0;
    NI_CHECK(ni_source_pick(rows, 4, 200, 3) == 0);
    /* And once the backoff elapses it is picked again (rows[0] has long been
     * due too, so rotation order decides: last=3 -> row 0 comes first). */
    NI_CHECK(ni_source_pick(rows, 4, 2500, 3) == 0);
    NI_CHECK(ni_source_pick(rows, 4, 2500, 1) == 2);

    /* Empty table. */
    NI_CHECK(ni_source_pick(rows, 0, 0, -1) == -1);
    NI_CHECK(ni_source_pick(NULL, 4, 0, -1) == -1);
}

static void test_result_mapping(void)
{
    const char *err = NULL;
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_OK, 200, false, &err) == NI_SRC_STATUS_OK);
    NI_CHECK_STR_EQ(err, "");
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_OK, 200, true, &err) == NI_SRC_STATUS_OK);
    NI_CHECK(strstr(err, "truncat") != NULL);
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_NOT_MODIFIED, 304, false, &err) ==
             NI_SRC_STATUS_NOT_MODIFIED);
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_HTTP_ERROR, 404, false, &err) ==
             NI_SRC_STATUS_HTTP_ERROR);
    NI_CHECK_STR_EQ(err, "http 404");
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_HTTP_ERROR, 429, false, &err) ==
             NI_SRC_STATUS_HTTP_ERROR);
    NI_CHECK_STR_EQ(err, "rate limited");
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_NETWORK, 0, false, &err) ==
             NI_SRC_STATUS_NETWORK_ERROR);
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_TLS, 0, false, &err) == NI_SRC_STATUS_TLS_ERROR);
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_TOO_LARGE, 0, false, &err) ==
             NI_SRC_STATUS_TOO_LARGE);
    NI_CHECK(ni_fetch_map(NI_FETCH_RES_EMPTY, 200, false, &err) == NI_SRC_STATUS_EMPTY);

    /* Retry policy: permanent client errors are not retried, transient are. */
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 404));
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 403));
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 400));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 429));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 500));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 503));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_HTTP_ERROR, 408));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_NETWORK, 0));
    NI_CHECK(ni_fetch_retryable(NI_FETCH_RES_TLS, 0));
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_OK, 200));
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_NOT_MODIFIED, 304));
    NI_CHECK(!ni_fetch_retryable(NI_FETCH_RES_EMPTY, 200));
}

static void test_conditional_headers(void)
{
    ni_source_t s = make_src(1, 600);
    char buf[256];
    unsigned off[4];
    unsigned used = 0;

    /* Never fetched: no validators. */
    s.status = NI_SRC_STATUS_NEW;
    snprintf(s.etag, sizeof(s.etag), "\"abc\"");
    s.last_modified = 1700000000u;
    NI_CHECK(ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 0);
    NI_CHECK(used == 0);

    /* After a failed attempt the stale validators are not sent. */
    s.status = NI_SRC_STATUS_HTTP_ERROR;
    NI_CHECK(ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 0);

    /* After success both headers are produced, NUL separated, offsets recorded. */
    s.status = NI_SRC_STATUS_OK;
    const int n = ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT",
                                                buf, sizeof(buf), off, 4, &used);
    NI_CHECK(n == 2);
    NI_CHECK_STR_EQ(buf + off[0], "If-None-Match: \"abc\"");
    NI_CHECK_STR_EQ(buf + off[1], "If-Modified-Since: Tue, 14 Nov 2023 22:13:20 GMT");
    NI_CHECK(used == strlen(buf + off[0]) + 1 + strlen(buf + off[1]) + 1);

    /* 304 keeps the validators usable. */
    s.status = NI_SRC_STATUS_NOT_MODIFIED;
    NI_CHECK(ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 4, &used) == 2);

    /* max_headers limits the count; etag only when there is no LM date. */
    s.status = NI_SRC_STATUS_OK;
    NI_CHECK(ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT", buf,
                                           sizeof(buf), off, 1, &used) == 1);
    NI_CHECK_STR_EQ(buf, "If-None-Match: \"abc\"");
    s.etag[0] = '\0';
    const int one = ni_source_conditional_headers(&s, "Tue, 14 Nov 2023 22:13:20 GMT",
                                                  buf, sizeof(buf), off, 4, &used);
    NI_CHECK(one == 1);
    NI_CHECK_STR_EQ(buf, "If-Modified-Since: Tue, 14 Nov 2023 22:13:20 GMT");
    /* No LM date supplied by the clock: only the etag header (none here). */
    NI_CHECK(ni_source_conditional_headers(&s, NULL, buf, sizeof(buf), off, 4,
                                           &used) == 0);

    /* Buffer too small for the etag header: error, nothing partial. */
    snprintf(s.etag, sizeof(s.etag), "\"%s\"", "0123456789");
    char tiny[16];
    NI_CHECK(ni_source_conditional_headers(&s, NULL, tiny, sizeof(tiny), off, 4,
                                           &used) == -1);
    NI_CHECK(used == 0);
}

static void test_body_cap(void)
{
    ni_source_t s = make_src(1, 600);
    s.max_download = 8192;
    NI_CHECK(ni_source_body_cap(&s) == 8192);
    s.max_download = 64u * 1024u * 1024u;
    NI_CHECK(ni_source_body_cap(&s) == NI_FETCH_BODY_MAX);
    NI_CHECK(ni_source_body_cap(NULL) == 0);
}

int main(void)
{
    test_due_rules();
    test_pick_order();
    test_result_mapping();
    test_conditional_headers();
    test_body_cap();
    return ni_test_summary("fetch");
}
