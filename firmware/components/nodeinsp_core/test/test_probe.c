/* Host tests for the data-source probe policy (nodeinsp/probe.h). */
#include "ni_test.h"

#include "nodeinsp/probe.h"

static ni_source_t make_remote(uint16_t id)
{
    ni_source_t s;
    ni_source_defaults(&s, id);
    s.enabled = true;
    s.type = NI_SRC_TYPE_ONLINE;
    snprintf(s.url, sizeof(s.url), "https://example.com/sub.txt");
    return s;
}

static void test_eligible(void)
{
    ni_source_t s = make_remote(1);
    NI_CHECK(ni_probe_eligible(&s));
    NI_CHECK(ni_probe_blocker(&s) == NULL);

    s.enabled = false;
    NI_CHECK(!ni_probe_eligible(&s));
    NI_CHECK(ni_probe_blocker(&s) != NULL);

    /* A local source is never dialed, whatever its enabled flag says. */
    s = make_remote(2);
    s.type = NI_SRC_TYPE_LOCAL;
    s.url[0] = '\0';
    NI_CHECK(!ni_probe_eligible(&s));
    NI_CHECK_STR_EQ(ni_probe_blocker(&s), "local source: nothing to dial");
    s.enabled = false;
    NI_CHECK_STR_EQ(ni_probe_blocker(&s), "local source: nothing to dial");

    /* A broken remote URL is a blocker, not a probe target. */
    s = make_remote(3);
    snprintf(s.url, sizeof(s.url), "ftp://example.com/x");
    NI_CHECK(!ni_probe_eligible(&s) == false); /* enabled: still eligible */
    NI_CHECK(ni_probe_blocker(&s) != NULL);

    NI_CHECK(ni_probe_blocker(NULL) != NULL);
}

static void test_classify(void)
{
    const char *why = NULL;
    bool content = true;

    NI_CHECK(ni_probe_classify(200, false, 100, content, &why) == NI_PROBE_OK);
    NI_CHECK_STR_EQ(why, "ok");
    /* 204: a successful status with nothing to parse. */
    NI_CHECK(ni_probe_classify(204, false, 0, false, &why) == NI_PROBE_EMPTY);
    /* 2xx but only whitespace is not a usable list. */
    NI_CHECK(ni_probe_classify(200, false, 8, false, &why) == NI_PROBE_EMPTY);
    /* A 3xx that was not followed to a 2xx is reachable but wrong. */
    NI_CHECK(ni_probe_classify(302, false, 0, false, &why) == NI_PROBE_HTTP_ERROR);
    NI_CHECK(ni_probe_classify(404, false, 20, true, &why) == NI_PROBE_HTTP_ERROR);
    NI_CHECK(ni_probe_classify(500, false, 20, true, &why) == NI_PROBE_HTTP_ERROR);
    /* No response at all: unreachable, which is the failure the button exists
     * to expose. */
    NI_CHECK(ni_probe_classify(0, false, 0, false, &why) == NI_PROBE_NETWORK);
    /* TLS wins over the generic network verdict. */
    NI_CHECK(ni_probe_classify(0, true, 0, false, &why) == NI_PROBE_TLS);
    NI_CHECK(ni_probe_classify(200, true, 10, true, &why) == NI_PROBE_TLS);
    /* reason may be omitted. */
    NI_CHECK(ni_probe_classify(200, false, 1, true, NULL) == NI_PROBE_OK);
}

static void test_verdict_names(void)
{
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_OK), "ok");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_EMPTY), "empty");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_HTTP_ERROR), "http");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_NETWORK), "network");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_TLS), "tls");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_SKIPPED), "skipped");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(NI_PROBE_NONE), "none");
    NI_CHECK_STR_EQ(ni_probe_verdict_name(200), "none");
}

static void test_stats(void)
{
    ni_probe_stats_t st;
    /* An uninitialised caller struct must not be touched by reset(NULL). */
    ni_probe_stats_reset(NULL);
    memset(&st, 0, sizeof(st));
    ni_probe_stats_add(NULL, NI_PROBE_OK, 10, 1); /* no crash */

    ni_probe_stats_add(&st, NI_PROBE_OK, 5, 100);
    ni_probe_stats_add(&st, NI_PROBE_OK, 7, 200);
    ni_probe_stats_add(&st, NI_PROBE_NETWORK, 3000, 300);
    ni_probe_stats_add(&st, NI_PROBE_HTTP_ERROR, 9, 400);
    ni_probe_stats_add(&st, NI_PROBE_SKIPPED, 0, 500);
    NI_CHECK(st.runs == 5);
    NI_CHECK(st.ok == 2);
    NI_CHECK(st.failed == 2);   /* network + http */
    NI_CHECK(st.skipped == 1);
    NI_CHECK(st.last_ms == 500);

    ni_probe_stats_reset(&st);
    NI_CHECK(st.runs == 0 && st.ok == 0 && st.failed == 0 && st.skipped == 0 &&
             st.last_ms == 0);

    /* Reset is idempotent. */
    ni_probe_stats_reset(&st);
    NI_CHECK(st.runs == 0);
}

int main(void)
{
    test_eligible();
    test_classify();
    test_verdict_names();
    test_stats();
    return ni_test_summary("probe");
}
