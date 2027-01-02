/* Host tests for the data-source probe policy (proxyinsp/probe.h). */
#include "pi_test.h"

#include "proxyinsp/probe.h"

static pi_source_t make_remote(uint16_t id)
{
    pi_source_t s;
    pi_source_defaults(&s, id);
    s.enabled = true;
    s.type = PI_SRC_TYPE_ONLINE;
    snprintf(s.url, sizeof(s.url), "https://example.com/sub.txt");
    return s;
}

static void test_eligible(void)
{
    pi_source_t s = make_remote(1);
    PI_CHECK(pi_probe_eligible(&s));
    PI_CHECK(pi_probe_blocker(&s) == NULL);

    s.enabled = false;
    PI_CHECK(!pi_probe_eligible(&s));
    PI_CHECK(pi_probe_blocker(&s) != NULL);

    /* A local source is never dialed, whatever its enabled flag says. */
    s = make_remote(2);
    s.type = PI_SRC_TYPE_LOCAL;
    s.url[0] = '\0';
    PI_CHECK(!pi_probe_eligible(&s));
    PI_CHECK_STR_EQ(pi_probe_blocker(&s), "local source: nothing to dial");
    s.enabled = false;
    PI_CHECK_STR_EQ(pi_probe_blocker(&s), "local source: nothing to dial");

    /* A broken remote URL is a blocker, not a probe target. */
    s = make_remote(3);
    snprintf(s.url, sizeof(s.url), "ftp://example.com/x");
    PI_CHECK(!pi_probe_eligible(&s) == false); /* enabled: still eligible */
    PI_CHECK(pi_probe_blocker(&s) != NULL);

    PI_CHECK(pi_probe_blocker(NULL) != NULL);
}

static void test_classify(void)
{
    const char *why = NULL;
    bool content = true;

    PI_CHECK(pi_probe_classify(200, false, 100, content, &why) == PI_PROBE_OK);
    PI_CHECK_STR_EQ(why, "ok");
    /* 204: a successful status with nothing to parse. */
    PI_CHECK(pi_probe_classify(204, false, 0, false, &why) == PI_PROBE_EMPTY);
    /* 2xx but only whitespace is not a usable list. */
    PI_CHECK(pi_probe_classify(200, false, 8, false, &why) == PI_PROBE_EMPTY);
    /* A 3xx that was not followed to a 2xx is reachable but wrong. */
    PI_CHECK(pi_probe_classify(302, false, 0, false, &why) == PI_PROBE_HTTP_ERROR);
    PI_CHECK(pi_probe_classify(404, false, 20, true, &why) == PI_PROBE_HTTP_ERROR);
    PI_CHECK(pi_probe_classify(500, false, 20, true, &why) == PI_PROBE_HTTP_ERROR);
    /* No response at all: unreachable, which is the failure the button exists
     * to expose. */
    PI_CHECK(pi_probe_classify(0, false, 0, false, &why) == PI_PROBE_NETWORK);
    /* TLS wins over the generic network verdict. */
    PI_CHECK(pi_probe_classify(0, true, 0, false, &why) == PI_PROBE_TLS);
    PI_CHECK(pi_probe_classify(200, true, 10, true, &why) == PI_PROBE_TLS);
    /* reason may be omitted. */
    PI_CHECK(pi_probe_classify(200, false, 1, true, NULL) == PI_PROBE_OK);
}

static void test_verdict_names(void)
{
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_OK), "ok");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_EMPTY), "empty");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_HTTP_ERROR), "http");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_NETWORK), "network");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_TLS), "tls");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_SKIPPED), "skipped");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(PI_PROBE_NONE), "none");
    PI_CHECK_STR_EQ(pi_probe_verdict_name(200), "none");
}

static void test_stats(void)
{
    pi_probe_stats_t st;
    /* An uninitialised caller struct must not be touched by reset(NULL). */
    pi_probe_stats_reset(NULL);
    memset(&st, 0, sizeof(st));
    pi_probe_stats_add(NULL, PI_PROBE_OK, 10, 1); /* no crash */

    pi_probe_stats_add(&st, PI_PROBE_OK, 5, 100);
    pi_probe_stats_add(&st, PI_PROBE_OK, 7, 200);
    pi_probe_stats_add(&st, PI_PROBE_NETWORK, 3000, 300);
    pi_probe_stats_add(&st, PI_PROBE_HTTP_ERROR, 9, 400);
    pi_probe_stats_add(&st, PI_PROBE_SKIPPED, 0, 500);
    PI_CHECK(st.runs == 5);
    PI_CHECK(st.ok == 2);
    PI_CHECK(st.failed == 2);   /* network + http */
    PI_CHECK(st.skipped == 1);
    PI_CHECK(st.last_ms == 500);

    pi_probe_stats_reset(&st);
    PI_CHECK(st.runs == 0 && st.ok == 0 && st.failed == 0 && st.skipped == 0 &&
             st.last_ms == 0);

    /* Reset is idempotent. */
    pi_probe_stats_reset(&st);
    PI_CHECK(st.runs == 0);
}

int main(void)
{
    test_eligible();
    test_classify();
    test_verdict_names();
    test_stats();
    return pi_test_summary("probe");
}
