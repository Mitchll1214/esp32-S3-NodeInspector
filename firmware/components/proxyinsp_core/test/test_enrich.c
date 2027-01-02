/* Host tests for proxy enrichment (proxyinsp/enrich.h). */
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/enrich.h"

/* The documented 200 response for a hosting address, trimmed to the members
 * the device reads. */
static const char *DOC_BODY =
    "{\"ip\":\"8.8.8.8\",\"type\":\"IPv4\",\"hostname\":\"dns.google\","
    "\"connection\":{\"asn\":15169,\"organization\":\"Google LLC\","
    "\"type\":\"hosting\"},"
    "\"location\":{\"continent\":{\"code\":\"NA\",\"name\":\"North America\"},"
    "\"country\":{\"code\":\"US\",\"name\":\"United States\","
    "\"flag\":{\"emoji\":\"x\"}},"
    "\"region\":{\"code\":\"US-CA\",\"name\":\"California\"},"
    "\"city\":\"Mountain View\",\"postal\":\"94043\","
    "\"latitude\":37.4056,\"longitude\":-122.0775},"
    "\"time_zone\":{\"id\":\"America/Los_Angeles\",\"abbreviation\":\"PST\","
    "\"offset\":-28800},"
    "\"security\":{\"is_vpn\":false,\"is_proxy\":false,\"is_tor\":false,"
    "\"is_threat\":false}}";

static void test_parse_documented(void)
{
    pi_enrich_info_t e;
    PI_CHECK(pi_enrich_parse(DOC_BODY, strlen(DOC_BODY), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_OK);
    PI_CHECK_STR_EQ(e.ip, "8.8.8.8");
    PI_CHECK_STR_EQ(e.country, "United States");
    PI_CHECK_STR_EQ(e.cc, "US");
    PI_CHECK_STR_EQ(e.city, "Mountain View");
    PI_CHECK(e.conn == PI_ENRICH_CONN_HOSTING);
    /* Every security flag false: a real "low risk" answer. */
    PI_CHECK(e.risk == PI_ENRICH_RISK_LOW);
    PI_CHECK(!e.is_vpn);
    PI_CHECK(pi_enrich_is_datacenter(&e));
}

static void test_risk_levels(void)
{
    pi_enrich_info_t e;
    /* A VPN/proxy exit is HIGH even when nothing else is flagged. */
    static const char *vpn =
        "{\"ip\":\"1.2.3.4\",\"connection\":{\"type\":\"isp\"},"
        "\"location\":{\"country\":{\"code\":\"NL\",\"name\":\"Netherlands\"},"
        "\"city\":\"Amsterdam\"},"
        "\"security\":{\"is_vpn\":true,\"is_proxy\":false,\"is_tor\":false,"
        "\"is_threat\":false}}";
    PI_CHECK(pi_enrich_parse(vpn, strlen(vpn), &e));
    PI_CHECK(e.risk == PI_ENRICH_RISK_HIGH);
    PI_CHECK(e.is_vpn);
    /* connection.type says isp, so the datacenter flags decide: none set. */
    PI_CHECK(!pi_enrich_is_datacenter(&e));
    PI_CHECK_STR_EQ(pi_enrich_risk_name(e.risk), "高");
    PI_CHECK_STR_EQ(pi_enrich_conn_name(e.conn), "住宅/宽带");

    /* A threat-only flag is MEDIUM: it is not a known tunnelling exit. */
    static const char *threat =
        "{\"ip\":\"5.6.7.8\",\"location\":{\"city\":\"X\"},"
        "\"security\":{\"is_threat\":true}}";
    PI_CHECK(pi_enrich_parse(threat, strlen(threat), &e));
    PI_CHECK(e.risk == PI_ENRICH_RISK_MEDIUM);

    /* No security object at all: UNKNOWN, never "low". */
    static const char *nosec = "{\"ip\":\"5.6.7.8\",\"location\":{\"city\":\"X\"}}";
    PI_CHECK(pi_enrich_parse(nosec, strlen(nosec), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_OK);
    PI_CHECK(e.risk == PI_ENRICH_RISK_UNKNOWN);
    PI_CHECK_STR_EQ(pi_enrich_risk_name(e.risk), "未知");
}

static void test_datacenter_signals(void)
{
    pi_enrich_info_t e;
    /* connection.type says hosting. */
    static const char *hosting =
        "{\"ip\":\"1.1.1.1\",\"connection\":{\"type\":\"hosting\"},"
        "\"location\":{\"country\":{\"code\":\"AU\",\"name\":\"Australia\"}}}";
    PI_CHECK(pi_enrich_parse(hosting, strlen(hosting), &e));
    PI_CHECK(e.conn == PI_ENRICH_CONN_HOSTING);
    PI_CHECK(pi_enrich_is_datacenter(&e));
    PI_CHECK_STR_EQ(pi_enrich_conn_name(e.conn), "机房/数据中心");

    /* No connection.type, but the binary hosting flag. */
    static const char *cloud =
        "{\"ip\":\"9.9.9.9\",\"location\":{\"city\":\"Y\"},"
        "\"security\":{\"is_cloud_provider\":true}}";
    PI_CHECK(pi_enrich_parse(cloud, strlen(cloud), &e));
    PI_CHECK(e.conn == PI_ENRICH_CONN_UNKNOWN);
    PI_CHECK(e.datacenter);
    PI_CHECK(pi_enrich_is_datacenter(&e));

    /* A residential line with a stale cloud flag stays residential. */
    static const char *isp =
        "{\"ip\":\"2.2.2.2\",\"connection\":{\"type\":\"ISP\"},"
        "\"location\":{\"city\":\"Z\"},\"security\":{\"is_cloud_provider\":true}}";
    PI_CHECK(pi_enrich_parse(isp, strlen(isp), &e));
    PI_CHECK(e.conn == PI_ENRICH_CONN_ISP); /* case-insensitive */
    PI_CHECK(!pi_enrich_is_datacenter(&e));

    /* Unknown word keeps UNKNOWN instead of guessing. */
    static const char *weird =
        "{\"ip\":\"3.3.3.3\",\"connection\":{\"type\":\"satellite\"},"
        "\"location\":{\"city\":\"Q\"}}";
    PI_CHECK(pi_enrich_parse(weird, strlen(weird), &e));
    PI_CHECK(e.conn == PI_ENRICH_CONN_UNKNOWN);
    PI_CHECK_STR_EQ(pi_enrich_conn_name(e.conn), "未知");
}

static void test_parse_rejects(void)
{
    pi_enrich_info_t e;
    /* An error document is a failed lookup, not an empty success. */
    static const char *err =
        "{\"code\":\"API_KEY_INVALID\",\"message\":\"API key does not exist\"}";
    PI_CHECK(!pi_enrich_parse(err, strlen(err), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);
    PI_CHECK_STR_EQ(pi_enrich_state_name(e.state), "更新失败");

    static const char *garbage = "not json at all";
    PI_CHECK(!pi_enrich_parse(garbage, strlen(garbage), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);

    PI_CHECK(!pi_enrich_parse("", 0, &e));
    PI_CHECK(!pi_enrich_parse(NULL, 0, &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);

    /* A JSON array is not a lookup either. */
    static const char *arr = "[{\"ip\":\"1.2.3.4\"}]";
    PI_CHECK(!pi_enrich_parse(arr, strlen(arr), &e));
}

static void test_parse_partial(void)
{
    pi_enrich_info_t e;
    /* Only the country code arrived: that is still a usable answer. */
    static const char *cc =
        "{\"ip\":\"4.4.4.4\",\"location\":{\"country\":{\"code\":\"JP\"}}}";
    PI_CHECK(pi_enrich_parse(cc, strlen(cc), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_OK);
    PI_CHECK_STR_EQ(e.country, "JP");
    PI_CHECK_STR_EQ(e.cc, "JP");
    PI_CHECK_STR_EQ(e.city, "");

    /* Long strings are truncated, never overflowed. */
    char longcity[512];
    size_t n = 0;
    n += (size_t)snprintf(longcity + n, sizeof(longcity) - n,
                          "{\"ip\":\"6.6.6.6\",\"location\":{\"city\":\"");
    for (int i = 0; i < 200 && n + 2 < sizeof(longcity); i++) {
        longcity[n++] = 'a';
    }
    n += (size_t)snprintf(longcity + n, sizeof(longcity) - n, "\"}}");
    PI_CHECK(pi_enrich_parse(longcity, n, &e));
    PI_CHECK(strlen(e.city) == PI_ENRICH_CITY_MAX - 1);
}

static void test_budget(void)
{
    pi_enrich_budget_t b;
    pi_enrich_budget_init(&b, PI_ENRICH_LIMIT_PER_MIN);
    /* 60 lookups go through, the 61st is refused. */
    for (int i = 0; i < 60; i++) {
        PI_CHECK(pi_enrich_budget_take(&b, 1000u));
    }
    PI_CHECK(!pi_enrich_budget_take(&b, 1000u));
    PI_CHECK(pi_enrich_budget_left(&b, 1000u) == 0);
    PI_CHECK(pi_enrich_budget_wait_s(&b, 1000u) == 60u);
    PI_CHECK(pi_enrich_budget_wait_s(&b, 1030u) == 30u);
    /* A new window frees the full allowance. */
    PI_CHECK(pi_enrich_budget_take(&b, 1060u));
    PI_CHECK(pi_enrich_budget_left(&b, 1060u) == 59);

    /* Unlimited when the limit is 0. */
    pi_enrich_budget_t u;
    pi_enrich_budget_init(&u, 0);
    for (int i = 0; i < 200; i++) {
        PI_CHECK(pi_enrich_budget_take(&u, 5u));
    }
    PI_CHECK(pi_enrich_budget_wait_s(&u, 5u) == 0u);

    /* A clock that jumps backwards must not strand the budget: the window
     * restarts instead of refusing forever. */
    pi_enrich_budget_t c;
    pi_enrich_budget_init(&c, 2);
    PI_CHECK(pi_enrich_budget_take(&c, 5000u));
    PI_CHECK(pi_enrich_budget_take(&c, 5000u));
    PI_CHECK(!pi_enrich_budget_take(&c, 5000u));
    PI_CHECK(pi_enrich_budget_take(&c, 10u));
}

int main(void)
{
    test_parse_documented();
    test_risk_levels();
    test_datacenter_signals();
    test_parse_rejects();
    test_parse_partial();
    test_budget();
    return pi_test_summary("enrich");
}
