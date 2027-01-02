/* Host tests for proxy enrichment (proxyinsp/enrich.h), geojs edition. */
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/enrich.h"

/* The real response shape of https://get.geojs.io/v1/ip/geo/8.8.8.8.json. */
static const char *GEOJS_BODY =
    "{\"accuracy\":4,\"asn\":15169,\"city\":\"Mountain View\","
    "\"continent_code\":\"NA\",\"country\":\"United States\","
    "\"country_code\":\"US\",\"country_code3\":\"USA\",\"ip\":\"8.8.8.8\","
    "\"latitude\":\"37.4056\",\"longitude\":\"-122.0775\","
    "\"organization\":\"AS15169 Google LLC\",\"organization_name\":\"Google LLC\","
    "\"region\":\"California\",\"timezone\":\"America/Los_Angeles\"}";

static void test_parse_geojs(void)
{
    pi_enrich_info_t e;
    PI_CHECK(pi_enrich_parse(GEOJS_BODY, strlen(GEOJS_BODY), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_OK);
    PI_CHECK_STR_EQ(e.ip, "8.8.8.8");
    PI_CHECK_STR_EQ(e.country, "United States");
    PI_CHECK_STR_EQ(e.cc, "US");
    PI_CHECK_STR_EQ(e.city, "Mountain View");
    PI_CHECK_STR_EQ(pi_enrich_state_name(e.state), "已更新");
}

static void test_parse_partial(void)
{
    pi_enrich_info_t e;
    /* Only the country code arrived: still a usable answer. */
    static const char *cc = "{\"country_code\":\"JP\",\"ip\":\"4.4.4.4\"}";
    PI_CHECK(pi_enrich_parse(cc, strlen(cc), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_OK);
    PI_CHECK_STR_EQ(e.cc, "JP");
    PI_CHECK_STR_EQ(e.country, "");
    PI_CHECK_STR_EQ(e.city, "");

    /* Long strings are truncated, never overflowed. */
    char longcity[512];
    size_t n = 0;
    n += (size_t)snprintf(longcity + n, sizeof(longcity) - n, "{\"city\":\"");
    for (int i = 0; i < 200 && n + 2 < sizeof(longcity); i++) {
        longcity[n++] = 'a';
    }
    n += (size_t)snprintf(longcity + n, sizeof(longcity) - n, "\"}");
    PI_CHECK(pi_enrich_parse(longcity, n, &e));
    PI_CHECK(strlen(e.city) == PI_ENRICH_CITY_MAX - 1);
}

static void test_parse_rejects(void)
{
    pi_enrich_info_t e;
    /* geojs answers {"error": "..."} for an unknown address. */
    static const char *err = "{\"error\":\"failed to find an ip in the database\"}";
    PI_CHECK(!pi_enrich_parse(err, strlen(err), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);
    PI_CHECK_STR_EQ(pi_enrich_state_name(e.state), "获取失败");

    static const char *garbage = "not json at all";
    PI_CHECK(!pi_enrich_parse(garbage, strlen(garbage), &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);

    PI_CHECK(!pi_enrich_parse("", 0, &e));
    PI_CHECK(!pi_enrich_parse(NULL, 0, &e));
    PI_CHECK(e.state == PI_ENRICH_STATE_ERROR);

    /* A JSON array is not a lookup answer either. */
    static const char *arr = "[{\"ip\":\"1.2.3.4\"}]";
    PI_CHECK(!pi_enrich_parse(arr, strlen(arr), &e));
}

static void test_exit_ip_ipify(void)
{
    char ip[PI_ENRICH_IP_MAX];
    /* Bare body, with and without the trailing newline. */
    PI_CHECK(pi_enrich_exit_ip("1.2.3.4\n", 8, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "1.2.3.4");
    PI_CHECK(pi_enrich_exit_ip("1.2.3.4", 7, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "1.2.3.4");
    PI_CHECK(pi_enrich_exit_ip("2606:4700::6810:84e5\n", 21, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "2606:4700::6810:84e5");
}

static void test_exit_ip_trace(void)
{
    char ip[PI_ENRICH_IP_MAX];
    /* Cloudflare cdn-cgi/trace: many key=value lines, ip= among them. */
    static const char *trace =
        "fl=123f456\r\n"
        "h=www.cloudflare.com\r\n"
        "ip=203.0.113.7\r\n"
        "ts=1700000000\r\n"
        "tls=TLSv1.3\r\n"
        "sni=plaintext\r\n"
        "warp=off\r\n"
        "loc=HK\r\n";
    PI_CHECK(pi_enrich_exit_ip(trace, strlen(trace), ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "203.0.113.7");
}

static void test_exit_ip_rejects(void)
{
    char ip[PI_ENRICH_IP_MAX];
    ip[0] = 'x';
    /* No address in the body: false, and the output stays empty. */
    PI_CHECK(!pi_enrich_exit_ip("", 0, ip, sizeof(ip)));
    PI_CHECK(!pi_enrich_exit_ip("gateway says no\n", 16, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "");
    /* Injection attempts are not addresses. */
    PI_CHECK(!pi_enrich_exit_ip("ip=1.2.3.4; rm -rf /\n", 21, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "");
    PI_CHECK(!pi_enrich_exit_ip("1.2.3.4<script>", 15, ip, sizeof(ip)));
    PI_CHECK_STR_EQ(ip, "");
    /* Over-long addresses are refused rather than truncated. */
    static const char *long_addr =
        "1111:2222:3333:4444:5555:6666:7777:8888:9999:aaaa\n";
    PI_CHECK(!pi_enrich_exit_ip(long_addr, strlen(long_addr), ip, sizeof(ip)));
}

int main(void)
{
    test_parse_geojs();
    test_parse_partial();
    test_parse_rejects();
    test_exit_ip_ipify();
    test_exit_ip_trace();
    test_exit_ip_rejects();
    return pi_test_summary("enrich");
}
