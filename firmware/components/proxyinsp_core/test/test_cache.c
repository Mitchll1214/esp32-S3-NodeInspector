/* Host tests for the on-flash record formats (stage 2, p2_store). */
#include <stdio.h>
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/cache.h"
#include "proxyinsp/subparse.h"

static void test_escape_roundtrip(void)
{
    char enc[128];
    char dec[128];
    /* "plain\tname\" -> 13 bytes once expanded to escapes:
     * p-l-a-i-n \t n-a-m-e \ \ */
    PI_CHECK(pi_cache_escape("plain\tname\\", enc, sizeof(enc)) == 13);
    PI_CHECK_STR_EQ(enc, "plain\\tname\\\\");
    PI_CHECK(pi_cache_unescape(enc, strlen(enc), dec, sizeof(dec)) == 11);
    PI_CHECK_STR_EQ(dec, "plain\tname\\");
}

static void test_escape_rejects(void)
{
    char out[8];
    /* Too small: nothing partial is reported. */
    PI_CHECK(pi_cache_escape("abcdefgh", out, sizeof(out)) == -1);
    /* Dangling backslash and unknown escape are errors. */
    PI_CHECK(pi_cache_unescape("abc\\", 4, out, sizeof(out)) == -1);
    PI_CHECK(pi_cache_unescape("a\\q", 3, out, sizeof(out)) == -1);
    /* Capacity is honoured. */
    char small[4];
    PI_CHECK(pi_cache_unescape("abcd", 4, small, sizeof(small)) == -1);
}

static void test_header(void)
{
    char h[64];
    const int n = pi_cache_header(h, sizeof(h), PI_CACHE_TAG_NODES, NULL);
    /* nodes.dat stores fingerprints, which changed layout in v2 (BUG-01): a
     * v1 row would hold a value this build never computes again. */
    PI_CHECK(n == (int)strlen("pxinod 2"));
    PI_CHECK(pi_cache_header_ok(h, (size_t)n, PI_CACHE_TAG_NODES));
    /* A different tag, a different version, or a short/garbage line is refused:
     * a foreign file must never be parsed as nodes. */
    PI_CHECK(!pi_cache_header_ok(h, (size_t)n, PI_CACHE_TAG_SOURCES));
    PI_CHECK(!pi_cache_header_ok("pxinod 1", strlen("pxinod 1"), PI_CACHE_TAG_NODES));
    PI_CHECK(!pi_cache_header_ok("pxiseen 1", strlen("pxiseen 1"), PI_CACHE_TAG_SEEN));
    PI_CHECK(!pi_cache_header_ok("pxinod", strlen("pxinod"), PI_CACHE_TAG_NODES));
    PI_CHECK(!pi_cache_header_ok("pxinod 2x", strlen("pxinod 2x"), PI_CACHE_TAG_NODES));
    PI_CHECK(!pi_cache_header_ok("", 0, PI_CACHE_TAG_NODES));

    /* sources.dat carries no fingerprint: it stays on v1 so an upgrade keeps
     * the operator's configured sources. */
    char hs[64];
    const int ns = pi_cache_header(hs, sizeof(hs), PI_CACHE_TAG_SOURCES, NULL);
    PI_CHECK(ns == (int)strlen("pxisrc 1"));
    PI_CHECK(pi_cache_header_ok(hs, (size_t)ns, PI_CACHE_TAG_SOURCES));

    /* An optional trailer (e.g. a timestamp) is accepted. */
    char h2[64];
    const int n2 = pi_cache_header(h2, sizeof(h2), PI_CACHE_TAG_PROGRESS, "1712");
    PI_CHECK(n2 > 0);
    PI_CHECK(pi_cache_header_ok(h2, (size_t)n2, PI_CACHE_TAG_PROGRESS));
}

static void test_source_roundtrip(void)
{
    pi_source_t s;
    pi_source_defaults(&s, 3);
    strcpy(s.name, "My\tsource");
    strcpy(s.url, "https://raw.githubusercontent.com/u/r/main/list.txt");
    s.type = PI_SRC_TYPE_ONLINE;
    s.parser = PI_SUB_FMT_BASE64 + 1;
    s.priority = 7;
    s.fetch_interval_s = 1800;
    s.max_download = 262144;
    s.batch_size = 200;
    s.status = PI_SRC_STATUS_NOT_MODIFIED;
    s.last_fetch = 1700000000u;
    s.last_modified = 1699999999u;
    s.content_hash = 0xDEADBEEFu;
    s.http_status = 304;
    s.nodes_last = 87;
    strcpy(s.etag, "W/\"abc\"");
    strcpy(s.error, "none");

    char line[PI_CACHE_LINE_MAX];
    const int n = pi_source_encode(&s, line, sizeof(line));
    PI_CHECK(n > 0);
    /* The tab inside the name is escaped, so the line still has exactly the
     * 22 separators of a 23-column record (the five probe columns of ds_03
     * are the tail of it). */
    unsigned tabs = 0;
    for (int i = 0; i < n; i++) {
        if (line[i] == '\t') tabs++;
    }
    PI_CHECK(tabs == 22);

    pi_source_t back;
    PI_CHECK(pi_source_decode(line, (size_t)n, &back));
    if (n > 0) {
        PI_CHECK(back.source_id == 3);
        PI_CHECK(back.enabled == true);
        PI_CHECK(back.priority == 7);
        PI_CHECK(back.type == PI_SRC_TYPE_ONLINE);
        /* The container format is always auto-detected now, so a stored
         * parser hint is dropped on decode. */
        PI_CHECK(back.parser == 0);
        PI_CHECK_STR_EQ(back.name, "My\tsource");
        PI_CHECK_STR_EQ(back.url, s.url);
        PI_CHECK(back.fetch_interval_s == 1800);
        PI_CHECK(back.max_download == 262144);
        PI_CHECK(back.batch_size == 200);
        PI_CHECK(back.status == PI_SRC_STATUS_NOT_MODIFIED);
        PI_CHECK(back.last_fetch == 1700000000u);
        PI_CHECK(back.last_modified == 1699999999u);
        PI_CHECK(back.content_hash == 0xDEADBEEFu);
        PI_CHECK(back.http_status == 304);
        PI_CHECK(back.nodes_last == 87);
        PI_CHECK_STR_EQ(back.etag, "W/\"abc\"");
    }
}

static void test_source_reject_bad(void)
{
    pi_source_t s;
    char line[PI_CACHE_LINE_MAX];
    /* Trailing columns are mandatory: a truncated line is refused, not
     * partially applied. */
    PI_CHECK(pi_source_encode((pi_source_defaults(&s, 1), &s), line, sizeof(line)) > 0);
    PI_CHECK(!pi_source_decode(line, strlen(line) - 2, &s));
    PI_CHECK(!pi_source_decode("0\t1\t1\t0\t0\ta\tb\t60\t4096\t0\t0\t0\t0\t0\t0\t0\t\t", 40, &s));
    PI_CHECK(!pi_source_decode("1\t2\t1\t0\t0\ta\tb\t60\t4096\t0\t0\t0\t0\t0\t0\t0\t\t", strlen("1\t2\t1\t0\t0\ta\tb\t60\t4096\t0\t0\t0\t0\t0\t0\t0\t\t"), &s));
    PI_CHECK(!pi_source_decode("", 0, &s));
}

static void test_source_validate(void)
{
    pi_source_t s;
    pi_source_defaults(&s, 1);
    PI_CHECK(pi_source_validate(&s) != NULL); /* url empty */
    strcpy(s.url, "ftp://example.com/x");
    PI_CHECK(pi_source_validate(&s) != NULL); /* not http(s) */
    strcpy(s.url, "https://example.com/x");
    PI_CHECK(pi_source_validate(&s) == NULL);
    s.url[20] = '\0';
    strcpy(s.url, "https://exa mple.com/x");
    PI_CHECK(pi_source_validate(&s) != NULL);
}

/* A local (pasted) source has no address by design: validation must accept an
 * empty URL for it and still reject a bad max_download. */
static void test_source_local_validate(void)
{
    pi_source_t s;
    pi_source_defaults(&s, 1);
    s.type = PI_SRC_TYPE_LOCAL;
    PI_CHECK(pi_source_is_local(&s));
    PI_CHECK(pi_source_validate(&s) == NULL); /* url empty is fine */
    s.url[0] = '\0';
    PI_CHECK(pi_source_validate(&s) == NULL); /* no URL required */
    s.max_download = 0;
    PI_CHECK(pi_source_validate(&s) != NULL); /* still bounded */
    s.max_download = 4096;
    PI_CHECK(pi_source_validate(&s) == NULL);
    /* A remote source with the same empty url is still refused. */
    s.type = PI_SRC_TYPE_ONLINE;
    PI_CHECK(pi_source_validate(&s) != NULL);
}

static void test_source_local_codec(void)
{
    pi_source_t s;
    char line[PI_CACHE_LINE_MAX];
    pi_source_defaults(&s, 7);
    s.type = PI_SRC_TYPE_LOCAL;
    s.enabled = true;
    s.priority = 3;
    const int n = pi_source_encode(&s, line, sizeof(line));
    PI_CHECK(n > 0);
    pi_source_t back;
    memset(&back, 0, sizeof(back));
    PI_CHECK(pi_source_decode(line, (size_t)n, &back));
    PI_CHECK(back.type == PI_SRC_TYPE_LOCAL);
    PI_CHECK(pi_source_is_local(&back));
    PI_CHECK(back.source_id == 7);
    /* The local type must survive sanitize unchanged (no clamp to RAW). */
    PI_CHECK(pi_source_sanitize(&back) == false);
    PI_CHECK(back.type == PI_SRC_TYPE_LOCAL);
    /* One past the last type is folded back to ONLINE. */
    s.type = PI_SRC_TYPE_LOCAL + 1;
    PI_CHECK(pi_source_sanitize(&s) == true);
    PI_CHECK(s.type == PI_SRC_TYPE_ONLINE);
}

static void test_source_sanitize(void)
{
    pi_source_t s;
    pi_source_defaults(&s, 1);
    s.fetch_interval_s = 5;      /* below the 60 s floor */
    s.max_download = 10;         /* below 4 KB */
    s.batch_size = 20;           /* below the per-source minimum */
    s.type = 99;
    s.parser = 99;
    PI_CHECK(pi_source_sanitize(&s) == true);
    PI_CHECK(s.fetch_interval_s == 60);
    PI_CHECK(s.max_download == 4096);
    PI_CHECK(s.batch_size == 0); /* reset to "use the device default" */
    PI_CHECK(s.type == PI_SRC_TYPE_ONLINE);
    PI_CHECK(s.parser == 0);
    /* Already valid: reports "unchanged". */
    PI_CHECK(pi_source_sanitize(&s) == false);
}

static void test_names(void)
{
    PI_CHECK_STR_EQ(pi_src_type_name(PI_SRC_TYPE_ONLINE), "online");
    PI_CHECK_STR_EQ(pi_src_type_name(PI_SRC_TYPE_LOCAL), "local");
    PI_CHECK_STR_EQ(pi_src_status_name(PI_SRC_STATUS_NOT_MODIFIED), "not_modified");
    PI_CHECK_STR_EQ(pi_src_parser_name(0), "auto");
    PI_CHECK_STR_EQ(pi_src_parser_name(PI_SUB_FMT_YAML + 1), "yaml");
    /* Only two kinds exist now; every legacy online spelling folds to ONLINE. */
    PI_CHECK(pi_src_type_parse("online") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("raw") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("repo") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("api") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("http") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("bogus") == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse(NULL) == PI_SRC_TYPE_ONLINE);
    PI_CHECK(pi_src_type_parse("local") == PI_SRC_TYPE_LOCAL);
    PI_CHECK(pi_src_type_parse("paste") == PI_SRC_TYPE_LOCAL);
    PI_CHECK(pi_src_parser_parse("base64") == PI_SUB_FMT_BASE64 + 1);
    PI_CHECK(pi_src_parser_parse("yml") == PI_SUB_FMT_YAML + 1);
    PI_CHECK(pi_src_parser_parse("nope") == 0);
}

static void test_known_node_roundtrip(void)
{
    pi_proxy_row_t k;
    memset(&k, 0, sizeof(k));
    k.fingerprint = 0x12345678u;
    k.endpoint = 0xABCDEF01u;
    k.kind = 1;
    k.first_seen = 1700000000u;
    k.last_seen = 1700000100u;
    k.last_check = 1700000200u;
    k.latency_ms = 235;
    k.success_count = 9;
    k.fail_count = 2;
    k.state = 2;
    k.source_id = 5;
    k.config_crc = 0xFEEDFACEu;
    /* 二次信息更新 tail: every column, including the escaped strings. */
    k.enrich_state = 1;
    k.enrich_risk = 0;
    k.enrich_conn = 1;
    k.enrich_datacenter = false;
    k.enrich_vpn = false;
    k.enrich_proxy = true;
    k.enrich_tor = false;
    k.enrich_threat = true;
    k.enrich_at = 1700000300u;
    strcpy(k.enrich_ip, "203.0.113.7");
    strcpy(k.enrich_country, "Netherlands");
    strcpy(k.enrich_cc, "NL");
    strcpy(k.enrich_city, "Amsterdam");

    char line[PI_CACHE_LINE_MAX];
    const int n = pi_proxy_row_encode(&k, line, sizeof(line));
    PI_CHECK(n > 0);
    pi_proxy_row_t back;
    PI_CHECK(pi_proxy_row_decode(line, (size_t)n, &back));
    PI_CHECK(back.fingerprint == k.fingerprint);
    PI_CHECK(back.endpoint == k.endpoint);
    PI_CHECK(back.kind == k.kind);
    PI_CHECK(back.first_seen == k.first_seen);
    PI_CHECK(back.last_check == k.last_check);
    PI_CHECK(back.latency_ms == k.latency_ms);
    PI_CHECK(back.success_count == k.success_count);
    PI_CHECK(back.fail_count == k.fail_count);
    PI_CHECK(back.state == k.state);
    PI_CHECK(back.source_id == k.source_id);
    PI_CHECK(back.config_crc == k.config_crc);
    PI_CHECK(back.enrich_state == k.enrich_state);
    PI_CHECK(back.enrich_risk == k.enrich_risk);
    PI_CHECK(back.enrich_conn == k.enrich_conn);
    PI_CHECK(back.enrich_datacenter == k.enrich_datacenter);
    PI_CHECK(back.enrich_vpn == k.enrich_vpn);
    PI_CHECK(back.enrich_proxy == k.enrich_proxy);
    PI_CHECK(back.enrich_tor == k.enrich_tor);
    PI_CHECK(back.enrich_threat == k.enrich_threat);
    PI_CHECK(back.enrich_at == k.enrich_at);
    PI_CHECK_STR_EQ(back.enrich_ip, k.enrich_ip);
    PI_CHECK_STR_EQ(back.enrich_country, k.enrich_country);
    PI_CHECK_STR_EQ(back.enrich_cc, k.enrich_cc);
    PI_CHECK_STR_EQ(back.enrich_city, k.enrich_city);
    PI_CHECK(pi_proxy_row_is_enriched(&back));

    /* A row with no lookup yet round-trips as "待更新" rather than a success. */
    pi_proxy_row_t fresh;
    memset(&fresh, 0, sizeof(fresh));
    fresh.fingerprint = 7;
    const int nf = pi_proxy_row_encode(&fresh, line, sizeof(line));
    PI_CHECK(nf > 0);
    PI_CHECK(pi_proxy_row_decode(line, (size_t)nf, &back));
    PI_CHECK(back.enrich_state == 0);
    PI_CHECK_STR_EQ(back.enrich_ip, "");
    PI_CHECK(!pi_proxy_row_is_enriched(&back));

    /* An empty column in the middle is fine as long as a later column carries
     * text: the writer separates with a leading tab and the reader needs a tab
     * to see a field at all. The last column of a writer output is therefore
     * always terminated: it carries text, or the row ends right after a tab. */
    memset(&fresh, 0, sizeof(fresh));
    fresh.fingerprint = 8;
    fresh.enrich_state = 1;
    strcpy(fresh.enrich_cc, "DE");
    const int nf2 = pi_proxy_row_encode(&fresh, line, sizeof(line));
    PI_CHECK(nf2 > 0);
    PI_CHECK(pi_proxy_row_decode(line, (size_t)nf2, &back));
    PI_CHECK_STR_EQ(back.enrich_ip, "");
    PI_CHECK_STR_EQ(back.enrich_country, "");
    PI_CHECK_STR_EQ(back.enrich_cc, "DE");
    PI_CHECK_STR_EQ(back.enrich_city, "");

    /* Fingerprint 0 is not a valid identity. */
    PI_CHECK(!pi_proxy_row_decode("0\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0", 30, &back));
    /* Overflowing a 16-bit column is refused rather than truncated. */
    PI_CHECK(!pi_proxy_row_decode("1\t1\t1\t0\t0\t0\t0\t70000\t0\t0\t1\t0", 33, &back));
    /* Missing columns: a v1 row (no enrichment tail) is refused whole. */
    PI_CHECK(!pi_proxy_row_decode("1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1", 21, &back));
    /* A row that stops in the numeric tail is refused: only the trailing string
     * columns may be absent (the writer leaves them as bare separators). */
    PI_CHECK(!pi_proxy_row_decode(
        "1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t0",
        strlen("1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t0"), &back));
    /* Dropping only the final string column is the writer's own shape for an
     * empty city, so it decodes. */
    PI_CHECK(pi_proxy_row_decode(
        "1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t0\t1700000300\t"
        "203.0.113.7\tNetherlands\tNL",
        strlen("1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t0\t1700000300\t"
               "203.0.113.7\tNetherlands\tNL"),
        &back));
    PI_CHECK_STR_EQ(back.enrich_cc, "NL");
    PI_CHECK_STR_EQ(back.enrich_city, "");
    /* Unknown flag bits are refused instead of being read as new booleans. */
    PI_CHECK(!pi_proxy_row_decode(
        "1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t99\t0\t\t\t\t",
        strlen("1\t1\t1\t0\t0\t0\t0\t0\t0\t0\t1\t0\t1\t0\t1\t99\t0\t\t\t\t"),
        &back));
}

static void test_seen_roundtrip(void)
{
    const char *uri = "vless://11111111-2222-3333-4444-555555555555@h.example:443?x=a\tb";
    char line[PI_CACHE_LINE_MAX];
    const int n = pi_seen_encode(0x11223344u, uri, strlen(uri), line, sizeof(line));
    PI_CHECK(n > 0);

    char buf[256];
    uint32_t fp = 0;
    const char *out = NULL;
    size_t outlen = 0;
    PI_CHECK(pi_seen_decode(line, (size_t)n, &fp, buf, sizeof(buf), &out, &outlen));
    PI_CHECK(fp == 0x11223344u);
    PI_CHECK(outlen == strlen(uri));
    PI_CHECK(memcmp(out, uri, outlen) == 0);

    /* A line without the separator, or with a non-numeric fingerprint, is bad. */
    PI_CHECK(!pi_seen_decode("noseparator", 11, &fp, buf, sizeof(buf), &out, &outlen));
    PI_CHECK(!pi_seen_decode("zz\turi", 6, &fp, buf, sizeof(buf), &out, &outlen));
    /* Too-small destination buffer: refuse rather than truncate. */
    PI_CHECK(!pi_seen_decode(line, (size_t)n, &fp, buf, 4, &out, &outlen));
}

static void test_progress_roundtrip(void)
{
    pi_progress_t p = {.source_id = 2, .cursor = 4096, .lines = 120,
                       .accepted = 98, .finished_at = 1700000500u, .done = 1};
    char line[PI_CACHE_LINE_MAX];
    const int n = pi_progress_encode(&p, line, sizeof(line));
    PI_CHECK(n > 0);
    pi_progress_t back;
    PI_CHECK(pi_progress_decode(line, (size_t)n, &back));
    PI_CHECK(back.source_id == 2);
    PI_CHECK(back.cursor == 4096);
    PI_CHECK(back.lines == 120);
    PI_CHECK(back.accepted == 98);
    PI_CHECK(back.finished_at == 1700000500u);
    PI_CHECK(back.done == 1);
    PI_CHECK(!pi_progress_decode(line, (size_t)n - 2, &back));
    PI_CHECK(!pi_progress_decode("0\t0\t0\t0\t0\t0", 11, &back));
}

int main(void)
{
    test_escape_roundtrip();
    test_escape_rejects();
    test_header();
    test_source_roundtrip();
    test_source_reject_bad();
    test_source_validate();
    test_source_local_validate();
    test_source_local_codec();
    test_source_sanitize();
    test_names();
    test_known_node_roundtrip();
    test_seen_roundtrip();
    test_progress_roundtrip();
    return pi_test_summary("test_cache");
}
