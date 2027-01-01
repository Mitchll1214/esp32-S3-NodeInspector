/* Host test: subscription container parsing (stage 2).
 *
 * Contracts:
 *   - AUTO detects TXT / BASE64 / JSON / YAML from the body itself
 *   - chunk boundaries never change the result (streaming)
 *   - prose (README/markdown/HTML) is ignored, never parsed as nodes
 *   - status buckets always sum to `candidates`
 *   - intra-source duplicates are counted once
 */
#include <stdlib.h>
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/node.h"
#include "nodeinsp/subparse.h"

typedef struct {
    ni_node_status_t last;
    int count_total;
    int stop_after;
    ni_protocol_t proto;
    char first[64];
} sink_t;

static bool sink_fn(void *ud, const ni_node_t *n, const char *line, size_t len)
{
    sink_t *s = (sink_t *)ud;
    if (s->count_total == 0) {
        const size_t k = len < sizeof(s->first) - 1 ? len : sizeof(s->first) - 1;
        memcpy(s->first, line, k);
        s->first[k] = '\0';
        s->proto = n->protocol;
    }
    s->last = n->status;
    s->count_total++;
    (void)n;
    return s->stop_after == 0 || s->count_total < s->stop_after;
}

/* Run one body through the parser, feeding in chunks of `step` bytes. */
static void run(const char *body, size_t step, ni_sub_format_t forced,
                uint32_t dedup, ni_subparse_stats_t *out, sink_t *sink)
{
    static char line[NI_SUBPARSE_LINE_MAX];
    ni_subparse_t sp;
    ni_subparse_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.format = forced;
    memset(sink, 0, sizeof(*sink));
    NI_CHECK(ni_subparse_init(&sp, &cfg, line, sizeof(line), dedup, sink_fn, sink));
    const size_t n = strlen(body);
    for (size_t i = 0; i < n;) {
        size_t k = n - i < step ? n - i : step;
        if (!ni_subparse_feed(&sp, body + i, k)) {
            break;
        }
        i += k;
    }
    ni_subparse_finish(&sp);
    *out = sp.stats;
    ni_subparse_close(&sp);
}

static void check_invariant(const ni_subparse_stats_t *st)
{
    NI_CHECK(st->ok + st->unsupported + st->config_error + st->not_target +
                 st->unknown ==
             st->candidates);
}

/* One OK line per branch: HTTP with auth, HTTPS (TLS implied), SOCKS5, an
 * UNSUPPORTED transport, a foreign scheme and a repeat of the first line. A
 * bare `host:port` line carries no scheme, so the container treats it as
 * prose — it is deliberately here to pin that it is *not* a candidate. */
static const char *TXT =
    "#profile-title: demo\n"
    "#subscription-userinfo: upload=1; download=2\n"
    "http://u:p@a.example:8080#One\n"
    "\n"
    "https://b.example#Two%20Proxies\n"
    "socks5://u:p@c.example:1080#socks\n"
    "198.51.100.7:3128\n"
    "garbage line that is not a proxy\n"
    "http://d.example:8080?type=ws\n"
    "vless://x@e.example:443?security=tls\n"
    "http://u:p@a.example:8080#One\n";

static void test_txt(void)
{
    ni_subparse_stats_t st;
    sink_t s;
    run(TXT, strlen(TXT), NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.format == NI_SUB_FMT_TXT);
    NI_CHECK(st.candidates == 6); /* 4 ok + 1 unsupported + 1 foreign */
    NI_CHECK(st.ok == 4);         /* http, https, socks5 (+ the repeat) */
    NI_CHECK(st.not_target == 1); /* vless:// */
    NI_CHECK(st.config_error == 0); /* the bare line and the prose are both ignored */
    NI_CHECK(st.unsupported == 1);  /* type=ws */
    NI_CHECK(st.duplicates == 0);   /* dedup off in this run */
    NI_CHECK(st.ignored == 4);      /* 1 blank + bare + prose + the repeat */
    NI_CHECK(st.bytes == strlen(TXT));
    check_invariant(&st);
    NI_CHECK(s.count_total == 5); /* OK, OK, OK, UNSUPPORTED, NOT_TARGET */
    NI_CHECK(s.proto == NI_PROTO_HTTP);
    /* sink.first holds at most 63 chars, so compare the URI head. */
    NI_CHECK(strncmp(s.first, "http://u:p@a.example:8080", 25) == 0);
}

static void test_stream_independence(void)
{
    const size_t steps[] = {1, 3, 7, 64, 4096, (size_t)-1};
    ni_subparse_stats_t base;
    sink_t sb;
    run(TXT, strlen(TXT), NI_SUB_FMT_UNKNOWN, 0, &base, &sb);
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        ni_subparse_stats_t st;
        sink_t s;
        run(TXT, steps[i], NI_SUB_FMT_UNKNOWN, 0, &st, &s);
        NI_CHECK(st.ok == base.ok);
        NI_CHECK(st.not_target == base.not_target);
        NI_CHECK(st.config_error == base.config_error);
        NI_CHECK(st.unsupported == base.unsupported);
        NI_CHECK(st.candidates == base.candidates);
        NI_CHECK(s.count_total == sb.count_total);
    }
}

static void test_base64(void)
{
    /* base64("socks5://u:p@a.example:1080#b64\n") */
    const char *b64 =
        "c29ja3M1Oi8vdTpwQGEuZXhhbXBsZToxMDgwI2I2NAo=";
    ni_subparse_stats_t st;
    sink_t s;
    run(b64, strlen(b64), NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.format == NI_SUB_FMT_BASE64);
    NI_CHECK(st.ok == 1);
    NI_CHECK(s.count_total == 1);
    NI_CHECK(s.proto == NI_PROTO_SOCKS5);

    /* Base64 of the same URI three times ("uri\nuri\nuri"): with dedup off
     * every decoded line is emitted. Three separately encoded copies glued
     * together with newlines would not be valid base64, so the whole body is
     * encoded as one stream here. */
    static const char *b64x3 =
        "c29ja3M1Oi8vdTpwQGEuZXhhbXBsZToxMDgwI2I2NApzb2NrczU6Ly91OnBAYS5leGFt"
        "cGxlOjEwODAjYjY0CnNvY2tzNTovL3U6cEBhLmV4YW1wbGU6MTA4MCNiNjQK";
    ni_subparse_stats_t st2;
    sink_t s2;
    run(b64x3, strlen(b64x3), NI_SUB_FMT_BASE64, 0, &st2, &s2);
    NI_CHECK(st2.ok == 3); /* dedup is off here: every line is emitted */
    NI_CHECK(st2.duplicates == 0);
    NI_CHECK(s2.count_total == 3);

    /* Line-wrapped base64 (newlines inside the stream) still decodes. */
    static char wrapped[1024];
    memset(wrapped, 0, sizeof(wrapped));
    const size_t bl = strlen(b64x3);
    for (size_t k = 0; k < bl; k += 64) {
        const size_t chunk = bl - k < 64 ? bl - k : 64;
        strncat(wrapped, b64x3 + k, chunk);
        strcat(wrapped, "\r\n");
    }
    ni_subparse_stats_t st4;
    sink_t s4;
    run(wrapped, strlen(wrapped), NI_SUB_FMT_BASE64, 0, &st4, &s4);
    NI_CHECK(st4.ok == 3);

    /* With a dedup table the repeats collapse to one candidate. */
    ni_subparse_stats_t st3;
    sink_t s3;
    run(b64x3, strlen(b64x3), NI_SUB_FMT_BASE64, 1024, &st3, &s3);
    NI_CHECK(st3.ok == 1);
    NI_CHECK(st3.duplicates == 2);
    NI_CHECK(s3.count_total == 1);
}

static void test_json(void)
{
    const char *body =
        "{\n  \"nodes\": [\n"
        "    \"socks5://u:p@a.example:1080#json\",\n"
        "    \"http://b.example:3128\"\n  ],\n"
        "  \"count\": 2\n}\n";
    ni_subparse_stats_t st;
    sink_t s;
    run(body, 5, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.format == NI_SUB_FMT_JSON);
    NI_CHECK(st.candidates == 2);
    NI_CHECK(st.ok == 2);
    NI_CHECK(s.count_total == 2);

    /* A bare array works too. */
    const char *arr = "[\"http://a.example:8080#x\"]";
    ni_subparse_stats_t st3;
    sink_t s3;
    run(arr, 7, NI_SUB_FMT_UNKNOWN, 0, &st3, &s3);
    NI_CHECK(st3.format == NI_SUB_FMT_JSON);
    NI_CHECK(st3.ok == 1);
}

static void test_yaml(void)
{
    const char *body =
        "port: 7890\n"
        "proxies:\n"
        "  - name: \"direct\"\n"
        "    type: direct\n"
        "  - {name: us1, type: socks5, server: x, port: 443}\n"
        "  - \"socks5://u:p@a.example:1080#yaml\"\n"
        "proxy-groups:\n"
        "  - name: G\n";
    ni_subparse_stats_t st;
    sink_t s;
    run(body, 4, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.format == NI_SUB_FMT_YAML);
    NI_CHECK(st.ok == 1);
    /* "- name: direct" and its continuation "type: direct" are one map
     * entry; "- {name: us1, ...}" is another; the quoted URI is the third.
     * A map entry carries no URI, so it can never be re-checked from the
     * cache: it is counted UNSUPPORTED, not CONFIG_ERROR. Only the URI entry
     * is forwarded to the sink. */
    NI_CHECK(st.unsupported == 1);
    NI_CHECK(st.config_error == 0);
    NI_CHECK(s.count_total == 1); /* only the URI entry is forwarded */
    check_invariant(&st);
}

static void test_prose_and_html(void)
{
    const char *readme =
        "# Title\n"
        "Visit https://example.com for more\n"
        "```\nsocks5://u:p@a.example:1080#in-code\n```\n"
        "<html><body>404 Not Found</body></html>\n";
    ni_subparse_stats_t st;
    sink_t s;
    run(readme, 9, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.candidates == 0);
    NI_CHECK(st.ok == 0);
    NI_CHECK(st.ignored > 0);
    NI_CHECK(s.count_total == 0);
}

static void test_embedded_uri_in_prose_is_dropped(void)
{
    const char *body = "see socks5://u:p@a.example:1080 in the docs\n";
    ni_subparse_stats_t st;
    sink_t s;
    run(body, strlen(body), NI_SUB_FMT_TXT, 0, &st, &s);
    NI_CHECK(st.candidates == 0);
    NI_CHECK(st.ignored == 1);
}

static void test_long_line_is_config_error(void)
{
    char *body = (char *)malloc(9000);
    NI_CHECK(body != NULL);
    if (body == NULL) {
        return;
    }
    memset(body, 'a', 9000);
    memcpy(body, "http://", 7);
    body[8999] = '\0';
    ni_subparse_stats_t st;
    sink_t s;
    run(body, 9000, NI_SUB_FMT_TXT, 0, &st, &s);
    NI_CHECK(st.too_long == 1);
    NI_CHECK(st.config_error == 1);
    NI_CHECK(st.candidates == 1);
    NI_CHECK(s.count_total == 0);
    free(body);
}

static void test_sink_stop(void)
{
    ni_subparse_stats_t st;
    sink_t s;
    run(TXT, 16, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    /* Re-run with a sink that stops after the first node. */
    static char line[NI_SUBPARSE_LINE_MAX];
    ni_subparse_t sp;
    ni_subparse_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    sink_t stop;
    memset(&stop, 0, sizeof(stop));
    stop.stop_after = 1;
    NI_CHECK(ni_subparse_init(&sp, &cfg, line, sizeof(line), 0, sink_fn, &stop));
    const bool fed = ni_subparse_feed(&sp, TXT, strlen(TXT));
    ni_subparse_finish(&sp);
    NI_CHECK(fed == false); /* the sink asked to stop */
    NI_CHECK(stop.count_total == 1);
    NI_CHECK(sp.stopped);
    ni_subparse_close(&sp);
}

static void test_dedup_limit(void)
{
    /* Same line 200 times, dedup table sized for 64: duplicates still found
     * after the table is rebuilt (no crash, no growth). */
    char body[200 * 64];
    size_t n = 0;
    for (int i = 0; i < 200; i++) {
        n += (size_t)snprintf(body + n, sizeof(body) - n,
                              "http://u:p@a.example:8080#dup\n");
    }
    ni_subparse_stats_t st;
    sink_t s;
    run(body, 4096, NI_SUB_FMT_TXT, 64, &st, &s);
    NI_CHECK(st.ok == 1);
    NI_CHECK(st.duplicates > 0);
    NI_CHECK(s.count_total == 1);
}

static void test_content_type(void)
{
    NI_CHECK(ni_sub_format_from_content_type("application/json") == NI_SUB_FMT_JSON);
    NI_CHECK(ni_sub_format_from_content_type("text/yaml; charset=utf-8") ==
             NI_SUB_FMT_YAML);
    NI_CHECK(ni_sub_format_from_content_type("application/yml") == NI_SUB_FMT_YAML);
    NI_CHECK(ni_sub_format_from_content_type("text/plain; charset=utf-8") ==
             NI_SUB_FMT_TXT);
    NI_CHECK(ni_sub_format_from_content_type("text/html") == NI_SUB_FMT_UNKNOWN);
    NI_CHECK(ni_sub_format_from_content_type(NULL) == NI_SUB_FMT_UNKNOWN);
    NI_CHECK_STR_EQ(ni_sub_format_name(NI_SUB_FMT_YAML), "yaml");
    NI_CHECK_STR_EQ(ni_sub_format_name(NI_SUB_FMT_UNKNOWN), "auto");
}

static void test_empty_and_bad_init(void)
{
    ni_subparse_stats_t st;
    sink_t s;
    run("", 1, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.candidates == 0);
    NI_CHECK(st.bytes == 0);

    ni_subparse_t sp;
    ni_subparse_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    char small[8];
    NI_CHECK(!ni_subparse_init(&sp, &cfg, small, sizeof(small), 0, NULL, NULL));
    NI_CHECK(!ni_subparse_init(NULL, &cfg, small, sizeof(small), 0, NULL, NULL));
    NI_CHECK(ni_subparse_classify_line(NULL, 0, NULL, NULL) == NI_SUB_ENTRY_DROP);
}

static void test_foreign_scheme_in_container(void)
{
    /* A foreign scheme (vless://) is one TXT line and must still be counted
     * whole, then classified NOT_TARGET by the node parser. A NOT_TARGET node
     * *is* handed to the sink (the collector decides what to do with it), so
     * the sink sees exactly one call and it is the foreign line. */
    const char *body =
        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example:443"
        "?security=tls&type=ws&path=%2Fws#v\n";
    ni_subparse_stats_t st;
    sink_t s;
    run(body, 11, NI_SUB_FMT_UNKNOWN, 0, &st, &s);
    NI_CHECK(st.candidates == 1);
    NI_CHECK(st.not_target == 1);
    NI_CHECK(st.ok == 0);
    NI_CHECK(s.count_total == 1);
    NI_CHECK(s.last == NI_NODE_NOT_TARGET);
}

int main(void)
{
    test_txt();
    test_stream_independence();
    test_base64();
    test_json();
    test_yaml();
    test_prose_and_html();
    test_embedded_uri_in_prose_is_dropped();
    test_long_line_is_config_error();
    test_sink_stop();
    test_dedup_limit();
    test_content_type();
    test_empty_and_bad_init();
    test_foreign_scheme_in_container();
    return ni_test_summary("subparse");
}
