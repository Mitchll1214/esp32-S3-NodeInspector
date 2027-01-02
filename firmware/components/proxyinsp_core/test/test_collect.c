/* Host test: collection pipeline (stage 2, p2_api).
 *
 * Contracts:
 *   - only PI_NODE_OK entries reach the ingest sink
 *   - the "known" memo suppresses an unchanged re-ingest and lets a changed
 *     config through
 *   - a rejected row does not abort the body
 *   - a format hint overrides AUTO detection
 *   - malformed bodies never fail the call
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_test.h"
#include "proxyinsp/collect.h"

#define UUID1 "b831381d-6324-4d53-ad4f-8cda48b30811"

/* Tiny open-addressed memo standing in for the device's dedup ring. */
typedef struct {
    uint32_t fp[64];
    uint32_t crc[64];
    int n;
    int lookups;
} memo_t;

static bool memo_known(void *ud, uint32_t fp, uint32_t crc, bool *is_new, bool *changed)
{
    memo_t *m = (memo_t *)ud;
    m->lookups++;
    for (int i = 0; i < m->n; i++) {
        if (m->fp[i] == fp) {
            *is_new = false;
            *changed = m->crc[i] != crc;
            return true;
        }
    }
    *is_new = true;
    *changed = true;
    return true;
}

static void memo_add(memo_t *m, uint32_t fp, uint32_t crc)
{
    if (m->n < 64) {
        m->fp[m->n] = fp;
        m->crc[m->n] = crc;
        m->n++;
    }
}

typedef struct {
    int calls;
    int reject_from;   /* 1-based call index to reject, 0 = never */
    uint32_t first_fp;
    uint32_t last_fp;
    bool first_new;
    uint32_t last_crc;
    size_t first_uri_len;
} sink_t;

static bool sink_cb(void *ud, const pi_node_t *node, const char *uri,
                    size_t uri_len, bool is_new, bool changed)
{
    sink_t *s = (sink_t *)ud;
    (void)uri;
    s->calls++;
    if (s->calls == 1) {
        s->first_fp = node->fingerprint;
        s->first_new = is_new;
        s->first_uri_len = uri_len;
    }
    s->last_fp = node->fingerprint;
    (void)changed;
    if (s->reject_from != 0 && s->calls >= s->reject_from) {
        return false;
    }
    return true;
}

static const char *TXT_BODY =
    "# profile\n"
    "http://user:pass@proxy.example.com:8080#Tokyo\n"
    "socks5://user:pass@socks.example.net:1080#SOCKS\n"
    "https://secure.example.org:443#TLS\n"
    "not a node line\n"
    "198.51.100.7:3128\n"
    "http://user:pass@proxy.example.com:8080#Tokyo\n"
    /* A foreign scheme: counted NOT_TARGET, never ingested. */
    "vless://" UUID1 "@a.example:443?security=tls\n";

static void test_txt_body(void)
{
    static char line[PI_COLLECT_LINE_MAX];
    memo_t memo;
    memset(&memo, 0, sizeof(memo));
    sink_t sink = {0};
    pi_collect_cfg_t cfg = {
        .known = memo_known,
        .known_ud = &memo,
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };
    pi_collect_stats_t st;
    PI_CHECK(pi_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    /* The container forwards only scheme URIs: the three proxy URIs are OK
     * nodes, the repeated one is counted as an intra-source duplicate, and the
     * foreign scheme is counted NOT_TARGET. A bare `host:port` line carries no
     * scheme, so it is prose to the container (ignored) and never a node. */
    PI_CHECK(st.parse.format == PI_SUB_FMT_TXT);
    PI_CHECK(st.parse.ok == 3);
    PI_CHECK(st.parse.not_target == 1); /* vless:// */
    PI_CHECK(st.parse.ignored == 4);    /* header + prose + bare + duplicate */
    PI_CHECK(st.parse.duplicates == 1); /* the repeated Tokyo line */
    PI_CHECK(st.ingested == 3);
    PI_CHECK(sink.calls == 3);
    PI_CHECK(st.known == 0);
    PI_CHECK(st.rejected == 0);
    /* A fresh caller-processed pass reports every row as new. */
    sink_t vless_sink = {0};
    cfg.sink_ud = &vless_sink;
    PI_CHECK(pi_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    PI_CHECK(vless_sink.first_new);
}

static void test_known_suppresses(void)
{
    static char line[PI_COLLECT_LINE_MAX];
    memo_t memo;
    memset(&memo, 0, sizeof(memo));
    sink_t sink = {0};
    pi_collect_cfg_t cfg = {
        .known = memo_known,
        .known_ud = &memo,
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };

    /* First pass: learn the OK nodes' fingerprints + config CRCs. The bare
     * `host:port` line in TXT_BODY has no scheme, so the container never
     * offers it as a node and it is not ingested. */
    pi_collect_stats_t st;
    PI_CHECK(pi_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    PI_CHECK(st.ingested == 3);
    /* Seed the memo with the exact entries TXT_BODY carries (fragments
     * included: config_crc is over the raw line). */
    const char *seeds[] = {
        "http://user:pass@proxy.example.com:8080#Tokyo",
        "socks5://user:pass@socks.example.net:1080#SOCKS",
        "https://secure.example.org:443#TLS",
    };
    pi_node_t n;
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        PI_CHECK(pi_node_parse_line(seeds[i], strlen(seeds[i]), &n) == PI_NODE_OK);
        memo_add(&memo, n.fingerprint, pi_collect_config_crc(seeds[i], strlen(seeds[i])));
    }
    /* A different fragment name must not change the fingerprint. */
    const char *named =
        "http://user:pass@proxy.example.com:8080#other";
    pi_node_t n2;
    PI_CHECK(pi_node_parse_line(named, strlen(named), &n2) == PI_NODE_OK);
    PI_CHECK(memo.fp[0] == n2.fingerprint);

    /* A re-fetch of the same body is fully suppressed. */
    sink.calls = 0;
    PI_CHECK(pi_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    PI_CHECK(st.ingested == 0);
    PI_CHECK(st.known == 3);
    PI_CHECK(st.changed == 0);
    PI_CHECK(sink.calls == 0);

    /* Same endpoints, fragment-name dropped: fingerprint unchanged but the
     * raw text differs, so the row is refreshed as "changed". */
    const char *core_body =
        "http://user:pass@proxy.example.com:8080\n"
        "socks5://user:pass@socks.example.net:1080\n";
    sink.calls = 0;
    PI_CHECK(pi_collect_body(&cfg, core_body, strlen(core_body), &st));
    PI_CHECK(st.ingested == 2);
    PI_CHECK(st.changed == 2);
    PI_CHECK(st.known == 0);
    PI_CHECK(sink.calls == 2);
}

static void test_reject_does_not_abort(void)
{
    static char line[PI_COLLECT_LINE_MAX];
    const char *body =
        "http://u:p@a.example:8080\n"
        "socks5://u:p@b.example:1080\n"
        "https://c.example:443\n";
    sink_t sink = {0};
    sink.reject_from = 1; /* reject everything (table full) */
    pi_collect_cfg_t cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
    };
    pi_collect_stats_t st;
    PI_CHECK(pi_collect_body(&cfg, body, strlen(body), &st));
    PI_CHECK(st.parse.ok == 3);
    PI_CHECK(sink.calls == 3);
    PI_CHECK(st.ingested == 0);
    PI_CHECK(st.rejected == 3);
}

static void test_format_hint_and_bad_input(void)
{
    static char line[PI_COLLECT_LINE_MAX];
    sink_t sink = {0};
    /* `parser` byte from the web form: source parser = pi_sub_format_t + 1 with
     * 0 meaning "sniff". pi_collect_cfg_t.format takes the *format* itself
     * (0 = AUTO), so the row's byte is converted by subtracting 1 — exactly
     * what the device layer does with pi_fetch_body_t.format_hint. */
    const uint8_t parser_byte = (uint8_t)PI_SUB_FMT_TXT + 1; /* "txt" from web */
    pi_collect_cfg_t cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = (uint8_t)(parser_byte - 1),
    };
    const char *txt_hint =
        "# header\n"
        "socks5://u:p@h.example:1080\n";
    pi_collect_stats_t st;
    PI_CHECK(pi_collect_body(&cfg, txt_hint, strlen(txt_hint), &st));
    PI_CHECK(st.parse.format == PI_SUB_FMT_TXT);
    PI_CHECK(st.ingested == 1);

    /* AUTO on a pure base64 body still decodes to the same node. */
    /* base64("socks5://u:p@t.example:1080\n") */
    const char *b64 = "c29ja3M1Oi8vdTpwQHQuZXhhbXBsZToxMDgwCg==";
    pi_collect_cfg_t auto_cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };
    PI_CHECK(pi_collect_body(&auto_cfg, b64, strlen(b64), &st));
    PI_CHECK(st.parse.format == PI_SUB_FMT_BASE64);
    PI_CHECK(st.ingested == 1);

    /* Garbage bodies are handled, not fatal. */
    const char *junk = "{\"not\": \"a subscription\"}\n<HTML>error 404</HTML>\n";
    PI_CHECK(pi_collect_body(&cfg, junk, strlen(junk), &st));
    PI_CHECK(st.ingested == 0);

    /* Empty body succeeds with zero counts. */
    PI_CHECK(pi_collect_body(&cfg, "", 0, &st));
    PI_CHECK(st.parse.candidates == 0 && st.ingested == 0);

    /* Programming errors are reported. */
    PI_CHECK(!pi_collect_body(NULL, b64, strlen(b64), &st));
    cfg.line_cap = 8; /* too small for the parser's line buffer */
    PI_CHECK(!pi_collect_body(&cfg, b64, strlen(b64), &st));
}

int main(void)
{
    test_txt_body();
    test_known_suppresses();
    test_reject_does_not_abort();
    test_format_hint_and_bad_input();
    return pi_test_summary("collect");
}
