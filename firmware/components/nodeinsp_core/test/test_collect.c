/* Host test: collection pipeline (stage 2, p2_api).
 *
 * Contracts:
 *   - only NI_NODE_OK entries reach the ingest sink
 *   - the "known" memo suppresses an unchanged re-ingest and lets a changed
 *     config through
 *   - a rejected row does not abort the body
 *   - a format hint overrides AUTO detection
 *   - malformed bodies never fail the call
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ni_test.h"
#include "nodeinsp/collect.h"

#define UUID1 "b831381d-6324-4d53-ad4f-8cda48b30811"
#define UUID2 "11111111-2222-3333-4444-555555555555"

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

static bool sink_cb(void *ud, const ni_node_t *node, const char *uri,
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
    "vless://" UUID1 "@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Tokyo\n"
    "trojan://pass@trojan.example.net:443?sni=trojan.example.net#TR\n"
    "ss://aes-128-gcm:0123456789abcdef@1.2.3.4:8388#SS\n"
    "not a node line\n"
    "vless://" UUID1 "@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Tokyo\n"
    /* Valid base64 of a VMess JSON: parses as a node, unsupported on device. */
    "vmess://eyJ2IjoiMiIsInBzIjoiVk0iLCJhZGQiOiJ2bWVzcy5leGFtcGxlLm9yZyIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTExMTEtMTExMS0xMTExLTExMTExMTExMTExMSIsIm5ldCI6IndzIiwidGxzIjoidGxzIn0=\n";

static void test_txt_body(void)
{
    static char line[NI_COLLECT_LINE_MAX];
    memo_t memo;
    memset(&memo, 0, sizeof(memo));
    sink_t sink = {0};
    ni_collect_cfg_t cfg = {
        .known = memo_known,
        .known_ud = &memo,
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };
    ni_collect_stats_t st;
    NI_CHECK(ni_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    /* VLESS, Trojan and the (valid) VMess payload parse OK; ss is
     * recognised-but-not-target; prose is never a candidate; the repeated
     * VLESS line is counted once as an intra-source duplicate. */
    NI_CHECK(st.parse.format == NI_SUB_FMT_TXT);
    NI_CHECK(st.parse.ok == 4);
    NI_CHECK(st.parse.not_target == 0);
    NI_CHECK(st.parse.ignored >= 3); /* header + prose + intra-source dup */
    NI_CHECK(st.parse.duplicates == 1); /* the repeated VLESS line */
    NI_CHECK(st.ingested == 4);
    NI_CHECK(sink.calls == 4);
    NI_CHECK(st.known == 0);
    NI_CHECK(st.rejected == 0);
    /* A fresh caller-processed pass reports every row as new. */
    sink_t vless_sink = {0};
    cfg.sink_ud = &vless_sink;
    NI_CHECK(ni_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    NI_CHECK(vless_sink.first_new);
}

static void test_known_suppresses(void)
{
    static char line[NI_COLLECT_LINE_MAX];
    memo_t memo;
    memset(&memo, 0, sizeof(memo));
    sink_t sink = {0};
    ni_collect_cfg_t cfg = {
        .known = memo_known,
        .known_ud = &memo,
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };

    /* First pass: learn the OK nodes' fingerprints + config CRCs. */
    ni_collect_stats_t st;
    NI_CHECK(ni_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    NI_CHECK(st.ingested == 4);
    /* Seed the memo with the exact entries TXT_BODY carries (fragments
     * included: config_crc is over the raw line). */
    const char *seeds[] = {
        "vless://" UUID1 "@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#Tokyo",
        "trojan://pass@trojan.example.net:443?sni=trojan.example.net#TR",
        "ss://aes-128-gcm:0123456789abcdef@1.2.3.4:8388#SS",
        "vmess://eyJ2IjoiMiIsInBzIjoiVk0iLCJhZGQiOiJ2bWVzcy5leGFtcGxlLm9yZyIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTExMTEtMTExMS0xMTExLTExMTExMTExMTExMSIsIm5ldCI6IndzIiwidGxzIjoidGxzIn0=",
    };
    ni_node_t n;
    for (size_t i = 0; i < sizeof(seeds) / sizeof(seeds[0]); i++) {
        NI_CHECK(ni_node_parse_line(seeds[i], strlen(seeds[i]), &n) == NI_NODE_OK);
        memo_add(&memo, n.fingerprint, ni_collect_config_crc(seeds[i], strlen(seeds[i])));
    }
    /* A different fragment name must not change the fingerprint. */
    const char *vless_named =
        "vless://" UUID1 "@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws#other";
    ni_node_t n2;
    NI_CHECK(ni_node_parse_line(vless_named, strlen(vless_named), &n2) == NI_NODE_OK);
    NI_CHECK(memo.fp[0] == n2.fingerprint);

    /* A re-fetch of the same body is fully suppressed. */
    sink.calls = 0;
    NI_CHECK(ni_collect_body(&cfg, TXT_BODY, strlen(TXT_BODY), &st));
    NI_CHECK(st.ingested == 0);
    NI_CHECK(st.known == 4);
    NI_CHECK(st.changed == 0);
    NI_CHECK(sink.calls == 0);

    /* Same endpoints, fragment-name dropped: fingerprint unchanged but the
     * raw text differs, so the row is refreshed as "changed". */
    const char *core_body =
        "vless://" UUID1 "@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws\n"
        "trojan://pass@trojan.example.net:443?sni=trojan.example.net\n";
    sink.calls = 0;
    NI_CHECK(ni_collect_body(&cfg, core_body, strlen(core_body), &st));
    NI_CHECK(st.ingested == 2);
    NI_CHECK(st.changed == 2);
    NI_CHECK(st.known == 0);
    NI_CHECK(sink.calls == 2);
}

static void test_reject_does_not_abort(void)
{
    static char line[NI_COLLECT_LINE_MAX];
    const char *body =
        "vless://" UUID1 "@a.example:443?security=tls\n"
        "vless://" UUID2 "@b.example:443?security=tls\n"
        "trojan://pw@c.example:443\n";
    sink_t sink = {0};
    sink.reject_from = 1; /* reject everything (table full) */
    ni_collect_cfg_t cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
    };
    ni_collect_stats_t st;
    NI_CHECK(ni_collect_body(&cfg, body, strlen(body), &st));
    NI_CHECK(st.parse.ok == 3);
    NI_CHECK(sink.calls == 3);
    NI_CHECK(st.ingested == 0);
    NI_CHECK(st.rejected == 3);
}

static void test_format_hint_and_bad_input(void)
{
    static char line[NI_COLLECT_LINE_MAX];
    sink_t sink = {0};
    /* `parser` byte from the web form: source parser = ni_sub_format_t + 1 with
     * 0 meaning "sniff". ni_collect_cfg_t.format takes the *format* itself
     * (0 = AUTO), so the row's byte is converted by subtracting 1 — exactly
     * what the device layer does with ni_fetch_body_t.format_hint. */
    const uint8_t parser_byte = (uint8_t)NI_SUB_FMT_TXT + 1; /* "txt" from web */
    ni_collect_cfg_t cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = (uint8_t)(parser_byte - 1),
    };
    const char *txt_hint =
        "# header\n"
        "vless://" UUID1 "@h.example:443?security=tls\n";
    ni_collect_stats_t st;
    NI_CHECK(ni_collect_body(&cfg, txt_hint, strlen(txt_hint), &st));
    NI_CHECK(st.parse.format == NI_SUB_FMT_TXT);
    NI_CHECK(st.ingested == 1);

    /* AUTO on a pure base64 body still decodes to the same node. */
    const char *b64 =
        "dmxlc3M6Ly9iODMxMzgxZC02MzI0LTRkNTMtYWQ0Zi04Y2RhNDhiMzA4MTFAaC5leGFtcGxlOjQ0Mwo=";
    ni_collect_cfg_t auto_cfg = {
        .sink = sink_cb,
        .sink_ud = &sink,
        .line = line,
        .line_cap = sizeof(line),
        .format = 0,
    };
    NI_CHECK(ni_collect_body(&auto_cfg, b64, strlen(b64), &st));
    NI_CHECK(st.parse.format == NI_SUB_FMT_BASE64);
    NI_CHECK(st.ingested == 1);

    /* Garbage bodies are handled, not fatal. */
    const char *junk = "{\"not\": \"a subscription\"}\n<HTML>error 404</HTML>\n";
    NI_CHECK(ni_collect_body(&cfg, junk, strlen(junk), &st));
    NI_CHECK(st.ingested == 0);

    /* Empty body succeeds with zero counts. */
    NI_CHECK(ni_collect_body(&cfg, "", 0, &st));
    NI_CHECK(st.parse.candidates == 0 && st.ingested == 0);

    /* Programming errors are reported. */
    NI_CHECK(!ni_collect_body(NULL, b64, strlen(b64), &st));
    cfg.line_cap = 8; /* too small for the parser's line buffer */
    NI_CHECK(!ni_collect_body(&cfg, b64, strlen(b64), &st));
}

int main(void)
{
    test_txt_body();
    test_known_suppresses();
    test_reject_does_not_abort();
    test_format_hint_and_bad_input();
    return ni_test_summary("collect");
}
