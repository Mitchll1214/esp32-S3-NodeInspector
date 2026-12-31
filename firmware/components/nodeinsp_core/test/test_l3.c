/* Host test: L3 proxy-access verdict (stage 3, p3_l3).
 *
 * The cases below are the ones that decide whether a node enters the valid
 * library, so each one is a real thing seen in the wild:
 *
 *   - the probe target answered exactly 204/empty     -> VALID (default proof)
 *   - 200 with a portal's body under the 204 proof     -> PROXY_ERROR, never VALID
 *   - a 204 that carried a body anyway                 -> PROXY_ERROR
 *   - token mode: the token split across recv() calls  -> still found
 *   - token mode: chunked body with the token          -> VALID; token only in
 *                                                        a chunk extension -> not
 *   - token mode: complete body without the token      -> PROXY_ERROR
 *   - token mode: body cut off mid-way                 -> TIMEOUT, never VALID
 *   - 407 from the node endpoint                       -> AUTH_FAILED
 *   - 403/502 from the exit                            -> REMOTE_ERROR
 *   - 302 to a captive portal                          -> PROXY_ERROR
 *   - garbage instead of HTTP                          -> PROTOCOL_ERROR
 *   - two parsers interleaved                          -> no state bleeding
 *
 * The two proofs are separate contracts and both are tested: the default
 * (ni_l3_init) uses the public 204 endpoint, while token mode is what a
 * self-hosted target serves.
 */
#include "ni_test.h"

#include "nodeinsp/l3.h"

static void feed_str(ni_l3_t *p, const char *s)
{
    ni_l3_feed(p, (const uint8_t *)s, strlen(s));
}

/* Token mode: the deployment controls the target and serves NI_L3_TOKEN. */
static void init_token(ni_l3_t *p)
{
    ni_l3_init(p);
    p->proof = NI_L3_PROOF_TOKEN;
}

static void test_request(void)
{
    uint8_t buf[NI_L3_REQ_MAX];
    const size_t n = ni_l3_build_request(NULL, buf, sizeof(buf));
    NI_CHECK(n > 0 && n < sizeof(buf));
    buf[n] = '\0';

    ni_l3_target_t t;
    NI_CHECK(ni_l3_default_target(&t));
    NI_CHECK_STR_EQ(t.host, "www.gstatic.com");
    NI_CHECK_STR_EQ(t.path, "/generate_204");
    NI_CHECK(t.proof == NI_L3_PROOF_NO_CONTENT);
    NI_CHECK(!ni_l3_default_target(NULL));

    NI_CHECK(strncmp((const char *)buf, "GET /generate_204 HTTP/1.1\r\n", 28) == 0);
    NI_CHECK(strstr((const char *)buf, "Host: www.gstatic.com\r\n") != NULL);
    /* The connection must be closed by the peer after the reply, or the device
     * would wait for a length it does not have. */
    NI_CHECK(strstr((const char *)buf, "Connection: close\r\n") != NULL);
    const size_t m = strlen((const char *)buf);
    NI_CHECK(m >= 4 && memcmp(buf + m - 4, "\r\n\r\n", 4) == 0);
    /* No request id: no check header at all. */
    NI_CHECK(strstr((const char *)buf, "X-Nodeinsp-Check") == NULL);

    const size_t n2 = ni_l3_build_request("c-01", buf, sizeof(buf));
    NI_CHECK(n2 > n);
    buf[n2] = '\0';
    NI_CHECK(strstr((const char *)buf, "X-Nodeinsp-Check: c-01\r\n") != NULL);

    /* Header injection and oversized ids are refused, not sanitised. */
    NI_CHECK(ni_l3_build_request("a\r\nX-Evil: 1", buf, sizeof(buf)) == 0);
    NI_CHECK(ni_l3_build_request("ü", buf, sizeof(buf)) == 0);
    NI_CHECK(ni_l3_build_request("0123456789012345678901234567890123", buf,
                                 sizeof(buf)) == 0);
    /* A buffer that cannot hold the whole request is refused, never cut. */
    NI_CHECK(ni_l3_build_request(NULL, buf, 10) == 0);
    NI_CHECK(ni_l3_build_request(NULL, NULL, sizeof(buf)) == 0);

    /* An explicit target is honoured, and its proof is the caller's choice. */
    ni_l3_target_t custom;
    memset(&custom, 0, sizeof(custom));
    snprintf(custom.host, sizeof(custom.host), "probe.example.net");
    snprintf(custom.path, sizeof(custom.path), "/ok");
    custom.proof = NI_L3_PROOF_TOKEN;
    const size_t n3 = ni_l3_build_request_for(&custom, NULL, buf, sizeof(buf));
    NI_CHECK(n3 > 0);
    buf[n3] = '\0';
    NI_CHECK(strncmp((const char *)buf, "GET /ok HTTP/1.1\r\n", 18) == 0);
    NI_CHECK(strstr((const char *)buf, "Host: probe.example.net\r\n") != NULL);
    /* A target without a leading slash is a config bug, not a request. */
    snprintf(custom.path, sizeof(custom.path), "ok");
    NI_CHECK(ni_l3_build_request_for(&custom, NULL, buf, sizeof(buf)) == 0);
}

/* The operator's probe target: an empty host keeps the built-in one, an empty
 * path keeps the default path, and anything that would inject a header line
 * is refused so the caller falls back instead of sending a malformed probe. */
static void test_target_from(void)
{
    ni_l3_target_t t;

    /* No override: exactly the built-in target. */
    NI_CHECK(ni_l3_target_from(NULL, NULL, &t));
    NI_CHECK_STR_EQ(t.host, "www.gstatic.com");
    NI_CHECK_STR_EQ(t.path, "/generate_204");
    NI_CHECK(ni_l3_target_from("", "/x", &t));
    NI_CHECK_STR_EQ(t.host, "www.gstatic.com");

    /* Host only: the default path is used. */
    NI_CHECK(ni_l3_target_from("probe.example.net", "", &t));
    NI_CHECK_STR_EQ(t.host, "probe.example.net");
    NI_CHECK_STR_EQ(t.path, "/generate_204");
    NI_CHECK(ni_l3_target_from("probe.example.net", NULL, &t));
    NI_CHECK_STR_EQ(t.path, "/generate_204");

    /* Full override is honoured and builds a request against that target. */
    NI_CHECK(ni_l3_target_from("probe.example.net", "/ok", &t));
    NI_CHECK_STR_EQ(t.host, "probe.example.net");
    NI_CHECK_STR_EQ(t.path, "/ok");
    NI_CHECK(t.proof == NI_L3_PROOF_NO_CONTENT);
    uint8_t buf[NI_L3_REQ_MAX];
    const size_t n = ni_l3_build_request_for(&t, NULL, buf, sizeof(buf));
    NI_CHECK(n > 0);
    buf[n] = '\0';
    NI_CHECK(strncmp((const char *)buf, "GET /ok HTTP/1.1\r\n", 18) == 0);
    NI_CHECK(strstr((const char *)buf, "Host: probe.example.net\r\n") != NULL);

    /* Refusals: bad path, header injection, overflow, NULL out. */
    NI_CHECK(!ni_l3_target_from("probe.example.net", "ok", &t));
    NI_CHECK(!ni_l3_target_from("probe.example.net", "/a\r\nX-Evil: 1", &t));
    NI_CHECK(!ni_l3_target_from("probe.example.net\r\nX-Evil: 1", "/", &t));
    NI_CHECK(!ni_l3_target_from("probe example.net", "/", &t));
    char big[sizeof(t.host) + 1];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    NI_CHECK(!ni_l3_target_from(big, "/", &t));
    NI_CHECK(!ni_l3_target_from("probe.example.net", "/", NULL));
}

/* ------------------------------------------------------------------------- */
/* default proof: 204 with no body at all                                     */
/* ------------------------------------------------------------------------- */

static void test_204_ok(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
    /* ni_l3_init must select the proof the default target serves. */
    NI_CHECK(p.proof == NI_L3_PROOF_NO_CONTENT);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n"
                 "Date: Mon, 01 Jan 2026 00:00:00 GMT\r\n"
                 "\r\n");
    NI_CHECK(p.status == 204);
    NI_CHECK(p.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!p.token_seen);
    NI_CHECK(p.body_bytes == 0);
    NI_CHECK(ni_l3_is_valid(&p, false)); /* no FIN needed: the 204 IS the answer */
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_OK);
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_OK);

    /* "Content-Length: 0" on a 204 is legal and still body-less. */
    ni_l3_t q;
    ni_l3_init(&q);
    feed_str(&q, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    NI_CHECK(ni_l3_is_valid(&q, false));
    NI_CHECK(ni_l3_verdict(&q, false, false) == NI_RESULT_OK);
}

static void test_204_with_body_is_not_proof(void)
{
    /* A 204 that carries bytes is exactly what an intercepting middlebox
     * produces, so the proof must fail — never pass on the status alone. */
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n\r\n<html>login</html>");
    NI_CHECK(p.status == 204);
    NI_CHECK(p.body_overflow);
    NI_CHECK(!ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_PROXY_ERROR);

    /* Body framing on a 204 announces a body it cannot have: settled at the
     * header block, without reading a single body byte. */
    ni_l3_t q;
    ni_l3_init(&q);
    feed_str(&q, "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n");
    NI_CHECK(q.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&q, false));
    NI_CHECK(ni_l3_verdict(&q, false, false) == NI_RESULT_PROXY_ERROR);

    ni_l3_t r;
    ni_l3_init(&r);
    feed_str(&r, "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello");
    NI_CHECK(r.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&r, true));
    NI_CHECK(ni_l3_verdict(&r, true, false) == NI_RESULT_PROXY_ERROR);
}

static void test_portal_page_under_204_proof(void)
{
    /* The exact hijack the 204 proof exists to catch: a captive portal or an
     * error page answering 200 with a body. It must be a PROXY_ERROR at once,
     * not a timeout spent waiting for a token that can never arrive. */
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                 "Content-Length: 19\r\n\r\n<html>login</html>\n");
    NI_CHECK(p.status == 200);
    /* Settled at the header block: the status already cannot prove anything. */
    NI_CHECK(p.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_PROXY_ERROR);

    /* A 2xx whose body is still streaming is still not a proof. */
    ni_l3_t q;
    ni_l3_init(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n");
    NI_CHECK(q.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&q, false));
    NI_CHECK(ni_l3_verdict(&q, false, false) == NI_RESULT_PROXY_ERROR);
}

static void test_http10_204(void)
{
    /* Only HTTP/1.x is accepted at all; an HTTP/1.0 gateway that really does
     * answer 204/empty is still the shape we asked for. */
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.0 204 No Content\r\n\r\n");
    NI_CHECK(p.status == 204);
    NI_CHECK(ni_l3_is_valid(&p, false));
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_OK);
}

/* ------------------------------------------------------------------------- */
/* token proof: the controlled target echoes NI_L3_TOKEN                      */
/* ------------------------------------------------------------------------- */

static void test_token_ok(void)
{
    ni_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Content-Type: text/plain\r\n"
                 "Content-Length: 26\r\n"
                 "\r\n"
                 "hello nodeinsp-ok world!xx");
    NI_CHECK(p.status == 200);
    NI_CHECK(p.token_seen);
    NI_CHECK(!p.chunked);
    NI_CHECK(ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_OK);

    /* Settled as soon as the token was seen, not only at the end. */
    ni_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\n\r\nabc nodeinsp-ok");
    NI_CHECK(q.phase == NI_L3_PHASE_DONE);
    NI_CHECK(ni_l3_is_valid(&q, false));
}

static void test_token_chunked_ok(void)
{
    ni_l3_t p;
    init_token(&p);
    /* "node" + "insp-ok" split over two chunks. */
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Transfer-Encoding: chunked\r\n"
                 "\r\n"
                 "4\r\nnode\r\n"
                 "b\r\ninsp-ok-xyz\r\n"
                 "0\r\n\r\n");
    NI_CHECK(p.chunked);
    NI_CHECK(p.token_seen);
    NI_CHECK(ni_l3_is_valid(&p, false)); /* valid without the peer closing */
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_OK);

    /* Header case and extra whitespace do not matter. */
    ni_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: gzip, Chunked\r\n\r\n"
                 "10\r\nbody nodeinsp-ok\r\n0\r\n\r\n");
    NI_CHECK(q.chunked);
    NI_CHECK(ni_l3_is_valid(&q, false));
}

static void test_token_only_in_chunk_extension(void)
{
    ni_l3_t p;
    init_token(&p);
    /* The token appears only in a chunk extension: that is framing, not body.
     * A parser that searched raw wire bytes would pass this node wrongly. */
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Transfer-Encoding: chunked\r\n"
                 "\r\n"
                 "5;note=nodeinsp-ok\r\nhello\r\n"
                 "0\r\n\r\n");
    NI_CHECK(p.chunked);
    NI_CHECK(!p.token_seen);
    NI_CHECK(!ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_PROXY_ERROR);
}

static void test_token_missing_body(void)
{
    ni_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n"
                 "<html>login</html>\n");
    NI_CHECK(p.status == 200);
    NI_CHECK(!p.token_seen);
    /* Body complete without the token: not our target's answer. */
    NI_CHECK(p.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_PROXY_ERROR);
}

static void test_token_truncated_body(void)
{
    ni_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort");
    /* Not complete, no token: a timeout, not a pass and not a node verdict. */
    NI_CHECK(!ni_l3_is_valid(&p, false));
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_TIMEOUT);
    /* Read budget exhausted mid-body: still a timeout. */
    NI_CHECK(ni_l3_verdict(&p, false, true) == NI_RESULT_TIMEOUT);
}

/* ------------------------------------------------------------------------- */
/* status classes (proof-independent)                                         */
/* ------------------------------------------------------------------------- */

static void test_status_classes(void)
{
    struct {
        const char *head;
        ni_result_t want;
    } cases[] = {
        {"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", NI_RESULT_AUTH_FAILED},
        {"HTTP/1.1 401 Unauthorized\r\n\r\n", NI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 403 Forbidden\r\n\r\n", NI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 502 Bad Gateway\r\n\r\n", NI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 503 Service Unavailable\r\n\r\n", NI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 302 Found\r\nLocation: http://portal/\r\n\r\n", NI_RESULT_PROXY_ERROR},
        {"HTTP/1.1 404 Not Found\r\n\r\n", NI_RESULT_PROXY_ERROR},
        {"HTTP/1.1 200 OK\r\n\r\n", NI_RESULT_PROXY_ERROR}, /* 2xx, not a proof */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ni_l3_t p;
        ni_l3_init(&p);
        feed_str(&p, cases[i].head);
        const ni_result_t got = ni_l3_verdict(&p, true, false);
        if (got != cases[i].want) {
            printf("  case %zu (%s) -> %s\n", i, cases[i].head,
                   ni_result_name(got));
        }
        NI_CHECK(got == cases[i].want);
        NI_CHECK(!ni_l3_is_valid(&p, true));
    }

    /* A 3xx whose body still carries the token is NOT valid: something in the
     * middle answered, and a redirect is a portal until proven otherwise. */
    ni_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 301 Moved\r\nContent-Length: 24\r\n\r\nxx nodeinsp-ok yyzzzzzz");
    NI_CHECK(!ni_l3_is_valid(&p, true));

    /* A 5xx is settled at the end of the headers: the body is never scanned,
     * so an error page that echoes our token cannot flip it. */
    ni_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 502 Bad Gateway\r\n\r\nnodeinsp-ok");
    NI_CHECK(q.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!q.token_seen);
    NI_CHECK(ni_l3_verdict(&q, false, false) == NI_RESULT_REMOTE_ERROR);
}

static void test_malformed(void)
{
    const char *bad[] = {
        "",                         /* nothing: (handled separately) */
        "\x16\x03\x01\x00\xa5",     /* a TLS alert, not HTTP at all */
        "SSH-2.0-OpenSSH_8.9\r\n",  /* some other service */
        "HTTP/2 200\r\n\r\n",       /* wrong major version */
        "HTTP/1.1 abc OK\r\n\r\n",  /* non-numeric status */
        "HTTP/1.1 20\r\n\r\n",      /* short status */
    };
    for (size_t i = 1; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ni_l3_t p;
        ni_l3_init(&p);
        feed_str(&p, bad[i]);
        if (p.phase != NI_L3_PHASE_DONE) {
            /* No complete line arrived yet: the parser is waiting, which is
             * "no answer", not a malformed reply. It must not be reported as
             * anything else, and must never be valid. */
            NI_CHECK(!p.malformed);
            NI_CHECK(!ni_l3_is_valid(&p, false));
            continue;
        }
        NI_CHECK(p.malformed);
        NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_PROTOCOL_ERROR);
        NI_CHECK(!ni_l3_is_valid(&p, false));
    }

    /* Nothing at all arrived and the peer closed: the tunnel carried nothing. */
    ni_l3_t p;
    ni_l3_init(&p);
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_PROXY_ERROR);
    /* Nothing arrived and the peer is still open: too slow. */
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_TIMEOUT);
    NI_CHECK(ni_l3_verdict(NULL, true, false) == NI_RESULT_PROTOCOL_ERROR);
}

static void test_header_budget(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n");
    char line[200];
    bool settled = false;
    for (int i = 0; i < 100 && !settled; i++) {
        memset(line, 'A', 150);
        memcpy(line + 150, "\r\n", 2);
        line[152] = '\0';
        settled = ni_l3_feed(&p, (const uint8_t *)line, 152);
    }
    NI_CHECK(settled);
    NI_CHECK(p.header_overflow);
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_PROTOCOL_ERROR);
}

/* One byte at a time, with the token split at every possible boundary. This is
 * what a small recv() buffer does on the device. */
static void test_byte_at_a_time(void)
{
    const char *resp = "HTTP/1.1 200 OK\r\n"
                       "Content-Length: 30\r\n"
                       "\r\n"
                       "prefix nodeinsp-ok suffix!!";
    for (size_t split = 0; split < strlen(resp); split++) {
        ni_l3_t p;
        init_token(&p);
        for (size_t i = 0; i < strlen(resp); i++) {
            ni_l3_feed(&p, (const uint8_t *)resp + i, 1);
            if (p.phase == NI_L3_PHASE_DONE) {
                break;
            }
        }
        if (!ni_l3_is_valid(&p, true)) {
            printf("  split at %zu: token=%d status=%d\n", split, p.token_seen,
                   p.status);
        }
        NI_CHECK(ni_l3_is_valid(&p, true));
    }

    /* The 204 answer fed one byte at a time must settle on its blank line. */
    const char *no_content = "HTTP/1.1 204 No Content\r\nDate: x\r\n\r\n";
    for (size_t cut = 1; cut <= strlen(no_content); cut++) {
        ni_l3_t p;
        ni_l3_init(&p);
        for (size_t i = 0; i < cut; i++) {
            ni_l3_feed(&p, (const uint8_t *)no_content + i, 1);
        }
        const bool whole = cut == strlen(no_content);
        NI_CHECK(ni_l3_is_valid(&p, false) == whole);
        NI_CHECK(ni_l3_verdict(&p, false, false) ==
                 (whole ? NI_RESULT_OK : NI_RESULT_TIMEOUT));
    }
}

/* Two checks in flight must not share state: the scheduler allows 2. An
 * earlier draft kept the body window in a file-static and merged the bodies. */
static void test_interleaved(void)
{
    ni_l3_t a, b;
    init_token(&a);
    init_token(&b);
    /* a's body ends with half the token; b's body starts with the other half
     * in the same "recv". A shared window would join them into a false pass. */
    feed_str(&a, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nxx nodein");
    feed_str(&b, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nsp-ok yy");
    NI_CHECK(!a.token_seen);
    NI_CHECK(!b.token_seen);

    /* Completing a while b is mid-body must not affect b. */
    feed_str(&a, "HTTP/1.1 200 OK\r\n\r\nwrapped nodeinsp-ok!");
    NI_CHECK(a.token_seen);
    NI_CHECK(!b.token_seen);
    NI_CHECK(ni_l3_verdict(&b, false, false) == NI_RESULT_TIMEOUT);

    /* Same rule for the 204 proof: one parser's success cannot validate the
     * other, and a 204 that trails bytes in the same read must fail on its own
     * account without touching a clean parser running beside it. */
    ni_l3_t c, d;
    ni_l3_init(&c);
    ni_l3_init(&d);
    feed_str(&c, "HTTP/1.1 204 No Content\r\n\r\nstray");
    feed_str(&d, "HTTP/1.1 204 No Content\r\n\r\n");
    NI_CHECK(!ni_l3_is_valid(&c, true));
    NI_CHECK(ni_l3_verdict(&c, true, false) == NI_RESULT_PROXY_ERROR);
    NI_CHECK(ni_l3_is_valid(&d, false));
    NI_CHECK(ni_l3_verdict(&d, false, false) == NI_RESULT_OK);
}

static void test_status_result_table(void)
{
    NI_CHECK(ni_l3_status_result(200) == NI_RESULT_OK);
    NI_CHECK(ni_l3_status_result(204) == NI_RESULT_OK);
    NI_CHECK(ni_l3_status_result(407) == NI_RESULT_AUTH_FAILED);
    NI_CHECK(ni_l3_status_result(503) == NI_RESULT_REMOTE_ERROR);
    NI_CHECK(ni_l3_status_result(302) == NI_RESULT_PROXY_ERROR);
    NI_CHECK(ni_l3_status_result(100) == NI_RESULT_PROXY_ERROR);
}

int main(void)
{
    test_request();
    test_target_from();
    test_204_ok();
    test_204_with_body_is_not_proof();
    test_portal_page_under_204_proof();
    test_http10_204();
    test_token_ok();
    test_token_chunked_ok();
    test_token_only_in_chunk_extension();
    test_token_missing_body();
    test_token_truncated_body();
    test_status_classes();
    test_malformed();
    test_header_budget();
    test_byte_at_a_time();
    test_interleaved();
    test_status_result_table();
    return ni_test_summary("l3");
}
