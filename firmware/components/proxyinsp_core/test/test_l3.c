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
 * (pi_l3_init) uses the public 204 endpoint, while token mode is what a
 * self-hosted target serves.
 */
#include "pi_test.h"

#include "proxyinsp/l3.h"

static void feed_str(pi_l3_t *p, const char *s)
{
    pi_l3_feed(p, (const uint8_t *)s, strlen(s));
}

/* Token mode: the deployment controls the target and serves PI_L3_TOKEN. */
static void init_token(pi_l3_t *p)
{
    pi_l3_init(p);
    p->proof = PI_L3_PROOF_TOKEN;
}

static void test_request(void)
{
    uint8_t buf[PI_L3_REQ_MAX];
    const size_t n = pi_l3_build_request(NULL, buf, sizeof(buf));
    PI_CHECK(n > 0 && n < sizeof(buf));
    buf[n] = '\0';

    pi_l3_target_t t;
    PI_CHECK(pi_l3_default_target(&t));
    PI_CHECK_STR_EQ(t.host, "connect.rom.miui.com");
    PI_CHECK_STR_EQ(t.path, "/generate_204");
    PI_CHECK(t.proof == PI_L3_PROOF_NO_CONTENT);
    PI_CHECK(!pi_l3_default_target(NULL));

    PI_CHECK(strncmp((const char *)buf, "GET /generate_204 HTTP/1.1\r\n", 28) == 0);
    PI_CHECK(strstr((const char *)buf, "Host: connect.rom.miui.com\r\n") != NULL);
    /* The connection must be closed by the peer after the reply, or the device
     * would wait for a length it does not have. */
    PI_CHECK(strstr((const char *)buf, "Connection: close\r\n") != NULL);
    const size_t m = strlen((const char *)buf);
    PI_CHECK(m >= 4 && memcmp(buf + m - 4, "\r\n\r\n", 4) == 0);
    /* No request id: no check header at all. */
    PI_CHECK(strstr((const char *)buf, "X-Proxyinsp-Check") == NULL);

    const size_t n2 = pi_l3_build_request("c-01", buf, sizeof(buf));
    PI_CHECK(n2 > n);
    buf[n2] = '\0';
    PI_CHECK(strstr((const char *)buf, "X-Proxyinsp-Check: c-01\r\n") != NULL);

    /* Header injection and oversized ids are refused, not sanitised. */
    PI_CHECK(pi_l3_build_request("a\r\nX-Evil: 1", buf, sizeof(buf)) == 0);
    PI_CHECK(pi_l3_build_request("ü", buf, sizeof(buf)) == 0);
    PI_CHECK(pi_l3_build_request("0123456789012345678901234567890123", buf,
                                 sizeof(buf)) == 0);
    /* A buffer that cannot hold the whole request is refused, never cut. */
    PI_CHECK(pi_l3_build_request(NULL, buf, 10) == 0);
    PI_CHECK(pi_l3_build_request(NULL, NULL, sizeof(buf)) == 0);

    /* An explicit target is honoured, and its proof is the caller's choice. */
    pi_l3_target_t custom;
    memset(&custom, 0, sizeof(custom));
    snprintf(custom.host, sizeof(custom.host), "probe.example.net");
    snprintf(custom.path, sizeof(custom.path), "/ok");
    custom.proof = PI_L3_PROOF_TOKEN;
    const size_t n3 = pi_l3_build_request_for(&custom, NULL, buf, sizeof(buf));
    PI_CHECK(n3 > 0);
    buf[n3] = '\0';
    PI_CHECK(strncmp((const char *)buf, "GET /ok HTTP/1.1\r\n", 18) == 0);
    PI_CHECK(strstr((const char *)buf, "Host: probe.example.net\r\n") != NULL);
    /* A target without a leading slash is a config bug, not a request. */
    snprintf(custom.path, sizeof(custom.path), "ok");
    PI_CHECK(pi_l3_build_request_for(&custom, NULL, buf, sizeof(buf)) == 0);
}

/* The built-in probe target list: every entry must be a usable request
 * target (host present, path starts with '/', 204 proof), index 0 is the
 * default, and an out-of-range index or NULL out is refused rather than
 * guessed. The executor walks 0..count-1 and stops at the first target that
 * proves the tunnel, so the list is a real fallback chain. */
static void test_targets(void)
{
    pi_l3_target_t t;
    const int count = pi_l3_target_count();
    PI_CHECK(count >= 1 && count <= PI_L3_TARGET_MAX);

    for (int i = 0; i < count; i++) {
        PI_CHECK(pi_l3_target_at(i, &t));
        PI_CHECK(t.host[0] != '\0');
        PI_CHECK(t.path[0] == '/');
        PI_CHECK(t.proof == PI_L3_PROOF_NO_CONTENT);
        uint8_t buf[PI_L3_REQ_MAX];
        const size_t n = pi_l3_build_request_for(&t, NULL, buf, sizeof(buf));
        PI_CHECK(n > 0);
        buf[n] = '\0';
        PI_CHECK(strstr((const char *)buf, t.host) != NULL);
    }

    /* Index 0 is the default target. */
    pi_l3_target_t d;
    PI_CHECK(pi_l3_default_target(&d));
    PI_CHECK(pi_l3_target_at(0, &t));
    PI_CHECK_STR_EQ(t.host, d.host);
    PI_CHECK_STR_EQ(t.path, d.path);

    /* Out-of-range and NULL are refused. */
    PI_CHECK(!pi_l3_target_at(-1, &t));
    PI_CHECK(!pi_l3_target_at(count, &t));
    PI_CHECK(!pi_l3_target_at(0, NULL));
}

/* ------------------------------------------------------------------------- */
/* default proof: 204 with no body at all                                     */
/* ------------------------------------------------------------------------- */

static void test_204_ok(void)
{
    pi_l3_t p;
    pi_l3_init(&p);
    /* pi_l3_init must select the proof the default target serves. */
    PI_CHECK(p.proof == PI_L3_PROOF_NO_CONTENT);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n"
                 "Date: Mon, 01 Jan 2026 00:00:00 GMT\r\n"
                 "\r\n");
    PI_CHECK(p.status == 204);
    PI_CHECK(p.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!p.token_seen);
    PI_CHECK(p.body_bytes == 0);
    PI_CHECK(pi_l3_is_valid(&p, false)); /* no FIN needed: the 204 IS the answer */
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_OK);
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_OK);

    /* "Content-Length: 0" on a 204 is legal and still body-less. */
    pi_l3_t q;
    pi_l3_init(&q);
    feed_str(&q, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
    PI_CHECK(pi_l3_is_valid(&q, false));
    PI_CHECK(pi_l3_verdict(&q, false, false) == PI_RESULT_OK);
}

static void test_204_with_body_is_not_proof(void)
{
    /* A 204 that carries bytes is exactly what an intercepting middlebox
     * produces, so the proof must fail — never pass on the status alone. */
    pi_l3_t p;
    pi_l3_init(&p);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n\r\n<html>login</html>");
    PI_CHECK(p.status == 204);
    PI_CHECK(p.body_overflow);
    PI_CHECK(!pi_l3_is_valid(&p, true));
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_PROXY_ERROR);

    /* Body framing on a 204 announces a body it cannot have: settled at the
     * header block, without reading a single body byte. */
    pi_l3_t q;
    pi_l3_init(&q);
    feed_str(&q, "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n");
    PI_CHECK(q.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!pi_l3_is_valid(&q, false));
    PI_CHECK(pi_l3_verdict(&q, false, false) == PI_RESULT_PROXY_ERROR);

    pi_l3_t r;
    pi_l3_init(&r);
    feed_str(&r, "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\nhello");
    PI_CHECK(r.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!pi_l3_is_valid(&r, true));
    PI_CHECK(pi_l3_verdict(&r, true, false) == PI_RESULT_PROXY_ERROR);
}

static void test_portal_page_under_204_proof(void)
{
    /* The exact hijack the 204 proof exists to catch: a captive portal or an
     * error page answering 200 with a body. It must be a PROXY_ERROR at once,
     * not a timeout spent waiting for a token that can never arrive. */
    pi_l3_t p;
    pi_l3_init(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                 "Content-Length: 19\r\n\r\n<html>login</html>\n");
    PI_CHECK(p.status == 200);
    /* Settled at the header block: the status already cannot prove anything. */
    PI_CHECK(p.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!pi_l3_is_valid(&p, true));
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_PROXY_ERROR);

    /* A 2xx whose body is still streaming is still not a proof. */
    pi_l3_t q;
    pi_l3_init(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n");
    PI_CHECK(q.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!pi_l3_is_valid(&q, false));
    PI_CHECK(pi_l3_verdict(&q, false, false) == PI_RESULT_PROXY_ERROR);
}

static void test_http10_204(void)
{
    /* Only HTTP/1.x is accepted at all; an HTTP/1.0 gateway that really does
     * answer 204/empty is still the shape we asked for. */
    pi_l3_t p;
    pi_l3_init(&p);
    feed_str(&p, "HTTP/1.0 204 No Content\r\n\r\n");
    PI_CHECK(p.status == 204);
    PI_CHECK(pi_l3_is_valid(&p, false));
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_OK);
}

/* ------------------------------------------------------------------------- */
/* token proof: the controlled target echoes PI_L3_TOKEN                      */
/* ------------------------------------------------------------------------- */

static void test_token_ok(void)
{
    pi_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Content-Type: text/plain\r\n"
                 "Content-Length: 27\r\n"
                 "\r\n"
                 "hello proxyinsp-ok world!xx");
    PI_CHECK(p.status == 200);
    PI_CHECK(p.token_seen);
    PI_CHECK(!p.chunked);
    PI_CHECK(pi_l3_is_valid(&p, true));
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_OK);

    /* Settled as soon as the token was seen, not only at the end. */
    pi_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\n\r\nabc proxyinsp-ok");
    PI_CHECK(q.phase == PI_L3_PHASE_DONE);
    PI_CHECK(pi_l3_is_valid(&q, false));
}

static void test_token_chunked_ok(void)
{
    pi_l3_t p;
    init_token(&p);
    /* "proxyi" + "nsp-ok-xyz" split over two chunks. */
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Transfer-Encoding: chunked\r\n"
                 "\r\n"
                 "6\r\nproxyi\r\n"
                 "a\r\nnsp-ok-xyz\r\n"
                 "0\r\n\r\n");
    PI_CHECK(p.chunked);
    PI_CHECK(p.token_seen);
    PI_CHECK(pi_l3_is_valid(&p, false)); /* valid without the peer closing */
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_OK);

    /* Header case and extra whitespace do not matter. */
    pi_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: gzip, Chunked\r\n\r\n"
                 "11\r\nbody proxyinsp-ok\r\n0\r\n\r\n");
    PI_CHECK(q.chunked);
    PI_CHECK(pi_l3_is_valid(&q, false));
}

static void test_token_only_in_chunk_extension(void)
{
    pi_l3_t p;
    init_token(&p);
    /* The token appears only in a chunk extension: that is framing, not body.
     * A parser that searched raw wire bytes would pass this node wrongly. */
    feed_str(&p, "HTTP/1.1 200 OK\r\n"
                 "Transfer-Encoding: chunked\r\n"
                 "\r\n"
                 "5;note=proxyinsp-ok\r\nhello\r\n"
                 "0\r\n\r\n");
    PI_CHECK(p.chunked);
    PI_CHECK(!p.token_seen);
    PI_CHECK(!pi_l3_is_valid(&p, true));
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_PROXY_ERROR);
}

static void test_token_missing_body(void)
{
    pi_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n"
                 "<html>login</html>\n");
    PI_CHECK(p.status == 200);
    PI_CHECK(!p.token_seen);
    /* Body complete without the token: not our target's answer. */
    PI_CHECK(p.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!pi_l3_is_valid(&p, true));
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_PROXY_ERROR);
}

static void test_token_truncated_body(void)
{
    pi_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort");
    /* Not complete, no token: a timeout, not a pass and not a node verdict. */
    PI_CHECK(!pi_l3_is_valid(&p, false));
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_TIMEOUT);
    /* Read budget exhausted mid-body: still a timeout. */
    PI_CHECK(pi_l3_verdict(&p, false, true) == PI_RESULT_TIMEOUT);
}

/* ------------------------------------------------------------------------- */
/* status classes (proof-independent)                                         */
/* ------------------------------------------------------------------------- */

static void test_status_classes(void)
{
    struct {
        const char *head;
        pi_result_t want;
    } cases[] = {
        {"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", PI_RESULT_AUTH_FAILED},
        {"HTTP/1.1 401 Unauthorized\r\n\r\n", PI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 403 Forbidden\r\n\r\n", PI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 502 Bad Gateway\r\n\r\n", PI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 503 Service Unavailable\r\n\r\n", PI_RESULT_REMOTE_ERROR},
        {"HTTP/1.1 302 Found\r\nLocation: http://portal/\r\n\r\n", PI_RESULT_PROXY_ERROR},
        {"HTTP/1.1 404 Not Found\r\n\r\n", PI_RESULT_PROXY_ERROR},
        {"HTTP/1.1 200 OK\r\n\r\n", PI_RESULT_PROXY_ERROR}, /* 2xx, not a proof */
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        pi_l3_t p;
        pi_l3_init(&p);
        feed_str(&p, cases[i].head);
        const pi_result_t got = pi_l3_verdict(&p, true, false);
        if (got != cases[i].want) {
            printf("  case %zu (%s) -> %s\n", i, cases[i].head,
                   pi_result_name(got));
        }
        PI_CHECK(got == cases[i].want);
        PI_CHECK(!pi_l3_is_valid(&p, true));
    }

    /* A 3xx whose body still carries the token is NOT valid: something in the
     * middle answered, and a redirect is a portal until proven otherwise. */
    pi_l3_t p;
    init_token(&p);
    feed_str(&p, "HTTP/1.1 301 Moved\r\nContent-Length: 24\r\n\r\nxx proxyinsp-ok yyzzzzzz");
    PI_CHECK(!pi_l3_is_valid(&p, true));

    /* A 5xx is settled at the end of the headers: the body is never scanned,
     * so an error page that echoes our token cannot flip it. */
    pi_l3_t q;
    init_token(&q);
    feed_str(&q, "HTTP/1.1 502 Bad Gateway\r\n\r\nproxyinsp-ok");
    PI_CHECK(q.phase == PI_L3_PHASE_DONE);
    PI_CHECK(!q.token_seen);
    PI_CHECK(pi_l3_verdict(&q, false, false) == PI_RESULT_REMOTE_ERROR);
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
        pi_l3_t p;
        pi_l3_init(&p);
        feed_str(&p, bad[i]);
        if (p.phase != PI_L3_PHASE_DONE) {
            /* No complete line arrived yet: the parser is waiting, which is
             * "no answer", not a malformed reply. It must not be reported as
             * anything else, and must never be valid. */
            PI_CHECK(!p.malformed);
            PI_CHECK(!pi_l3_is_valid(&p, false));
            continue;
        }
        PI_CHECK(p.malformed);
        PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_PROTOCOL_ERROR);
        PI_CHECK(!pi_l3_is_valid(&p, false));
    }

    /* Nothing at all arrived and the peer closed: the tunnel carried nothing. */
    pi_l3_t p;
    pi_l3_init(&p);
    PI_CHECK(pi_l3_verdict(&p, true, false) == PI_RESULT_PROXY_ERROR);
    /* Nothing arrived and the peer is still open: too slow. */
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_TIMEOUT);
    PI_CHECK(pi_l3_verdict(NULL, true, false) == PI_RESULT_PROTOCOL_ERROR);
}

static void test_header_budget(void)
{
    pi_l3_t p;
    pi_l3_init(&p);
    feed_str(&p, "HTTP/1.1 204 No Content\r\n");
    char line[200];
    bool settled = false;
    for (int i = 0; i < 100 && !settled; i++) {
        memset(line, 'A', 150);
        memcpy(line + 150, "\r\n", 2);
        line[152] = '\0';
        settled = pi_l3_feed(&p, (const uint8_t *)line, 152);
    }
    PI_CHECK(settled);
    PI_CHECK(p.header_overflow);
    PI_CHECK(pi_l3_verdict(&p, false, false) == PI_RESULT_PROTOCOL_ERROR);
}

/* One byte at a time, with the token split at every possible boundary. This is
 * what a small recv() buffer does on the device. */
static void test_byte_at_a_time(void)
{
    const char *resp = "HTTP/1.1 200 OK\r\n"
                       "Content-Length: 30\r\n"
                       "\r\n"
                       "prefix proxyinsp-ok suffix!!";
    for (size_t split = 0; split < strlen(resp); split++) {
        pi_l3_t p;
        init_token(&p);
        for (size_t i = 0; i < strlen(resp); i++) {
            pi_l3_feed(&p, (const uint8_t *)resp + i, 1);
            if (p.phase == PI_L3_PHASE_DONE) {
                break;
            }
        }
        if (!pi_l3_is_valid(&p, true)) {
            printf("  split at %zu: token=%d status=%d\n", split, p.token_seen,
                   p.status);
        }
        PI_CHECK(pi_l3_is_valid(&p, true));
    }

    /* The 204 answer fed one byte at a time must settle on its blank line. */
    const char *no_content = "HTTP/1.1 204 No Content\r\nDate: x\r\n\r\n";
    for (size_t cut = 1; cut <= strlen(no_content); cut++) {
        pi_l3_t p;
        pi_l3_init(&p);
        for (size_t i = 0; i < cut; i++) {
            pi_l3_feed(&p, (const uint8_t *)no_content + i, 1);
        }
        const bool whole = cut == strlen(no_content);
        PI_CHECK(pi_l3_is_valid(&p, false) == whole);
        PI_CHECK(pi_l3_verdict(&p, false, false) ==
                 (whole ? PI_RESULT_OK : PI_RESULT_TIMEOUT));
    }
}

/* Two checks in flight must not share state: the scheduler allows 2. An
 * earlier draft kept the body window in a file-static and merged the bodies. */
static void test_interleaved(void)
{
    pi_l3_t a, b;
    init_token(&a);
    init_token(&b);
    /* a's body ends with half the token; b's body starts with the other half
     * in the same "recv". A shared window would join them into a false pass. */
    feed_str(&a, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nxx proxyi");
    feed_str(&b, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nnsp-ok yy");
    PI_CHECK(!a.token_seen);
    PI_CHECK(!b.token_seen);

    /* Completing a while b is mid-body must not affect b. */
    feed_str(&a, "HTTP/1.1 200 OK\r\n\r\nwrapped proxyinsp-ok!");
    PI_CHECK(a.token_seen);
    PI_CHECK(!b.token_seen);
    PI_CHECK(pi_l3_verdict(&b, false, false) == PI_RESULT_TIMEOUT);

    /* Same rule for the 204 proof: one parser's success cannot validate the
     * other, and a 204 that trails bytes in the same read must fail on its own
     * account without touching a clean parser running beside it. */
    pi_l3_t c, d;
    pi_l3_init(&c);
    pi_l3_init(&d);
    feed_str(&c, "HTTP/1.1 204 No Content\r\n\r\nstray");
    feed_str(&d, "HTTP/1.1 204 No Content\r\n\r\n");
    PI_CHECK(!pi_l3_is_valid(&c, true));
    PI_CHECK(pi_l3_verdict(&c, true, false) == PI_RESULT_PROXY_ERROR);
    PI_CHECK(pi_l3_is_valid(&d, false));
    PI_CHECK(pi_l3_verdict(&d, false, false) == PI_RESULT_OK);
}

static void test_status_result_table(void)
{
    PI_CHECK(pi_l3_status_result(200) == PI_RESULT_OK);
    PI_CHECK(pi_l3_status_result(204) == PI_RESULT_OK);
    PI_CHECK(pi_l3_status_result(407) == PI_RESULT_AUTH_FAILED);
    PI_CHECK(pi_l3_status_result(503) == PI_RESULT_REMOTE_ERROR);
    PI_CHECK(pi_l3_status_result(302) == PI_RESULT_PROXY_ERROR);
    PI_CHECK(pi_l3_status_result(100) == PI_RESULT_PROXY_ERROR);
}

int main(void)
{
    test_request();
    test_targets();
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
    return pi_test_summary("l3");
}
