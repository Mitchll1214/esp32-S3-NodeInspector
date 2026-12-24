/* Host test: L3 proxy-access verdict (stage 3, p3_l3).
 *
 * The cases below are the ones that decide whether a node enters the valid
 * library, so each one is a real thing seen in the wild:
 *
 *   - the target answered with our body          -> VALID
 *   - 200 with someone else's body (portal/error
 *     page/proxy injection)                     -> PROXY_ERROR, never VALID
 *   - the token split across two recv() calls   -> still found
 *   - chunked body containing the token         -> VALID; token only in a chunk
 *                                                  extension -> not VALID
 *   - 407 from the node endpoint                -> AUTH_FAILED (node fault)
 *   - 403/502 from the exit                     -> REMOTE_ERROR (node fault)
 *   - 302 to a captive portal                   -> PROXY_ERROR
 *   - body cut off mid-way (timeout)            -> TIMEOUT, never VALID
 *   - garbage instead of HTTP                   -> PROTOCOL_ERROR
 *   - two parsers interleaved                   -> no state bleeding
 */
#include "ni_test.h"

#include "nodeinsp/l3.h"

static void feed_str(ni_l3_t *p, const char *s)
{
    ni_l3_feed(p, (const uint8_t *)s, strlen(s));
}

static void test_request(void)
{
    uint8_t buf[NI_L3_REQ_MAX];
    const size_t n = ni_l3_build_request(NULL, buf, sizeof(buf));
    NI_CHECK(n > 0 && n < sizeof(buf));
    buf[n] = '\0';
    NI_CHECK(strncmp((const char *)buf, "GET /probe HTTP/1.1\r\n", 21) == 0);
    NI_CHECK(strstr((const char *)buf, "Host: example.com\r\n") != NULL);
    /* The connection must be closed by the peer after the body, or the device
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

    ni_l3_target_t t;
    NI_CHECK(ni_l3_default_target(&t));
    NI_CHECK_STR_EQ(t.host, "example.com");
    NI_CHECK_STR_EQ(t.path, "/probe");
    NI_CHECK(!ni_l3_default_target(NULL));
}

static void test_simple_ok(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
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
    ni_l3_init(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\n\r\nabc nodeinsp-ok");
    NI_CHECK(q.phase == NI_L3_PHASE_DONE);
}

static void test_chunked_ok(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
    /* "abc nodeinsp-ok" split over two chunks. */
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
    ni_l3_init(&q);
    feed_str(&q, "HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: gzip, Chunked\r\n\r\n"
                 "10\r\nbody nodeinsp-ok\r\n0\r\n\r\n");
    NI_CHECK(q.chunked);
    NI_CHECK(ni_l3_is_valid(&q, false));
}

static void test_token_only_in_chunk_extension(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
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

static void test_200_wrong_body(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 19\r\n\r\n"
                 "<html>login</html>\n");
    NI_CHECK(p.status == 200);
    NI_CHECK(!p.token_seen);
    /* Body complete without the token: not our target's answer. */
    NI_CHECK(p.phase == NI_L3_PHASE_DONE);
    NI_CHECK(!ni_l3_is_valid(&p, true));
    NI_CHECK(ni_l3_verdict(&p, true, false) == NI_RESULT_PROXY_ERROR);
}

static void test_truncated_body(void)
{
    ni_l3_t p;
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort");
    /* Not complete, no token: a timeout, not a pass and not a node verdict. */
    NI_CHECK(!ni_l3_is_valid(&p, false));
    NI_CHECK(ni_l3_verdict(&p, false, false) == NI_RESULT_TIMEOUT);
    /* Read budget exhausted mid-body: still a timeout. */
    NI_CHECK(ni_l3_verdict(&p, false, true) == NI_RESULT_TIMEOUT);
}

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
        {"HTTP/1.0 200 OK\r\n\r\n", NI_RESULT_PROXY_ERROR}, /* 2xx, no body */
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
    ni_l3_init(&p);
    feed_str(&p, "HTTP/1.1 301 Moved\r\nContent-Length: 24\r\n\r\nxx nodeinsp-ok yyzzzzzz");
    NI_CHECK(!ni_l3_is_valid(&p, true));

    /* A 5xx is settled at the end of the headers: the body is never scanned,
     * so an error page that echoes our token cannot flip it. */
    ni_l3_t q;
    ni_l3_init(&q);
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
    feed_str(&p, "HTTP/1.1 200 OK\r\n");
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
        ni_l3_init(&p);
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
}

/* Two checks in flight must not share state: the scheduler allows 2. An
 * earlier draft kept the body window in a file-static and merged the bodies. */
static void test_interleaved(void)
{
    ni_l3_t a, b;
    ni_l3_init(&a);
    ni_l3_init(&b);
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
    test_simple_ok();
    test_chunked_ok();
    test_token_only_in_chunk_extension();
    test_200_wrong_body();
    test_truncated_body();
    test_status_classes();
    test_malformed();
    test_header_budget();
    test_byte_at_a_time();
    test_interleaved();
    test_status_result_table();
    return ni_test_summary("l3");
}
