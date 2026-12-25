/* L3 proxy-access verdict (stage 3, p3_l3).
 *
 * PRD §6.2 L3: a node is VALID only when a *real request* traversed the tunnel
 * and a correct reply came back. A successful handshake proves nothing about
 * forwarding, and an HTTP 200 from a captive portal is not proof either — the
 * body has to be the one we asked for.
 *
 * Pure C, allocation-free. The device layer owns the socket and the TLS stream
 * and therefore owns *reading*; this module owns:
 *
 *   1. the exact bytes of the test request (built here, so every protocol
 *      sends the same one and the check is comparable across nodes)
 *   2. the incremental parser for whatever header block comes back, which
 *      never trusts a body until the status line and headers are complete
 *   3. the verdict: map a parsed exchange onto ni_result_t
 *
 * The test target is HTTP over the tunnel, not HTTPS-over-CONNECT: a plain
 * HTTP/1.1 request proves the proxy forwards bytes *and* is the only path that
 * works identically for TCP, TLS, WS and plain modes without a second nested
 * handshake inside the budget of one check. PRD §6.2 allows "经代理请求指定
 * HTTPS 测试地址"; when a node's tunnel carries TLS, the same request is sent
 * inside the node's own TLS/WS layer, so the traffic is still encrypted
 * end-to-end to the node, and the target serves the expected body.
 */
#ifndef NODEINSP_L3_H
#define NODEINSP_L3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "nodeinsp/check.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Longest status line + headers we accept before giving up. A peer that sends
 * more than this without finishing its headers is not a working proxy (or is
 * flooding us); either way the check must not buffer without bound. */
#define NI_L3_HEADER_MAX 4096u

/* Most body bytes the verdict ever needs: the magic token, which may be
 * preceded by a chunked-encoding length line. */
#define NI_L3_BODY_MAX 256u

/* Status line and one header line are held for parsing; longer lines are
 * counted but not stored (a peer sending them is not a working proxy). */
#define NI_L3_LINE_MAX 128u
#define NI_L3_TOKEN_LEN (sizeof(NI_L3_TOKEN) - 1u)

/* Hard cap on the request string; the builder refuses anything longer. */
#define NI_L3_REQ_MAX 512u

/*
 * A self-identifying probe target. The response must contain NI_L3_TOKEN: a
 * captive portal, a proxy error page, or a CDN "blocked" body never does, so
 * "the request came back 200" is not enough to mark a node valid.
 *
 * The host must answer with a body containing this token; the README test
 * target lives in tools/probe_server.c for the host, and the deployment note
 * in docs/testing says what the cloud target must serve.
 */
#define NI_L3_TOKEN "nodeinsp-ok"

/* One request for the tunnel to open: Host + path. */
typedef struct {
    char host[80]; /* the host header sent to the target */
    char path[64]; /* path and optional query, starts with '/' */
} ni_l3_target_t;

/* Fill `out` with the L3 test request: GET the default probe URL with
 * Connection: close and a bounded read. Returns the length, or 0 when the
 * buffer is too small. `req_id` is embedded in the path (or a header) so a log
 * on the target can be matched to a device check; pass NULL for none. */
size_t ni_l3_build_request(const char *req_id, uint8_t *out, size_t cap);

/* The default probe target parsed into host/path. Returns false when the
 * built-in target does not fit (a build-time bug, asserted in tests). */
bool ni_l3_default_target(ni_l3_target_t *out);

/* ------------------------------------------------------------------------- */
/* response parser                                                           */
/* ------------------------------------------------------------------------- */

typedef enum {
    NI_L3_PHASE_STATUS = 0, /* reading the "HTTP/1.x NNN ..." line */
    NI_L3_PHASE_HEADERS,    /* reading headers until the blank line */
    NI_L3_PHASE_BODY,       /* body follows (or token already seen) */
    NI_L3_PHASE_DONE,       /* verdict settled: stop reading */
} ni_l3_phase_t;

/* Chunked-body sub-state (only meaningful while phase == BODY && chunked). */
typedef enum {
    NI_L3_CH_SIZE = 0, /* chunk size line */
    NI_L3_CH_EXT,      /* chunk extension, skip to line end */
    NI_L3_CH_DATA,     /* chunk payload bytes */
    NI_L3_CH_DATA_CR,  /* CR after a chunk's payload */
    NI_L3_CH_DATA_LF,  /* LF after that CR */
    NI_L3_CH_TRAILER,  /* trailer section after the last chunk */
} ni_l3_chunk_t;

/* Every byte of parser state lives here, in the caller's object: two checks can
 * run at once (sched concurrency 1-2) and must never share a body window. */
typedef struct {
    ni_l3_phase_t phase;
    int status;                 /* HTTP status code, 0 until parsed */
    bool malformed;             /* not HTTP/1.x, or a bad status line */
    bool header_overflow;       /* header block exceeded NI_L3_HEADER_MAX */
    bool chunked;               /* Transfer-Encoding: chunked */
    bool content_length_ok;     /* Content-Length parsed */
    bool token_seen;            /* NI_L3_TOKEN found in the body bytes */
    bool body_overflow;         /* body passed NI_L3_BODY_MAX with no token */
    uint32_t content_length;
    uint32_t header_bytes;      /* bytes consumed by the header block */
    uint32_t body_bytes;        /* body bytes scanned */

    /* status/header line assembly */
    char line[NI_L3_LINE_MAX];
    uint32_t line_len;

    /* body token window: the last TOKEN_LEN-1 bytes, so a token split across
     * reads is still matched */
    uint8_t win[NI_L3_TOKEN_LEN];
    uint32_t win_len;

    /* chunked decoder */
    ni_l3_chunk_t chunk_state;
    uint32_t chunk_left;
    uint32_t chunk_size;
    bool chunk_have_digit;
    bool chunk_done;
} ni_l3_t;

void ni_l3_init(ni_l3_t *p);

/*
 * Feed bytes as they arrive. Returns true when the verdict is settled
 * (phase DONE) and no further bytes need to be read; false to keep reading.
 *
 * `off` is the offset of `buf[0]` within the whole response; the parser keeps
 * only what it needs, so it is safe to feed one byte at a time or a whole
 * recv() at once. A return value of true is sticky.
 */
bool ni_l3_feed(ni_l3_t *p, const uint8_t *buf, size_t len);

/*
 * The verdict for the exchange so far.
 *
 * Positive only when: status is 2xx, the body contains NI_L3_TOKEN, and the
 * body was actually complete (Content-Length reached, chunked terminator seen,
 * or the peer closed cleanly on Connection: close). A truncated body without
 * the token is PROXY_ERROR, never OK.
 *
 * `peer_closed` means the stream ended (FIN / TLS close_notify) before or after
 * the bytes fed. `too_large` means the caller hit a read budget without a
 * verdict: that is a timeout on the node, not a success.
 */
ni_result_t ni_l3_verdict(const ni_l3_t *p, bool peer_closed, bool too_large);

/*
 * Map an HTTP status code seen *without* a token into the right failure.
 * 407/502/503 from the tunnel endpoint itself, 403 from an upstream block, and
 * a redirect to a captive portal must not all be reported as the same thing.
 */
ni_result_t ni_l3_status_result(int status);

/* True when the verdict says "the tunnel carried our request and the target
 * answered it" — the only condition under which a node may be marked VALID. */
bool ni_l3_is_valid(const ni_l3_t *p, bool peer_closed);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_L3_H */
