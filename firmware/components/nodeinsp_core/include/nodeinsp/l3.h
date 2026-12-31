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

/* Most body bytes the verdict ever needs. In 204 mode this is one byte (a
 * 204 must have no body at all); in token mode the magic token plus the
 * chunked-encoding length line that may precede it. */
#define NI_L3_BODY_MAX 256u

/* Status line and one header line are held for parsing; longer lines are
 * counted but not stored (a peer sending them is not a working proxy). */
#define NI_L3_LINE_MAX 128u
#define NI_L3_TOKEN_LEN (sizeof(NI_L3_TOKEN) - 1u)

/* Hard cap on the request string; the builder refuses anything longer. */
#define NI_L3_REQ_MAX 512u

/*
 * How a 2xx response proves the request actually traversed the tunnel.
 *
 *   NI_L3_PROOF_NO_CONTENT  the response is 204 with no body at all. This is
 *                           what the default public probe (gstatic 204)
 *                           proves: a captive portal, a login page or an
 *                           intercepting proxy cannot answer 204/empty,
 *                           because it has something to show the user.
 *   NI_L3_PROOF_TOKEN       the body contains NI_L3_TOKEN. Stronger, but
 *                           needs a target we control; kept for deployments
 *                           that can serve it.
 *
 * Neither is a cryptographic proof that *this* node carried the bytes —
 * only that the path answered with a shape a hijack cannot fake. That is the
 * strongest statement an on-device check can make without a nonce echo.
 */
typedef enum {
    NI_L3_PROOF_NO_CONTENT = 0,
    NI_L3_PROOF_TOKEN,
} ni_l3_proof_t;

/*
 * The token for token mode. The default probe does not use it (see
 * NI_L3_PROOF_NO_CONTENT); a deployment that can serve it prefers it.
 */
#define NI_L3_TOKEN "nodeinsp-ok"

/* One request for the tunnel to open: Host + path. */
typedef struct {
    char host[80]; /* the host header sent to the target */
    char path[64]; /* path and optional query, starts with '/' */
    ni_l3_proof_t proof;
} ni_l3_target_t;

/* How many built-in probe targets the check may try, in priority order. The
 * table in l3.c is asserted against this at compile time. */
#define NI_L3_TARGET_MAX 8

/* The default probe target: the first built-in 204 endpoint, so a check needs
 * no deployment on our side. Returns false when the built-in target does not
 * fit (a build-time bug, asserted in tests). */
bool ni_l3_default_target(ni_l3_target_t *out);

/* How many built-in targets exist (>= 1). */
int ni_l3_target_count(void);

/* Fill `out` with the index-th built-in target (0 = highest priority). Returns
 * false for an out-of-range index or a NULL out. The check walks 0..count-1
 * and stops at the first target that proves the tunnel, so one endpoint being
 * blocked or down on the exit's network cannot make a healthy proxy look
 * dead. */
bool ni_l3_target_at(int index, ni_l3_target_t *out);

/* Fill `out` with the L3 test request for `target` (NULL: the default one):
 * GET the probe path with Connection: close and a bounded read. Returns the
 * length, or 0 when the buffer is too small. `req_id` is sent as
 * X-Nodeinsp-Check so a log on the target can be matched to a check; pass NULL
 * for none. */
size_t ni_l3_build_request_for(const ni_l3_target_t *target, const char *req_id,
                               uint8_t *out, size_t cap);

/* Same, against ni_l3_default_target(). */
size_t ni_l3_build_request(const char *req_id, uint8_t *out, size_t cap);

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
    ni_l3_proof_t proof;        /* which shape of 2xx counts as proof */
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
 * Positive only when `proof` was established and the body was actually
 * complete (Content-Length reached, chunked terminator seen, or the peer
 * closed cleanly on Connection: close):
 *
 *   NI_L3_PROOF_NO_CONTENT  status is exactly 204 and nothing followed the
 *                           headers.
 *   NI_L3_PROOF_TOKEN       status is 2xx and the body contains NI_L3_TOKEN.
 *
 * A truncated body without proof is PROXY_ERROR, never OK.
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
