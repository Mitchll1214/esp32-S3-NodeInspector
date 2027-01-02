/* Data-source fetch policy (stage 2, p2_fetch).
 *
 * Everything here is pure C so the rules can be tested on a host: which
 * source runs next, whether a fetch may be skipped, how a transport result
 * maps onto a source status, and how many retries are left. The ESP-IDF layer
 * (pi_fetch.c) only performs the HTTP call and feeds the outcome back in.
 *
 * Failure isolation (PRD §4.6): one bad source never stops the scheduler. A
 * source that fails is parked with its own backoff and the next enabled source
 * runs; the stored node tables are never touched by a fetch failure.
 */
#ifndef PROXYINSP_FETCH_H
#define PROXYINSP_FETCH_H

#include <stdbool.h>
#include <stdint.h>

#include "proxyinsp/cache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Backoff after a failed fetch (PRD §12.1): the source's own interval is
 * multiplied by this factor, capped, so a dead URL is retried rarely while a
 * live one keeps its configured rhythm. */
#define PI_FETCH_BACKOFF_FACTOR 4u
#define PI_FETCH_BACKOFF_MAX_S (6u * 3600u)
/* A source that has never been fetched is due immediately. */
#define PI_FETCH_NEVER 0u

/* Transport result of one attempt, as reported by the device layer. */
typedef enum {
    PI_FETCH_RES_OK = 0,        /* 2xx body stored (possibly truncated) */
    PI_FETCH_RES_NOT_MODIFIED,  /* 304: stored copy is current */
    PI_FETCH_RES_HTTP_ERROR,    /* 404, 403, 429, 5xx ... */
    PI_FETCH_RES_NETWORK,       /* DNS, connect, timeout */
    PI_FETCH_RES_TLS,           /* handshake / certificate */
    PI_FETCH_RES_TOO_LARGE,     /* body over the per-source cap */
    PI_FETCH_RES_EMPTY,         /* 2xx but no body */
} pi_fetch_result_t;

const char *pi_fetch_result_name(pi_fetch_result_t r);

/* True when `now` has reached last_fetch + interval (with success behaviour
 * when the last attempt failed: the interval is multiplied by the backoff). */
bool pi_source_due(const pi_source_t *s, uint32_t now);

/* Seconds until `s` becomes due again (0 when due now). */
uint32_t pi_source_wait_s(const pi_source_t *s, uint32_t now);

/* Picks the next source to fetch: enabled, due, and not the one that just
 * failed (round-robin fairness). Returns the index of the winning row, or -1.
 * `last_index` is the row index used last time (-1 for none). */
int pi_source_pick(const pi_source_t *rows, int n, uint32_t now, int last_index);

/* Maps one attempt onto the persisted status byte + a short log-safe reason
 * (PRD §4.6). Does not mutate the source: the device layer applies the fields.
 * `err` receives a short reason ("http 404", "tls", ...; never a URL or
 * secret). */
pi_src_status_t pi_fetch_map(pi_fetch_result_t r, int http_status, bool truncated,
                             const char **err);

/* True when this failure should be retried at all (a 404 is not retried;
 * a network blip is). */
bool pi_fetch_retryable(pi_fetch_result_t r, int http_status);

/* Retry budget for one source this pass (PRD §4.4 "下载失败重试"). */
#define PI_FETCH_RETRY_MAX 2u

/* Conditional-fetch headers for one source. Validators are only sent after a
 * successful fetch, so a header echoed back on an error attempt cannot cause a
 * bogus 304.
 *
 * The device layer renders the HTTP date for `last_modified` (it owns the
 * clock) and passes it in `lm_date`: NULL when the source has no usable
 * Last-Modified stamp. Each resulting header ("Name: value") is written
 * NUL-terminated into *out, one after another, and its offset recorded in
 * offsets[]. Returns the number of headers produced (0..max_headers), or -1
 * when `out_cap` is too small. */
int pi_source_conditional_headers(const pi_source_t *s, const char *lm_date,
                                  char *out, unsigned out_cap, unsigned *offsets,
                                  unsigned max_headers, unsigned *out_used);

/* Body cap for a source: its own max_download, clamped to the device ceiling
 * so a mis-configured row cannot ask for an unbounded buffer. */
#define PI_FETCH_BODY_MAX (1024u * 1024u)
uint32_t pi_source_body_cap(const pi_source_t *s);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_FETCH_H */
