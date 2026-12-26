/* Data-source connectivity probe (pure C, host-tested).
 *
 * The web UI offers a "检测" button per source. The device layer performs at
 * most one HTTP request and feeds the outcome here; everything that decides
 * *whether* a source can be probed, *what* a result means, and how the running
 * statistics are kept is pure logic so it can be tested without a radio.
 *
 * Deliberately stateless except for ni_probe_stats_t, which the caller owns:
 * there is no global probe state that could leak across a reboot or a task.
 */
#ifndef NODEINSP_PROBE_H
#define NODEINSP_PROBE_H

#include <stdbool.h>
#include <stdint.h>

#include "nodeinsp/cache.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Final verdict of one probe, persisted so the UI can show it after reboot. */
typedef enum {
    NI_PROBE_NONE = 0,     /* never probed */
    NI_PROBE_OK,           /* address reachable, 2xx, body has content */
    NI_PROBE_EMPTY,        /* reachable but the body was empty/whitespace */
    NI_PROBE_HTTP_ERROR,   /* address reachable, non-2xx status */
    NI_PROBE_NETWORK,      /* DNS / connect / timeout: the address is not usable */
    NI_PROBE_TLS,          /* certificate / handshake failure */
    NI_PROBE_SKIPPED,      /* local source or disabled: nothing to dial */
} ni_probe_verdict_t;

typedef struct {
    uint8_t verdict;           /* ni_probe_verdict_t */
    int16_t http_status;       /* 0 when no response */
    uint16_t latency_ms;       /* clamped to 65535 */
    uint32_t at;               /* unix seconds, 0 = never */
    char reason[40];           /* short, log-safe; never a URL or secret */
} ni_probe_result_t;

/* Running counters for the web UI. Reset by ni_probe_stats_reset(). */
typedef struct {
    uint32_t runs;             /* probes finished (any verdict) */
    uint32_t ok;
    uint32_t failed;
    uint32_t skipped;
    uint32_t last_ms;          /* stamp of the last finished probe */
} ni_probe_stats_t;

/* Why a source cannot be probed, or NULL when it can. A local source and a
 * disabled source are not errors: the caller reports SKIPPED for them. */
const char *ni_probe_blocker(const ni_source_t *s);

/* True when the source is a remote source that the operator may probe. */
bool ni_probe_eligible(const ni_source_t *s);

/* Maps a finished request onto a verdict. `http` is 0 when no response came
 * back (network/TLS failure). `body_len` is the bytes received; `has_content`
 * is the caller's whitespace test (a 2xx of only newlines is EMPTY, not OK).
 * `reason` receives a short static string describing the verdict. */
ni_probe_verdict_t ni_probe_classify(int http, bool tls_failure, size_t body_len,
                                    bool has_content, const char **reason);

const char *ni_probe_verdict_name(uint8_t v);

/* One finished probe folded into the counters. `latency_ms` is widened to
 * the stored 16-bit field. Never reads or writes anything global. */
void ni_probe_stats_add(ni_probe_stats_t *st, uint8_t verdict, uint32_t latency_ms,
                        uint32_t now);

/* Zero every counter (the admin "清空统计" button). A NULL is a no-op so the
 * call site does not need a guard. */
void ni_probe_stats_reset(ni_probe_stats_t *st);

#ifdef __cplusplus
}
#endif

#endif /* NODEINSP_PROBE_H */
