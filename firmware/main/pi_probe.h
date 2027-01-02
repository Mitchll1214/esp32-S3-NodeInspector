/*
 * ProxyInspector — data-source connectivity probe, device layer (ds_03).
 *
 * One bounded HTTPS request per click, serialised on a dedicated task, so the
 * admin page stays responsive even when an address times out. The verdict is
 * stored on the source row (probe fields in pxisrc) and the running counters
 * live in RAM. The policy (who may be probed, what a result means) is pure C
 * in proxyinsp/probe.h and host-tested.
 */
#ifndef PI_PROBE_H
#define PI_PROBE_H

#include <stdbool.h>
#include <stdint.h>

#include "proxyinsp/probe.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool busy;               /* a probe is in flight right now */
    uint16_t running_id;     /* source being probed, 0 when idle */
    uint32_t queued;         /* requests waiting behind it */
    uint16_t last_id;        /* last source the task finished */
    uint32_t last_seq;       /* increments per finished probe (poll hint) */
} pi_probe_runtime_t;

/* Creates the probe task. Idempotent. */
bool pi_probe_start(void);

/* Queue one source. Returns false only when the queue is full; a source
 * already queued is coalesced into the pending entry and reports true. */
bool pi_probe_request(uint16_t source_id);

/* Queue every non-local source. Returns how many are now pending. */
int pi_probe_request_all(void);

bool pi_probe_busy(void);
void pi_probe_runtime(pi_probe_runtime_t *out);

/* Counters since boot (or since the last clear). */
void pi_probe_stats(pi_probe_stats_t *out);
/* Zeroes the counters ("清空统计"). Does not touch stored verdicts: those are
 * per-source facts, cleared with their own endpoint. */
void pi_probe_stats_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* PI_PROBE_H */
