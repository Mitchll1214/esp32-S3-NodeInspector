/*
 * Node Inspector — data-source connectivity probe, device layer (ds_03).
 *
 * One bounded HTTPS request per click, serialised on a dedicated task, so the
 * admin page stays responsive even when an address times out. The verdict is
 * stored on the source row (probe fields in nisrc) and the running counters
 * live in RAM. The policy (who may be probed, what a result means) is pure C
 * in nodeinsp/probe.h and host-tested.
 */
#ifndef NI_PROBE_H
#define NI_PROBE_H

#include <stdbool.h>
#include <stdint.h>

#include "nodeinsp/probe.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool busy;               /* a probe is in flight right now */
    uint16_t running_id;     /* source being probed, 0 when idle */
    uint32_t queued;         /* requests waiting behind it */
    uint16_t last_id;        /* last source the task finished */
    uint32_t last_seq;       /* increments per finished probe (poll hint) */
} ni_probe_runtime_t;

/* Creates the probe task. Idempotent. */
bool ni_probe_start(void);

/* Queue one source. Returns false only when the queue is full; a source
 * already queued is coalesced into the pending entry and reports true. */
bool ni_probe_request(uint16_t source_id);

/* Queue every non-local source. Returns how many are now pending. */
int ni_probe_request_all(void);

bool ni_probe_busy(void);
void ni_probe_runtime(ni_probe_runtime_t *out);

/* Counters since boot (or since the last clear). */
void ni_probe_stats(ni_probe_stats_t *out);
/* Zeroes the counters ("清空统计"). Does not touch stored verdicts: those are
 * per-source facts, cleared with their own endpoint. */
void ni_probe_stats_clear(void);

#ifdef __cplusplus
}
#endif

#endif /* NI_PROBE_H */
