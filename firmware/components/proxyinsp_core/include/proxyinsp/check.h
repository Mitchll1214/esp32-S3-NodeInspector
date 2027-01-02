/* Check-result model and failure classification (stage 3, p3_model).
 *
 * Pure C, no allocation, no ESP-IDF: the rules that decide *what a failed
 * check means* are testable on a host. The device layer only performs I/O and
 * feeds a transport outcome back in here.
 *
 * The four levels of PRD §6.2 are intentionally separate fields, not a single
 * "ok" flag:
 *
 *   L1 reached   -> did DNS resolve and a TCP (or UDP) connect succeed?
 *   L2 handshake -> did TLS complete and the protocol authenticate?
 *   L3 proxied   -> did a real request through the tunnel return a good reply?
 *
 * Only L3 makes a node VALID (§6.2 "只有通过 L3 的节点才能进入有效节点库").
 * A node that passed L1+L2 but failed L3 is a real, reportable failure; a node
 * that never got past L1 because the *device* had no network says nothing
 * about the node at all (§6.3).
 */
#ifndef PROXYINSP_CHECK_H
#define PROXYINSP_CHECK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "proxyinsp/cache.h" /* pi_check_state_t */
#include "proxyinsp/node.h"

#ifdef __cplusplus
extern "C" {
#endif

/* How far a check got. Ordered: a higher value means more of the chain was
 * proven, so `reached` can be compared and reported directly. */
typedef enum {
    PI_REACH_NONE = 0,  /* never attempted / device offline */
    PI_REACH_DNS,       /* hostname resolved */
    PI_REACH_TCP,       /* transport connected (TCP, or UDP for QUIC) */
    PI_REACH_TLS,       /* TLS handshake completed (with verification) */
    PI_REACH_AUTH,      /* protocol-level authentication accepted */
    PI_REACH_PROXY,     /* L3: a real request traversed the tunnel */
} pi_check_reach_t;

const char *pi_check_reach_name(pi_check_reach_t r);

/* The level a check claims to prove (PRD §6.2 L1..L4). */
typedef enum {
    PI_LEVEL_L1 = 1,
    PI_LEVEL_L2 = 2,
    PI_LEVEL_L3 = 3,
    PI_LEVEL_L4 = 4, /* stability, not part of a single check */
} pi_check_level_t;

/* Transport/check outcome reported by the device layer. Every value maps onto
 * exactly one pi_check_state_t (see pi_check_state_for), so the mapping is
 * written once and tested once rather than repeated in each protocol module. */
typedef enum {
    PI_RESULT_OK = 0,            /* L3 succeeded */
    PI_RESULT_UNSUPPORTED,       /* this device cannot check the mode */
    PI_RESULT_CONFIG_ERROR,      /* node config is unusable */
    PI_RESULT_DNS_ERROR,         /* name did not resolve */
    PI_RESULT_CONNECT_ERROR,     /* TCP/UDP connect failed or refused */
    PI_RESULT_DEVICE_OFFLINE,    /* device had no network: not the node's fault */
    PI_RESULT_TIMEOUT,           /* deadline hit while connecting/reading */
    PI_RESULT_TLS_ERROR,         /* handshake failed: not TLS at all, or cut off */
    PI_RESULT_TLS_UNTRUSTED,     /* handshake OK, certificate chain not trusted */
    PI_RESULT_AUTH_FAILED,       /* protocol rejected the credential */
    PI_RESULT_PROTOCOL_ERROR,    /* peer spoke something we cannot parse */
    PI_RESULT_PROXY_ERROR,       /* tunnel up, but the request did not traverse */
    PI_RESULT_REMOTE_ERROR,      /* peer returned an error status */
    PI_RESULT_TOO_MANY,          /* out of memory / budget: retry later */
} pi_result_t;

const char *pi_result_name(pi_result_t r);

/* Name of a stored check state ("valid", "retest", ...). Used by the web API
 * and the history ring; the values are stable and persisted. */
const char *pi_check_state_name(pi_check_state_t s);

/* The reported state for one outcome. PENDING/CHECKING are never produced
 * here: they are lifecycle states owned by the scheduler. */
pi_check_state_t pi_check_state_for(pi_result_t r);

/* The furthest level this outcome proves. Used to fill a result record and to
 * keep "reached L2, failed L3" distinct from "never connected". */
pi_check_reach_t pi_check_reach_for(pi_result_t r);

/* True when the outcome says something about the *node* rather than about the
 * device. A device-side failure (offline, OOM) must not count towards the
 * node's fail counter or push it towards INVALID (§6.3). */
bool pi_result_is_node_fault(pi_result_t r);

/* True when the node may be retried at all (§6.5: one timeout must never
 * delete a node). Config errors and unsupported modes are terminal: retrying
 * an unsupported REALITY node every cycle would just burn battery. */
bool pi_result_retryable(pi_result_t r);

/* One completed check, as stored in history and reported to the cloud. */
typedef struct {
    uint32_t fingerprint;      /* which node (kept secret-free) */
    uint8_t protocol;          /* pi_protocol_t */
    uint32_t checked_at;       /* unix seconds */
    uint32_t latency_ms;       /* time to L3 success (or to failure) */
    uint8_t state;             /* pi_check_state_t */
    uint8_t level;             /* pi_check_level_t actually attempted */
    uint8_t reach;             /* pi_check_reach_t */
    uint8_t via;               /* pi_check_via_t: on-device or cloud */
    uint8_t result;            /* pi_result_t: finer than `state`
                                * (timeout vs tls_error vs auth_failed all
                                * collapse into one state, so the history
                                * page reports the actual outcome) */
    char reason[48];           /* log-safe; must never contain a secret */
    char checker_version[16];  /* e.g. "socks5/1" so old results are traceable */
} pi_check_record_t;

typedef enum {
    PI_CHECK_VIA_DEVICE = 0,
    PI_CHECK_VIA_CLOUD,
} pi_check_via_t;

const char *pi_check_via_name(pi_check_via_t v);

/* Latency accounting. `started_ms` / `finished_ms` come from the device clock
 * (milliseconds, may wrap). Returns the elapsed time, clamped so a clock jump
 * cannot produce a huge latency; 0 when finished did not follow started. */
#define PI_CHECK_LATENCY_CAP_MS 600000u /* 10 min: longer is a bug, not latency */
uint32_t pi_check_elapsed_ms(uint32_t started_ms, uint32_t finished_ms);

/* Timeout budget for one node, clamped to the device limits (§6.4: 10-15 s
 * initial, adjustable in the back office). A configured value outside
 * [MIN, MAX] is clamped rather than used, so a bad config row cannot make the
 * checker hang or give up instantly. */
#define PI_CHECK_TIMEOUT_MIN_MS 5000u
#define PI_CHECK_TIMEOUT_MAX_MS 30000u
#define PI_CHECK_TIMEOUT_DEFAULT_MS 12000u
uint32_t pi_check_timeout_clamp(uint32_t configured_ms);

/* Backoff between retests (§6.4: 30-60 min), clamped the same way. */
#define PI_RETEST_MIN_S (5u * 60u)
#define PI_RETEST_MAX_S (6u * 3600u)
#define PI_RETEST_DEFAULT_S (30u * 60u)
uint32_t pi_retest_interval_clamp(uint32_t configured_s);

/* Failures a node may accumulate before it is called INVALID (§6.5). A
 * timeout is not enough: the counter only advances on node-fault outcomes. */
#define PI_CHECK_FAIL_THRESHOLD 3u

/* Applies one outcome to a node's persisted statistics and returns the new
 * state. Pure so the lifecycle rule is testable:
 *   - VALID on success, success counter++, consecutive failures reset
 *   - node-fault failure: fail counter++, RETEST until the threshold, then
 *     INVALID
 *   - device-fault failure: counters untouched, state stays whatever it was
 *     (a node is never invalidated because the device lost Wi-Fi)
 *   - UNSUPPORTED / CONFIG_ERROR: terminal states, never counted as INVALID
 * `latency_ms` is only stored on success; a failure must not erase a known
 * good latency. */
void pi_check_apply(pi_proxy_row_t *known, pi_result_t r, uint32_t now,
                    uint32_t latency_ms);

/* True when the node's state means "do not check again". */
bool pi_check_state_terminal(uint8_t state);

#ifdef __cplusplus
}
#endif

#endif /* PROXYINSP_CHECK_H */
